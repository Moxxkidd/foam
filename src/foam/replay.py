"""审计链回放与报告(WP-10)。

replay:先用 WP-02 官方语义(:func:`foam.guard.audit.explain`)校验哈希链;
链断则报告首个断点 seq 并中止;链完整才按时间线只读重放——谁、何时、
什么命令、什么结果元信息(审计本就不记 LLM 全文,只有哈希与 token 数,
故 replay 呈现的是元信息时间线,不是对话回放)。

report:中文 markdown —— 目标 / 范围 / 过程时间线 / 发现清单(含证据路径)/
凭证(全值,WP-06 契约:LLM 视图掩码,报告导出可见)/ loot 清单 / 操作员
插话记录 / 统计 / 审计链完整性。数据源:engagement.json + ENGAGEMENT.md +
index.sqlite + audit.jsonl;缺任一源给明确标注(legacy 目录降级,不炸)。

本模块是审计链的「读侧」:全部函数只读,不写 engagement 目录任何文件。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from foam.agent.loop import (
    KIND_CONTEXT_COMPRESSED,
    KIND_LLM_RETRY,
    KIND_LOOP_CORRECTION,
    KIND_RUN_FINISHED,
    KIND_RUN_STARTED,
)
from foam.guard.audit import (
    KIND_BROWSER_DENIED,
    KIND_CALLBACK_PORTS_AUTHORIZED,
    KIND_EXEC_DENIED,
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_FINDING_VERIFIED,
    KIND_HOST_BINDINGS_CONFIRMED,
    KIND_HTTP_PROXY_DENIED,
    KIND_KILL_SWITCH,
    KIND_LLM_EXCHANGE_META,
    KIND_MODEL_CHANGED,
    KIND_OPERATOR_INTERJECT,
    KIND_POC_VERIFICATION_FAILED,
    KIND_REFUSAL_DETECTED,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_SCOPE_UPDATED,
    KIND_SESSION_OP,
    KIND_SESSION_PROMPT,
    KIND_TARGET_DECLARED,
    ZERO_HASH,
    compute_hash,
    explain,
)
from foam.state.files import EngagementPaths
from foam.state.index import MAX_QUERY_LIMIT
from foam.state.index import Index as _RealIndex
from foam.tools.state import mask_secret

Index = _RealIndex


def _open_report_index(db_path: Path) -> Any:
    """严格只读打开索引库(面对旧 v1–v4 库绝不写迁移/备份/chmod),同时兼容测试桩。"""
    if Index is _RealIndex or (
        isinstance(Index, type) and issubclass(Index, _RealIndex)
    ):
        return Index(db_path, read_only=True)
    return Index(db_path)

#: 时间线里命令/文本的展示截断长度。
_CLIP = 120

#: 报告分页每页请求行数(索引层 MAX_QUERY_LIMIT 同值);推进以实际返回
#: count 为准,不依赖请求值——limit 会被索引层钳制。
_REPORT_PAGE_LIMIT = MAX_QUERY_LIMIT


class ReportGenerationError(RuntimeError):
    """报告生成失败(分页空页/快照被破坏等);CLI 捕获后以退出码 1 拒绝交付。"""


def _paginate_all(index: Index, kind: str) -> tuple[list[dict[str, Any]], int]:
    """分页遍历 kind 的全部行,返回 (rows, total)。

    - offset 按结果里的实际 count 推进(limit 会被索引层钳制,不能按请求值
      推进,否则可能跨不过被钳掉的窗口);
    - total 未耗尽却返回空页 → ReportGenerationError:宁可中止也不死循环
      或静默截断(R04-B 验收场景);
    - 各页 total 必须恒定(调用方负责在同一读快照内分页,R04-B);total
      变化说明快照语义被破坏,同样拒绝。
    """
    rows: list[dict[str, Any]] = []
    offset = 0
    total: int | None = None
    while True:
        page = index.query(kind, limit=_REPORT_PAGE_LIMIT, offset=offset)
        if total is None:
            total = int(page["total"])
        elif int(page["total"]) != total:
            raise ReportGenerationError(
                f"{kind} 分页期间 total 由 {total} 变为 {page['total']}:"
                "读取未处于一致快照,中止生成"
            )
        if page["count"] == 0:
            if offset < total:
                raise ReportGenerationError(
                    f"{kind} 分页中途返回空页(offset={offset}, total={total}),"
                    "中止生成以避免死循环或静默截断"
                )
            break
        rows.extend(page["rows"])
        offset += int(page["count"])
        if offset >= total:
            break
    return rows, (total or 0)


def _clip(text: Any, limit: int = _CLIP) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# 记录读取与断点定位
# ---------------------------------------------------------------------------


def read_records(audit_path: str | Path) -> list[dict[str, Any]]:
    """解析 audit.jsonl 为记录列表(空行跳过;坏行抛 ValueError 带行号)。

    调用方通常先用 :func:`chain_errors` 校验;本函数面向链完整后的消费。
    """
    records: list[dict[str, Any]] = []
    path = Path(audit_path)
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} 第 {lineno} 行 JSON 解析失败:{exc}") from exc
            records.append(record)
    return records


def chain_errors(audit_path: str | Path) -> list[str]:
    """WP-02 官方校验语义(空清单 = 链完整;文件不存在也在清单里说明)。"""
    return explain(audit_path)


@dataclass(frozen=True)
class ChainBreak:
    """首个断点位置。seq 为记录自报值(记录不可解析时为 None)。"""

    line: int  # 文件行号(1 起)
    expected_seq: int  # 链上此处应有的 seq
    seq: int | None
    reasons: list[str] = field(default_factory=list)

    def describe(self) -> str:
        seq_text = str(self.seq) if self.seq is not None else "不可解析"
        return (
            f"首个断点:第 {self.line} 行(记录 seq={seq_text},"
            f"链上应为 seq={self.expected_seq})——{'; '.join(self.reasons)}"
        )


def find_chain_break(audit_path: str | Path) -> ChainBreak | None:
    """逐行重算哈希链(复用 WP-02 compute_hash),返回首个断点;完整返回 None。

    与 :func:`chain_errors` 同语义但停在第一处——replay 的「断点 seq」由它给出。
    """
    expected_seq = 1
    prev_hash = ZERO_HASH
    with open(audit_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                return ChainBreak(lineno, expected_seq, None, [f"JSON 解析失败:{exc}"])
            reasons: list[str] = []
            seq = record.get("seq") if isinstance(record, dict) else None
            if not isinstance(record, dict) or any(
                f not in record
                for f in ("seq", "ts", "kind", "payload", "prev_hash", "hash")
            ):
                return ChainBreak(lineno, expected_seq, seq, ["记录字段不全"])
            if seq != expected_seq:
                reasons.append(f"seq={seq},应为 {expected_seq}(缺条或乱序)")
            if record["prev_hash"] != prev_hash:
                reasons.append("prev_hash 与前条 hash 不符(链断裂)")
            record_agent: str | None = None
            if "agent_id" in record:
                raw_agent = record["agent_id"]
                if not isinstance(raw_agent, str) or not raw_agent.strip():
                    reasons.append("agent_id 非法(须为非空字符串)")
                else:
                    record_agent = raw_agent
            recomputed = compute_hash(
                record["prev_hash"],
                record["seq"],
                record["ts"],
                record["kind"],
                record["payload"],
                agent_id=record_agent,
            )
            if recomputed != record["hash"]:
                reasons.append("hash 重算不符(记录被篡改)")
            if reasons:
                return ChainBreak(lineno, expected_seq, seq, reasons)
            prev_hash = record["hash"]
            expected_seq += 1
    return None


# ---------------------------------------------------------------------------
# 时间线(replay 主体)
# ---------------------------------------------------------------------------


def format_record(record: dict[str, Any]) -> str:
    """一条审计记录 → 一行中文时间线(谁、何时、什么动作、什么结果元信息)。"""
    seq = record.get("seq", "?")
    ts = record.get("ts", "?")
    kind = record.get("kind", "?")
    payload = record.get("payload") or {}
    agent_id = record.get("agent_id")
    agent_tag = (
        f"[{agent_id}] "
        if isinstance(agent_id, str) and agent_id and agent_id != "main"
        else ""
    )
    head = f"[seq {seq:>3}] {ts} {agent_tag}"

    if kind == KIND_SCOPE_LOADED:
        summary = {
            key: len(payload.get(key) or [])
            for key in ("cidrs", "hosts", "wildcards", "url_prefixes")
        }
        return head + f"scope 加载:{payload.get('source')}(规则 {summary})"
    if kind == KIND_RUN_STARTED:
        return head + (
            f"run 启动:provider={payload.get('provider')} "
            f"objective={_clip(payload.get('objective', ''))}"
        )
    if kind == KIND_RUN_FINISHED:
        return head + (
            f"run 结束:{payload.get('status')},{payload.get('rounds')} 轮,"
            f"tokens 输入 {payload.get('input_tokens')} / 输出 "
            f"{payload.get('output_tokens')}"
            + (f",error={_clip(payload['error'])}" if payload.get("error") else "")
        )
    if kind == KIND_EXEC_REQUEST:
        targets = ",".join(payload.get("targets") or []) or "(无网络目标)"
        return head + f"$ {_clip(payload.get('command', ''))}  [目标: {targets}]"
    if kind == KIND_EXEC_DENIED:
        violations = ",".join(payload.get("violations") or []) or payload.get(
            "reason", ""
        )
        return (
            head + f"护栏拒绝:{_clip(payload.get('command', ''))}  [越界: {violations}]"
        )
    if kind == KIND_EXEC_RESULT_META:
        sha = str(payload.get("sha256") or "")[:12]
        return head + (
            f"结果:{payload.get('status')} exit={payload.get('exit_code')} "
            f"{payload.get('duration_ms')}ms bytes={payload.get('total_bytes')} "
            f"sha256={sha}… 输出 {payload.get('output_path')}"
        )
    if kind == KIND_LLM_EXCHANGE_META:
        return head + (
            f"LLM 交换:prompt {payload.get('prompt_chars')} 字符/"
            f"{payload.get('prompt_tokens')} tokens → response "
            f"{payload.get('response_chars')} 字符/{payload.get('response_tokens')} "
            "tokens(全文只记哈希)"
        )
    if kind == KIND_OPERATOR_INTERJECT:
        return head + f"操作员插话:{_clip(payload.get('text', ''))}"
    if kind == KIND_KILL_SWITCH:
        jobs = payload.get("jobs") or []
        return head + (
            f"kill switch:{payload.get('reason') or '(无理由)'}"
            f"(杀 job {len(jobs)} 个,sessions_aclose={payload.get('sessions_aclose')})"
        )
    if kind == KIND_LOOP_CORRECTION:
        reason = payload.get("reason")
        return head + f"主环纠正:{reason} {_clip(payload.get('excerpt', ''), 60)}"
    if kind == KIND_LLM_RETRY:
        attempt = payload.get("attempt")
        return head + f"LLM 重试:第 {attempt} 次 {_clip(payload.get('error', ''), 80)}"
    if kind == KIND_CONTEXT_COMPRESSED:
        return head + (
            f"context 压缩:{payload.get('estimated_tokens_before')}→"
            f"{payload.get('estimated_tokens_after')} tokens(预算 "
            f"{payload.get('budget')})"
        )
    if kind == KIND_SESSION_OP:
        # R07/R31:一条 = 一次调用(成功/失败/取消/护栏拒绝);
        # session_id 可为 None(open 失败/拒绝/列表)
        sid = payload.get("session_id") or "-"
        outcome = payload.get("outcome")
        line = (
            f"会话操作:{payload.get('op')} {sid} → "
            f"{outcome}({payload.get('duration_ms')}ms)"
        )
        if outcome == "denied":
            cmd = payload.get("command")
            if cmd:
                line += f" 护栏拒绝:{_clip(cmd)}"
            violations = ",".join(str(v) for v in (payload.get("violations") or []))
            if violations:
                line += f"  [越界: {violations}]"
            elif payload.get("error"):
                line += f"  [{_clip(str(payload['error']))}]"
            return head + line
        if payload.get("error"):
            line += f",error={_clip(str(payload['error']))}"
        return head + line
    if kind == KIND_SESSION_PROMPT:
        return head + (
            f"会话提示:{payload.get('pattern_kind')} "
            f"@offset {payload.get('transcript_offset')}"
            f"(会话 {payload.get('session_id')}):"
            f"{_clip(str(payload.get('prompt_text') or ''), 60)}"
        )
    if kind == KIND_TARGET_DECLARED:
        targets = ",".join(payload.get("targets") or []) or "(对话指定)"
        inst = str(payload.get("instruction") or "").strip()
        suffix = f" 指示={_clip(inst, 60)}" if inst else ""
        return head + f"目标声明:targets={targets}{suffix}"
    if kind == KIND_MODEL_CHANGED:
        old_p = payload.get("old_provider") or "?"
        old_m = payload.get("old_model") or "?"
        new_p = payload.get("new_provider") or "?"
        new_m = payload.get("new_model") or "?"
        profile = payload.get("profile")
        suffix = f" (profile={profile})" if profile else ""
        if payload.get("reason") == "fallback_retry_exhausted":
            suffix += " [fallback]"
        return head + f"模型切换:{old_p}/{old_m} → {new_p}/{new_m}{suffix}"
    if kind == KIND_FINDING_VERIFIED:
        record_id = payload.get("record_id") or "?"
        old_s = payload.get("old_status") or "unknown"
        new_s = payload.get("new_status") or "verified"
        source = str(payload.get("source") or "operator")
        operator = payload.get("operator") or source
        note = str(payload.get("note") or "").strip()
        suffix = f" · {note}" if note else ""
        label = (
            "PoC复验器核验" if source == "harness_poc_verifier" else "操作员核验"
        )
        return head + f"{label}:{record_id} {old_s}→{new_s} by {operator}{suffix}"
    if kind == KIND_HTTP_PROXY_DENIED:
        method = str(payload.get("method") or "HTTP")
        url = _clip(payload.get("url") or "?", 100)
        redir_from = payload.get("redirect_from")
        meta_tag = " [云元数据]" if payload.get("is_cloud_metadata") else ""
        from_tag = f" ← 3xx 来自 {_clip(redir_from, 60)}" if redir_from else ""
        reason = _clip(payload.get("reason") or "", 80)
        return head + f"HTTP代理拒绝:{method} {url}{meta_tag}{from_tag} ({reason})"
    if kind == KIND_BROWSER_DENIED:
        action = str(payload.get("action") or "navigate")
        url = _clip(payload.get("url") or "?", 100)
        redir_from = payload.get("redirect_from")
        meta_tag = " [云元数据]" if payload.get("is_cloud_metadata") else ""
        from_tag = f" ← 3xx 来自 {_clip(redir_from, 60)}" if redir_from else ""
        reason = _clip(payload.get("reason") or "", 80)
        return head + f"无头浏览器拒绝:{action} {url}{meta_tag}{from_tag} ({reason})"
    if kind == KIND_POC_VERIFICATION_FAILED:
        record_id = payload.get("record_id") or f"vuln:{payload.get('vuln_id', '?')}"
        reason = str(payload.get("reason") or "failed")
        detail = _clip(payload.get("detail") or "", 80)
        return head + f"PoC复验拒绝:{record_id} [{reason}] {detail}"
    if kind == KIND_CALLBACK_PORTS_AUTHORIZED:
        action = str(payload.get("action") or "authorized")
        action_label = {
            "authorized": "已授权",
            "updated": "已重绑",
            "revoked": "已撤销",
        }.get(action, action)
        proto = str(payload.get("protocol") or "tcp")
        ports = [str(p) for p in (payload.get("ports") or [])]
        ports_text = f"{proto}:{','.join(ports)}" if ports else "(无)"
        cidrs = ",".join(str(c) for c in (payload.get("bound_cidrs") or [])) or "(空)"
        return (
            head
            + f"受控回连端口({action_label}):{ports_text} "
            + f"← 源 CIDR:[{cidrs}] "
            + f"(boundary={payload.get('boundary_id') or '?'} "
            + f"epoch={payload.get('epoch') or '?'} "
            + f"source={payload.get('source') or '?'})"
        )
    if kind == KIND_HOST_BINDINGS_CONFIRMED:
        action = str(payload.get("action") or "confirmed")
        action_label = {
            "confirmed": "已确认",
            "updated": "已更新",
            "cleared": "已清空",
        }.get(action, action)
        items: list[str] = []
        for item in payload.get("bindings") or ():
            host = str(item.get("hostname") or "?")
            ips = ",".join(str(ip) for ip in (item.get("ips") or ()))
            items.append(f"{host}→{ips}")
        url_ips = [str(ip) for ip in (payload.get("url_ip_hosts") or ())]
        if url_ips:
            items.append(f"url_ip:{','.join(url_ips)}")
        summary = "; ".join(items) if items else "(无)"
        return (
            head
            + f"主机名固定 IP 绑定({action_label}):{summary} "
            + f"(boundary={payload.get('boundary_id') or '?'} "
            + f"epoch={payload.get('epoch') or '?'} "
            + f"source={payload.get('source') or '?'})"
        )
    # 未知 kind(KNOWN_KINDS 允许后续 WP 扩展):通用摘要,不炸。
    summary = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return head + f"{kind}:{_clip(summary)}"


def format_timeline(records: list[dict[str, Any]]) -> list[str]:
    return [format_record(record) for record in records]


# ---------------------------------------------------------------------------
# resume 用的恢复与简报(审计链是唯一可信史)
# ---------------------------------------------------------------------------


def recover_objective(records: list[dict[str, Any]]) -> str | None:
    """从最后一条 run_started 恢复 objective(legacy 目录无 engagement.json 时)。"""
    for record in reversed(records):
        if record.get("kind") == KIND_RUN_STARTED:
            objective = (record.get("payload") or {}).get("objective")
            if objective:
                return str(objective)
    return None


def recover_scope_record(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    """链上最后一条 scope 记录的归一化形式(WP-14a,定案 D13),供 resume 对账。

    取链上最后一条 ``scope_loaded``/``scope_confirmed``/``scope_updated``:

    - ``scope_loaded`` → payload 原样(既有行为,``source`` 即路径);
    - ``scope_confirmed``/``scope_updated`` → D13 映射:输出 ``source`` 键 =
      payload 的 ``path``、``origin`` 键 = payload 的 ``source``(file|nl)、
      四键摘要原样透传、``canonical_sha256`` 透传。缺键容忍(``.get`` 兜底)。

    注意两处 source 语义不同:payload 的 source=来源枚举 file|nl,归一化输出
    的 source=scope 文件路径;本映射是两者唯一转接点,使 cli.py:739-748 的
    ``_resolve_scope`` 链上回退零适配消费。
    """
    for record in reversed(records):
        kind = record.get("kind")
        if kind == KIND_SCOPE_LOADED:
            return dict(record.get("payload") or {})
        if kind in (KIND_SCOPE_CONFIRMED, KIND_SCOPE_UPDATED):
            payload = record.get("payload") or {}
            return {
                "source": payload.get("path"),
                "origin": payload.get("source"),
                "cidrs": payload.get("cidrs"),
                "hosts": payload.get("hosts"),
                "wildcards": payload.get("wildcards"),
                "url_prefixes": payload.get("url_prefixes"),
                "canonical_sha256": payload.get("canonical_sha256"),
            }
    return None


def recover_target_record(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    """取审计链上最后一条 target_declared 载荷(若有),供报告与 resume 展示。"""
    for record in reversed(records):
        if record.get("kind") == KIND_TARGET_DECLARED:
            return dict(record.get("payload") or {})
    return None


def recover_host_bindings_record(
    records: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """取链上最后一条 host_bindings_confirmed 载荷(若有),供 resume/报告用。"""
    for record in reversed(records):
        if record.get("kind") == KIND_HOST_BINDINGS_CONFIRMED:
            return dict(record.get("payload") or {})
    return None


def audit_stats(records: list[dict[str, Any]]) -> dict[str, int]:
    """run 次数 / LLM 轮数 / 命令数 / 拒绝数 / 插话数 / kill 数 / 拒答数
    (报告与简报共用;拒答为 WP-14 纯观测计数,供授权段措辞迭代供数)。

    R07/R31 增量:``session_ops``(会话操作总数,一条记录 = 一次调用,成功/失败/
    取消/护栏拒绝都计)、``session_prompts``(提示检测数),并按
    ``session_op:{op}:{outcome}`` 扁平键给出分解(含 ``session_op:session_open:denied``,
    仅出现过的组合在场,旧链无 denied 保持零影响)。
    R14-D 另计真实能力失败与 blocked,并按 tool/category 给扁平分解;旧链为零。
    """
    stats = {
        "runs": 0,
        "rounds": 0,
        "commands": 0,
        "denied": 0,
        "interjects": 0,
        "kills": 0,
        "refusals": 0,
        "session_ops": 0,
        "session_prompts": 0,
        "capability_failures": 0,
        "capability_retry_blocked": 0,
    }
    for record in records:
        kind = record.get("kind")
        if kind == KIND_RUN_STARTED:
            stats["runs"] += 1
        elif kind == KIND_LLM_EXCHANGE_META:
            stats["rounds"] += 1
        elif kind == KIND_EXEC_REQUEST:
            stats["commands"] += 1
        elif kind == KIND_EXEC_DENIED:
            stats["denied"] += 1
        elif kind == KIND_OPERATOR_INTERJECT:
            stats["interjects"] += 1
        elif kind == KIND_KILL_SWITCH:
            stats["kills"] += 1
        elif kind == KIND_REFUSAL_DETECTED:
            stats["refusals"] += 1
        elif kind == KIND_EXEC_RESULT_META:
            payload = record.get("payload") or {}
            tool = payload.get("tool")
            category = payload.get("failure_category")
            if tool and category:
                stats["capability_failures"] += 1
                key = f"capability_failure:{tool}:{category}"
                stats[key] = stats.get(key, 0) + 1
        elif kind == KIND_LOOP_CORRECTION:
            payload = record.get("payload") or {}
            if payload.get("reason") == "capability_failure_retry_blocked":
                stats["capability_retry_blocked"] += 1
                key = (
                    f"capability_retry_blocked:{payload.get('tool')}:"
                    f"{payload.get('failure_category')}"
                )
                stats[key] = stats.get(key, 0) + 1
        elif kind == KIND_SESSION_OP:
            stats["session_ops"] += 1
            payload = record.get("payload") or {}
            key = f"session_op:{payload.get('op')}:{payload.get('outcome')}"
            stats[key] = stats.get(key, 0) + 1
        elif kind == KIND_SESSION_PROMPT:
            stats["session_prompts"] += 1
    return stats


def session_coverage(records: list[dict[str, Any]]) -> str:
    """会话审计覆盖判定(R07):链中无 session_op 记录 → "legacy"(旧链,
    不谎称「0 会话」);有 → "tracked"。只读判定,不改历史链。"""
    for record in records:
        if record.get("kind") == KIND_SESSION_OP:
            return "tracked"
    return "legacy"


def summarize_recent_rounds(records: list[dict[str, Any]], n: int) -> list[str]:
    """最近 n 轮(LLM 交换计轮)的动作摘要行:命令/拒绝/插话/纠正/收尾。"""
    if n <= 0 or not records:
        return []
    round_seqs = [r["seq"] for r in records if r.get("kind") == KIND_LLM_EXCHANGE_META]
    if not round_seqs:
        return []
    window_start = round_seqs[max(0, len(round_seqs) - n)]
    interesting = {
        KIND_EXEC_REQUEST,
        KIND_EXEC_DENIED,
        KIND_EXEC_RESULT_META,
        KIND_OPERATOR_INTERJECT,
        KIND_LOOP_CORRECTION,
        KIND_KILL_SWITCH,
        KIND_RUN_FINISHED,
        # WP-14a:resume 简报最近 N 轮可见 scope 变更(行格式走
        # format_record 通用摘要兜底,不新设专用格式)
        KIND_SCOPE_UPDATED,
    }
    lines = []
    for record in records:
        if record.get("seq", 0) >= window_start and record.get("kind") in interesting:
            lines.append("- " + format_record(record))
    return lines


def build_resume_briefing(records: list[dict[str, Any]], *, recent_rounds: int) -> str:
    """resume 注入的简报(经 loop.interject 作为操作员消息进上下文)。

    明确告知模型:这不是全量对话回放,是审计链元信息摘要;原始输出在盘上。
    """
    stats = audit_stats(records)
    lines = [
        "【resume 简报】本 engagement 恢复自历史审计链(仅元信息摘要,不是全量"
        "对话回放;此前的对话上下文不随 resume 恢复)。",
        (
            f"历史概览:run {stats['runs']} 次,LLM 交换 {stats['rounds']} 轮,"
            f"执行命令 {stats['commands']} 条(护栏拒绝 {stats['denied']} 条),"
            f"操作员插话 {stats['interjects']} 条,kill {stats['kills']} 次。"
        ),
    ]
    recent = summarize_recent_rounds(records, recent_rounds)
    if recent:
        lines.append(f"最近 {min(recent_rounds, stats['rounds'])} 轮动作:")
        lines.extend(recent)
    lines.append(
        "完整原始输出在 engagement 目录 outputs/(哈希见审计链,可用 read_output "
        "分页读取);工作笔记 ENGAGEMENT.md 已随 system 消息全量加载,以它为准。"
    )
    lines.append(
        "上次进程的远端/本地 PTY 会话与后台 job 已不存在(已随上次进程结束而不复存在,"
        "不可恢复为在线状态);如需交互或后台任务请重新建立。"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------


def _scope_lines_from_summary(payload: dict[str, Any]) -> list[str]:
    lines = []
    for key, label in (
        ("cidrs", "网段"),
        ("hosts", "主机"),
        ("wildcards", "通配域"),
        ("url_prefixes", "URL 前缀"),
    ):
        for value in payload.get(key) or []:
            lines.append(f"- {label}:{value}")
    return lines


def _decode_evidence_refs(raw: Any) -> list[str]:
    """索引 evidence_refs 列(JSON 数组串)解码;空值归 [],坏值原样单条
    保留(不丢不臆造,R08 决策 8)。"""
    if not raw:
        return []
    try:
        refs = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return [str(raw)]
    if not isinstance(refs, list):
        return [str(raw)]
    return [str(ref) for ref in refs]


def build_report(
    root: str | Path, *, generated_at: str | None = None, redact: bool = False
) -> str:
    """从 engagement 目录生成中文 markdown 报告(缺源降级标注)。

    必备节:目标 / 范围 / 过程时间线 / 发现清单(含证据引用)/ 凭证/ loot
    清单 / 操作员插话记录 / 统计 / 审计链完整性。

    ``redact=False``(默认):凭证节全值(WP-06 红线契约不变,节首标识
    「按红线处理,勿外发」)。``redact=True``:脱敏分享视图(R08 决策 8)
    ——凭证节标题/标识切换为分享口径,secret 经 mask_secret 全掩;其余
    章节逐字节不变。

    读侧语义(R34-A 强化):全程只读打开 engagement 目录与 ``mode=ro`` 索引库,
    面对旧 v1–v4 库绝不触发写迁移、备份落盘或 chmod。
    """
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"engagement 目录不存在:{root}")
    generated_at = generated_at or datetime.now(UTC).isoformat(timespec="seconds")
    paths = EngagementPaths(root)
    meta: dict[str, Any] = {}
    if paths.metadata.is_file():
        try:
            meta = json.loads(paths.metadata.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}

    records: list[dict[str, Any]] = []
    audit_problems: list[str] = []
    if paths.audit_jsonl.is_file():
        audit_problems = chain_errors(paths.audit_jsonl)
        if not audit_problems:
            records = read_records(paths.audit_jsonl)
    stats = audit_stats(records)

    lines: list[str] = [
        f"# Engagement 报告:{meta.get('id') or root.name}",
        "",
        f"- 生成时间:{generated_at}",
        f"- engagement 目录:{root}",
        f"- 状态:{meta.get('status', '(无 engagement.json)')}",
    ]
    if not paths.audit_jsonl.is_file():
        lines.append("- 审计链:**缺失**(audit.jsonl 不存在)")
    elif audit_problems:
        first = audit_problems[0]
        lines.append(f"- 审计链:**校验未通过**——{first}(共 {len(audit_problems)} 处)")
    else:
        lines.append(f"- 审计链:完整({len(records)} 条记录,全链哈希校验通过)")
    lines.append("")

    # ---- 目标 ----
    lines += ["## 目标", ""]
    objective = meta.get("objective") or recover_objective(records)
    lines.append(objective or "(未记录:engagement.json 缺失且审计链无 run_started)")
    lines.append("")

    # ---- 范围 ----
    lines += ["## 范围(scope)", ""]
    scope_meta = meta.get("scope")
    if scope_meta:
        lines.append(f"- scope 文件:{scope_meta.get('path')}")
        lines.append(f"- 内容 sha256:{scope_meta.get('sha256')}")
    scope_record = recover_scope_record(records)
    if scope_record:
        if not scope_meta:
            lines.append(f"- scope 文件(审计链恢复):{scope_record.get('source')}")
        rule_lines = _scope_lines_from_summary(scope_record)
        if rule_lines:
            lines.append("- 规则:")
            lines.extend("  " + rule for rule in rule_lines)
    if not scope_meta and not scope_record:
        target_rec = recover_target_record(records)
        targets = list(
            meta.get("targets") or (target_rec or {}).get("targets") or []
        )
        instruction = str(
            meta.get("instruction") or (target_rec or {}).get("instruction") or ""
        ).strip()
        if targets or instruction or meta.get("guard_mode") == "target_only":
            lines.append("- 护栏模式:Target + Instruction(无参数级 scope 硬拦截)")
            lines.append(
                f"- 目标(targets):{', '.join(targets) if targets else '(对话指定)'}"
            )
            if instruction:
                lines.append(f"- 附加指示(instruction):{instruction}")
        else:
            lines.append("(无 scope 记录)")
    hb_rec = recover_host_bindings_record(records)
    if hb_rec and (hb_rec.get("bindings") or hb_rec.get("url_ip_hosts")):
        lines.append("- 冻结主机名固定 IP 绑定(protected):")
        for item in hb_rec.get("bindings") or ():
            host = str(item.get("hostname") or "?")
            cidrs_list = item.get("cidrs") or item.get("ips") or ()
            cidrs_str = ", ".join(str(c) for c in cidrs_list)
            src = str(item.get("binding_source") or hb_rec.get("source") or "?")
            lines.append(f"  - {host} → {cidrs_str} (来源:{src})")
        url_ips = [str(ip) for ip in (hb_rec.get("url_ip_hosts") or ())]
        if url_ips:
            lines.append(f"  - URL 字面量 IP: {', '.join(url_ips)}")
    lines.append("")

    # ---- 过程时间线 ----
    lines += ["## 过程时间线", ""]
    if records:
        lines.extend(format_timeline(records))
    else:
        lines.append("(审计链缺失或未通过校验,无时间线)")
    lines.append("")

    # ---- 索引库各节(缺库降级) ----
    index_rows: dict[str, list[dict[str, Any]]] = {}
    index_totals: dict[str, int] = {}
    index_missing = not paths.index_db.is_file()
    if not index_missing:
        with _open_report_index(paths.index_db) as index:
            # R04-AC04:全部六表在同一读快照内分页遍历——正文与统计同源,
            # 快照期间并发写者被 SQLITE_BUSY 明确拒绝(见 Index.snapshot)。
            with index.snapshot():
                for kind in ("hosts", "ports", "creds", "vulns", "loot", "notes"):
                    rows, total = _paginate_all(index, kind)
                    index_rows[kind] = rows
                    index_totals[kind] = total

    lines += ["## 发现清单(漏洞)", ""]
    if index_missing:
        lines.append("(索引库 index.sqlite 缺失——本 engagement 未经状态层入库)")
    elif not index_rows["vulns"]:
        lines.append("(无漏洞记录)")
    else:
        for row in index_rows["vulns"]:
            lines.append(
                f"- **{row.get('title')}**({row.get('kind')},主机 {row.get('ip')},"
                f"置信 {row.get('confidence') or '未标'})"
            )
            # R08(决策 8):证据模型展示;缺字段「未标/unknown」,不臆造
            lines.append(
                f"  - 来源:{row.get('source') or '未标'};"
                f"验证状态:{row.get('verification_status') or 'unknown'};"
                f"观测时间:{row.get('observed_at') or '未标'}"
            )
            refs = _decode_evidence_refs(row.get("evidence_refs"))
            if refs:
                lines.append("  - 证据:")
                lines.extend(f"    - {ref}" for ref in refs)
            else:
                # 仅有 legacy evidence_path 的行保持旧单行格式
                lines.append(
                    f"  - 证据:{row.get('evidence_path') or '(未登记证据路径)'}"
                )
            if row.get("reproduction"):
                lines.append(f"  - 复现:{row['reproduction']}")
    lines.append("")

    if redact:
        lines += ["## 凭证(脱敏分享视图)", ""]
        lines.append(
            "> 本节为脱敏分享视图(R08):secret 经掩码处理(与 LLM 视图同一 "
            "mask_secret 口径);完整值仅在 engagement 落盘索引库与默认(全值)"
            "报告——需要全值时去掉 --redact 重新导出。注意:其余章节未脱敏"
            "(时间线/发现清单/笔记等可能含敏感信息),外发前仍需审阅全文。"
        )
    else:
        lines += ["## 凭证(全值)", ""]
        lines.append(
            "> 本节为报告导出,secret 为完整值(WP-06 契约:仅 LLM 视图掩码);"
            "按红线处理,勿外发。"
        )
    lines.append("")
    if index_missing:
        lines.append("(索引库缺失)")
    elif not index_rows["creds"]:
        lines.append("(无凭证记录)")
    else:
        for row in index_rows["creds"]:
            secret = row.get("secret")
            shown = mask_secret(str(secret)) if redact else secret
            lines.append(
                f"- 主机 {row.get('ip')} 用户 `{row.get('username')}` "
                f"secret `{shown}`(来源:{row.get('source') or '未标'},"
                f"sensitive={row.get('sensitive')})"
            )
    lines.append("")

    lines += ["## 战利品(loot)清单", ""]
    if index_missing:
        lines.append("(索引库缺失)")
    elif not index_rows["loot"]:
        lines.append("(无 loot 登记)")
    else:
        for row in index_rows["loot"]:
            size = row.get("size_bytes")
            note = f"——{row['note']}" if row.get("note") else ""
            lines.append(
                f"- `{row.get('path')}`({row.get('kind') or '未分类'},"
                f"{size if size is not None else '?'} 字节,{row.get('ts')}){note}"
            )
    lines.append("")

    # ---- 操作员插话 ----
    lines += ["## 操作员插话记录", ""]
    interjects = [r for r in records if r.get("kind") == KIND_OPERATOR_INTERJECT]
    if not records:
        lines.append("(审计链缺失或未通过校验)")
    elif not interjects:
        lines.append("(全程无操作员插话)")
    else:
        for record in interjects:
            lines.append(
                f"- [seq {record['seq']}] {record['ts']}:"
                f"{(record.get('payload') or {}).get('text', '')}"
            )
    lines.append("")

    # ---- 笔记 ----
    if not index_missing and index_rows["notes"]:
        lines += ["## 笔记(notes)", ""]
        for row in index_rows["notes"]:
            lines.append(f"- {row.get('ts')}:{row.get('text')}")
        lines.append("")

    # ---- 统计 ----
    lines += ["## 统计", ""]
    lines.append(
        f"- run {stats['runs']} 次 / LLM {stats['rounds']} 轮 / 命令 "
        f"{stats['commands']} 条(拒绝 {stats['denied']})/ 插话 "
        f"{stats['interjects']} 条 / kill {stats['kills']} 次"
        f" / 拒答 {stats['refusals']} 次"
    )
    # R07:会话审计覆盖——旧链标 legacy(不谎称「0 会话」),新链给计数与分解
    if session_coverage(records) == "legacy":
        lines.append("- 会话审计:legacy(无会话审计记录)")
    else:
        lines.append(
            f"- 会话审计:tracked(会话操作 {stats['session_ops']} 次 / "
            f"提示 {stats['session_prompts']} 次)"
        )
        breakdown = []
        for key, n in sorted(stats.items()):
            if key.startswith("session_op:"):
                _, op, outcome = key.split(":", 2)
                breakdown.append(f"{op} {outcome} {n}")
        if breakdown:
            lines.append("- 会话操作分解:" + " / ".join(breakdown))
    if not index_missing:
        # R04(D3):统计与正文同源——来自分页结果里的真实 total,不再用
        # 被 500 上限截断的 len(rows)。
        lines.append(
            "- 索引库:"
            + " / ".join(
                f"{kind} {index_totals[kind]}"
                for kind in ("hosts", "ports", "creds", "vulns", "loot", "notes")
            )
        )
    lines.append("")
    return "\n".join(lines)
