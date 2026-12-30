"""agent 主环(WP-04):把 exec 层(WP-01)、护栏/审计(WP-02)、后端(WP-03)
拼成能跑的 agent。

结构速览:

- :class:`ToolRegistry`——可追加的工具注册表(WP-05 会话工具、WP-06 状态工具
  在本 WP 之后注册);未知工具名/非法参数回 error dict 给模型自我纠正,不炸环。
- :class:`AgentLoop`——消息状态机:user(objective)→ assistant(tool_call)→
  tool 结果 → …… 直到 assistant 无 tool_call(finish)。每个 run_command 先过
  scope 护栏,拒绝结果作为 tool 结果回给 LLM;全程写哈希链审计。
- context 预算:字符数/4 粗估;超限先压旧 tool 结果(占位含落盘路径+sha256),
  再压旧对话;system 与 ENGAGEMENT.md 消息永不压缩,objective 永不压缩。
- 操作员面:插话队列(turn 边界注入)、pause/resume(turn 边界)、kill(立即
  cancel 当前 turn + 杀全部活动 job)。
- 消化 WP-03 对 Kimi K3 的实测发现(见各常量注释):MalformedToolCallError
  回灌、首事件超时默认 30s(K3 实测 max 16.24s)。
- WP-09 增量(最小改动,声明见 docs/dev-logs/WP-09.md):ReasoningDelta
  透传 + on_reasoning_delta/on_phase 钩子(思考审计只记哈希;阶段来自
  ENGAGEMENT.md 字段,变化才触发);operator 呼号进 operator_interject
  审计载荷。
- WP-09 更正当(2026-08-24,声明见 docs/dev-logs/WP-09.md 更正当节):
  构造参数 ``wait_on_finish=True`` 时,无工具调用的终答不收尾——置
  ``idle`` 待命、阻塞在插话队列,插话唤醒作为新 user 消息续段;
  R12 起 rounds/token 均按整个 run 累计,普通插话不重置预算;待命不写
  run_finished,kill 走既有清理面。默认 False,headless 语义不变。

审计事件:复用 WP-02 的 scope_loaded/exec_request/exec_denied/exec_result_meta/
llm_exchange_meta/operator_interject/kill_switch;本 WP 新增 run_started/
run_finished/loop_correction/llm_retry/context_compressed(WP-02 明示允许后续
WP 扩展新 kind)。
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import math
import re
import shlex
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from foam.events import EventBus

from foam.agent.backends.base import (
    BackendError,
    LLMBackend,
    MalformedToolCallError,
    Message,
    NetworkError,
    RateLimitError,
    ReasoningDelta,
    RequestTimeoutError,
    ServerError,
    TextDelta,
    ToolCall,
    ToolSpec,
    Usage,
)
from foam.agent.budget import (
    DEFAULT_CONTEXT_TOKEN_LIMIT,
    DEFAULT_WRAPUP_REMAINING_RATIO,
    DEFAULT_WRAPUP_REMAINING_ROUNDS,
    BudgetLedger,
    BudgetLimits,
    validate_wrapup_thresholds,
)
from foam.agent.intent import (
    KIND_CLOSING_GATE,
    ParsedIntent,
    evaluate_goal_status,
    inspect_closing_gaps,
    render_closing_gate_reminder,
)
from foam.agent.prompts import (
    ENGAGEMENT_FILENAME,
    build_engagement_message,
    render_engagement_template,
)
from foam.agent.refusal import KIND_REFUSAL_DETECTED
from foam.agent.refusal import detect as refusal_detect
from foam.guard.audit import (
    KIND_CALLBACK_PORTS_AUTHORIZED,
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_HOST_BINDINGS_CONFIRMED,
    KIND_JOB_EXIT,
    KIND_KILL_SWITCH,
    KIND_LLM_EXCHANGE_META,
    KIND_MODEL_CHANGED,
    KIND_OPERATOR_INTERJECT,
    KIND_OWNERSHIP_DENIED,
    KIND_SESSION_OP,
    KIND_SESSION_PROMPT,
    KIND_SUBAGENT_LIFECYCLE,
    AuditLog,
    llm_meta,
)
from foam.guard.scope import GuardDecision, Scope, check_command
from foam.state.files import (
    MAIN_AGENT_ID,
    Engagement,
    check_engagement_md_write,
)
from foam.state.index import Index
from foam.tools.bash import TOOL_SCHEMAS, BashTool, JobExitEvent
from foam.tools.output import read_page
from foam.tools.parse import apply_facts, cap_summary, maybe_parse
from foam.tools.session import SessionTool
from foam.tools.state import mask_secret

# ---------------------------------------------------------------------------
# 常量(设计依据见注释)
# ---------------------------------------------------------------------------

#: 等 LLM 首事件的默认超时。WP-03 实测 Kimi K3 首事件延迟 max 16.24s(长思考),
#: 故默认 30s;不得沿用常见的 10s 默认值。
FIRST_EVENT_TIMEOUT_SECONDS = 30.0
#: context 预算默认值(token,字符数/4 粗估)。保守取 120k,给主流长上下文
#: 模型留足余量;CLI 可调。
DEFAULT_MAX_CONTEXT_TOKENS = DEFAULT_CONTEXT_TOKEN_LIMIT
#: 压缩时保留的最近消息条数(不参与压缩的尾部窗口)。
DEFAULT_KEEP_RECENT_MESSAGES = 6
#: 可重试后端错误(网络/超时/限流/5xx)的最大重试次数。
DEFAULT_MAX_RETRIES = 3
#: 单次重试退避等待上界(秒):防止异常巨大的 Retry-After 导致无限阻塞。
MAX_RETRY_DELAY_SECONDS = 60.0
#: R21-C:仅允许在可重试网络/超时/429/5xx 耗尽后触发预授权 fallback;
#: AuthError/ModerationError/InvalidRequestError/ConfigError/IncompleteResponseError
#: 等 provider 拒绝或非网络故障绝不可触发自动切换。
FALLBACK_ELIGIBLE_ERRORS: tuple[type[BackendError], ...] = (
    NetworkError,
    RateLimitError,
    ServerError,
)
#: 单条 tool 结果的字符上限(防模型用 read_output 一页拉回整文件灌爆上下文)。
MAX_TOOL_RESULT_CHARS = 200_000
#: 解析层(WP-11 接线)读取落盘输出的字节预算。预算内读全文(解析器按
#: 完整输出设计,截断视图会丢中间段);超限退 output_view(head+tail 两端
#: 完整,与 LLM 同视图)——解析是增强不是门槛,绝不为它拉爆内存。
PARSE_TEXT_BUDGET_BYTES = 1_048_576
#: 连续 MalformedToolCall 回灌纠正的上限,超过判定模型无法自愈,结束 run。
MAX_CONSECUTIVE_MALFORMED = 3
#: 回灌给模型的坏 JSON 原文摘录上限。
_RAW_ARGS_ECHO_LIMIT = 4_000
#: R06-C:run 收尾排空后台终态消费任务的有界超时(与收割上界同量级)。
DRAIN_JOB_EXITS_TIMEOUT_SECONDS = 5.0
#: R18-A:正常结束(/finish)在途动作等待上界(秒);超时后取消在途并统一收割。
DEFAULT_FINISH_GRACE_SECONDS = 5.0
#: R32-B:上下文压缩后免压缩区结构化事实锚点的硬体积上界(1.5 KiB UTF-8)。
FACT_ANCHOR_MAX_BYTES = 1536
#: R32-B:事实锚点 system 消息固定标题(用于原地识别与刷新,不重复插入)。
FACT_ANCHOR_HEADER = "# 结构化事实锚点(index.sqlite 免压缩摘要)"
#: R33:预算收尾证据提醒的单条 UTF-8 字节硬上界(有界防膨胀)。
WRAPUP_REMINDER_MAX_BYTES = 512
_VULN_CONFIDENCE_RANK = {
    "critical": 0,
    "high": 1,
    "confirmed": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

#: R07/R36-A:session_op 审计覆盖的会话工具名(WP-05 五工具 + session_handoff)。
SESSION_TOOL_NAMES = frozenset(
    {
        "session_open",
        "session_send",
        "session_read",
        "session_close",
        "session_handoff",
        "session_list",
    }
)

#: R07-B:session_prompt 审计里 prompt_text 的截断上限(字节,utf-8)。
#: 提示原文理论上很短(正则锚尾匹配),此为防异常膨胀保险。
PROMPT_TEXT_AUDIT_BYTES = 200

#: 本 WP 新增的审计事件类型(WP-02 的 KNOWN_KINDS 明示允许扩展)。
KIND_RUN_STARTED = "run_started"
KIND_RUN_FINISHED = "run_finished"
KIND_LOOP_CORRECTION = "loop_correction"
KIND_LLM_RETRY = "llm_retry"
KIND_CONTEXT_COMPRESSED = "context_compressed"
KIND_BUDGET_LIMIT_CHANGED = "budget_limit_changed"
KIND_BUDGET_WARNING = "budget_warning"

_PERMISSION_FAILURE_RE = re.compile(r"operation not permitted|permission denied", re.I)


def _extract_nc_listen_port(tokens: Sequence[str]) -> int | None:
    """从 nc/ncat 监听命令提取可辨识的整数端口；无法确定返回 None。"""
    args = list(tokens[1:])
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-p", "--port") and idx + 1 < len(args):
            return int(args[idx + 1]) if args[idx + 1].isdigit() else None
        if tok.startswith("--port="):
            val = tok.split("=", 1)[1]
            return int(val) if val.isdigit() else None
        if tok.startswith("-") and not tok.startswith("--") and "p" in tok[1:]:
            after_p = tok[1:].split("p", 1)[1]
            if after_p:
                return int(after_p) if after_p.isdigit() else None
            if idx + 1 < len(args) and args[idx + 1].isdigit():
                return int(args[idx + 1])
        idx += 1
    for tok in reversed(args):
        if tok.isdigit():
            return int(tok)
    return None


def _capability_command(
    command: str, *, callback_ports: Sequence[int] = ()
) -> dict[str, str] | None:
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if not tokens:
        return None
    tool = Path(tokens[0]).name
    if tool == "nmap" and any(flag in tokens for flag in ("-sS", "-sU", "-O")):
        return {
            "tool": tool,
            "category": "raw_socket",
            "reason": (
                "protected 执行边界不支持 raw socket/AF_PACKET；这是能力/权限限制,"
                "不表示目标不存在或 scope 拒绝。"
            ),
            "retry_policy": "require_operator_interjection",
        }
    if tool in {"nc", "ncat"} and any(
        flag in tokens for flag in ("-l", "-lvnp")
    ):
        allowed = {int(p) for p in callback_ports}
        if allowed:
            listen_port = _extract_nc_listen_port(tokens)
            if listen_port is not None and listen_port in allowed:
                return None
            ports_text = ", ".join(str(p) for p in sorted(allowed))
            return {
                "tool": tool,
                "category": "inbound_listen",
                "reason": (
                    f"protected 执行边界仅授权 TCP {ports_text} 受控入站回连,"
                    "未授权端口或特权端口(<1024)不可用；这是能力/权限限制,"
                    "不表示目标不存在或 scope 拒绝。"
                ),
                "retry_policy": "require_operator_interjection",
            }
        return {
            "tool": tool,
            "category": "inbound_listen",
            "reason": (
                "protected 执行边界不支持入站监听；这是能力/权限限制,"
                "不表示目标不存在或 scope 拒绝。"
            ),
            "retry_policy": "require_operator_interjection",
        }
    return None


_COMPRESSED_TOOL_GENERIC = "[已压缩] 旧工具结果已移除以释放上下文(该结果无落盘路径)。"
_COMPRESSED_ASSISTANT = "[已压缩] 历史助手消息文本已省略。"
_COMPRESSED_USER = "[已压缩] 历史用户消息文本已省略。"

#: 常见信号名(POSIX 标准编号,不查 signal 模块以保持跨平台输出一致)。
_SIGNAL_NAMES = {
    1: "SIGHUP",
    2: "SIGINT",
    3: "SIGQUIT",
    4: "SIGILL",
    6: "SIGABRT",
    8: "SIGFPE",
    9: "SIGKILL",
    11: "SIGSEGV",
    13: "SIGPIPE",
    14: "SIGALRM",
    15: "SIGTERM",
}


def describe_exit_code(exit_code: Any) -> str | None:
    """把负数 exit_code(信号退出)翻译为人类可读说明;非信号退出返回 None。"""
    if not isinstance(exit_code, int) or exit_code >= 0:
        return None
    signum = -exit_code
    name = _SIGNAL_NAMES.get(signum)
    if name is None:
        return f"进程被信号 {signum} 终止(非常见信号,请查 kill -l)。"
    note = f"进程被 {name}(信号 {signum})终止"
    if signum == 9:
        note += ":常见于 kill_job、timeout 整组强杀、run 结束统一收割,或系统 OOM。"
    elif signum == 15:
        note += ":常见于外部发来的优雅终止请求。"
    elif signum == 13:
        note += ":向已关闭的管道写入(常与 head/grep 截断联用,通常无害)。"
    elif signum == 11:
        note += ":段错误,目标程序自身崩溃。"
    elif signum == 2:
        note += ":键盘中断。"
    return note


#: 「当前阶段」字段(WP-09 Q3):ENGAGEMENT.md 由模型或 WP-06 update_progress
#: 维护;兼容「- 最近阶段:X」(update_progress 写法)与「当前阶段:X」两种键名,
#: 允许 markdown 列表/标题/加粗前缀。不维护工具→阶段推断表,不要求特殊标记。
_PHASE_RE = re.compile(
    r"^\s*(?:#{1,6}\s*|[-*+]\s*)?(?:\*\*)?(?:最近|当前)阶段(?:\*\*)?\s*[:：]\s*"
    r"(?P<phase>.+?)\s*$",
    re.MULTILINE,
)


def extract_phase(engagement_text: str) -> str | None:
    """从 ENGAGEMENT.md 文本提取当前阶段字段;多次出现取最后(最新维护值)。

    无该字段返回 None——阶段呈现完全由工作笔记驱动(WP-09 Q3)。
    """
    phase: str | None = None
    for match in _PHASE_RE.finditer(engagement_text):
        value = match.group("phase").strip().strip("*`").strip()
        if value:
            phase = value
    return phase


def estimate_tokens(messages: Sequence[Message]) -> int:
    """字符数/4 粗估(规格认可的中文偏乐观估计,压缩阈值据此留余量)。"""
    chars = 0
    for message in messages:
        chars += len(message.content)
        for call in message.tool_calls:
            chars += len(call.name) + len(
                json.dumps(call.arguments, ensure_ascii=False)
            )
    return chars // 4


def _fit_fact_section(
    prefix: str, items: Sequence[str], total: int, unit: str, budget: int
) -> str:
    """把单类事实行装进指定 UTF-8 字节预算,保留总数提示且不劈裂多字节字符。"""
    budget = max(budget, 4)
    full_suffix = f" 等共{total}{unit}" if total > len(items) else ""
    full_line = prefix + "; ".join(items) + full_suffix
    if len(full_line.encode("utf-8")) <= budget:
        return full_line
    suffix = f" 等共{total}{unit}"
    packed: list[str] = []
    for item in items:
        candidate = prefix + "; ".join([*packed, item]) + suffix
        if len(candidate.encode("utf-8")) <= budget:
            packed.append(item)
        else:
            break
    if packed:
        return prefix + "; ".join(packed) + suffix
    avail = budget - len((prefix + suffix).encode("utf-8"))
    if avail >= 4:
        return prefix + cap_summary(items[0], limit=avail) + suffix
    return cap_summary(prefix + items[0], limit=budget)


_VULN_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}


def _scrub_known_secrets(text: str, secrets: list[str]) -> str:
    """用已知 creds 明文列表对渲染结果二次清洗,确保锚点零明文口令泄露。"""
    cleaned = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        if secret in cleaned:
            cleaned = cleaned.replace(secret, mask_secret(secret))
    return cleaned


def render_fact_anchor(
    index: Index, *, max_bytes: int = FACT_ANCHOR_MAX_BYTES
) -> str | None:
    """从 index.sqlite 渲染有界(严格 ≤ max_bytes UTF-8)结构化事实锚点(R32-B/R34-A)。

    - 覆盖 hosts/ports、vulns、已掩码 creds、loot 及轻量化内网拓扑(intranet_entities/
      entity_relations)五类持久事实;
    - 空索引返回 None(不浪费上下文预算);
    - 口令经 ``mask_secret`` 即时掩码并对全文做已知口令二次清洗,绝不暴露明文;
    - 各类按权重分配字节并回流结余,防止单一长表饿死其余类别。
    """
    max_bytes = max(max_bytes, 4)
    counts = index.counts()
    ent_count = int(counts.get("intranet_entities", 0))
    rel_count = int(counts.get("entity_relations", 0))
    if (
        counts["hosts"]
        + counts["ports"]
        + counts["vulns"]
        + counts["creds"]
        + counts["loot"]
        + ent_count
        + rel_count
    ) == 0:
        return None

    topo_stat = (
        f" topo={ent_count}/{rel_count}" if (ent_count or rel_count) else ""
    )
    header = (
        f"{FACT_ANCHOR_HEADER}\n"
        f"统计: hosts={counts['hosts']} ports={counts['ports']} "
        f"vulns={counts['vulns']} creds={counts['creds']} "
        f"loot={counts['loot']}{topo_stat} (完整记录用 state_query 查询)"
    )
    header_bytes = len(header.encode("utf-8"))
    if header_bytes + 16 >= max_bytes:
        return cap_summary(header, limit=max_bytes)

    hosts_rows = index.query("hosts", limit=200)["rows"]
    ports_rows = index.query("ports", limit=500)["rows"]
    vulns_rows = index.query("vulns", limit=200)["rows"]
    creds_rows = index.query("creds", limit=200)["rows"]
    loot_rows = index.query("loot", limit=100)["rows"]
    known_secrets = [str(row["secret"]) for row in creds_rows if row.get("secret")]
    topo = (
        index.list_intranet_topology(limit=100)
        if (ent_count or rel_count) and hasattr(index, "list_intranet_topology")
        else {"entities": [], "relations": []}
    )

    sections: list[dict[str, Any]] = []

    # 1. 存活主机与开放端口
    ports_by_ip: dict[str, list[str]] = {}
    for row in ports_rows:
        ip = str(row["ip"])
        svc = row.get("service") or row.get("proto") or "tcp"
        ports_by_ip.setdefault(ip, []).append(f"{row['port']}/{svc}")
    host_items: list[str] = []
    seen_ips: set[str] = set()
    for row in hosts_rows:
        ip = str(row["ip"])
        seen_ips.add(ip)
        hn = row.get("hostname")
        host_ports = ports_by_ip.get(ip, [])
        if len(host_ports) > 6:
            p_text = ",".join(host_ports[:6]) + f"+{len(host_ports) - 6}"
        else:
            p_text = ",".join(host_ports)
        label = f"{ip}({hn})" if hn else ip
        if p_text:
            label += f"[{p_text}]"
        host_items.append(label)
    for ip, host_ports in ports_by_ip.items():
        if ip not in seen_ips:
            p_text = ",".join(host_ports[:6])
            host_items.append(f"{ip}[{p_text}]")
    if host_items:
        sections.append(
            {
                "key": "hosts_ports",
                "prefix": "- 主机端口: ",
                "items": host_items,
                "total": max(counts["hosts"], len(host_items)),
                "unit": "台",
                "weight": 30,
            }
        )

    # 2. 已登记漏洞线索(按核验状态、严重度与置信度优先排序)
    if vulns_rows:
        ordered_vulns = sorted(
            enumerate(vulns_rows),
            key=lambda pair: (
                0 if pair[1].get("verification_status") == "verified" else 1,
                _VULN_SEVERITY_RANK.get(
                    str(pair[1].get("severity") or "unknown").lower(), 5
                ),
                _VULN_CONFIDENCE_RANK.get(
                    str(pair[1].get("confidence") or "").lower(), 5
                ),
                pair[0],
            ),
        )
        vuln_items: list[str] = []
        for _, row in ordered_vulns:
            sev = str(row.get("severity") or "unknown").lower()
            sev_tag = f"/{sev}" if sev and sev != "unknown" else ""
            vuln_items.append(
                f"{row['ip']}[{row['kind']}{sev_tag}/"
                f"{row.get('verification_status') or 'unknown'}] "
                f"{cap_summary(str(row['title']), 96)}"
            )
        sections.append(
            {
                "key": "vulns",
                "prefix": "- 漏洞线索: ",
                "items": vuln_items,
                "total": counts["vulns"],
                "unit": "项",
                "weight": 30,
            }
        )

    # 3. 已掩码凭据账户(红线:即时 mask_secret,绝不落明文)
    if creds_rows:
        cred_items = [
            f"{row['ip']} {row['username']}/{mask_secret(str(row['secret']))}"
            f"({row.get('source') or 'parse'},"
            f"{row.get('verification_status') or 'unknown'})"
            for row in creds_rows
        ]
        sections.append(
            {
                "key": "creds",
                "prefix": "- 凭据(掩码): ",
                "items": cred_items,
                "total": counts["creds"],
                "unit": "组",
                "weight": 25,
            }
        )

    # 4. 战利品路径
    if loot_rows:
        loot_items = [
            f"{cap_summary(str(row['path']), 72)}"
            + (f"({row['kind']})" if row.get("kind") else "")
            for row in loot_rows
        ]
        sections.append(
            {
                "key": "loot",
                "prefix": "- 战利品: ",
                "items": loot_items,
                "total": counts["loot"],
                "unit": "项",
                "weight": 15,
            }
        )

    # 5. 轻量化内网拓扑(R34-A:仅输出结构化实体与关系标签,不输出原始 metadata_json,
    # 并经 _scrub_known_secrets 二次清洗守住零口令明文红线)
    topo_items: list[str] = []
    linked_ids: set[int] = set()
    for rel in topo.get("relations") or ():
        linked_ids.add(int(rel["source_entity_id"]))
        linked_ids.add(int(rel["target_entity_id"]))
        src_name = _scrub_known_secrets(str(rel["source_name"]), known_secrets)
        dst_name = _scrub_known_secrets(str(rel["target_name"]), known_secrets)
        src_ip = f"({rel['source_host_ip']})" if rel.get("source_host_ip") else ""
        dst_ip = f"({rel['target_host_ip']})" if rel.get("target_host_ip") else ""
        topo_items.append(
            cap_summary(
                f"{src_name}{src_ip} -[{rel['relation_type']}]-> {dst_name}{dst_ip}",
                80,
            )
        )
    for ent in topo.get("entities") or ():
        if int(ent["id"]) in linked_ids:
            continue
        ent_name = _scrub_known_secrets(str(ent["name"]), known_secrets)
        ip_suffix = f"@{ent['host_ip']}" if ent.get("host_ip") else ""
        topo_items.append(
            cap_summary(f"{ent['entity_kind']}:{ent_name}{ip_suffix}", 64)
        )
    if topo_items:
        sections.append(
            {
                "key": "intranet_topology",
                "prefix": "- 内网拓扑: ",
                "items": topo_items,
                "total": max(len(topo_items), ent_count + rel_count),
                "unit": "条",
                "weight": 15,
            }
        )

    if not sections:
        return cap_summary(header, limit=max_bytes)

    remaining = max_bytes - header_bytes - len(sections)
    for sec in sections:
        full_suffix = (
            f" 等共{sec['total']}{sec['unit']}"
            if sec["total"] > len(sec["items"])
            else ""
        )
        sec["full_line"] = (
            sec["prefix"] + "; ".join(sec["items"]) + full_suffix
        )
        sec["full_bytes"] = len(sec["full_line"].encode("utf-8"))

    if sum(s["full_bytes"] for s in sections) <= remaining:
        lines = [header, *(s["full_line"] for s in sections)]
    else:
        allocated: dict[str, int] = {}
        pending = list(sections)
        pool = remaining
        while pending:
            total_weight = sum(s["weight"] for s in pending)
            settled: list[dict[str, Any]] = []
            for sec in pending:
                share = max(24, (pool * sec["weight"]) // total_weight)
                if sec["full_bytes"] <= share:
                    allocated[sec["key"]] = sec["full_bytes"]
                    pool -= sec["full_bytes"]
                    settled.append(sec)
            if not settled:
                used = 0
                for idx, sec in enumerate(pending):
                    if idx == len(pending) - 1:
                        allocated[sec["key"]] = max(16, pool - used)
                    else:
                        share = max(16, (pool * sec["weight"]) // total_weight)
                        allocated[sec["key"]] = share
                        used += share
                break
            pending = [s for s in pending if s["key"] not in allocated]
        lines = [
            header,
            *(
                _fit_fact_section(
                    s["prefix"],
                    s["items"],
                    s["total"],
                    s["unit"],
                    allocated[s["key"]],
                )
                for s in sections
            ),
        ]

    rendered = _scrub_known_secrets("\n".join(lines), known_secrets)
    if len(rendered.encode("utf-8")) > max_bytes:
        rendered = cap_summary(rendered, limit=max_bytes)
    return rendered


def message_to_dict(message: Message) -> dict[str, Any]:
    """消息的 provider 中立可序列化形式(审计哈希输入,replay 比对基准)。"""
    data: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.tool_calls:
        data["tool_calls"] = [
            {"id": c.id, "name": c.name, "arguments": c.arguments}
            for c in message.tool_calls
        ]
    if message.tool_call_id is not None:
        data["tool_call_id"] = message.tool_call_id
    return data


# ---------------------------------------------------------------------------
# 工具注册表(可追加)
# ---------------------------------------------------------------------------

SingleDispatch = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]
ModuleDispatch = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


class ToolRegistry:
    """工具注册表:schema + 分发函数;设计为可追加(WP-05/06 后续注册)。

    两种注册姿势:
    - ``register_module(TOOL_SCHEMAS, bash.dispatch)``:整组注册一个模块
      (WP-01 的形状,WP-06 同构);
    - ``register(schema, handler)``:单个工具(测试/小工具用)。

    模型发来的未知工具名、非法参数(TypeError/ValueError)一律回 error dict
    作为 tool 结果,让模型自我纠正——不抛异常炸环。
    """

    def __init__(self) -> None:
        self._handlers: dict[str, SingleDispatch] = {}
        self._schemas: dict[str, dict[str, Any]] = {}

    def register(self, schema: dict[str, Any], handler: SingleDispatch) -> None:
        name = schema.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("工具 schema 必须有非空 name")
        if name in self._handlers:
            raise ValueError(f"工具 {name!r} 已注册,拒绝覆盖")
        self._schemas[name] = schema
        self._handlers[name] = handler

    def register_module(
        self, schemas: Sequence[dict[str, Any]], dispatch: ModuleDispatch
    ) -> None:
        for schema in schemas:
            name = schema["name"]

            async def _handler(
                arguments: dict[str, Any], _name: str = name
            ) -> dict[str, Any]:
                return await dispatch(_name, arguments)

            self.register(schema, _handler)

    def specs(self) -> list[ToolSpec]:
        return [
            ToolSpec(
                name=s["name"],
                description=s.get("description", ""),
                parameters=s.get("parameters", {"type": "object", "properties": {}}),
            )
            for s in self._schemas.values()
        ]

    def names(self) -> list[str]:
        return sorted(self._handlers)

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handler = self._handlers.get(name)
        if handler is None:
            return {
                "error": f"未知工具 {name!r}(已注册: {self.names()});请改用已注册工具。"
            }
        try:
            return await handler(arguments)
        except (TypeError, ValueError) as exc:
            return {"error": f"工具 {name!r} 参数非法: {exc};请按 schema 重发。"}


# ---------------------------------------------------------------------------
# 观察者(CLI/TUI 渲染钩子;全部默认空实现)
# ---------------------------------------------------------------------------


class LoopObserver:
    """主环事件钩子。CLI 打印、WP-09 TUI 渲染都实现本接口。"""

    def on_status(self, status: str) -> None:
        # running/paused/stopped/killed/finished/error
        pass

    def on_text_delta(self, text: str) -> None:
        pass

    def on_reasoning_delta(self, text: str) -> None:
        """思考增量(WP-09):思考型模型的 reasoning_content;审计只记哈希。"""
        pass

    def on_phase(self, phase: str) -> None:
        """当前阶段变化(WP-09):来自 ENGAGEMENT.md 阶段字段,变化时触发一次。"""
        pass

    def on_tool_call(self, call: ToolCall) -> None:
        pass

    def on_guard(self, decision: GuardDecision) -> None:
        pass

    def on_tool_result(self, name: str, result: dict[str, Any]) -> None:
        pass

    def on_job_exit(self, event: JobExitEvent) -> None:
        pass

    def on_correction(self, reason: str) -> None:
        pass

    def on_retry(self, attempt: int, error: str) -> None:
        pass

    def on_compressed(self, info: dict[str, Any]) -> None:
        pass

    def on_pause_requested(self, requested: bool, reason: str = "") -> None:
        """暂停申请或取消暂停申请(到达 turn 边界前仍保持当前运行状态)。"""
        pass

    def on_activity(self, kind: str, detail: dict[str, Any]) -> None:
        """执行子阶段只读活动通知(model/waiting_input/closing),不改持久状态。"""
        pass

    def on_fallback(self, info: dict[str, Any]) -> None:
        """切换至已预授权备用后端前触发(R21-C:切换前明示上下文发送目标)。"""
        pass


# ---------------------------------------------------------------------------
# R21-C: 预授权备用后端描述
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FallbackTarget:
    """CLI/headless 显式预授权的备用后端目标(绝不包含 API key)。"""

    profile_name: str
    provider: str
    model: str
    endpoint: str
    build_backend: Callable[[], LLMBackend]


# ---------------------------------------------------------------------------
# 运行结果与单轮产出
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RunResult:
    """一次 run 的结局；stopped 表示预算停止，目标仍未完成。"""

    status: str
    summary: str
    rounds: int
    input_tokens: int
    output_tokens: int
    error: str | None = None
    budget: dict[str, Any] | None = None
    stop_reason: str | None = None
    cleanup: dict[str, Any] | None = None
    goal_status: str | None = None


class _BudgetStop(Exception):
    def __init__(self, stop: dict[str, Any]) -> None:
        super().__init__(stop["reason"])
        self.stop = stop


@dataclass
class _RoundOutcome:
    """一轮 LLM 调用的归集结果(含 MalformedToolCall 的恢复信息)。"""

    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    malformed: MalformedToolCallError | None = None


# ---------------------------------------------------------------------------
# 主环
# ---------------------------------------------------------------------------


class AgentLoop:
    """一个 engagement 一个实例;``run(objective)`` 跑到底返回 RunResult。

    控制面(由 CLI 信号/TUI 调用,须与本对象同一事件循环):
    - ``interject(text)``:操作员插话,turn 边界注入为 user 消息;
    - ``pause()`` / ``resume()``:turn 边界停住/继续;
    - ``kill(reason)``:立即 cancel 当前 turn,清理路径杀全部活动 job、
      关闭全部 PTY 会话(传入 session 时)。

    WP-10 接线:``engagement``(WP-06)提供时,ENGAGEMENT.md 读写走
    ``state/files.py`` 接口(初始文件由 ``Engagement.create`` 保证);不传则
    退回本类的文件读写占位(测试/独立使用)。

    WP-11 接线:run_command 终态输出过解析层(WP-07)——命中即把 LLM
    视图换成解析摘要,facts 经 ``apply_facts`` 入 ``index``(提供时);
    未命中/失败静默走通用截断视图(解析是增强不是门槛)。
    """

    def __init__(
        self,
        *,
        backend: LLMBackend,
        bash: BashTool,
        scope: Scope | None = None,
        audit: AuditLog,
        workdir: str | Path,
        system_prompt: str,
        registry: ToolRegistry | None = None,
        observer: LoopObserver | None = None,
        event_bus: EventBus | None = None,
        agent_id: str = "main",
        session: SessionTool | None = None,
        engagement: Engagement | None = None,
        index: Index | None = None,  # WP-11:解析层 facts 入库;None = 只换视图
        operator: str = "",  # 操作员呼号(WP-09):进 operator_interject 审计载荷
        max_context_tokens: int = DEFAULT_MAX_CONTEXT_TOKENS,
        keep_recent_messages: int = DEFAULT_KEEP_RECENT_MESSAGES,
        first_event_timeout: float = FIRST_EVENT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_rounds: int = 0,
        max_total_tokens: int = 0,
        max_wall_time: float = 0.0,
        wait_on_finish: bool = False,
        budget: BudgetLedger | None = None,
        fallback: FallbackTarget | None = None,
        wrapup_remaining_ratio: float = DEFAULT_WRAPUP_REMAINING_RATIO,
        wrapup_remaining_rounds: int = DEFAULT_WRAPUP_REMAINING_ROUNDS,
        intent: ParsedIntent | None = None,
        http_proxy: Any = None,
        browser: Any = None,
        poc_verifier: Any = None,
        is_subagent: bool = False,
        parent_run_id: str | None = None,
        role: str | None = None,
        rate_limiter: Any = None,
        orchestrator: Any = None,
        on_budget_exhausted: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        if first_event_timeout <= 0:
            raise ValueError("首事件超时必须为正(默认 30s,见 K3 实测)")
        (
            self._wrapup_remaining_ratio,
            self._wrapup_remaining_rounds,
        ) = validate_wrapup_thresholds(
            wrapup_remaining_ratio, wrapup_remaining_rounds
        )
        if budget is None:
            budget = BudgetLedger(
                BudgetLimits(
                    context_tokens=max_context_tokens,
                    total_tokens=max_total_tokens or None,
                    rounds=max_rounds or None,
                    wall_time_seconds=max_wall_time or None,
                )
            )
        self._budget = budget
        self._max_context_tokens = budget.limits.context_tokens
        self._backend = backend
        self._fallback = fallback
        self._fallback_used = False
        self._retired_backends: list[LLMBackend] = []
        self._bash = bash
        self._scope = scope
        self._agent_id = str(agent_id or MAIN_AGENT_ID).strip() or MAIN_AGENT_ID
        self._root_audit = audit
        self._audit = (
            audit.for_agent(self._agent_id)
            if hasattr(audit, "for_agent")
            else audit
        )
        self._workdir = Path(workdir)
        self._system_prompt = system_prompt
        if registry is None:
            registry = ToolRegistry()
            registry.register_module(TOOL_SCHEMAS, bash.dispatch)
        self._registry = registry
        self._event_bus = event_bus
        if event_bus is not None:
            from foam.events import EventBusLoopObserver

            self._observer = EventBusLoopObserver(
                event_bus, agent_id=self._agent_id, downstream=observer
            )
        else:
            self._observer = observer or LoopObserver()
        self._session = session
        # R07-B/R36-A:会话提示检测落链;多代理共享同一 SessionTool 时仅主代理
        # (或尚未接线时)挂载回调,避免子代理覆盖主代理回调。
        if self._session is not None and (
            self._agent_id == MAIN_AGENT_ID or self._session.on_prompt is None
        ):
            self._session.on_prompt = self._audit_session_prompt
        self._engagement = engagement
        self._index = index
        self._http_proxy = http_proxy
        self._browser = browser
        self._poc_verifier = poc_verifier
        self._is_subagent = bool(is_subagent)
        self._role = str(role or "").strip() or None
        self._rate_limiter = rate_limiter
        self._orchestrator = orchestrator
        self._on_budget_exhausted = on_budget_exhausted
        self._operator = operator
        self._last_phase: str | None = None  # 已对外通知的阶段(WP-09)
        self._keep_recent = max(0, keep_recent_messages)
        self._first_event_timeout = first_event_timeout
        self._max_retries = max_retries
        self._max_rounds = max_rounds
        self._wait_on_finish = wait_on_finish

        self._messages: list[Message] = []
        self._objective = ""
        self._interjections: deque[str] = deque()
        self._pause_requested = False
        self._kill_requested = False
        self._kill_reason = ""
        self._finish_requested = False
        self._finish_reason = ""
        self._finish_grace_seconds = DEFAULT_FINISH_GRACE_SECONDS
        self._finish_deadline_handle: asyncio.TimerHandle | None = None
        self._finish_timed_out = False
        self._wall_time_deadline_handle: asyncio.TimerHandle | None = None
        self._wall_time_stop: dict[str, Any] | None = None
        self._closing_entered = False
        self._terminal_written = False
        self._terminal_result: RunResult | None = None
        self._last_summary_text = ""
        # R03 停止派发闸:任何终态路径置位后,_execute_tool 拒绝执行新调用
        # (工具层 aclose 拒绝为兜底;正常流程终态后不会再有调用,此为防线)。
        self._dispatch_stopped = False
        self._dispatch_gate = asyncio.Event()
        self._dispatch_gate.set()
        self._executor = getattr(bash, "executor", None)
        self._capability_retry_blocked: set[tuple[str, str]] = set()
        self._capability_failure_counts: dict[tuple[str, str], int] = {}
        if (
            session is not None
            and self._executor is not None
            and self._executor.boundary is not None
            and session.executor is not self._executor
        ):
            raise ValueError("protected Bash 与 PTY 必须共用同一个 ToolExecutor")
        self._scope_change_lock = asyncio.Lock()
        self._scope_failure: str | None = None
        # R03 收割报告(kill 路径先收,统一终态面复用,不重复收割)。
        self._cleanup_report: dict[str, Any] | None = None
        self._wake = asyncio.Event()
        self._run_task: asyncio.Task[None] | None = None
        self._status = "idle"
        self._rounds = 0
        self._total_input = 0
        self._total_output = 0
        self._budget_guidance_emitted = False
        self._wrapup_reminder_emitted = False
        self._recorded_loot = False
        self._recorded_finding = False
        self._intent = intent
        self._had_tool_calls = False
        self._closing_gate_interceptions = 0
        # tool_call_id → (output_path, sha256):压缩占位要用的落盘线索
        self._result_hints: dict[str, tuple[str, str]] = {}
        # R32-B:首次触发两阶段压缩且绑定 Index 后置 True,每轮原地刷新免压缩锚点
        self._fact_anchor_active = False
        # R06:run 标识(决策 5)——run_started 与 job_exit 审计载荷携带(纯追加)。
        # R36-B:子代理共享父 run_id,不冒充顶层 run_started/run_finished。
        self._run_id = (
            str(parent_run_id).strip()
            if (self._is_subagent and parent_run_id and str(parent_run_id).strip())
            else uuid.uuid4().hex[:12]
        )
        if self._orchestrator is not None and hasattr(
            self._orchestrator, "bind_main_loop"
        ):
            self._orchestrator.bind_main_loop(self)
        # R06:后台终态事件消费(决策 3)——bash 与 index 都在时接线完成回调;
        # 任务集供 _finish 排空(R06-C);pending 字典登记未消费完成的事件。
        self._job_exit_tasks: set[asyncio.Task[None]] = set()
        self._job_exit_pending: dict[str, JobExitEvent] = {}
        # 消费任务异常错误面(done_callback 取回入账,防 never-retrieved 噪音;
        # 事件仍留 pending 由 drain 兜底)——并入 drain 报告 errors。
        self._job_exit_errors: list[str] = []
        self._bash.on_job_exit = self._schedule_job_exit

    # ---------- 公开只读面 ----------

    @property
    def status(self) -> str:
        return self._status

    @property
    def pause_requested(self) -> bool:
        """是否已申请在下一 turn 边界暂停(尚在运行中亦可能为 True)。"""
        return self._pause_requested

    @property
    def finish_requested(self) -> bool:
        """是否已申请正常结束当前 run(停止新派发,宽限内等在途收口)。"""
        return self._finish_requested

    @property
    def messages(self) -> list[Message]:
        return list(self._messages)

    @property
    def backend(self) -> LLMBackend:
        """当前活动后端实例(含运行期切换后的最新后端)。"""
        return self._backend

    @property
    def retired_backends(self) -> tuple[LLMBackend, ...]:
        """运行期被 fallback 替换下线的旧后端,供 runtime.close_run 统一关闭。"""
        return tuple(self._retired_backends)

    # ---------- 操作员控制面 ----------

    def interject(self, text: str) -> None:
        """操作员插话入队;下一 turn 边界注入为 user 消息(不打断在跑工具)。"""
        text = text.strip()
        if text:
            self._interjections.append(text)
            self._wake.set()  # 唤醒 idle 待命(WP-09 更正当);pause 等待有复查,误唤醒安全

    def pause(self) -> None:
        """请求暂停:当前 turn 跑完后停在下一边界(主代理联动暂停全部活跃子代理)。"""
        if not self._pause_requested:
            self._pause_requested = True
            self._emit_pause_requested(True, "operator_pause")
        if self._orchestrator is not None:
            self._orchestrator.pause_all()

    def resume(self) -> None:
        was_requested = self._pause_requested
        self._pause_requested = False
        self._wake.set()
        if was_requested and self._status != "paused":
            self._emit_pause_requested(False, "operator_resume")
        if self._orchestrator is not None:
            self._orchestrator.resume_all()

    def expand_budget(self, dimension: str, value: Any) -> dict[str, Any] | None:
        change = self._budget.change_limit(
            dimension, value, operator=self._operator or "operator"
        )
        if change is None:
            return None
        self._max_context_tokens = self._budget.limits.context_tokens
        self._write_budget_limit_changes()
        if change["dimension"] == "wall_time_seconds":
            self._reschedule_wall_time_timer()
        return change

    def _write_budget_limit_changes(self) -> None:
        for change in self._budget.pop_limit_changes():
            self._audit.append(
                KIND_BUDGET_LIMIT_CHANGED,
                {**change, "run_id": self._run_id},
            )

    def kill(self, reason: str = "") -> None:
        """kill switch:立即 cancel 当前 turn;清理路径杀活动 job、写审计。"""
        if (
            self._kill_requested
            or self._closing_entered
            or self._terminal_written
            or self._status in ("finished", "stopped", "killed", "error", "cancelled")
        ):
            return
        self._cancel_finish_timer()
        self._cancel_wall_time_timer()
        self._kill_requested = True
        self._kill_reason = reason
        if self._orchestrator is not None:
            self._orchestrator.request_kill_all(reason)
        self._wake.set()  # 唤醒 pause 等待,让边界看到 kill
        task = self._run_task
        if task is not None and not task.done():
            task.cancel()

    def finish(
        self,
        reason: str = "",
        grace_seconds: float = DEFAULT_FINISH_GRACE_SECONDS,
    ) -> bool:
        """正常结束当前 run(R18-A,幂等):

        - 立即停止新工具/模型派发(``_dispatch_stopped = True``);
        - 若处于 ``idle`` 待命或 ``paused`` 暂停态,立刻唤醒并在边界收口;
        - 若当前 turn/工具在途,于 ``grace_seconds`` 上界内等其收口,超时后
          cancel 当前任务并交由 ``_finish`` 统一收割;
        - 已终态、已请求结束或已触发 kill 时幂等返回 ``False``。
        """
        if grace_seconds < 0:
            raise ValueError("grace_seconds 不能为负")
        if (
            self._terminal_written
            or self._kill_requested
            or self._finish_requested
            or self._status in ("finished", "stopped", "killed", "error", "cancelled")
        ):
            return False
        self._finish_requested = True
        self._cancel_wall_time_timer()
        self._finish_reason = reason.strip()
        self._finish_grace_seconds = float(grace_seconds)
        self._dispatch_stopped = True
        self._pause_requested = False
        self._emit_activity(
            "closing",
            {
                "target_status": "finished",
                "mode": "graceful",
                "reason": self._finish_reason or "操作员请求正常结束",
                "grace_seconds": self._finish_grace_seconds,
            },
        )
        self._wake.set()
        task = self._run_task
        if (
            task is not None
            and not task.done()
            and self._status not in ("idle", "paused")
        ):
            ev_loop = asyncio.get_running_loop()
            if self._finish_grace_seconds <= 0:
                self._finish_deadline_handle = ev_loop.call_soon(
                    self._on_finish_grace_timeout
                )
            else:
                self._finish_deadline_handle = ev_loop.call_later(
                    self._finish_grace_seconds, self._on_finish_grace_timeout
                )
        return True

    def _cancel_finish_timer(self) -> None:
        handle = self._finish_deadline_handle
        self._finish_deadline_handle = None
        if handle is not None:
            handle.cancel()

    def _on_finish_grace_timeout(self) -> None:
        self._finish_deadline_handle = None
        if self._kill_requested or self._terminal_written:
            return
        self._finish_timed_out = True
        task = self._run_task
        if task is not None and not task.done():
            task.cancel()

    def _cancel_wall_time_timer(self) -> None:
        handle = self._wall_time_deadline_handle
        self._wall_time_deadline_handle = None
        if handle is not None:
            handle.cancel()

    def _reschedule_wall_time_timer(self) -> None:
        """按剩余墙钟预算安排/重排在途超时看门狗，防止单条命令突破 wall_time。"""
        self._cancel_wall_time_timer()
        if (
            self._terminal_written
            or self._closing_entered
            or self._kill_requested
            or self._finish_requested
        ):
            return
        task = self._run_task
        if task is None or task.done():
            return
        remaining = self._budget.remaining_wall_time_seconds()
        if remaining is None:
            return
        try:
            ev_loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if remaining <= 0:
            self._wall_time_deadline_handle = ev_loop.call_soon(
                self._on_wall_time_expired
            )
        else:
            self._wall_time_deadline_handle = ev_loop.call_later(
                remaining, self._on_wall_time_expired
            )

    def _on_wall_time_expired(self) -> None:
        self._wall_time_deadline_handle = None
        if (
            self._kill_requested
            or self._finish_requested
            or self._terminal_written
            or self._closing_entered
        ):
            return
        stop = self._budget.exhaustion()
        if stop is None or stop.get("dimension") != "wall_time":
            # 兼容注入伪单调时钟或刚经 expand_budget 扩容的上限：不误杀
            self._reschedule_wall_time_timer()
            return
        self._wall_time_stop = stop
        self._dispatch_stopped = True
        self._wake.set()
        task = self._run_task
        if task is not None and not task.done():
            task.cancel()

    def _build_finished_result(
        self, *, summary: str | None = None, error: str | None = None
    ) -> RunResult:
        text = self._last_summary_text if summary is None else summary
        return RunResult(
            status="finished",
            summary=text,
            rounds=self._rounds,
            input_tokens=self._total_input,
            output_tokens=self._total_output,
            error=error,
        )

    def set_backend(self, backend: LLMBackend) -> None:
        """运行期(非终态)原子替换主环后端实例(TUI `/model @profile` 跨后端切换用)。"""
        if self._status in ("finished", "stopped", "killed", "error", "cancelled"):
            raise RuntimeError("run 已终态,不可切换后端")
        self._backend = backend
        if self._orchestrator is not None and hasattr(
            self._orchestrator, "set_main_backend"
        ):
            self._orchestrator.set_main_backend(backend)

    async def replace_scope(
        self,
        scope: Scope,
        *,
        digest: str = "",
        dns: str | None = None,
        callback_ports: Sequence[int] | None = None,
        host_bindings: Sequence[Any] = (),
        allow_url_ip_hosts: bool = False,
    ) -> None:
        """legacy 原子换引用；protected 停派发、杀旧代际并换新边界。"""
        if self._status in ("finished", "stopped", "killed", "error", "cancelled"):
            raise RuntimeError("run 已终态,不可更换 scope(D2)")
        async with self._scope_change_lock:
            boundary = (
                self._executor.boundary if self._executor is not None else None
            )
            if boundary is None:
                self._scope = scope
                if self._orchestrator is not None:
                    self._orchestrator.update_scope(scope)
                return
            old_ports = tuple(getattr(boundary, "callback_ports", ()) or ())
            old_bindings = tuple(getattr(boundary, "host_bindings", ()) or ())
            self._dispatch_gate.clear()
            try:
                async with self._executor.generation_transition():
                    await asyncio.to_thread(boundary.retire_generation)
                    if self._orchestrator is not None:
                        orch_report = await self._orchestrator.retire_generation()
                        if orch_report.get("cleanup_status") != "ok":
                            raise RuntimeError(
                                f"子代理池旧代际收割未完成: {orch_report}"
                            )
                    for label, tool in (
                        ("bash", self._bash),
                        ("session", self._session),
                    ):
                        if tool is None:
                            continue
                        report = await tool.retire()
                        if report.get("cleanup_status") != "ok":
                            raise RuntimeError(
                                f"{label} 旧代际收割未完成: {report}"
                            )
                    drain = await self.drain_job_exits()
                    if drain.get("errors"):
                        raise RuntimeError(f"旧 job 事件排空失败: {drain['errors']}")
                    apply_kwargs: dict[str, Any] = {"dns": dns, "digest": digest}
                    if callback_ports is not None:
                        apply_kwargs["callback_ports"] = callback_ports
                    if host_bindings or old_bindings:
                        apply_kwargs["host_bindings"] = tuple(host_bindings)
                    if allow_url_ip_hosts:
                        apply_kwargs["allow_url_ip_hosts"] = True
                    await asyncio.to_thread(
                        boundary.apply_scope, scope, **apply_kwargs
                    )
                    if self._dispatch_stopped:
                        raise RuntimeError("run 正在收尾,拒绝恢复新代际")
                    self._scope = scope
                    if self._orchestrator is not None:
                        self._orchestrator.resume_generation(scope)
                    effective = getattr(boundary, "effective_cidrs", None)
                    bound_cidrs = [
                        str(net)
                        for net in (
                            effective if effective is not None else scope.cidrs
                        )
                    ]
                    new_ports = tuple(getattr(boundary, "callback_ports", ()) or ())
                    if old_ports or new_ports:
                        action = (
                            "revoked"
                            if (old_ports and not new_ports)
                            else "updated"
                        )
                        self._audit.append(
                            KIND_CALLBACK_PORTS_AUTHORIZED,
                            {
                                "action": action,
                                "execution_mode": "protected",
                                "boundary_id": getattr(boundary, "boundary_id", ""),
                                "epoch": getattr(boundary, "epoch", None),
                                "protocol": "tcp",
                                "ports": list(new_ports),
                                "bound_cidrs": bound_cidrs,
                                "scope_digest": digest,
                                "source": "scope_update",
                                "operator": self._operator or "operator",
                            },
                        )
                    new_bindings = tuple(
                        getattr(boundary, "host_bindings", ()) or ()
                    )
                    if old_bindings or new_bindings or allow_url_ip_hosts:
                        url_ip_hosts: list[str] = []
                        if allow_url_ip_hosts:
                            from foam.guard.host_binding import extract_scope_hosts

                            url_ip_hosts = [
                                str(ip)
                                for ip in extract_scope_hosts(scope).url_ip_hosts
                            ]
                        hb_action = (
                            "cleared"
                            if (
                                old_bindings
                                and not new_bindings
                                and not allow_url_ip_hosts
                            )
                            else "updated"
                        )
                        serialized_bindings = [
                            b.as_audit_dict()
                            if hasattr(b, "as_audit_dict")
                            else dict(b)
                            for b in new_bindings
                        ]
                        self._audit.append(
                            KIND_HOST_BINDINGS_CONFIRMED,
                            {
                                "action": hb_action,
                                "execution_mode": "protected",
                                "boundary_id": getattr(boundary, "boundary_id", ""),
                                "epoch": getattr(boundary, "epoch", None),
                                "scope_digest": digest,
                                "source": "scope_update",
                                "operator": self._operator or "operator",
                                "shared_host_risk_acknowledged": True,
                                "bindings": serialized_bindings,
                                "url_ip_hosts": url_ip_hosts,
                            },
                        )
                    if self._index is not None:
                        self._bash.on_job_exit = self._schedule_job_exit
            except Exception as exc:
                self._dispatch_stopped = True
                if self._orchestrator is not None:
                    self._orchestrator.request_kill_all("scope 热收窄失败")
                self._executor.close()
                self._scope_failure = f"scope 热收窄失败,run 终止: {exc}"
                self._dispatch_gate.set()
                self._wake.set()
                task = self._run_task
                if (
                    task is not None
                    and not task.done()
                    and task is not asyncio.current_task()
                ):
                    task.cancel()
                raise
            else:
                self._dispatch_gate.set()

    # ---------- 主入口 ----------

    async def run(self, objective: str) -> RunResult:
        if self._run_task is not None:
            raise RuntimeError("run 不可重入:一个 AgentLoop 同时只能跑一个 run")
        self._run_task = asyncio.current_task()  # type: ignore[assignment]
        self._objective = objective
        self._set_status("running")
        if self._is_subagent:
            self._messages = [
                Message.system(self._system_prompt),
                Message.user(objective),
            ]
        else:
            self._ensure_engagement_file()
            self._messages = [
                Message.system(self._system_prompt),
                Message.system(build_engagement_message(self._read_engagement())),
                Message.user(objective),
            ]
        self._write_budget_limit_changes()
        self._max_context_tokens = self._budget.limits.context_tokens
        if self._is_subagent:
            self._audit.append(
                KIND_SUBAGENT_LIFECYCLE,
                {
                    "action": "started",
                    "agent_id": self._agent_id,
                    "role": self._role,
                    "objective": objective,
                    "provider": self._backend.provider,
                    "model": getattr(self._backend, "model", ""),
                    "workdir": str(self._workdir),
                    "run_id": self._run_id,
                    "guard_mode": (
                        "scope_guard" if self._scope is not None else "target_only"
                    ),
                },
            )
        else:
            started_payload: dict[str, Any] = {
                "objective": objective,
                "provider": self._backend.provider,
                "workdir": str(self._workdir),
                "run_id": self._run_id,  # R06 决策 5:纯追加字段,重放兼容
                "guard_mode": (
                    "scope_guard" if self._scope is not None else "target_only"
                ),
                "budget_opening": self._budget.snapshot(),
            }
            if self._intent is not None:
                started_payload["intent"] = self._intent.to_audit_payload()
            self._audit.append(KIND_RUN_STARTED, started_payload)
            self._budget.start_run()
        self._reschedule_wall_time_timer()
        try:
            result = await self._main()
        except asyncio.CancelledError:
            if self._scope_failure is not None:
                result = self._finalize_error(self._scope_failure)
            elif self._kill_requested:
                result = await self._finalize_killed()
            elif self._finish_requested:
                timeout_note = (
                    f"正常结束在途等待超过宽限 {self._finish_grace_seconds:g}s,"
                    "已中断当前动作并收割资源"
                    if self._finish_timed_out
                    else None
                )
                result = self._build_finished_result(error=timeout_note)
            elif self._wall_time_stop is not None:
                result = self._finalize_stopped(self._wall_time_stop)
            else:
                # 外部取消(R03):先走统一终态面，再如实重抛。
                result = RunResult(
                    status="cancelled",
                    summary="",
                    rounds=self._rounds,
                    input_tokens=self._total_input,
                    output_tokens=self._total_output,
                    error="外部取消(asyncio CancelledError)",
                )
                result = await self._finish(result)
                raise asyncio.CancelledError from None
        except _BudgetStop as exc:
            result = self._finalize_stopped(exc.stop)
        except BackendError as exc:
            if self._kill_requested:
                result = await self._finalize_killed()
            elif self._finish_requested:
                result = self._build_finished_result()
            else:
                result = self._finalize_error(str(exc))
        except Exception as exc:  # 非预期异常:如实记 error,不炸 headless
            result = self._finalize_error(f"主环内部异常: {exc!r}")
        return await self._finish(result)

    async def _finish(self, result: RunResult) -> RunResult:
        """统一终态面(R03 D6):停止派发 → 收割 → 排空(R06) → run_finished → 置状态。

        任何终态路径(finished/stopped/error/killed/外部取消)都先收割本
        run 进程资源再落终态记录;收割报告进 run_finished 载荷(D2,kind
        不变)。收割经 shield 兜底:外部取消后再被取消(二次 kill/Ctrl-C)
        清理仍跑完。kill 路径的 kill_switch 记录由 _finalize_killed 先落
        (钉死顺序:kill_switch < run_finished),此处收割为幂等空转。
        R06-C:收割后、run_finished 前排空后台终态事件消费——审计顺序
        钉死 job_exit* < run_finished;未消费完的事件登记 pending(AC06)。
        """
        self._cancel_finish_timer()
        self._cancel_wall_time_timer()
        if self._terminal_written and self._terminal_result is not None:
            return self._terminal_result
        self._closing_entered = True
        self._terminal_written = True
        self._dispatch_stopped = True
        self._emit_activity(
            "closing",
            {
                "target_status": result.status,
                "reason": result.error or result.stop_reason or "",
            },
        )
        cleanup = self._cleanup_report
        if cleanup is None:
            cleanup = await self._reap_shielded()
        drain_report = await self._drain_job_exits_shielded()  # R06-C 排空
        if self._is_subagent:
            result = dataclasses.replace(
                result,
                budget=self._budget.snapshot(
                    context_tokens=estimate_tokens(self._messages)
                ),
                cleanup=cleanup,
            )
            self._terminal_result = result
            self._audit.append(
                KIND_SUBAGENT_LIFECYCLE,
                {
                    "action": "finished",
                    "agent_id": self._agent_id,
                    "role": self._role,
                    "status": result.status,
                    "stop_reason": result.stop_reason,
                    "rounds": result.rounds,
                    "input_tokens": result.input_tokens,
                    "output_tokens": result.output_tokens,
                    "error": result.error,
                    "final_text_sha256": hashlib.sha256(
                        result.summary.encode("utf-8")
                    ).hexdigest(),
                    "final_text_chars": len(result.summary),
                    "cleanup": cleanup,
                    "run_id": self._run_id,
                    "job_exit_drain": drain_report,
                },
            )
            self._set_status(result.status)
            self._run_task = None
            return result
        self._budget.finish_run()
        unreg_loot = self._list_unregistered_loot_files()
        computed_goal_status = evaluate_goal_status(
            result.status,
            index=self._index,
            unregistered_loot_files=unreg_loot,
            had_tool_calls=self._had_tool_calls,
        )
        result = dataclasses.replace(
            result,
            goal_status=computed_goal_status,
            budget=self._budget.snapshot(
                context_tokens=estimate_tokens(self._messages)
            ),
            cleanup=cleanup,
        )
        self._terminal_result = result
        self._audit.append(
            KIND_RUN_FINISHED,
            {
                "status": result.status,
                "stop_reason": result.stop_reason,
                "goal_status": computed_goal_status,
                "rounds": result.rounds,
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "error": result.error,
                "final_text_sha256": hashlib.sha256(
                    result.summary.encode("utf-8")
                ).hexdigest(),
                "final_text_chars": len(result.summary),
                "cleanup": cleanup,
                "run_id": self._run_id,  # R06 决策 5:纯追加字段
                "job_exit_drain": drain_report,  # R06-C:AC06 登记证据
                "budget": result.budget,
            },
        )
        self._set_status(result.status)
        self._run_task = None
        return result

    # ---------- 状态机主体 ----------

    async def _main(self) -> RunResult:
        consecutive_malformed = 0
        while True:
            # ---- turn 边界:插话 → kill → finish → pause ----
            self._drain_interjections()
            if self._kill_requested:
                return await self._finalize_killed()
            if self._finish_requested:
                return self._build_finished_result()
            await self._pause_if_requested()
            if self._kill_requested:
                return await self._finalize_killed()
            if self._finish_requested:
                return self._build_finished_result()
            self._drain_interjections()
            if not self._is_subagent:
                self._refresh_engagement_message()
            self._refresh_fact_anchor_message()
            if not self._is_subagent:
                self._maybe_emit_phase()
            self._maybe_compress()
            if not self._is_subagent:
                self._maybe_guide_budget()
            self._raise_budget_stop(context=True)

            outcome = await self._llm_round_with_retry()
            if outcome.text:
                self._last_summary_text = outcome.text
            if outcome.malformed is None:
                consecutive_malformed = 0
            else:
                consecutive_malformed += 1

            tool_calls = list(outcome.tool_calls)
            malformed_call_id: str | None = None
            if outcome.malformed is not None:
                malformed_call_id = (
                    outcome.malformed.call_id or f"malformed-{self._rounds}"
                )
                # 不变量「ToolCall.arguments 必为 dict」不允许携带原文,
                # 故以空参数重建该调用帧,坏 JSON 原文走 tool 结果回灌。
                tool_calls.append(
                    ToolCall(
                        id=malformed_call_id,
                        name=outcome.malformed.tool_name or "unknown",
                        arguments={},
                    )
                )
            self._messages.append(
                Message.assistant(content=outcome.text, tool_calls=tool_calls)
            )
            if self._kill_requested:
                return await self._finalize_killed()
            if self._finish_requested:
                return self._build_finished_result()

            if not tool_calls:
                if self._wait_on_finish and not self._kill_requested:
                    # WP-09 更正当:终答不收尾,idle 待命等插话续段(run 未
                    # 结束,不写 run_finished;kill/finish 走既有收尾面)。
                    await self._idle_wait()
                    if self._kill_requested:
                        return await self._finalize_killed()
                    if self._finish_requested:
                        return self._build_finished_result()
                    continue
                if not self._is_subagent and self._maybe_intercept_premature_finish():
                    continue
                return self._build_finished_result(summary=outcome.text)

            for call in tool_calls:
                if self._kill_requested:
                    return await self._finalize_killed()
                if self._finish_requested:
                    return self._build_finished_result()
                if call.id == malformed_call_id:
                    content = self._malformed_tool_result(outcome.malformed)
                    self._audit.append(
                        KIND_LOOP_CORRECTION,
                        {
                            "reason": "malformed_tool_call",
                            "tool": outcome.malformed.tool_name,
                            "call_id": call.id,
                            "raw_arguments_sha256": hashlib.sha256(
                                outcome.malformed.raw_arguments.encode("utf-8")
                            ).hexdigest(),
                        },
                    )
                    self._observer.on_correction("malformed_tool_call")
                    if consecutive_malformed > MAX_CONSECUTIVE_MALFORMED:
                        self._messages.append(Message.tool_result(call.id, content))
                        return self._finalize_error(
                            f"模型连续 {consecutive_malformed} 次发出非法 JSON 工具"
                            "参数,纠正无效,run 终止"
                        )
                else:
                    result = await self._execute_tool(call)
                    self._observer.on_tool_result(call.name, result)
                    content = self._tool_result_content(call, result)
                self._messages.append(Message.tool_result(call.id, content))
                if self._kill_requested:
                    return await self._finalize_killed()
                if self._finish_requested:
                    return self._build_finished_result()

    # ---------- LLM 一轮(含重试) ----------

    async def _llm_round_with_retry(self) -> _RoundOutcome:
        attempt = 0
        while True:
            if self._rate_limiter is not None:
                await self._rate_limiter.wait_if_backed_off(
                    self._backend.provider, agent_id=self._agent_id
                )
                if self._kill_requested or self._finish_requested:
                    raise asyncio.CancelledError
                self._raise_budget_stop()
            try:
                outcome = await self._collect_round(attempt=attempt)
                if self._rate_limiter is not None:
                    self._rate_limiter.report_success(self._backend.provider)
                return outcome
            except MalformedToolCallError:  # pragma: no cover - 防御,正常进不来
                raise
            except TimeoutError as exc:
                error: BackendError = RequestTimeoutError(
                    f"[loop] LLM 首事件超时(>{self._first_event_timeout}s;"
                    f" K3 实测最慢 16.24s,若持续超时请检查网络/代理)",
                    provider=self._backend.provider,
                )
                error.__cause__ = exc
            except BackendError as exc:
                if not exc.retryable:
                    raise
                error = exc
            self._raise_budget_stop()
            attempt += 1
            if attempt > self._max_retries:
                if self._try_activate_fallback(error):
                    attempt = 0
                    continue
                raise error
            self._audit.append(
                KIND_LLM_RETRY,
                {"attempt": attempt, "error": str(error)[:300]},
            )
            self._observer.on_retry(attempt, str(error))
            if self._kill_requested or self._finish_requested:
                raise error
            if isinstance(error, RateLimitError) and self._rate_limiter is not None:
                self._rate_limiter.report_rate_limit(
                    self._backend.provider,
                    retry_after=error.retry_after,
                    agent_id=self._agent_id,
                )
                await self._rate_limiter.wait_if_backed_off(
                    self._backend.provider, agent_id=self._agent_id
                )
            else:
                delay = self._retry_delay(attempt, error)
                await asyncio.sleep(delay)
            if self._kill_requested or self._finish_requested:
                raise error
            self._raise_budget_stop()

    @staticmethod
    def _retry_delay(attempt: int, error: BackendError) -> float:
        """计算有界退避秒数:优先合法正有限 retry_after(封顶 60s),否则指数退避。"""
        retry_after = getattr(error, "retry_after", None)
        if (
            isinstance(retry_after, (int, float))
            and not isinstance(retry_after, bool)
            and math.isfinite(retry_after)
            and retry_after > 0
        ):
            return min(float(retry_after), MAX_RETRY_DELAY_SECONDS)
        return float(min(2 ** (attempt - 1), 8))

    def _try_activate_fallback(self, error: BackendError) -> bool:
        """R21-C:仅当可重试网络/429/5xx 耗尽且已显式预授权时切换一次备用后端。"""
        target = self._fallback
        if target is None or self._fallback_used:
            return False
        if not (isinstance(error, FALLBACK_ELIGIBLE_ERRORS) and error.retryable):
            return False
        if self._kill_requested or self._finish_requested or self._dispatch_stopped:
            return False
        self._fallback_used = True
        old_backend = self._backend
        old_provider = old_backend.provider
        old_model = getattr(old_backend, "model", "")
        new_backend = target.build_backend()
        new_provider = new_backend.provider
        new_model = getattr(new_backend, "model", "") or target.model
        info: dict[str, Any] = {
            "old_provider": old_provider,
            "old_model": old_model,
            "new_provider": new_provider,
            "new_model": new_model,
            "profile": target.profile_name,
            "endpoint": target.endpoint,
            "reason": "fallback_retry_exhausted",
            "trigger_error_type": type(error).__name__,
            "trigger_error": str(error)[:300],
            "run_id": self._run_id,
        }
        # AC05:切换前先明示上下文发往目标并落 KIND_MODEL_CHANGED 审计,再换后端
        self._emit_fallback(info)
        self._audit.append(KIND_MODEL_CHANGED, info)
        self.set_backend(new_backend)
        self._retired_backends.append(old_backend)
        return True

    async def _collect_round(self, *, attempt: int = 0) -> _RoundOutcome:
        request_id = f"req-{uuid.uuid4().hex}"
        agen = None
        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        usage = Usage()
        malformed: MalformedToolCallError | None = None
        outcome = "completed"
        error_type: str | None = None
        try:
            self._emit_activity(
                "model",
                {
                    "attempt": attempt,
                    "round": self._rounds + 1,
                    "request_id": request_id,
                },
            )
            agen = self._backend.chat(self._messages, self._registry.specs())
            iterator = agen.__aiter__()
            first = True
            while True:
                try:
                    if first:
                        event = await asyncio.wait_for(
                            iterator.__anext__(), timeout=self._first_event_timeout
                        )
                        first = False
                    else:
                        event = await iterator.__anext__()
                except StopAsyncIteration:
                    break
                except MalformedToolCallError as exc:
                    malformed = exc
                    tool_calls.clear()
                    outcome = "malformed"
                    error_type = type(exc).__name__
                    break
                if isinstance(event, TextDelta):
                    text_parts.append(event.text)
                    self._observer.on_text_delta(event.text)
                elif isinstance(event, ReasoningDelta):
                    reasoning_parts.append(event.text)
                    self._observer.on_reasoning_delta(event.text)
                elif isinstance(event, ToolCall):
                    tool_calls.append(event)
                elif isinstance(event, Usage):
                    usage = event
        except BaseException as exc:
            outcome = (
                "cancelled" if isinstance(exc, asyncio.CancelledError) else "error"
            )
            error_type = type(exc).__name__
            raise
        finally:
            try:
                if agen is not None:
                    await agen.aclose()
            except BaseException as exc:
                outcome = (
                    "cancelled" if isinstance(exc, asyncio.CancelledError) else "error"
                )
                error_type = type(exc).__name__
                raise
            finally:
                usage_phase = "subagent" if self._is_subagent else "main"
                self._budget.record_usage(
                    usage,
                    request_id=request_id,
                    phase=usage_phase,
                    provider=self._backend.provider,
                    attempt=attempt,
                    outcome=outcome,
                )
                self._total_input += usage.input_tokens or 0
                self._total_output += usage.output_tokens or 0
                text = "".join(text_parts)
                response_repr: dict[str, Any] = {
                    "text": text,
                    "tool_calls": [
                        {"id": c.id, "name": c.name, "arguments": c.arguments}
                        for c in tool_calls
                    ],
                }
                if malformed is not None:
                    response_repr["malformed_raw_arguments"] = (
                        malformed.raw_arguments
                    )
                payload = llm_meta(
                    json.dumps(
                        [message_to_dict(m) for m in self._messages],
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    json.dumps(response_repr, ensure_ascii=False, sort_keys=True),
                    prompt_tokens=usage.input_tokens,
                    response_tokens=usage.output_tokens,
                )
                payload.update(
                    {
                        "request_id": request_id,
                        "phase": usage_phase,
                        "provider": self._backend.provider,
                        "attempt": attempt,
                        "outcome": outcome,
                        "measurement_status": usage.measurement_status,
                    }
                )
                backend_model = getattr(self._backend, "model", "")
                if backend_model:
                    payload["model"] = backend_model
                if error_type is not None:
                    payload["error_type"] = error_type
                if outcome in ("completed", "malformed"):
                    payload["round"] = self._rounds + 1
                reasoning = "".join(reasoning_parts)
                if reasoning:
                    payload["reasoning_sha256"] = hashlib.sha256(
                        reasoning.encode("utf-8")
                    ).hexdigest()
                    payload["reasoning_chars"] = len(reasoning)
                self._audit.append(KIND_LLM_EXCHANGE_META, payload)

        self._rounds += 1
        refusal_patterns = refusal_detect(text)
        if refusal_patterns:
            self._audit.append(
                KIND_REFUSAL_DETECTED,
                {
                    "round": self._rounds,
                    "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    "patterns": refusal_patterns,
                },
            )
        return _RoundOutcome(
            text=text, tool_calls=tool_calls, usage=usage, malformed=malformed
        )

    # ---------- 工具执行 ----------

    def _protected_capability_error(
        self, command: str, result: dict[str, Any]
    ) -> dict[str, str] | None:
        caps = self._executor.capabilities()
        if caps.get("execution_mode") != "protected":
            return None
        evidence = " ".join(
            str(result.get(key) or "") for key in ("output_view", "error")
        )
        if not _PERMISSION_FAILURE_RE.search(evidence):
            return None
        return _capability_command(
            command, callback_ports=tuple(caps.get("callback_ports") or ())
        )

    async def _execute_tool(self, call: ToolCall) -> dict[str, Any]:
        await self._dispatch_gate.wait()
        # R03 停止派发闸:终态后不再执行任何工具(防线;正常流程到不了这里,
        # 工具层 aclose 拒绝是兜底)。不开卡不上屏:调用从未发生。
        if self._dispatch_stopped:
            return {"error": "run 已收尾,派发已停止;该工具调用未执行(R03)"}
        self._raise_budget_stop()
        self._had_tool_calls = True
        self._observer.on_tool_call(call)
        if call.name == "run_command":
            command = call.arguments.get("command")
            if not isinstance(command, str) or not command.strip():
                return {"error": "run_command 需要非空字符串参数 command。"}
            if self._agent_id != MAIN_AGENT_ID:
                ownership_denial = check_engagement_md_write(
                    command,
                    self._engagement_path(),
                    cwd=getattr(self._executor, "scratch_dir", None),
                )
                if ownership_denial is not None:
                    self._record_ownership_denied(
                        resource=ENGAGEMENT_FILENAME,
                        op="run_command",
                        reason=ownership_denial,
                        command=command,
                    )
                    return {
                        "status": "denied_by_ownership_guard",
                        "resource": ENGAGEMENT_FILENAME,
                        "error": ownership_denial,
                    }
            if self._scope is not None:
                decision = check_command(command, self._scope, self._audit)
                self._observer.on_guard(decision)
                if not decision.allowed:
                    return {
                        "status": "denied_by_scope_guard",
                        "violations": list(decision.violations),
                        "reason": decision.reason,
                    }
            else:
                self._audit.append(
                    KIND_EXEC_REQUEST,
                    {
                        "command": command,
                        "targets": [],
                        "decision": "allowed",
                        "warnings": [],
                        "mode": "target_only",
                    },
                )
            caps = self._executor.capabilities()
            if caps.get("execution_mode") == "protected":
                candidate = _capability_command(
                    command,
                    callback_ports=tuple(caps.get("callback_ports") or ()),
                )
                key = (
                    (candidate["tool"], candidate["category"])
                    if candidate is not None
                    else None
                )
                if key is not None and key in self._capability_retry_blocked:
                    self._audit.append(
                        KIND_LOOP_CORRECTION,
                        {
                            "reason": "capability_failure_retry_blocked",
                            "tool": candidate["tool"],
                            "failure_category": candidate["category"],
                            "failure_count": self._capability_failure_counts[key],
                        },
                    )
                    return {
                        "status": "capability_retry_blocked",
                        "error": (
                            "同类 protected 能力失败已发生；无新信息不重复真实派发。"
                            "请等待明确 operator 插话。"
                        ),
                        "capability_error": candidate,
                    }
        if call.name in SESSION_TOOL_NAMES:
            # R07:会话五工具逐条 session_op 审计(成功/失败/取消)
            return await self._execute_session_tool(call)
        result = await self._registry.dispatch(call.name, call.arguments)
        if isinstance(result, dict) and result.get("added") is True:
            if call.name == "state_add_loot":
                self._recorded_loot = True
            elif call.name in ("state_add_vuln", "state_add_cred"):
                self._recorded_finding = True
            if (
                call.name == "state_add_vuln"
                and call.arguments.get("poc_spec_json") is not None
                and self._index is not None
            ):
                result = dict(result)
                result["poc_verification"] = await self._run_poc_verification(
                    result, call.arguments.get("poc_spec_json")
                )
        if call.name == "run_command":
            result = dict(result)
            failure = self._protected_capability_error(command, result)
            if failure is not None:
                result["capability_error"] = failure
                key = (failure["tool"], failure["category"])
                self._capability_failure_counts[key] = (
                    self._capability_failure_counts.get(key, 0) + 1
                )
                self._capability_retry_blocked.add(key)
        if call.name == "run_command" and "error" not in result:
            note = describe_exit_code(result.get("exit_code"))
            if note:
                result["exit_note"] = note
            parsed_meta = self._maybe_parse_result(command, result)
            payload: dict[str, Any] = {
                "job_id": result.get("job_id"),
                "status": result.get("status"),
                "exit_code": result.get("exit_code"),
                "duration_ms": result.get("duration_ms"),
                "timeout_seconds": result.get("timeout_seconds"),
                "timeout_reason": result.get("timeout_reason"),
                "quiet_seconds": result.get("quiet_seconds"),
                "sha256": result.get("sha256"),
                "output_path": result.get("output_path"),
                "total_bytes": result.get("total_bytes"),
            }
            if parsed_meta is not None:
                payload["parsed"] = parsed_meta
            failure = result.get("capability_error")
            if isinstance(failure, dict):
                key = (failure["tool"], failure["category"])
                payload["tool"] = failure["tool"]
                payload["failure_category"] = failure["category"]
                payload["failure_count"] = self._capability_failure_counts[key]
            self._audit.append(KIND_EXEC_RESULT_META, payload)
        return result

    async def _run_poc_verification(
        self, add_result: dict[str, Any], poc_spec: Any
    ) -> dict[str, Any]:
        """R37-C: 脱离模型上下文自动运行确定性独立 PoC 差分复验器。"""
        from foam.agent.poc_verifier import DeterministicPocVerifier

        rec_id = str(add_result.get("record_id") or "")
        vuln_id = 0
        if "/" in rec_id:
            try:
                vuln_id = int(rec_id.rsplit("/", 1)[1])
            except ValueError:
                vuln_id = 0
        if vuln_id <= 0 or self._index is None:
            return {
                "verified": False,
                "reason": "invalid_vuln_id",
                "detail": f"无法解析漏洞 ID: {rec_id!r}",
            }
        verifier = self._poc_verifier
        if verifier is None:
            root = (
                self._engagement.paths.root
                if self._engagement is not None
                else self._workdir
            )
            verifier = DeterministicPocVerifier(
                root,
                index=self._index,
                scope_provider=lambda: self._scope,
                audit=self._audit,
                event_bus=self._event_bus,
                agent_id=self._agent_id,
                executor=self._executor,
                browser=self._browser,
            )
        outcome = await verifier.verify_vuln(vuln_id, poc_spec)
        return outcome.to_tool_summary()

    def _record_ownership_denied(
        self,
        *,
        resource: str,
        op: str,
        reason: str,
        command: str | None = None,
        session_id: str | None = None,
        owner_agent_id: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "run_id": self._run_id,
            "agent_id": self._agent_id,
            "resource": resource,
            "op": op,
            "reason": reason,
        }
        if command is not None:
            payload["command"] = command
        if session_id is not None:
            payload["session_id"] = session_id
        if owner_agent_id is not None:
            payload["owner_agent_id"] = owner_agent_id
        self._audit.append(KIND_OWNERSHIP_DENIED, payload)
        if self._event_bus is not None:
            try:
                self._event_bus.emit_milestone(
                    "ownership_denied",
                    payload,
                    agent_id=self._agent_id,
                )
            except Exception:  # noqa: S110
                pass

    # ---------- R07:会话操作审计 ----------

    async def _execute_session_tool(self, call: ToolCall) -> dict[str, Any]:
        """session_* 派发 + session_op 落链:每个调用一条,调用/结果同条成对。

        - R31:仅在 scope_guard(self._scope is not None)下对 session_open
          启动命令执行参数级 scope 检查(audit=None 防双写 exec_request/
          exec_denied);拒绝时触发 on_guard、单写 session_op(outcome="denied")
          并返回同构 denied_by_scope_guard 纠正载荷。严禁对 session_send 做
          参数级检查;默认 target_only(self._scope is None)零介入;
        - R36-A:非主代理 session_open 启动命令同时受 ENGAGEMENT.md 写保护;
        - 正常返回:error dict → outcome="error",否则 "ok";
        - CancelledError:落 outcome="cancelled" 后原样重抛(append 为同步
          调用,取消安全;run 的取消走向不变);
        - 其他异常(session_open spawn 失败 raise):落 outcome="error"
          (类名+消息)后原样重抛——不把异常当作没执行,也不改变 raise
          终结 run 的既有行为(R07.md §7 边界)。
        """
        started = time.monotonic()
        scope = self._scope
        if call.name == "session_open":
            command = (call.arguments or {}).get("command")
            if self._agent_id != MAIN_AGENT_ID and isinstance(command, str):
                ownership_denial = check_engagement_md_write(
                    command,
                    self._engagement_path(),
                    cwd=getattr(self._executor, "scratch_dir", None),
                )
                if ownership_denial is not None:
                    self._record_ownership_denied(
                        resource=ENGAGEMENT_FILENAME,
                        op="session_open",
                        reason=ownership_denial,
                        command=command,
                    )
                    self._append_session_op(
                        call,
                        started,
                        "denied",
                        error="denied_by_ownership_guard",
                    )
                    return {
                        "status": "denied_by_ownership_guard",
                        "resource": ENGAGEMENT_FILENAME,
                        "error": ownership_denial,
                    }
        if call.name == "session_open" and scope is not None:
            command = (call.arguments or {}).get("command")
            if not isinstance(command, str) or not command.strip():
                result = {"error": "session_open 需要非空字符串参数 command。"}
                self._append_session_op(call, started, "error", result=result)
                return result
            decision = check_command(command, scope, audit=None)
            self._observer.on_guard(decision)
            if not decision.allowed:
                self._append_session_op(
                    call,
                    started,
                    "denied",
                    violations=list(decision.violations),
                    error="denied_by_scope_guard",
                )
                return {
                    "status": "denied_by_scope_guard",
                    "violations": list(decision.violations),
                    "reason": decision.reason,
                }
        try:
            result = await self._registry.dispatch(call.name, call.arguments)
        except asyncio.CancelledError:
            self._append_session_op(call, started, "cancelled")
            raise
        except Exception as exc:
            self._append_session_op(
                call, started, "error", error=f"{type(exc).__name__}: {exc}"
            )
            raise
        outcome = "error" if "error" in result else "ok"
        if result.get("error_kind") == "session_ownership_denied":
            self._record_ownership_denied(
                resource="pty_session",
                op=call.name,
                reason=str(result.get("error") or "session_ownership_denied"),
                session_id=str(result.get("session_id") or ""),
                owner_agent_id=str(result.get("owner_agent_id") or ""),
            )
        self._append_session_op(call, started, outcome, result=result)
        return result

    def _append_session_op(
        self,
        call: ToolCall,
        started_mono: float,
        outcome: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        violations: Sequence[str] | None = None,
    ) -> None:
        """组装并落一条 session_op:公共关联字段 + 按 op 分类的元信息。

        AC04:session_send 只记 text 的 utf-8 编码字节数(不含自动补尾换行),
        绝不记原文或原文的任何 hash;error 消息取自工具 error dict(本就面向
        LLM,无敏感参数)。
        """
        op = call.name
        args = call.arguments or {}
        result = result or {}
        payload: dict[str, Any] = {
            "op_id": uuid.uuid4().hex[:12],
            "run_id": self._run_id,
            "call_id": call.id,
            "op": op,
            "outcome": outcome,
            "duration_ms": int(round((time.monotonic() - started_mono) * 1000)),
            "ended_at": datetime.now(UTC).isoformat(timespec="microseconds"),
        }
        if op == "session_open":
            # command 与 exec_request 明文同暴露级;session_id 只从成功结果取
            payload["command"] = args.get("command")
            payload["session_id"] = result.get("session_id")
            if violations is not None:
                payload["violations"] = list(violations)
        else:
            payload["session_id"] = args.get("session_id")
        if op == "session_send":
            text = args.get("text")
            payload["bytes"] = (
                len(text.encode("utf-8", errors="replace"))
                if isinstance(text, str)
                else None
            )
        elif op == "session_read" and outcome == "ok":
            for key in ("new_bytes", "cursor", "has_more", "matched", "timed_out"):
                payload[key] = result.get(key)
            events = result.get("events")
            payload["events_drained"] = len(events) if isinstance(events, list) else 0
        elif op == "session_close":
            payload["status"] = result.get("status")
        elif op == "session_handoff":
            payload["from_agent_id"] = result.get("from_agent_id") or self._agent_id
            payload["to_agent_id"] = (
                result.get("to_agent_id") or args.get("target_agent_id")
            )
            if args.get("note"):
                payload["note"] = str(args.get("note"))[:200]
        elif op == "session_list":
            payload["count"] = result.get("count")
        if error is not None:
            payload["error"] = error
        elif outcome == "error":
            payload["error"] = result.get("error")
        self._audit.append(KIND_SESSION_OP, payload)

    def _audit_session_prompt(self, session_id: str, event: dict[str, Any]) -> None:
        """session.on_prompt 回调:提示检测时即落 session_prompt 链(不依赖
        LLM 发起 read);同 offset 去重由 session 层 last_event_offset 保证,
        read 排空不重落——一条记录 = 一次提示生成。

        字段名映射:事件 prompt_type→pattern_kind、offset→transcript_offset
        (LLM 面向事件格式不动,审计侧用规格字段名,R07.md §7 接口漂移)。
        prompt_text 是输出侧提示(如 "Password:"),非输入,可记;截断保险
        见 PROMPT_TEXT_AUDIT_BYTES。
        """
        text = str(event.get("text") or "")
        clipped = text.encode("utf-8")[:PROMPT_TEXT_AUDIT_BYTES]
        prompt_payload = {
            "run_id": self._run_id,
            "session_id": session_id,
            "pattern_kind": event.get("prompt_type"),
            "transcript_offset": event.get("offset"),
            "prompt_text": clipped.decode("utf-8", errors="ignore"),
            "hint": event.get("hint"),
        }
        owner = event.get("owner_agent_id")
        if isinstance(owner, str) and owner.strip():
            try:
                self._audit.append(
                    KIND_SESSION_PROMPT, prompt_payload, agent_id=owner
                )
            except TypeError:
                self._audit.append(KIND_SESSION_PROMPT, prompt_payload)
        else:
            self._audit.append(KIND_SESSION_PROMPT, prompt_payload)
        self._emit_activity(
            "waiting_input",
            {
                "session_id": session_id,
                "pattern_kind": event.get("prompt_type"),
                "hint": event.get("hint"),
            },
        )

    # ---------- 解析层钩子(WP-11 接线;增强而非门槛) ----------

    #: 只解析终态命令的输出;background 的 running 态无产出可解析。
    _PARSEABLE_STATUSES = frozenset({"completed", "timeout", "killed"})

    def _maybe_parse_result(
        self, command: str, result: dict[str, Any]
    ) -> dict[str, Any] | None:
        """run_command 成功后过解析层:命中换 LLM 视图 + facts 入库。

        返回记进 exec_result_meta 的元信息;未命中/解析失败(解析层已
        保证静默)返回 None,result 保持通用截断视图不动。
        """
        if result.get("status") not in self._PARSEABLE_STATUSES:
            return None
        parsed = maybe_parse(
            command,
            self._load_parse_text(result),
            output_path=result.get("output_path"),
            audit=self._audit,
        )
        if parsed is None:
            return None
        # 替代通用截断视图(取舍见 docs/dev-logs/WP-11.md):摘要是解析器
        # 按完整输出提炼的亮点,严格优于 head+tail 机械截断;原文已落盘,
        # output_path/sha256 仍在结果里,模型可 read_output 分页核对。
        result["output_view"] = f"[解析摘要:{parsed.tool}]\n{parsed.summary}"
        meta: dict[str, Any] = {
            "tool": parsed.tool,
            "summary_bytes": len(parsed.summary.encode("utf-8")),
            "facts": len(parsed.facts),
        }
        if self._index is not None:
            meta["facts_applied"] = apply_facts(self._index, parsed.facts)
        return meta

    def _load_parse_text(self, result: dict[str, Any]) -> str:
        """解析用文本:落盘全文(≤ 预算)优先,读失败/超限退 output_view。"""
        view = result.get("output_view")
        if not isinstance(view, str):
            view = ""
        path = result.get("output_path")
        total = result.get("total_bytes")
        if (
            isinstance(path, str)
            and isinstance(total, int)
            and 0 <= total <= PARSE_TEXT_BUDGET_BYTES
        ):
            try:
                return read_page(Path(path), 0, PARSE_TEXT_BUDGET_BYTES).text
            except (OSError, ValueError):
                pass  # 读失败静默退视图文本——解析永不为门槛
        return view

    # ---------- R06:后台 job 终态事件消费(决策 3/5/8) ----------

    def _schedule_job_exit(self, event: JobExitEvent) -> None:
        """``bash.on_job_exit`` 接线(同步回调):补 run_id、建消费任务。

        生产侧(bash 看管任务)在事件循环上同步调用本方法;真正的消费
        (解析/索引/审计)调度为独立任务,由 ``_finish`` 排空(R06-C)。
        """
        event = dataclasses.replace(event, run_id=self._run_id)
        if self._index is not None:
            self._job_exit_pending[event.event_id] = event
            task = asyncio.create_task(self._consume_job_exit(event))
            self._job_exit_tasks.add(task)
            task.add_done_callback(self._on_job_exit_task_done)
        if event.background:
            self._observer.on_job_exit(event)

    def _on_job_exit_task_done(self, task: asyncio.Task[None]) -> None:
        """消费任务完成回调:移出任务集;取回异常入错误面(不取则 asyncio
        报 "exception was never retrieved" 噪音)。行为不变:事件仍留
        pending(任务内未 pop),由 drain 兜底登记。"""
        self._job_exit_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            self._job_exit_errors.append(f"job_exit 消费任务异常: {exc!r}")

    async def _consume_job_exit(self, event: JobExitEvent) -> None:
        """消费终态事件:解析 → 索引单事务(登记+facts) → 审计 → 回写。

        幂等(决策 3):重复投递同 event_id 不动 facts 不动审计;崩溃窗口
        (audit_seq NULL)重放只补审计(可辨识重复,规格 §7 允许)。索引
        busy/已关闭如实放弃本轮——事件留在 ``_job_exit_pending``,由
        drain 登记 pending 或恢复路径重放,不静默丢。
        """
        parsed = maybe_parse(
            event.command,
            self._load_event_parse_text(event),
            output_path=event.output_path,
            audit=self._audit,
        )
        facts = parsed.facts if parsed is not None else []
        parse_tool = parsed.tool if parsed is not None else None
        index = self._index
        if index is None:
            # 接线前提(决策 3:bash 与 index 都在)不成立属编程错误,显式失败
            raise RuntimeError("job_exit 消费任务在 index=None 下被调度")
        try:
            outcome, stats = index.consume_job_exit(
                event, facts, parse_tool=parse_tool
            )
        except sqlite3.Error:
            return  # busy/已关:保持未消费(等 drain 登记;不碰已关索引)
        if outcome == "duplicate":
            self._job_exit_pending.pop(event.event_id, None)
            return
        # (b) 审计落链。崩溃/失败于此前:audit_seq 保持 NULL,重放补审计。
        try:
            record = self._audit.append(
                KIND_JOB_EXIT,
                self._job_exit_payload(event, outcome, stats, parse_tool),
            )
        except Exception:
            # 行已 consumed,facts 已入;审计悬空由重放补——不算未消费
            self._job_exit_pending.pop(event.event_id, None)
            return
        # (c) 回写 audit_seq(独立小事务);失败保持 NULL,重放可辨识重复
        try:
            index.mark_job_event_audited(event.event_id, record["seq"])
        except sqlite3.Error:
            pass
        self._job_exit_pending.pop(event.event_id, None)

    def _load_event_parse_text(self, event: JobExitEvent) -> str:
        """后台终态的解析文本:落盘全文(≤ 预算);读失败/超限退空串
        (无 output_view 可退;空文本走 maybe_parse 的 no_match 回退)。"""
        if (
            event.total_bytes is not None
            and 0 <= event.total_bytes <= PARSE_TEXT_BUDGET_BYTES
        ):
            try:
                return read_page(
                    Path(event.output_path), 0, PARSE_TEXT_BUDGET_BYTES
                ).text
            except (OSError, ValueError):
                pass  # 解析永不为门槛
        return ""

    @staticmethod
    def _job_exit_payload(
        event: JobExitEvent,
        outcome: str,
        stats: dict[str, int] | None,
        parse_tool: str | None,
    ) -> dict[str, Any]:
        """job_exit 审计载荷:event_id 全程对账(决策 3b);manifest 引用
        落盘账目;解析命中记 tool/facts 计数(与 exec_result_meta 同形)。"""
        payload: dict[str, Any] = {
            "event_id": event.event_id,
            "run_id": event.run_id,
            "job_id": event.job_id,
            "command": event.command,
            "reason": event.reason,
            "exit_code": event.exit_code,
            "duration_ms": event.duration_ms,
            "timeout_seconds": event.timeout_seconds,
            "timeout_reason": event.timeout_reason,
            "quiet_seconds": event.quiet_seconds,
            "ended_at": event.ended_at,
            "output_path": event.output_path,
            "sha256": event.sha256,
            "stdout_path": event.stdout_path,
            "stdout_sha256": event.stdout_sha256,
            "stderr_path": event.stderr_path,
            "stderr_sha256": event.stderr_sha256,
            "total_bytes": event.total_bytes,
            "total_lines": event.total_lines,
            "replayed": outcome == "replay_audit",  # 可辨识重复,不谎称恰好一次
        }
        if event.error:
            payload["error"] = event.error
        if stats is not None:
            payload["parsed"] = {
                "tool": parse_tool,
                "facts": sum(v for k, v in stats.items() if k != "skipped"),
                "facts_applied": stats,
            }
        return payload

    def _tool_result_content(self, call: ToolCall, result: dict[str, Any]) -> str:
        path, sha = result.get("output_path"), result.get("sha256")
        if isinstance(path, str) and isinstance(sha, str):
            self._result_hints[call.id] = (path, sha)
        text = json.dumps(result, ensure_ascii=False)
        if len(text) > MAX_TOOL_RESULT_CHARS:
            text = (
                text[:MAX_TOOL_RESULT_CHARS]
                + "\n[结果被主环截断:单条工具结果过长;大输出请用 read_output 分页]"
            )
        return text

    @staticmethod
    def _malformed_tool_result(exc: MalformedToolCallError) -> str:
        return json.dumps(
            {
                "error": "malformed_tool_call",
                "tool": exc.tool_name,
                "detail": (
                    "该工具调用的参数不是合法 JSON,未被执行。请重新发出调用,"
                    "arguments 必须是合法 JSON 对象(双引号、无尾逗号、换行正确转义)。"
                ),
                "raw_arguments_excerpt": exc.raw_arguments[:_RAW_ARGS_ECHO_LIMIT],
            },
            ensure_ascii=False,
        )

    # ---------- turn 边界:插话 / 暂停 ----------

    def _drain_interjections(self) -> None:
        while self._interjections:
            text = self._interjections.popleft()
            self._audit.append(
                KIND_OPERATOR_INTERJECT,
                {"text": text, "operator": self._operator},  # WP-09:呼号入载荷
            )
            self._messages.append(Message.user(f"【操作员插话】{text}"))
            self._capability_retry_blocked.clear()

    async def _pause_if_requested(self) -> None:
        if not (
            self._pause_requested
            and not self._kill_requested
            and not self._finish_requested
        ):
            return
        self._set_status("paused")
        while (
            self._pause_requested
            and not self._kill_requested
            and not self._finish_requested
        ):
            self._wake.clear()
            if not (
                self._pause_requested
                and not self._kill_requested
                and not self._finish_requested
            ):
                break  # 与 resume()/kill()/finish() 的竞态:clear 后复查再等待
            await self._wake.wait()
        if not self._kill_requested and not self._finish_requested:
            self._set_status("running")

    async def _idle_wait(self) -> None:
        """wait_on_finish:终答后不收尾,待命等插话(run 未结束,不写 run_finished)。"""
        self._set_status("idle")
        while (
            not self._interjections
            and not self._kill_requested
            and not self._finish_requested
        ):
            self._wake.clear()
            if (
                self._interjections
                or self._kill_requested
                or self._finish_requested
            ):
                break  # 与 interject()/kill()/finish() 的竞态:clear 后复查再等待
            await self._wake.wait()
        if not self._kill_requested and not self._finish_requested:
            self._set_status("running")

    # ---------- 收尾 ----------

    async def _reap_resources(self) -> dict[str, Any]:
        """统一收割本 run 进程资源(R03/R36-B):子代理池优先收割,再收 bash + session。

        返回合并报告(cleanup_status/remaining_resources/errors,另含分层的
        bash/session 子报告),进 run_finished 与 kill_switch 载荷(D2);工具层
        异常不裸奔——如实记 errors 继续(AC06)。
        """
        remaining: list[dict[str, Any]] = []
        errors: list[str] = []
        sub: dict[str, Any] = {}
        # R36-B:主代理收尾/kill 时先原子取消并收割全部活跃子代理及其子进程组
        if not self._is_subagent and self._orchestrator is not None:
            try:
                orch_report = await self._orchestrator.kill_all(
                    reason=self._kill_reason or "main_reap"
                )
            except Exception as exc:
                orch_report = {"error": f"orchestrator 收割异常: {exc!r}"}
                errors.append(orch_report["error"])
            if orch_report:
                remaining.extend(orch_report.get("remaining_resources", []))
                errors.extend(orch_report.get("errors", []))
            sub["orchestrator"] = orch_report or {"cleanup_status": "ok"}

        if self._is_subagent:
            # 子代理只关自有 bash 与当前仍归属自己的 PTY 会话(绝不关共享 SessionTool!)
            for label, tool in (("bash", self._bash), ("session", self._session)):
                if tool is None:
                    sub[label] = None
                    continue
                try:
                    if label == "session" and hasattr(tool, "close_agent_sessions"):
                        report = await tool.close_agent_sessions(self._agent_id)
                    else:
                        report = await tool.aclose()
                except Exception as exc:
                    report = {"error": f"{label} 收割异常: {exc!r}"}
                    errors.append(report["error"])
                if report:
                    remaining.extend(report.get("remaining_resources", []))
                    errors.extend(report.get("errors", []))
                sub[label] = report or {"cleanup_status": "ok"}
        else:
            for label, tool in (("bash", self._bash), ("session", self._session)):
                if tool is None:
                    sub[label] = None
                    continue
                try:
                    report = await tool.aclose()
                except Exception as exc:
                    report = {"error": f"{label} 收割异常: {exc!r}"}
                    errors.append(report["error"])
                if report:
                    remaining.extend(report.get("remaining_resources", []))
                    errors.extend(report.get("errors", []))
                # 旧式 None 返回(测试桩)按 ok 处理
                sub[label] = report or {"cleanup_status": "ok"}
            # R37: 仅主代理收割共享无头浏览器与 HTTP 证据代理(浏览器先于代理关闭)
            for label, tool in (
                ("browser", self._browser),
                ("http_proxy", self._http_proxy),
            ):
                if tool is None:
                    continue
                try:
                    report = await tool.aclose()
                except Exception as exc:
                    report = {"error": f"{label} 收割异常: {exc!r}"}
                    errors.append(report["error"])
                if report:
                    remaining.extend(report.get("remaining_resources", []))
                    errors.extend(report.get("errors", []))
                sub[label] = report or {"cleanup_status": "ok"}
        return {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
            **sub,
        }

    async def _reap_shielded(self) -> dict[str, Any]:
        """取消安全的收割:run 任务被(反复)取消时收割仍跑完(R03 清理必须落地)。

        外部取消后的收尾 await 可能被再次取消(二次 kill/Ctrl-C);shield 护住
        收割任务本身,外层被取消只重等不中断(收割有总上界,不会无限挂起)。
        """
        task = asyncio.ensure_future(self._reap_resources())
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue  # 再次取消不打断收割;继续等它完成
        return task.result()

    # ---------- R06-C:退出前排空(决策 6) ----------

    async def drain_job_exits(self) -> dict[str, Any]:
        """排空后台终态事件消费:run_finished 落链前由 ``_finish`` 调用;
        ``runtime.close_run`` 兜底再调(幂等)。

        语义:
        - 清空 ``on_job_exit`` 接线:此后(索引将关)不再调度新消费任务;
        - 有界等待消费任务集(``DRAIN_JOB_EXITS_TIMEOUT_SECONDS``);超时
          未完成的任务取消并收割(不让卡死的消费协程拖住收尾);
        - 仍未消费完的事件(busy/超时/审计失败尾巴)逐一登记
          ``job_events`` status='pending' 行(AC06 明确登记,不静默丢);
          登记失败(索引已关等)如实记 errors。

        返回 ``{registered_pending, errors}`` 报告,进 run_finished 载荷;
        二次调用幂等空转。
        """
        report: dict[str, Any] = {"registered_pending": [], "errors": []}
        if self._bash.on_job_exit is not None:
            self._bash.on_job_exit = None
        tasks = [t for t in self._job_exit_tasks if not t.done()]
        if tasks:
            _done, pending = await asyncio.wait(
                tasks, timeout=DRAIN_JOB_EXITS_TIMEOUT_SECONDS
            )
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            await asyncio.sleep(0)  # 让已完成任务的 done_callback 落地(取回异常)
        if self._job_exit_errors:
            report["errors"].extend(self._job_exit_errors)  # 消费异常错误面
        for event_id, event in list(self._job_exit_pending.items()):
            try:
                if self._index is not None and self._index.register_job_exit_pending(
                    event
                ):
                    report["registered_pending"].append(event_id)
            except sqlite3.Error as exc:
                report["errors"].append(f"pending 登记失败 {event_id}: {exc!r}")
            self._job_exit_pending.pop(event_id, None)
        return report

    async def _drain_job_exits_shielded(self) -> dict[str, Any]:
        """取消安全的排空(与 _reap_shielded 同语义):二次取消不打断排空。"""
        task = asyncio.ensure_future(self.drain_job_exits())
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        return task.result()

    async def _finalize_killed(self) -> RunResult:
        """kill 清理:停止派发、统一收割(总上界,不再按 job 逐个 5s 累计)、写审计。"""
        self._dispatch_stopped = True
        running_before: list[str] = []
        try:
            jobs = await self._bash.list_jobs()
            running_before = [
                entry["job_id"]
                for entry in jobs.get("jobs", [])
                if entry.get("status") == "running"
            ]
        except (OSError, RuntimeError):
            running_before = []
        cleanup = await self._reap_shielded()
        self._cleanup_report = cleanup  # 统一终态面(_finish)复用,不重复收割
        killed_jobs: list[dict[str, Any]] = []
        try:
            after = {
                entry["job_id"]: entry
                for entry in (await self._bash.list_jobs()).get("jobs", [])
            }
            for job_id in running_before:
                entry = after.get(job_id, {})
                killed_jobs.append(
                    {
                        "job_id": job_id,
                        "status": entry.get("status"),
                        "error": entry.get("error"),
                    }
                )
        except (OSError, RuntimeError) as exc:
            killed_jobs.append({"error": f"清理异常: {exc!r}"})
        # WP-10 接线:kill 清理面含会话层(aclose 幂等,重复调用安全)。
        sessions_aclose: str | None = None
        if self._session is not None:
            session_report = cleanup.get("session") or {}
            if session_report.get("cleanup_status", "ok") == "ok":
                sessions_aclose = "ok"
            else:
                sessions_aclose = session_report.get(
                    "error"
                ) or ";".join(cleanup["errors"]) or "partial"
        payload: dict[str, Any] = {
            "reason": self._kill_reason,
            "jobs": killed_jobs,
            "cleanup": cleanup,
        }
        if sessions_aclose is not None:
            payload["sessions_aclose"] = sessions_aclose
        self._audit.append(KIND_KILL_SWITCH, payload)
        return RunResult(
            status="killed",
            summary="",
            rounds=self._rounds,
            input_tokens=self._total_input,
            output_tokens=self._total_output,
            error=self._kill_reason or None,
        )

    def _list_unregistered_loot_files(self) -> list[str]:
        """扫描 loot/ 下尚未在索引登记的常规文件(只读、不跟随符号链接)。"""
        root = (
            self._engagement.paths.root
            if self._engagement is not None
            else self._workdir
        )
        loot_dir = (
            self._engagement.paths.loot
            if self._engagement is not None
            else self._workdir / "loot"
        )
        if not loot_dir.is_dir():
            return []
        try:
            root_res = root.resolve()
        except OSError:
            return []
        disk_files: list[str] = []
        try:
            for path in sorted(loot_dir.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                try:
                    resolved = path.resolve()
                except OSError:
                    continue
                if resolved.is_relative_to(root_res):
                    disk_files.append(str(resolved.relative_to(root_res)))
        except OSError:
            return []
        if not disk_files:
            return []
        if self._index is None:
            return [] if self._recorded_loot else disk_files
        registered: set[str] = set()
        try:
            offset = 0
            while True:
                page = self._index.query("loot", limit=500, offset=offset)
                rows = page.get("rows") or []
                for row in rows:
                    raw = str(row.get("path") or "")
                    if not raw:
                        continue
                    try:
                        cand = (
                            Path(raw) if Path(raw).is_absolute() else root / raw
                        ).resolve()
                        if cand.is_relative_to(root_res):
                            registered.add(str(cand.relative_to(root_res)))
                    except OSError:
                        registered.add(raw)
                if not page.get("truncated") or not rows:
                    break
                offset += len(rows)
        except sqlite3.Error:
            return []
        return [rel for rel in disk_files if rel not in registered]

    def _pending_evidence_gaps(self) -> tuple[list[str], list[str]]:
        """判定是否尚未完成关键证据/战利品登记(R33)。

        返回 ``(missing_kinds, unregistered_loot_files)``;前者为空表示已覆盖。
        """
        unreg_loot = self._list_unregistered_loot_files()
        missing: list[str] = []
        if unreg_loot:
            missing.append("unregistered_loot_files")
        if self._index is not None:
            try:
                counts = self._index.counts()
            except sqlite3.Error:
                return missing, unreg_loot
            if counts.get("loot", 0) == 0:
                missing.append("loot")
            if counts.get("vulns", 0) == 0 and counts.get("creds", 0) == 0:
                missing.append("findings")
        else:
            if not self._recorded_loot:
                missing.append("loot")
            if not self._recorded_finding:
                missing.append("findings")
        return missing, unreg_loot

    @staticmethod
    def _render_wrapup_reminder(
        dimensions: Sequence[str],
        snapshot: dict[str, Any],
        missing: Sequence[str],
        unreg_loot: Sequence[str],
    ) -> str:
        """渲染有界(<= WRAPUP_REMINDER_MAX_BYTES UTF-8)、零品牌字面量的收尾提醒。"""
        limits = snapshot.get("limits") or {}
        dim_parts: list[str] = []
        for dim in dimensions:
            if dim == "rounds" and limits.get("rounds"):
                rem = max(0, int(limits["rounds"]) - int(snapshot.get("rounds") or 0))
                dim_parts.append(f"rounds 剩 {rem} 轮")
            else:
                dim_parts.append(dim)
        gap_parts: list[str] = []
        if "loot" in missing:
            gap_parts.append("loot=0")
        if "findings" in missing:
            gap_parts.append("尚无 vuln/cred 登记")
        if unreg_loot:
            sample = ", ".join(cap_summary(p, limit=40) for p in unreg_loot[:2])
            suffix = f" 等共 {len(unreg_loot)} 项" if len(unreg_loot) > 2 else ""
            gap_parts.append(f"未登记文件: {sample}{suffix}")
        text = (
            "【预算提醒】剩余预算紧张（"
            + ", ".join(dim_parts)
            + "），尚未完成证据/战利品登记（"
            + "；".join(gap_parts)
            + "）。请立即收敛：战利品写入 loot/ 后调用 state_add_loot 登记，"
            "关键发现经 state_add_vuln / state_add_cred 落库，"
            "勿将临时文件直写 outputs/，随后整理结论。"
        )
        if len(text.encode("utf-8")) > WRAPUP_REMINDER_MAX_BYTES:
            text = cap_summary(text, limit=WRAPUP_REMINDER_MAX_BYTES)
        return text

    def _fits_context_budget(self, extra_message: Message) -> bool:
        """检查追加提示消息后是否仍不突破 context 上限(防提醒反手顶爆上下文)。"""
        projected = estimate_tokens([*self._messages, extra_message])
        return projected <= self._max_context_tokens

    def _maybe_intercept_premature_finish(self) -> bool:
        """R35-B 结项自检门:模型拟无 tool_call 结束时有界拦截至多一次并提醒收尾。"""
        if self._closing_gate_interceptions >= 1:
            return False
        if self._kill_requested or self._finish_requested:
            return False
        if self._intent is not None and self._intent.is_greeting_only:
            return False
        context_tokens = estimate_tokens(self._messages)
        if self._budget.exhaustion(context_tokens=context_tokens) is not None:
            return False
        unreg_loot = self._list_unregistered_loot_files()
        gaps = inspect_closing_gaps(
            self._index, unregistered_loot_files=unreg_loot
        )
        should_intercept = bool(
            gaps.pending_high_priority_tasks
            or gaps.unregistered_loot_files
            or (self._intent is not None and gaps.unverified_vulns)
        )
        if not should_intercept:
            return False
        reminder = Message.user(
            render_closing_gate_reminder(gaps, trigger="premature_finish")
        )
        if not self._fits_context_budget(reminder):
            return False
        self._closing_gate_interceptions += 1
        self._audit.append(
            KIND_CLOSING_GATE,
            {
                "trigger": "premature_finish",
                "intercepted": True,
                "run_id": self._run_id,
                **gaps.to_audit_payload(),
            },
        )
        self._messages.append(reminder)
        return True

    def _maybe_guide_budget(self) -> None:
        if self._budget_guidance_emitted and self._wrapup_reminder_emitted:
            return
        context_tokens = estimate_tokens(self._messages)
        if not self._wrapup_reminder_emitted:
            wrapup_dims = self._budget.wrapup_dimensions(
                remaining_ratio=self._wrapup_remaining_ratio,
                remaining_rounds=self._wrapup_remaining_rounds,
            )
            if wrapup_dims:
                missing, unreg_loot = self._pending_evidence_gaps()
                gaps = inspect_closing_gaps(
                    self._index, unregistered_loot_files=unreg_loot
                )
                has_board_or_intent_gaps = bool(gaps.pending_high_priority_tasks) or (
                    self._intent is not None and bool(gaps.unverified_vulns)
                )
                if missing or has_board_or_intent_gaps:
                    snapshot = self._budget.snapshot(context_tokens=context_tokens)
                    use_board_gate = bool(gaps.pending_high_priority_tasks) or (
                        not missing and has_board_or_intent_gaps
                    )
                    reminder_text = (
                        render_closing_gate_reminder(
                            gaps,
                            trigger="budget_threshold",
                            budget_dimensions=wrapup_dims,
                        )
                        if use_board_gate
                        else self._render_wrapup_reminder(
                            wrapup_dims, snapshot, missing, unreg_loot
                        )
                    )
                    reminder = Message.user(reminder_text)
                    if not self._fits_context_budget(reminder):
                        return
                    # R33/R35-B:精确注入一次有界收尾证据/看板提醒,并同步置位防刷屏
                    self._wrapup_reminder_emitted = True
                    self._budget_guidance_emitted = True
                    self._audit.append(
                        KIND_BUDGET_WARNING,
                        {
                            "dimensions": wrapup_dims,
                            "stage": "wrapup_evidence",
                            "missing": missing,
                            "unregistered_loot_count": len(unreg_loot),
                            "pending_high_priority_count": len(
                                gaps.pending_high_priority_tasks
                            ),
                            "unverified_vuln_count": len(gaps.unverified_vulns),
                            "budget": snapshot,
                            "run_id": self._run_id,
                        },
                    )
                    if use_board_gate:
                        self._audit.append(
                            KIND_CLOSING_GATE,
                            {
                                "trigger": "budget_threshold",
                                "intercepted": False,
                                "dimensions": list(wrapup_dims),
                                "run_id": self._run_id,
                                **gaps.to_audit_payload(),
                            },
                        )
                    self._messages.append(reminder)
                    return
        if self._budget_guidance_emitted:
            return
        dimensions = self._budget.approaching(context_tokens=context_tokens)
        if not dimensions:
            return
        guidance = Message.user(
            "【预算提醒】当前用量接近上限（"
            + ", ".join(dimensions)
            + "）。请优先保存进展并收敛到现有发现，不要扩大动作；"
            "如需继续但无法完成，请明确说明剩余项。"
        )
        if not self._fits_context_budget(guidance):
            return
        self._budget_guidance_emitted = True
        snapshot = self._budget.snapshot(context_tokens=context_tokens)
        self._audit.append(
            KIND_BUDGET_WARNING,
            {"dimensions": dimensions, "budget": snapshot, "run_id": self._run_id},
        )
        self._messages.append(guidance)

    def _raise_budget_stop(self, *, context: bool = False) -> None:
        stop = self._budget.exhaustion(
            context_tokens=estimate_tokens(self._messages) if context else None
        )
        if stop is not None:
            raise _BudgetStop(stop)

    def _finalize_stopped(self, stop: dict[str, Any]) -> RunResult:
        self._dispatch_stopped = True
        if self._orchestrator is not None:
            self._orchestrator.request_kill_all(
                f"budget_exhausted:{stop.get('reason', 'budget')}"
            )
        if self._is_subagent and self._on_budget_exhausted is not None:
            try:
                self._on_budget_exhausted(stop)
            except Exception:  # noqa: S110
                pass
        snapshot = stop["snapshot"]
        limits = snapshot["limits"]
        reason = stop["reason"]
        if reason == "context_still_too_large":
            error = (
                "上下文压缩后仍超过容量 "
                f"{snapshot['context_tokens_estimated']}/{limits['context_tokens']}；"
                "未发送新模型请求。请显式提高 --max-context-tokens 后 resume"
            )
        elif reason == "token_usage_unknown":
            error = (
                "累计 token 含 unknown，无法核对有限上限；已停止新模型与工具派发。"
                "如需继续，请显式将 --max-total-tokens 设为 0（不限）后 resume"
            )
        elif reason == "total_tokens":
            error = (
                "累计 token 达到或超过上限 "
                f"{snapshot['total_tokens']}/{limits['total_tokens']}"
                "（在途响应已入账）；已停止新模型与工具派发，"
                "请显式提高 --max-total-tokens 后 resume"
            )
        elif reason == "rounds":
            error = (
                f"累计轮数达到上限 {snapshot['rounds']}/{limits['rounds']}；"
                "已停止新模型与工具派发，请显式提高 --max-rounds 后 resume"
            )
        elif reason == "wall_time_unknown":
            error = (
                "历史墙钟时长 unknown，无法核对有限上限；如需继续，"
                "请显式将 --max-wall-time 设为 0（不限）后 resume"
            )
        else:
            error = (
                "累计墙钟达到或超过上限 "
                f"{snapshot['wall_time_seconds']:.1f}/{limits['wall_time_seconds']}s；"
                "已停止新模型与工具派发，请显式提高 --max-wall-time 后 resume"
            )
        return RunResult(
            status="stopped",
            summary="",
            rounds=self._rounds,
            input_tokens=self._total_input,
            output_tokens=self._total_output,
            error=error,
            stop_reason=reason,
        )

    def _finalize_error(self, error: str) -> RunResult:
        return RunResult(
            status="error",
            summary="",
            rounds=self._rounds,
            input_tokens=self._total_input,
            output_tokens=self._total_output,
            error=error,
        )

    # ---------- context 压缩 ----------

    def _protected_head(self) -> int:
        """头部保护条数:全部 system 消息 + 首条 user(objective)永不压缩。"""
        index = 0
        while index < len(self._messages) and self._messages[index].role == "system":
            index += 1
        if index < len(self._messages) and self._messages[index].role == "user":
            index += 1
        return index

    def _find_fact_anchor_index(self) -> int | None:
        """在头部 system 消息区定位已有的结构化事实锚点消息下标。"""
        for idx, message in enumerate(self._messages):
            if message.role != "system":
                break
            if message.content.startswith(FACT_ANCHOR_HEADER):
                return idx
        return None

    def _refresh_fact_anchor_message(self) -> int:
        """R32-B:压缩激活且绑定 Index 时,在免压缩区原地生成/刷新事实锚点。

        无 Index 或尚未触发过压缩时零副作用返回 0;索引读取异常时静默容错,
        守住增强不阻断主环底线。返回当前锚点 UTF-8 字节数。
        """
        if self._index is None or not self._fact_anchor_active:
            return 0
        existing_idx = self._find_fact_anchor_index()
        try:
            anchor = render_fact_anchor(self._index)
        except sqlite3.Error:
            if existing_idx is not None:
                return len(self._messages[existing_idx].content.encode("utf-8"))
            return 0
        if anchor is None:
            if existing_idx is not None:
                del self._messages[existing_idx]
            return 0
        if existing_idx is not None:
            self._messages[existing_idx] = Message.system(anchor)
        else:
            insert_at = 0
            while (
                insert_at < len(self._messages)
                and self._messages[insert_at].role == "system"
            ):
                insert_at += 1
            self._messages.insert(insert_at, Message.system(anchor))
        return len(anchor.encode("utf-8"))

    def _maybe_compress(self) -> None:
        estimated = estimate_tokens(self._messages)
        if estimated <= self._max_context_tokens:
            return
        before = estimated
        anchor_bytes = 0
        if self._index is not None:
            self._fact_anchor_active = True
            anchor_bytes = self._refresh_fact_anchor_message()
            estimated = estimate_tokens(self._messages)
        head = self._protected_head()
        tail_from = max(head, len(self._messages) - self._keep_recent)

        # 阶段一:先压旧 tool 结果(占位带落盘路径+sha256,可溯源)
        tool_hits = 0
        for i in range(head, tail_from):
            if estimated <= self._max_context_tokens:
                break
            message = self._messages[i]
            if message.role != "tool":
                continue
            placeholder = self._tool_placeholder(message.tool_call_id)
            saved = len(message.content) - len(placeholder)
            if saved <= 0:
                continue
            self._messages[i] = Message.tool_result(message.tool_call_id, placeholder)
            estimated -= saved // 4
            tool_hits += 1

        # 阶段二:仍超限再压旧对话(assistant 保留 tool_calls 以维持协议配对)
        conversation_hits = 0
        if estimated > self._max_context_tokens:
            for i in range(head, tail_from):
                if estimated <= self._max_context_tokens:
                    break
                message = self._messages[i]
                if message.role == "assistant" and message.content:
                    saved = len(message.content) - len(_COMPRESSED_ASSISTANT)
                    if saved <= 0:
                        continue
                    self._messages[i] = Message.assistant(
                        _COMPRESSED_ASSISTANT, message.tool_calls
                    )
                    estimated -= saved // 4
                    conversation_hits += 1
                elif message.role == "user":
                    saved = len(message.content) - len(_COMPRESSED_USER)
                    if saved <= 0:
                        continue
                    self._messages[i] = Message.user(_COMPRESSED_USER)
                    estimated -= saved // 4
                    conversation_hits += 1

        estimated = estimate_tokens(self._messages)
        info = {
            "estimated_tokens_before": before,
            "estimated_tokens_after": estimated,
            "budget": self._max_context_tokens,
            "tool_results_compressed": tool_hits,
            "conversation_compressed": conversation_hits,
            "still_over_budget": estimated > self._max_context_tokens,
            "fact_anchor_bytes": anchor_bytes,
        }
        self._audit.append(KIND_CONTEXT_COMPRESSED, info)
        self._observer.on_compressed(info)

    def _tool_placeholder(self, tool_call_id: str | None) -> str:
        hint = self._result_hints.get(tool_call_id or "")
        if hint is None:
            return _COMPRESSED_TOOL_GENERIC
        path, sha = hint
        return (
            "[已压缩] 旧工具结果已移除以释放上下文;完整输出已落盘 "
            f"{path} (sha256:{sha}),需要时用 read_output 分页读取。"
        )

    # ---------- ENGAGEMENT.md(有 engagement 走 WP-06 接口,否则文件读写占位) ----------

    def _engagement_path(self) -> Path:
        if self._engagement is not None:
            return self._engagement.paths.progress_md
        return self._workdir / ENGAGEMENT_FILENAME

    def _ensure_engagement_file(self) -> None:
        # R36-A:仅主代理(main)允许创建或重建 ENGAGEMENT.md,子代理绝不触碰写盘。
        if self._agent_id != MAIN_AGENT_ID:
            return
        # 正常路径下初始文件由 Engagement.create(WP-06 布局)或本方法(无
        # engagement 的独立使用)保证;运行中被误删时统一按模板重建兜底。
        path = self._engagement_path()
        if not path.exists():
            path.write_text(
                render_engagement_template(
                    objective=self._objective,
                    started_at=datetime.now(UTC).isoformat(timespec="seconds"),
                ),
                encoding="utf-8",
            )

    def _read_engagement(self) -> str:
        if self._engagement is not None:
            try:
                return self._engagement.read_progress()
            except FileNotFoundError:
                pass  # 运行中被误删:主代理落到下方模板重建,子代理只读返回空串
        try:
            return self._engagement_path().read_text(encoding="utf-8")
        except FileNotFoundError:
            if self._agent_id != MAIN_AGENT_ID:
                return ""
            self._ensure_engagement_file()  # 被误删则按模板重建
            return self._engagement_path().read_text(encoding="utf-8")

    def _refresh_engagement_message(self) -> None:
        """每轮必载:重读文件并刷新 messages 中固定的第二条 system 消息。"""
        if len(self._messages) >= 2 and self._messages[1].role == "system":
            self._messages[1] = Message.system(
                build_engagement_message(self._read_engagement())
            )

    def _maybe_emit_phase(self) -> None:
        """WP-09 Q3:提取工作笔记「当前阶段」字段,变化时经 observer 通知。

        读取源与 _refresh_engagement_message 一致(占位/WP-06 接口两态兼容);
        只在变化(含首次出现)时触发,字段消失不回退已通知的阶段。
        """
        phase = extract_phase(self._read_engagement())
        if phase and phase != self._last_phase:
            self._last_phase = phase
            self._observer.on_phase(phase)

    # ---------- 小工具 ----------

    def _set_status(self, status: str) -> None:
        if status != self._status:
            self._status = status
            self._observer.on_status(status)

    def _emit_pause_requested(self, requested: bool, reason: str) -> None:
        handler = getattr(self._observer, "on_pause_requested", None)
        if handler is not None:
            handler(requested, reason)

    def _emit_activity(self, kind: str, detail: dict[str, Any]) -> None:
        handler = getattr(self._observer, "on_activity", None)
        if handler is not None:
            handler(kind, detail)

    def _emit_fallback(self, info: dict[str, Any]) -> None:
        handler = getattr(self._observer, "on_fallback", None)
        if handler is not None:
            handler(info)
