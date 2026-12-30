"""哈希链审计(append-only JSONL)。

每条记录一个 JSON 对象,字段:

    {seq, ts, kind, payload, prev_hash, hash}

- ``seq``:从 1 开始严格递增;重开已有文件时从末条 seq 续号。
- ``ts``:UTC ISO-8601 字符串。
- ``kind``:事件类型,见 ``KNOWN_KINDS``(允许后续 WP 扩展新 kind)。
- ``payload``:事件内容(dict)。LLM 内容只记哈希与 token 数,不记全文
  (用 :func:`llm_meta` 构造 payload);工具输出原文在 engagement 目录。
- ``prev_hash``:前一条记录的 ``hash``;首条为 64 个 ``'0'``(``ZERO_HASH``)。
- ``hash``:``sha256(prev_hash + canonical(除 hash 外的整条记录))``,
  canonical 为 ``json.dumps(sort_keys=True, separators=(",", ":"))``。

  说明:WP-02 规格把哈希输入写作 ``prev_hash + canonical(payload)``,
  此处把 seq/ts/kind 一并纳入——否则篡改这三个字段不会断链,
  无法满足验收「篡改任一记录任意字节,verify 必失败」。

校验::

    verify(path) -> bool        # 全链重算,任一环节不符即 False
    explain(path) -> list[str]  # 与 verify 同逻辑,返回人类可读的错误清单

已知限制(防不住的攻击,写入开发日志):
- **截尾攻击**:删掉末尾若干条后,剩余链 verify 仍通过。需要把最新 hash
  定期锚定到外部信道才能发现,v0 不做。
- 本模块只保证「落盘后不被静默改写」,不防「写入前 payload 就造假」。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ZERO_HASH = "0" * 64

logger = logging.getLogger(__name__)

# 已知事件类型;后续 WP 可扩展,append 不强制校验(避免跨 WP 耦合)。
KIND_SCOPE_LOADED = "scope_loaded"
KIND_EXEC_REQUEST = "exec_request"
KIND_EXEC_DENIED = "exec_denied"
KIND_EXEC_RESULT_META = "exec_result_meta"
KIND_OPERATOR_INTERJECT = "operator_interject"
KIND_KILL_SWITCH = "kill_switch"
KIND_LLM_EXCHANGE_META = "llm_exchange_meta"
# WP-14a 注册(他片只使用不注册):scope 冻结/更新、拒答观测。
KIND_SCOPE_CONFIRMED = "scope_confirmed"
KIND_SCOPE_UPDATED = "scope_updated"
KIND_REFUSAL_DETECTED = "refusal_detected"
# R06 注册:后台 job 终态事件消费(event_id 全程对账,允许可辨识重复投递)。
KIND_JOB_EXIT = "job_exit"
# R07 注册:PTY 会话五工具(open/send/read/close/list)逐条操作审计
# (成功/失败/取消;调用与结果同条成对;R07-B 另有提示检测事件)。
KIND_SESSION_OP = "session_op"
# R07-B 注册:提示检测事件(检测时落链,不依赖 read;同 offset 去重由
# session 层 last_event_offset 保证)。
KIND_SESSION_PROMPT = "session_prompt"
# 2026-11-24 UX 整改:Strix 对齐的 Target + Instruction 声明事件。
KIND_TARGET_DECLARED = "target_declared"
# 2026-11-24 TUI `/model` 运行期切换模型/profile 事件。
KIND_MODEL_CHANGED = "model_changed"
# R17: 持锁活动会话中操作员人工核验发现/凭证状态事件(严禁模型直接写 verified)。
KIND_FINDING_VERIFIED = "finding_verified"
# R30-A: protected 模式操作员显式授权/重绑/撤销受控入站回连端口事件。
KIND_CALLBACK_PORTS_AUTHORIZED = "callback_ports_authorized"
# R30-B: protected 模式冻结期精确主机名/URL host → 固定 IP 确认/更新/清空事件。
KIND_HOST_BINDINGS_CONFIRMED = "host_bindings_confirmed"
# R36-A: 共享任务看板写操作与分区所有权拒绝事件。
KIND_BOARD_OP = "board_op"
KIND_OWNERSHIP_DENIED = "ownership_denied"
# R36-B: 异步子代理生命周期事件(派生/暂停/恢复/插话/终止/退避)。
KIND_SUBAGENT_LIFECYCLE = "subagent_lifecycle"
# R37-A: HTTP 证据代理实时拦截越界目标/3xx 重定向/云元数据 SSRF 事件。
KIND_HTTP_PROXY_DENIED = "http_proxy_denied"
# R37-B: 无头浏览器插件实时拦截越界导航/子资源/3xx 重定向事件。
KIND_BROWSER_DENIED = "browser_denied"
# R37-C: 确定性独立 PoC 复验拒绝升级/失败事件(缺负对照、正负同命中假阳性、越界等)。
KIND_POC_VERIFICATION_FAILED = "poc_verification_failed"

KNOWN_KINDS = frozenset(
    {
        KIND_SCOPE_LOADED,
        KIND_EXEC_REQUEST,
        KIND_EXEC_DENIED,
        KIND_EXEC_RESULT_META,
        KIND_OPERATOR_INTERJECT,
        KIND_KILL_SWITCH,
        KIND_LLM_EXCHANGE_META,
        KIND_SCOPE_CONFIRMED,
        KIND_SCOPE_UPDATED,
        KIND_REFUSAL_DETECTED,
        KIND_JOB_EXIT,
        KIND_SESSION_OP,
        KIND_SESSION_PROMPT,
        KIND_TARGET_DECLARED,
        KIND_MODEL_CHANGED,
        KIND_FINDING_VERIFIED,
        KIND_CALLBACK_PORTS_AUTHORIZED,
        KIND_HOST_BINDINGS_CONFIRMED,
        KIND_BOARD_OP,
        KIND_OWNERSHIP_DENIED,
        KIND_SUBAGENT_LIFECYCLE,
        KIND_HTTP_PROXY_DENIED,
        KIND_BROWSER_DENIED,
        KIND_POC_VERIFICATION_FAILED,
    }
)

_RECORD_FIELDS = ("seq", "ts", "kind", "payload", "prev_hash", "hash")


def _normalize_agent_id(agent_id: str | None) -> str | None:
    if agent_id is None:
        return None
    cleaned = str(agent_id).strip()
    if not cleaned:
        raise ValueError("审计 agent_id 不能为空字符串")
    return cleaned


def canonical(obj: Any) -> str:
    """JSON 规范化串:键排序、无空白、UTF-8 不转义,保证同对象同串。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(
    prev_hash: str,
    seq: int,
    ts: str,
    kind: str,
    payload: Any,
    *,
    agent_id: str | None = None,
) -> str:
    """按链式公式重算记录哈希(覆盖除 hash 外的全部字段,含可选 agent_id)。

    向后兼容:历史记录不含 ``agent_id`` 键时 ``agent_id=None``,哈希输入与
    pre-R36 完全逐字节一致;携带 ``agent_id`` 的记录把 ``agent_id`` 纳入哈希,
    篡改或剥离 ``agent_id`` 必断链。
    """
    body: dict[str, Any] = {
        "seq": seq,
        "ts": ts,
        "kind": kind,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    if agent_id is not None:
        body["agent_id"] = agent_id
    return hashlib.sha256((prev_hash + canonical(body)).encode("utf-8")).hexdigest()


def llm_meta(
    prompt: str,
    response: str,
    *,
    prompt_tokens: int | None = None,
    response_tokens: int | None = None,
) -> dict:
    """构造 ``llm_exchange_meta`` 的 payload:只含哈希与 token 数,不记全文。"""
    return {
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "response_sha256": hashlib.sha256(response.encode("utf-8")).hexdigest(),
        "prompt_chars": len(prompt),
        "response_chars": len(response),
        "prompt_tokens": prompt_tokens,
        "response_tokens": response_tokens,
    }


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class AgentAuditLog:
    """绑定固定 ``agent_id`` 的轻量审计写入视图(共享底层单一哈希链与锁)。

    多代理并发时每个主/子代理各持一个绑定视图,所有写入自动带 ``agent_id``
    并经底层 ``AuditLog`` 串行锁追加;``close()`` 为空操作(文件句柄所有权归
    根 ``AuditLog``)。
    """

    def __init__(self, root: AuditLog, agent_id: str) -> None:
        cleaned = _normalize_agent_id(agent_id)
        if cleaned is None:
            raise ValueError("AgentAuditLog 必须指定非空 agent_id")
        self._root = root
        self.agent_id = cleaned

    @property
    def path(self) -> Path:
        return self._root.path

    @property
    def next_seq(self) -> int:
        return self._root.next_seq

    def for_agent(self, agent_id: str) -> AgentAuditLog:
        return self._root.for_agent(agent_id)

    def append(
        self, kind: str, payload: dict, *, agent_id: str | None = None
    ) -> dict:
        target_agent = self.agent_id if agent_id is None else agent_id
        return self._root.append(kind, payload, agent_id=target_agent)

    def close(self) -> None:
        # 视图不拥有底层文件句柄,仅根 AuditLog 负责关闭。
        return None


class AuditLog:
    """append-only 审计链写入器(R36-A:串行锁保护并发追加与可选 agent_id)。

    重开已有文件时扫描到末条记录,从其 seq/hash 继续;末行 JSON 损坏
    (半行写入或人为破坏)时抛 ``ValueError``,拒绝在可疑链上静默续写。
    """

    def __init__(
        self,
        path: str | Path,
        *,
        default_agent_id: str | None = None,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._default_agent_id = _normalize_agent_id(default_agent_id)
        self._lock = threading.Lock()
        self._seq, self._prev_hash = self._recover_tail()
        self._fh = open(self.path, "a", encoding="utf-8")  # noqa: SIM115
        # R08(规格 §1):审计链含命令明文与目标信息,权限钉 0600(幂等,
        # 每次打开都钉)。chmod 失败只记 warning 不阻断——纵深加固不是
        # 可用性闸门(既有核心状态,阻断会锁死 engagement;R08.md §7 决策 9)。
        try:
            os.chmod(self.path, 0o600)
        except OSError as exc:
            logger.warning("审计链权限钉 0600 失败(不阻断打开):%s", exc)

    def _recover_tail(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, ZERO_HASH
        last_line = ""
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        try:
            record = json.loads(last_line)
            return int(record["seq"]), str(record["hash"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"审计链末行损坏,拒绝续写(需人工核查):{self.path}: {exc}"
            ) from exc

    @property
    def next_seq(self) -> int:
        with self._lock:
            return self._seq + 1

    def for_agent(self, agent_id: str) -> AgentAuditLog:
        """返回绑定指定 ``agent_id`` 的轻量审计视图(共享本链与串行锁)。"""
        return AgentAuditLog(self, agent_id)

    def append(
        self, kind: str, payload: dict, *, agent_id: str | None = None
    ) -> dict:
        """串行锁保护下追加一条记录并立即 flush。返回该记录。"""
        effective_agent = (
            _normalize_agent_id(agent_id)
            if agent_id is not None
            else self._default_agent_id
        )
        with self._lock:
            seq = self._seq + 1
            ts = _utc_now_iso()
            record: dict[str, Any] = {
                "seq": seq,
                "ts": ts,
                "kind": kind,
                "payload": payload,
                "prev_hash": self._prev_hash,
            }
            if effective_agent is not None:
                record["agent_id"] = effective_agent
            record["hash"] = compute_hash(
                self._prev_hash,
                seq,
                ts,
                kind,
                payload,
                agent_id=effective_agent,
            )
            line = json.dumps(record, sort_keys=True, ensure_ascii=False)
            self._fh.write(line + "\n")
            self._fh.flush()
            self._seq, self._prev_hash = seq, record["hash"]
            return record

    def close(self) -> None:
        with self._lock:
            self._fh.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _check_chain(path: str | Path) -> list[str]:
    """全链校验,返回错误清单(空列表 = 通过)。"""
    errors: list[str] = []
    expected_seq = 1
    prev_hash = ZERO_HASH
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"第 {lineno} 行:JSON 解析失败({exc})")
                continue
            if not isinstance(record, dict) or any(
                f not in record for f in _RECORD_FIELDS
            ):
                errors.append(f"第 {lineno} 行:字段不全(需要 {list(_RECORD_FIELDS)})")
                continue
            if record["seq"] != expected_seq:
                errors.append(
                    f"第 {lineno} 行:seq={record['seq']},"
                    f"应为 {expected_seq}(缺条或乱序)"
                )
            if record["prev_hash"] != prev_hash:
                errors.append(f"第 {lineno} 行:prev_hash 与前条 hash 不符(链断裂)")
            record_agent: str | None = None
            if "agent_id" in record:
                raw_agent = record["agent_id"]
                if not isinstance(raw_agent, str) or not raw_agent.strip():
                    errors.append(f"第 {lineno} 行:agent_id 非法(须为非空字符串)")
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
                errors.append(f"第 {lineno} 行:hash 重算不符(记录被篡改)")
            prev_hash = record["hash"] if isinstance(record["hash"], str) else prev_hash
            expected_seq += 1
    return errors


def verify(path: str | Path) -> bool:
    """全链重算校验:篡改任一记录的任一字段、删改中间记录、乱序都会失败。

    空文件(尚无任何记录)视为通过。截尾删除末尾记录不在可检测范围内,
    见模块 docstring「已知限制」。
    """
    path = Path(path)
    if not path.exists():
        return False
    return not _check_chain(path)


def explain(path: str | Path) -> list[str]:
    """与 verify 同逻辑,返回人类可读错误清单;空列表表示链完整。"""
    path = Path(path)
    if not path.exists():
        return [f"文件不存在:{path}"]
    return _check_chain(path)
