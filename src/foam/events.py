"""R34-B: 4 级统一结构化事件协议(``foam.event.v1``)、异步 EventBus 与 LoopObserver 桥。

面向 R38 TUI 多视图与未来 ``v0.6.0`` GUI App 的唯一解耦契约:
- 协议版本固定 ``foam.event.v1``,每条记录含 ``schema_version / seq / ts / run_id /
  agent_id / level / kind / payload``;
- 4 级分类:``milestone`` / ``tool_activity`` / ``board_update`` / ``agent_lifecycle``;
- 全量脱敏:进入订阅队列与追加落盘 ``events.jsonl``(0600)前均做纵深脱敏,严禁任何
  API key、Bearer/Cookie、URL 凭证或口令明文落盘;
- 严格单调递增:``seq`` 在单次运行内由锁保护严格递增,重开既有 ``events.jsonl`` 从末条
  ``seq`` 续号,坏尾行明确抛 ``ValueError`` 拒绝静默续写;
- 兼容桥接::class:`EventBusLoopObserver` 实现既有 14 个 ``LoopObserver`` 钩子并可
  透明透传 ``downstream``(如 ``TuiObserver`` / ``_CliObserver``),高频文本/思考 delta
  仅透传下游不刷盘。
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import re
import threading
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from foam.agent.backends.base import ToolCall
from foam.agent.loop import LoopObserver
from foam.diagnostics import redact as diagnostics_redact
from foam.guard.scope import GuardDecision
from foam.tools.bash import JobExitEvent
from foam.tools.session import mask_call_arguments

logger = logging.getLogger(__name__)

EVENT_SCHEMA_VERSION = "foam.event.v1"

LEVEL_MILESTONE = "milestone"
LEVEL_TOOL_ACTIVITY = "tool_activity"
LEVEL_BOARD_UPDATE = "board_update"
LEVEL_AGENT_LIFECYCLE = "agent_lifecycle"

EVENT_LEVELS = frozenset(
    {
        LEVEL_MILESTONE,
        LEVEL_TOOL_ACTIVITY,
        LEVEL_BOARD_UPDATE,
        LEVEL_AGENT_LIFECYCLE,
    }
)

REDACTED_PLACEHOLDER = "<已脱敏>"

#: 明确敏感的字典键名(全小写精确匹配;不误伤 input_tokens/total_tokens 等计数字段)。
_SENSITIVE_KEY_EXACT = frozenset(
    {
        "secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "auth",
        "authorization",
        "cookie",
        "set-cookie",
        "set_cookie",
        "x-api-key",
        "x_api_key",
        "private_key",
        "ntlm",
        "ntlm_hash",
        "credential",
        "bearer",
        "session_token",
        "auth_token",
        "client_secret",
    }
)

_SENSITIVE_KEY_SUFFIXES = (
    "_secret",
    "_password",
    "_passwd",
    "_passphrase",
    "_api_key",
    "_apikey",
    "_private_key",
    "_auth_token",
    "_access_token",
    "_refresh_token",
    "_session_token",
)

#: 内联敏感头/令牌/命令口令参数正则(不触碰 nmap -p 80,443 等端口参数)。
_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s'\"<>]+)",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    r"((?:Set-)?Cookie\s*:\s*)([^\r\n'\"]+)",
    re.IGNORECASE,
)
_X_API_KEY_HEADER_RE = re.compile(
    r"(X-API-Key\s*:\s*)([^\s'\"<>]+)",
    re.IGNORECASE,
)
_API_KEY_LITERAL_RE = re.compile(
    r"\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
_LONG_SECRET_FLAG_RE = re.compile(
    r"(--(?:password|passwd|pass|secret|token|api-key|apikey))(\s+|=)"
    r"('[^']*'|\"[^\"]*\"|\S+)",
    re.IGNORECASE,
)
_SHORT_PASS_TOOL_RE = re.compile(
    r"\b(sshpass|hydra|mysql|mariadb|netexec|nxc|crackmapexec)\b"
    r"([^;&|\n]*?\s+-p(?:\s+|=))"
    r"('[^']*'|\"[^\"]*\"|\S+)",
    re.IGNORECASE,
)
_ENV_SECRET_ASSIGN_RE = re.compile(
    r"\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|"
    r"AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY))="
    r"('[^']*'|\"[^\"]*\"|\S+)"
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _is_sensitive_key(key: str) -> bool:
    norm = str(key).strip().lower()
    if norm in _SENSITIVE_KEY_EXACT:
        return True
    return norm.endswith(_SENSITIVE_KEY_SUFFIXES)


def redact_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """对事件字符串做纵深脱敏:显式秘密 + 环境变量/URL 脱敏 + 常见口令/头模式。"""
    result = str(text)
    for secret in sorted({str(s) for s in extra_secrets if s}, key=len, reverse=True):
        if secret in result:
            result = result.replace(secret, REDACTED_PLACEHOLDER)
    result = diagnostics_redact(result)
    result = _AUTH_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _X_API_KEY_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _API_KEY_LITERAL_RE.sub(REDACTED_PLACEHOLDER, result)
    result = _LONG_SECRET_FLAG_RE.sub(rf"\1\2{REDACTED_PLACEHOLDER}", result)
    result = _SHORT_PASS_TOOL_RE.sub(rf"\1\2{REDACTED_PLACEHOLDER}", result)
    result = _ENV_SECRET_ASSIGN_RE.sub(rf"\1={REDACTED_PLACEHOLDER}", result)
    return result


def redact_payload(value: Any, *, extra_secrets: Iterable[str] = ()) -> Any:
    """递归脱敏事件 payload(敏感键整体掩码,其余字符串走 redact_text)。"""
    secrets_tuple = tuple(s for s in extra_secrets if s)
    return _redact_recursive(value, secrets_tuple)


def _redact_recursive(value: Any, extra_secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return redact_text(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str) and v is not None and v != "":
                sanitized[key_str] = REDACTED_PLACEHOLDER
            else:
                sanitized[key_str] = _redact_recursive(v, extra_secrets)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_redact_recursive(item, extra_secrets) for item in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value), extra_secrets=extra_secrets)


@dataclass(frozen=True)
class FoamEvent:
    """``foam.event.v1`` 统一结构化事件不可变载荷。"""

    schema_version: str
    seq: int
    ts: str
    run_id: str
    agent_id: str
    level: str
    kind: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "ts": self.ts,
            "run_id": self.run_id,
            "agent_id": self.agent_id,
            "level": self.level,
            "kind": self.kind,
            "payload": self.payload,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FoamEvent:
        if not isinstance(data, dict):
            raise ValueError("事件记录须为 JSON 对象")
        schema_version = str(data.get("schema_version") or "")
        if schema_version != EVENT_SCHEMA_VERSION:
            raise ValueError(
                f"不支持的事件 schema_version={schema_version!r};"
                f"期望 {EVENT_SCHEMA_VERSION!r}"
            )
        level = str(data.get("level") or "")
        if level not in EVENT_LEVELS:
            raise ValueError(
                f"无效事件 level={level!r};可选:{sorted(EVENT_LEVELS)}"
            )
        kind = str(data.get("kind") or "").strip()
        if not kind:
            raise ValueError("事件 kind 不能为空")
        payload = data.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("事件 payload 须为 dict")
        seq = int(data["seq"])
        if seq <= 0:
            raise ValueError(f"事件 seq 须为正整数,收到 {seq}")
        return cls(
            schema_version=schema_version,
            seq=seq,
            ts=str(data.get("ts") or ""),
            run_id=str(data.get("run_id") or ""),
            agent_id=str(data.get("agent_id") or "main"),
            level=level,
            kind=kind,
            payload=dict(payload),
        )


def read_events(path: str | Path) -> list[FoamEvent]:
    """只读加载 ``events.jsonl`` 中的全部结构化事件(严格校验每行 JSON 与契约)。"""
    file_path = Path(path)
    if not file_path.is_file():
        return []
    events: list[FoamEvent] = []
    with open(file_path, encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                ev = FoamEvent.from_dict(obj)
            except (json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
                raise ValueError(
                    f"events.jsonl 第 {lineno} 行无效:{exc}"
                ) from None
            events.append(ev)
    return events


class EventSubscription:
    """异步队列订阅句柄(支持 ``async with`` 与 ``async for``)。"""

    def __init__(
        self,
        bus: EventBus,
        *,
        levels: frozenset[str] | None = None,
        agent_ids: frozenset[str] | None = None,
        maxsize: int = 0,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self._bus = bus
        self._levels = levels
        self._agent_ids = agent_ids
        self._queue: asyncio.Queue[FoamEvent | None] = asyncio.Queue(maxsize=maxsize)
        self._loop = loop
        self._closed = False

    def matches(self, event: FoamEvent) -> bool:
        if self._levels is not None and event.level not in self._levels:
            return False
        if self._agent_ids is not None and event.agent_id not in self._agent_ids:
            return False
        return True

    def _enqueue(self, item: FoamEvent | None) -> None:
        if self._closed and item is not None:
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if (
            self._loop is not None
            and running is not self._loop
            and self._loop.is_running()
        ):
            self._loop.call_soon_threadsafe(self._put_nowait_drop_oldest, item)
            return
        self._put_nowait_drop_oldest(item)

    def _put_nowait_drop_oldest(self, item: FoamEvent | None) -> None:
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                self._queue.put_nowait(item)
            except asyncio.QueueFull:
                pass

    async def get(self) -> FoamEvent:
        item = await self._queue.get()
        if item is None:
            raise StopAsyncIteration
        return item

    def __aiter__(self) -> EventSubscription:
        return self

    async def __anext__(self) -> FoamEvent:
        return await self.get()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._bus._remove_subscription(self)
        self._enqueue(None)

    async def __aenter__(self) -> EventSubscription:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.close()


@dataclass(frozen=True)
class _ListenerEntry:
    callback: Callable[[FoamEvent], Any]
    levels: frozenset[str] | None
    agent_ids: frozenset[str] | None

    def matches(self, event: FoamEvent) -> bool:
        if self.levels is not None and event.level not in self.levels:
            return False
        if self.agent_ids is not None and event.agent_id not in self.agent_ids:
            return False
        return True


class EventBus:
    """进程内异步/同步统一事件总线 + 脱敏只追加 ``events.jsonl`` 持久化。"""

    def __init__(
        self,
        *,
        run_id: str = "",
        events_path: str | Path | None = None,
        max_history: int = 500,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self.run_id = str(run_id or "")
        self.events_path = Path(events_path) if events_path is not None else None
        self._lock = threading.Lock()
        self._seq = 0
        self._fh: Any = None
        self._closed = False
        self._history: deque[FoamEvent] = deque(maxlen=max(0, int(max_history)))
        self._subscriptions: list[EventSubscription] = []
        self._listeners: list[_ListenerEntry] = []
        self._extra_secrets: set[str] = {str(s) for s in extra_secrets if s}

        if self.events_path is not None:
            self.events_path.parent.mkdir(parents=True, exist_ok=True)
            self._seq = self._recover_tail_seq(self.events_path)
            self._fh = open(self.events_path, "a", encoding="utf-8")  # noqa: SIM115
            try:
                os.chmod(self.events_path, 0o600)
            except OSError as exc:
                logger.warning("events.jsonl 权限钉 0600 失败(不阻断打开):%s", exc)

    @staticmethod
    def _recover_tail_seq(path: Path) -> int:
        if not path.is_file() or path.stat().st_size == 0:
            return 0
        last_line = ""
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                stripped = raw.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return 0
        try:
            obj = json.loads(last_line)
            ev = FoamEvent.from_dict(obj)
        except (json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
            raise ValueError(
                f"events.jsonl 末行损坏,拒绝静默续写({path}):{exc}"
            ) from None
        return ev.seq

    def register_secret(self, secret: str) -> None:
        """动态登记需在后续事件流中全量脱敏的敏感明文。"""
        if secret:
            with self._lock:
                self._extra_secrets.add(str(secret))

    def subscribe(
        self,
        *,
        levels: Iterable[str] | None = None,
        agent_ids: Iterable[str] | None = None,
        maxsize: int = 0,
    ) -> EventSubscription:
        norm_levels = self._validate_level_filter(levels)
        norm_agents = (
            frozenset(str(a).strip() for a in agent_ids if str(a).strip())
            if agent_ids is not None
            else None
        )
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        sub = EventSubscription(
            self,
            levels=norm_levels,
            agent_ids=norm_agents,
            maxsize=maxsize,
            loop=loop,
        )
        with self._lock:
            self._subscriptions.append(sub)
        return sub

    def _remove_subscription(self, sub: EventSubscription) -> None:
        with self._lock:
            if sub in self._subscriptions:
                self._subscriptions.remove(sub)

    def add_listener(
        self,
        callback: Callable[[FoamEvent], Any],
        *,
        levels: Iterable[str] | None = None,
        agent_ids: Iterable[str] | None = None,
    ) -> Callable[[], None]:
        """注册同步或异步监听回调;返回幂等取消订阅函数。"""
        entry = _ListenerEntry(
            callback=callback,
            levels=self._validate_level_filter(levels),
            agent_ids=(
                frozenset(str(a).strip() for a in agent_ids if str(a).strip())
                if agent_ids is not None
                else None
            ),
        )
        with self._lock:
            self._listeners.append(entry)

        def _unsubscribe() -> None:
            with self._lock:
                if entry in self._listeners:
                    self._listeners.remove(entry)

        return _unsubscribe

    @staticmethod
    def _validate_level_filter(
        levels: Iterable[str] | None,
    ) -> frozenset[str] | None:
        if levels is None:
            return None
        norm = frozenset(str(lvl).strip() for lvl in levels)
        invalid = norm - EVENT_LEVELS
        if invalid:
            raise ValueError(
                f"无效事件级别过滤 {sorted(invalid)};可选:{sorted(EVENT_LEVELS)}"
            )
        return norm

    def _record_and_fanout_queues(
        self,
        level: str,
        kind: str,
        payload: dict[str, Any],
        *,
        agent_id: str = "main",
        run_id: str | None = None,
    ) -> tuple[FoamEvent, list[_ListenerEntry]]:
        norm_level = str(level or "").strip()
        if norm_level not in EVENT_LEVELS:
            raise ValueError(
                f"无效事件 level={level!r};可选:{sorted(EVENT_LEVELS)}"
            )
        norm_kind = str(kind or "").strip()
        if not norm_kind:
            raise ValueError("事件 kind 不能为空")
        if not isinstance(payload, dict):
            raise TypeError(f"事件 payload 须为 dict,收到 {type(payload).__name__}")
        norm_agent = str(agent_id or "main").strip() or "main"
        eff_run_id = self.run_id if run_id is None else str(run_id)

        with self._lock:
            if self._closed:
                raise RuntimeError("EventBus 已关闭,禁止继续发布事件")
            extra_snapshot = tuple(self._extra_secrets)
            sanitized_payload = redact_payload(payload, extra_secrets=extra_snapshot)
            self._seq += 1
            event = FoamEvent(
                schema_version=EVENT_SCHEMA_VERSION,
                seq=self._seq,
                ts=_utc_now_iso(),
                run_id=eff_run_id,
                agent_id=norm_agent,
                level=norm_level,
                kind=norm_kind,
                payload=sanitized_payload,
            )
            if self._fh is not None:
                self._fh.write(event.to_json() + "\n")
                self._fh.flush()
            self._history.append(event)
            subs = [sub for sub in self._subscriptions if sub.matches(event)]
            listeners = [lst for lst in self._listeners if lst.matches(event)]

        for sub in subs:
            sub._enqueue(event)
        return event, listeners

    @staticmethod
    def _log_task_exception(task: asyncio.Task[Any]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.warning("异步事件监听器异常(已隔离):%s", exc)

    def emit(
        self,
        level: str,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
        run_id: str | None = None,
    ) -> FoamEvent:
        """同步发布事件(供 LoopObserver 钩子使用):严格单调落盘并投递订阅者。"""
        event, listeners = self._record_and_fanout_queues(
            level,
            kind,
            {} if payload is None else payload,
            agent_id=agent_id,
            run_id=run_id,
        )
        for entry in listeners:
            try:
                res = entry.callback(event)
                if inspect.isawaitable(res):
                    try:
                        loop = asyncio.get_running_loop()
                    except RuntimeError:
                        if inspect.iscoroutine(res):
                            res.close()
                        logger.warning("同步 emit 时无运行中事件循环,跳过异步监听器")
                    else:
                        task = loop.create_task(res)
                        task.add_done_callback(self._log_task_exception)
            except Exception as exc:
                logger.warning("事件监听器异常(已隔离):%s", exc)
        return event

    async def publish(
        self,
        level: str,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
        run_id: str | None = None,
    ) -> FoamEvent:
        """异步发布事件:原子落盘、入队并按序 await 所有匹配异步监听器(故障隔离)。"""
        event, listeners = self._record_and_fanout_queues(
            level,
            kind,
            {} if payload is None else payload,
            agent_id=agent_id,
            run_id=run_id,
        )
        for entry in listeners:
            try:
                res = entry.callback(event)
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                logger.warning("事件监听器异常(已隔离):%s", exc)
        return event

    def emit_milestone(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
    ) -> FoamEvent:
        return self.emit(LEVEL_MILESTONE, kind, payload, agent_id=agent_id)

    def emit_tool_activity(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
    ) -> FoamEvent:
        return self.emit(LEVEL_TOOL_ACTIVITY, kind, payload, agent_id=agent_id)

    def emit_board_update(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
    ) -> FoamEvent:
        return self.emit(LEVEL_BOARD_UPDATE, kind, payload, agent_id=agent_id)

    def emit_agent_lifecycle(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str = "main",
    ) -> FoamEvent:
        return self.emit(LEVEL_AGENT_LIFECYCLE, kind, payload, agent_id=agent_id)

    def history(
        self,
        *,
        levels: Iterable[str] | None = None,
        agent_ids: Iterable[str] | None = None,
        limit: int | None = None,
    ) -> list[FoamEvent]:
        norm_levels = self._validate_level_filter(levels)
        norm_agents = (
            frozenset(str(a).strip() for a in agent_ids if str(a).strip())
            if agent_ids is not None
            else None
        )
        with self._lock:
            items = list(self._history)
        filtered = [
            ev
            for ev in items
            if (norm_levels is None or ev.level in norm_levels)
            and (norm_agents is None or ev.agent_id in norm_agents)
        ]
        if limit is not None and limit >= 0:
            return filtered[-limit:] if limit > 0 else []
        return filtered

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            fh = self._fh
            self._fh = None
            subs = list(self._subscriptions)
            self._subscriptions.clear()
        if fh is not None:
            try:
                fh.flush()
            finally:
                fh.close()
        for sub in subs:
            sub._closed = True
            sub._enqueue(None)

    def __enter__(self) -> EventBus:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


_TERMINAL_STATUSES = frozenset({"finished", "stopped", "killed", "error"})
_BOARD_TOOL_EVENT_KINDS: dict[str, str] = {
    "board_create": "task_created",
    "board_claim": "task_claimed",
    "board_update": "task_updated",
}


class EventBusLoopObserver(LoopObserver):
    """``LoopObserver`` → 4 级 ``EventBus`` 兼容桥接器(可选透传既有 downstream)。"""

    def __init__(
        self,
        bus: EventBus,
        *,
        agent_id: str = "main",
        downstream: LoopObserver | None = None,
    ) -> None:
        self._bus = bus
        self._agent_id = str(agent_id or "main").strip() or "main"
        self._downstream = downstream

    def _emit_safe(self, level: str, kind: str, payload: dict[str, Any]) -> None:
        try:
            self._bus.emit(level, kind, payload, agent_id=self._agent_id)
        except Exception as exc:
            logger.warning("EventBusLoopObserver 发布失败(不中断主环):%s", exc)

    def on_status(self, status: str) -> None:
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE, "status_changed", {"status": str(status)}
        )
        if status in _TERMINAL_STATUSES:
            self._emit_safe(
                LEVEL_MILESTONE, "run_completed", {"status": str(status)}
            )
        if self._downstream is not None:
            self._downstream.on_status(status)

    def on_text_delta(self, text: str) -> None:
        # 高频流式正文增量只透传 UI downstream,不刷盘至结构化 events.jsonl。
        if self._downstream is not None:
            self._downstream.on_text_delta(text)

    def on_reasoning_delta(self, text: str) -> None:
        # 高频思考增量只透传 UI downstream,不刷盘至结构化 events.jsonl。
        if self._downstream is not None:
            self._downstream.on_reasoning_delta(text)

    def on_phase(self, phase: str) -> None:
        self._emit_safe(LEVEL_MILESTONE, "phase_changed", {"phase": str(phase)})
        if self._downstream is not None:
            self._downstream.on_phase(phase)

    def on_tool_call(self, call: ToolCall) -> None:
        masked_args = mask_call_arguments(call.name, dict(call.arguments))
        payload: dict[str, Any] = {
            "tool_call_id": call.id,
            "tool": call.name,
            "arguments": masked_args,
        }
        if call.name == "run_command":
            cmd = str(call.arguments.get("command") or "").strip()
            first_line = cmd.splitlines()[0] if cmd else ""
            payload["command_summary"] = (
                first_line[:160] + "…" if len(first_line) > 160 else first_line
            )
        self._emit_safe(LEVEL_TOOL_ACTIVITY, "tool_started", payload)
        if self._downstream is not None:
            self._downstream.on_tool_call(call)

    def on_guard(self, decision: GuardDecision) -> None:
        payload = {
            "allowed": bool(decision.allowed),
            "targets": list(decision.targets),
            "violations": list(decision.violations),
            "reason": str(decision.reason or ""),
        }
        self._emit_safe(LEVEL_TOOL_ACTIVITY, "guard_checked", payload)
        if not decision.allowed:
            self._emit_safe(LEVEL_MILESTONE, "guard_denied", payload)
        if self._downstream is not None:
            self._downstream.on_guard(decision)

    def on_tool_result(self, name: str, result: dict[str, Any]) -> None:
        safe_result = dict(result)
        # 纵深防御:即使工具层已掩码,事件摘要层也绝不透出任何 secret 字段
        safe_result.pop("secret", None)
        activity_payload: dict[str, Any] = {
            "tool": name,
            "ok": "error" not in safe_result,
        }
        for key in (
            "status",
            "exit_code",
            "duration_ms",
            "parse_tool",
            "parse_fallback",
            "record_id",
            "session_id",
            "output_path",
            "error",
        ):
            if safe_result.get(key) is not None:
                activity_payload[key] = safe_result[key]
        self._emit_safe(LEVEL_TOOL_ACTIVITY, "tool_finished", activity_payload)

        if "error" not in safe_result:
            if name == "state_add_vuln" and safe_result.get("added"):
                self._emit_safe(
                    LEVEL_MILESTONE,
                    "vuln_recorded",
                    {
                        "record_id": safe_result.get("record_id"),
                        "deduplicated": bool(safe_result.get("deduplicated")),
                    },
                )
            elif name == "state_add_cred" and safe_result.get("added"):
                self._emit_safe(
                    LEVEL_MILESTONE,
                    "cred_discovered",
                    {
                        "record_id": safe_result.get("record_id"),
                        "username": safe_result.get("username"),
                        "deduplicated": bool(safe_result.get("deduplicated")),
                    },
                )
            elif (
                name == "state_add_host"
                and safe_result.get("added")
                and not safe_result.get("deduplicated")
            ):
                self._emit_safe(
                    LEVEL_MILESTONE,
                    "asset_discovered",
                    {"record_id": safe_result.get("record_id")},
                )
            elif name == "session_open" and safe_result.get("session_id"):
                self._emit_safe(
                    LEVEL_MILESTONE,
                    "shell_obtained",
                    {"session_id": safe_result.get("session_id")},
                )
            elif (
                name in _BOARD_TOOL_EVENT_KINDS
                and safe_result.get("event_seq") is None
                and safe_result.get("claimed") is not False
            ):
                board_kind = _BOARD_TOOL_EVENT_KINDS[name]
                if safe_result.get("status") == "done":
                    board_kind = "task_completed"
                elif safe_result.get("status") == "failed":
                    board_kind = "task_failed"
                elif safe_result.get("status") == "blocked":
                    board_kind = "task_blocked"
                self._emit_safe(LEVEL_BOARD_UPDATE, board_kind, safe_result)

        if self._downstream is not None:
            self._downstream.on_tool_result(name, result)

    def on_job_exit(self, event: JobExitEvent) -> None:
        self._emit_safe(
            LEVEL_TOOL_ACTIVITY,
            "job_exited",
            {
                "event_id": event.event_id,
                "job_id": event.job_id,
                "reason": event.reason,
                "exit_code": event.exit_code,
                "duration_ms": event.duration_ms,
                "command": event.command,
                "output_path": event.output_path,
            },
        )
        if self._downstream is not None:
            self._downstream.on_job_exit(event)

    def on_correction(self, reason: str) -> None:
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE, "correction_issued", {"reason": str(reason)}
        )
        if self._downstream is not None:
            self._downstream.on_correction(reason)

    def on_retry(self, attempt: int, error: str) -> None:
        err_text = str(error)
        lowered = err_text.lower()
        kind = (
            "rate_limit_backoff"
            if ("429" in lowered or "rate limit" in lowered or "rate_limit" in lowered)
            else "llm_retry"
        )
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE,
            kind,
            {"attempt": int(attempt), "error": err_text},
        )
        if self._downstream is not None:
            self._downstream.on_retry(attempt, error)

    def on_compressed(self, info: dict[str, Any]) -> None:
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE, "context_compressed", dict(info)
        )
        if self._downstream is not None:
            self._downstream.on_compressed(info)

    def on_pause_requested(self, requested: bool, reason: str = "") -> None:
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE,
            "pause_requested",
            {"requested": bool(requested), "reason": str(reason)},
        )
        if self._downstream is not None:
            self._downstream.on_pause_requested(requested, reason)

    def on_activity(self, kind: str, detail: dict[str, Any]) -> None:
        self._emit_safe(
            LEVEL_AGENT_LIFECYCLE,
            "activity_changed",
            {"activity": str(kind), "detail": dict(detail)},
        )
        if self._downstream is not None:
            self._downstream.on_activity(kind, detail)

    def on_fallback(self, info: dict[str, Any]) -> None:
        self._emit_safe(LEVEL_AGENT_LIFECYCLE, "model_fallback", dict(info))
        if self._downstream is not None:
            self._downstream.on_fallback(info)
