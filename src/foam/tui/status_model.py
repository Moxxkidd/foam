"""TUI 运行状态只读展示投影模型(R16-A/B)。

设计契约:
- 本模块只是事件到 UI 展示态的单向只读投影,绝不新增持久化状态机;
  持久化事实仍只来自 AgentLoop、ENGAGEMENT.md、index.sqlite、audit.jsonl、
  R09 证据清单、R12 预算账本与 R13 心跳。
- ``last_activity_kind`` 严格与 R13 ``HeartbeatWriter`` 同名:
  ``status | model | tool_call | tool_result | unknown``。
- 模型正文/思考输出绝不能驱动或覆盖本投影的任何字段(``R16-AC05``)。
- 未收到的事件或无法识别的值一律显式标为 ``unknown``,不臆造状态或
  无依据的百分比进度(``R16-AC01`` / ``R16-AC06``)。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

#: 投影允许的 run_state 集合(含 TUI 启动就绪态 standby 与收尾过渡态 closing)。
KNOWN_RUN_STATES = frozenset(
    {
        "standby",
        "idle",
        "running",
        "paused",
        "closing",
        "stopped",
        "killed",
        "finished",
        "error",
        "cancelled",
        "unknown",
    }
)

#: R13 心跳同名活动类别 + 未观测兜底 unknown。
LAST_ACTIVITY_KINDS = frozenset(
    {"status", "model", "tool_call", "tool_result", "unknown"}
)

#: 细分等待原因枚举(展示用)。
WAITING_REASONS = frozenset(
    {
        "none",
        "standby",
        "waiting_model",
        "running_tool",
        "waiting_input",
        "retrying_model",
        "waiting_interjection",
        "paused_boundary",
        "closing_resources",
        "awaiting_confirmation",
        "ended",
        "unknown",
    }
)

_TERMINAL_STATES = frozenset({"finished", "stopped", "killed", "error", "cancelled"})

_WAITING_LABELS: dict[str, str] = {
    "standby": "等待输入目标",
    "waiting_model": "等待模型响应",
    "running_tool": "正在执行工具",
    "waiting_input": "会话等待交互输入",
    "retrying_model": "模型退避重试等待",
    "waiting_interjection": "终答待命(等待插话)",
    "paused_boundary": "已在 turn 边界暂停派发",
    "closing_resources": "正在收尾清理资源",
    "awaiting_confirmation": "等待操作员确认",
    "ended": "run 已结束",
    "unknown": "unknown(未知)",
}

_GOAL_LABELS: dict[str, str] = {
    "achieved": "achieved(目标已达成)",
    "partial": "partial(部分完成/待闭环)",
    "unfinished": "unfinished(目标未完成)",
    "in_progress": "进行中(未判定达成)",
    "unknown": "unknown(未独立验证)",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _clip_line(text: str, limit: int = 38) -> str:
    compact = " ".join(text.splitlines()).strip()
    if len(compact) <= limit:
        return compact
    return compact[: max(1, limit - 1)] + "…"


@dataclass(frozen=True)
class ToolActivity:
    """最近一次或正在执行中的工具活动摘要(与确认态并行保留)。"""

    name: str
    summary: str
    state: str
    started_at: str
    updated_at: str
    detail: str = ""


@dataclass(frozen=True)
class ConfirmationOverlay:
    """确认仪式期间的只读叠加态(不擦除正在进行或最近的工具活动)。"""

    active: bool
    kind: str
    stage: str
    guard_posture: str
    updated_at: str = ""


@dataclass(frozen=True)
class RunViewSnapshot:
    """供 StatusBar / SidebarPane / /status 共用的不可变状态展示快照。"""

    run_state: str
    pause_requested: bool
    waiting_reason: str
    waiting_detail: str
    tool_activity: ToolActivity | None
    goal_status: str
    last_activity_kind: str
    reason: str
    source: str
    updated_at: str
    phase: str
    phase_source: str
    confirmation: ConfirmationOverlay | None
    pending_sessions: tuple[str, ...]
    stop_reason: str
    error_detail: str


class RunStatusProjection:
    """执行/控制/索引事件到 UI 只读快照的确定性归约器。"""

    def __init__(self, *, clock: Callable[[], str] | None = None) -> None:
        self._clock = clock or _utc_now_iso
        self._run_state = "unknown"
        self._pause_requested = False
        self._waiting_reason = "unknown"
        self._waiting_detail = "尚未收到运行状态事件"
        self._tool_activity: ToolActivity | None = None
        self._goal_status = "unknown"
        self._last_activity_kind = "unknown"
        self._reason = "尚未收到运行状态事件"
        self._source = "none"
        self._updated_at = ""
        self._phase = ""
        self._phase_source = ""
        self._confirmation: ConfirmationOverlay | None = None
        self._pending_sessions: tuple[str, ...] = ()
        self._stop_reason = ""
        self._error_detail = ""

    def _tick(self) -> str:
        return self._clock()

    def mark_standby(self, *, source: str = "tui.mount") -> None:
        """主屏挂载且未收到 loop 事件前标为待机;已收到 loop 事件则不回退。"""
        if self._run_state != "unknown":
            return
        self._run_state = "standby"
        self._waiting_reason = "standby"
        self._waiting_detail = "等待输入目标(run 尚未启动)"
        self._goal_status = "unknown"
        self._last_activity_kind = "status"
        self._reason = "界面就绪待机(尚未启动 run)"
        self._source = source
        self._updated_at = self._tick()

    def apply_status(self, status: str, *, source: str = "loop.on_status") -> None:
        """处理 AgentLoop.on_status(Roadmap §13.3 枚举)。"""
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "status"

        if status not in KNOWN_RUN_STATES - {"standby"} or status == "unknown":
            self._run_state = "unknown"
            self._waiting_reason = "unknown"
            self._waiting_detail = f"未识别运行状态:{status}"
            self._reason = f"收到未知运行状态事件:{status}"
            return

        prev_state = self._run_state
        if status == "running":
            self._run_state = "running"
            self._goal_status = "in_progress"
            if prev_state == "paused":
                self._pause_requested = False
            if prev_state in ("standby", "unknown", "idle", "paused"):
                self._waiting_reason = (
                    "waiting_input" if self._pending_sessions else "waiting_model"
                )
                self._waiting_detail = (
                    f"会话 {', '.join(self._pending_sessions)} 等待交互输入"
                    if self._pending_sessions
                    else "等待下一轮调度或模型响应"
                )
                self._reason = "run 正在运行"
            elif not self._pause_requested:
                self._reason = "run 正在运行"
        elif status == "paused":
            self._run_state = "paused"
            self._pause_requested = False
            self._waiting_reason = "paused_boundary"
            self._waiting_detail = (
                "已在 turn 边界暂停新派发(未停止外部工具与网络)"
            )
            self._reason = (
                "已到达 turn 边界并暂停派发(未停止在途/外部工具与网络)"
            )
        elif status == "idle":
            self._run_state = "idle"
            self._waiting_reason = "waiting_interjection"
            self._waiting_detail = "当前回合已回复,待命等待操作员插话"
            self._reason = "主环待命(等待操作员插话或退出)"
        elif status == "stopped":
            self._run_state = "stopped"
            self._pause_requested = False
            self._goal_status = "unfinished"
            self._waiting_reason = "ended"
            self._waiting_detail = "预算到达上限,目标未完成"
            self._reason = "预算停止(目标未完成)"
        elif status == "killed":
            self._run_state = "killed"
            self._pause_requested = False
            self._goal_status = "unknown"
            self._waiting_reason = "ended"
            self._waiting_detail = "操作员触发 kill 终止"
            self._reason = "操作员触发终止(killed)"
        elif status == "error":
            self._run_state = "error"
            self._pause_requested = False
            self._goal_status = "unknown"
            self._waiting_reason = "ended"
            self._waiting_detail = "run 因错误终止"
            self._reason = "run 因错误终止"
        elif status == "cancelled":
            self._run_state = "cancelled"
            self._pause_requested = False
            self._goal_status = "unknown"
            self._waiting_reason = "ended"
            self._waiting_detail = "run 已取消"
            self._reason = "run 已取消"
        elif status == "finished":
            self._run_state = "finished"
            self._pause_requested = False
            self._goal_status = "unknown"
            self._waiting_reason = "ended"
            self._waiting_detail = "run 正常结束(未独立验证目标)"
            self._reason = "run 已正常完成"

    def apply_pause_requested(
        self,
        requested: bool,
        reason: str = "",
        *,
        source: str = "loop.on_pause_requested",
    ) -> None:
        """记录暂停申请或取消暂停申请:绝不提前改写 run_state 为 paused。"""
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "status"
        self._pause_requested = bool(requested)
        if self._pause_requested:
            self._reason = (
                "已请求暂停:当前 turn 与在途工具继续跑完,"
                "将在下一 turn 边界暂停(未停止工具/网络)"
            )
        else:
            note = f"({reason})" if reason else ""
            self._reason = f"已取消暂停申请{note},继续运行"

    def apply_activity(
        self,
        kind: str,
        detail: dict[str, Any] | None = None,
        *,
        source: str = "loop.on_activity",
    ) -> None:
        """归约模型请求、交互等待、收尾清理等执行活动事件。"""
        ts = self._tick()
        payload = dict(detail or {})
        self._updated_at = ts
        self._source = source

        if kind == "model":
            self._last_activity_kind = "model"
            if self._run_state not in _TERMINAL_STATES and self._run_state != "closing":
                self._waiting_reason = "waiting_model"
                round_no = payload.get("round")
                attempt = payload.get("attempt", 0)
                prefix = f"第 {round_no} 轮" if round_no else "当前轮"
                suffix = f"(重试 #{attempt})" if attempt else ""
                self._waiting_detail = f"{prefix}等待模型响应{suffix}"
                if not self._pause_requested:
                    self._reason = self._waiting_detail
            return

        if kind == "waiting_input":
            self._last_activity_kind = "status"
            sid = str(payload.get("session_id") or "").strip()
            if sid and sid not in self._pending_sessions:
                self._pending_sessions = (*self._pending_sessions, sid)
            if self._run_state not in _TERMINAL_STATES and self._run_state != "closing":
                self._waiting_reason = "waiting_input"
                pattern = str(
                    payload.get("pattern_kind") or payload.get("hint") or "交互提示"
                )
                self._waiting_detail = (
                    f"会话 {sid or '?'} 等待交互输入({pattern})"
                )
                if not self._pause_requested:
                    self._reason = self._waiting_detail
            return

        if kind == "closing":
            self._last_activity_kind = "status"
            if self._run_state not in _TERMINAL_STATES:
                self._run_state = "closing"
            self._waiting_reason = "closing_resources"
            target = str(payload.get("target_status") or "").strip()
            mode = str(payload.get("mode") or "").strip()
            grace = payload.get("grace_seconds")
            if mode == "graceful":
                grace_note = (
                    f"{grace:g}s"
                    if isinstance(grace, int | float)
                    else "有限上界"
                )
                self._waiting_detail = (
                    f"正常结束收尾中(已停新派发,在途宽限 {grace_note};"
                    "立即紧急终止按 Ctrl-X 两次)"
                )
            else:
                self._waiting_detail = (
                    f"正在收尾清理资源(目标状态:{target})"
                    if target
                    else "正在收尾清理进程与会话"
                )
            self._reason = self._waiting_detail
            return

        self._last_activity_kind = "unknown"
        self._waiting_reason = "unknown"
        self._waiting_detail = f"未识别活动事件:{kind}"
        self._reason = self._waiting_detail

    def apply_tool_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        summary: str = "",
        source: str = "loop.on_tool_call",
    ) -> None:
        ts = self._tick()
        args = dict(arguments or {})
        detail = ""
        if "command" in args:
            detail = _clip_line(str(args["command"]), 26)
        elif "session_id" in args:
            detail = f"session={args['session_id']}"
        elif "job_id" in args:
            detail = f"job={args['job_id']}"

        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "tool_call"
        self._tool_activity = ToolActivity(
            name=name,
            summary=summary or detail or name,
            state="running",
            started_at=ts,
            updated_at=ts,
            detail=detail,
        )
        if (
            self._run_state not in _TERMINAL_STATES
            and self._run_state not in ("paused", "closing")
        ):
            self._waiting_reason = "running_tool"
            self._waiting_detail = f"正在执行工具 {name}"
        if not self._pause_requested:
            self._reason = f"工具 {name} 开始执行"

    def apply_guard_denied(
        self,
        violations: Sequence[str],
        reason: str,
        *,
        source: str = "loop.on_guard",
    ) -> None:
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        joined = "、".join(str(v) for v in violations) if violations else reason
        if self._tool_activity is not None:
            self._tool_activity = ToolActivity(
                name=self._tool_activity.name,
                summary=f"护栏拒绝:{_clip_line(joined, 26)}",
                state="denied",
                started_at=self._tool_activity.started_at,
                updated_at=ts,
                detail=joined,
            )
        if not self._pause_requested:
            self._reason = f"护栏拒绝:{_clip_line(joined or reason, 48)}"

    def apply_tool_result(
        self,
        name: str,
        result: dict[str, Any],
        *,
        summary: str = "",
        source: str = "loop.on_tool_result",
    ) -> None:
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "tool_result"

        status_val = str(result.get("status") or "")
        if status_val == "denied_by_scope_guard":
            state = "denied"
        elif "error" in result or (
            name == "run_command"
            and result.get("exit_code") not in (0, None)
            and status_val != "completed"
        ):
            state = "error"
        elif status_val in ("timeout", "killed"):
            state = "warning"
        else:
            state = "completed"

        prev_started = self._tool_activity.started_at if self._tool_activity else ts
        self._tool_activity = ToolActivity(
            name=name,
            summary=summary or status_val or state,
            state=state,
            started_at=prev_started,
            updated_at=ts,
            detail=str(result.get("session_id") or ""),
        )

        # 会话交互等待聚合:session_read 带 events 置待输入;session_send/close 解除
        if name == "session_read" and result.get("events"):
            sid = str(result.get("session_id") or "").strip()
            if sid and sid not in self._pending_sessions:
                self._pending_sessions = (*self._pending_sessions, sid)
            if self._run_state not in _TERMINAL_STATES and self._run_state != "closing":
                self._waiting_reason = "waiting_input"
                self._waiting_detail = f"会话 {sid or '?'} 等待交互输入"
        elif name in ("session_send", "session_close"):
            sid = str(result.get("session_id") or "").strip()
            if sid:
                self._pending_sessions = tuple(
                    s for s in self._pending_sessions if s != sid
                )
            if (
                self._run_state == "running"
                and self._waiting_reason in ("running_tool", "waiting_input")
            ):
                if self._pending_sessions:
                    self._waiting_reason = "waiting_input"
                    self._waiting_detail = (
                        f"会话 {', '.join(self._pending_sessions)} 等待交互输入"
                    )
                else:
                    self._waiting_reason = "waiting_model"
                    self._waiting_detail = f"工具 {name} 已返回,等待模型下一步"
        elif self._run_state == "running" and self._waiting_reason == "running_tool":
            if self._pending_sessions:
                self._waiting_reason = "waiting_input"
                self._waiting_detail = (
                    f"会话 {', '.join(self._pending_sessions)} 等待交互输入"
                )
            else:
                self._waiting_reason = "waiting_model"
                self._waiting_detail = f"工具 {name} 已返回,等待模型下一步"

        if not self._pause_requested:
            self._reason = f"工具 {name} 完成({state})"

    def apply_retry(
        self,
        attempt: int,
        error: str,
        *,
        source: str = "loop.on_retry",
    ) -> None:
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "status"
        if self._run_state not in _TERMINAL_STATES and self._run_state != "closing":
            self._waiting_reason = "retrying_model"
            self._waiting_detail = (
                f"后端第 {attempt} 次退避重试({_clip_line(error, 32)})"
            )
            if not self._pause_requested:
                self._reason = self._waiting_detail

    def apply_phase(self, phase: str, *, source: str = "ENGAGEMENT.md") -> None:
        """只接受 ENGAGEMENT.md 提取出的明确业务阶段。"""
        clean = phase.strip()
        if clean:
            self._phase = clean
            self._phase_source = source

    def apply_confirmation(
        self,
        overlay: ConfirmationOverlay | None,
        *,
        source: str = "tui.scope_ceremony",
    ) -> None:
        """叠加或清除确认态:绝不清空进行中/最近的工具活动与 pause_requested。"""
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        if overlay is not None and overlay.active:
            self._confirmation = ConfirmationOverlay(
                active=True,
                kind=overlay.kind,
                stage=overlay.stage,
                guard_posture=overlay.guard_posture,
                updated_at=overlay.updated_at or ts,
            )
            if not self._pause_requested:
                self._reason = f"等待确认({overlay.kind}):{overlay.guard_posture}"
        else:
            self._confirmation = None
            if not self._pause_requested and self._run_state == "running":
                self._reason = self._waiting_detail or "run 正在运行"

    def apply_sessions_snapshot(
        self,
        sessions: Sequence[dict[str, Any]],
        *,
        source: str = "sessions.poll",
    ) -> None:
        """同步 PTY 会话待输入列表,缺失时保留既有未知语义。"""
        pending = tuple(
            str(entry["session_id"])
            for entry in sessions
            if entry.get("pending_events") and entry.get("session_id")
        )
        self._pending_sessions = pending
        if self._run_state == "running":
            if pending and self._waiting_reason != "running_tool":
                self._waiting_reason = "waiting_input"
                self._waiting_detail = f"会话 {', '.join(pending)} 等待交互输入"
                self._source = source
                self._updated_at = self._tick()
            elif not pending and self._waiting_reason == "waiting_input":
                self._waiting_reason = "waiting_model"
                self._waiting_detail = "等待模型响应"
                self._source = source
                self._updated_at = self._tick()

    def apply_run_finished(
        self,
        *,
        status: str,
        stop_reason: str = "",
        error: str = "",
        fatal: str = "",
        goal_status: str | None = None,
        source: str = "loop.run_finished",
    ) -> None:
        ts = self._tick()
        self._updated_at = ts
        self._source = source
        self._last_activity_kind = "status"
        self._pause_requested = False
        self._confirmation = None
        self._stop_reason = stop_reason
        self._error_detail = error or fatal
        self._waiting_reason = "ended"

        default_goal = "unfinished" if status == "stopped" else "unknown"
        resolved_goal = (
            goal_status
            if goal_status in ("achieved", "partial", "unfinished", "unknown")
            else default_goal
        )

        if status == "finished":
            self._run_state = "finished"
            self._goal_status = resolved_goal
            self._reason = "run 已正常完成"
        elif status == "stopped":
            self._run_state = "stopped"
            self._goal_status = resolved_goal
            self._reason = self._error_detail or "预算停止(目标未完成)"
        elif status == "killed":
            self._run_state = "killed"
            self._goal_status = resolved_goal
            self._reason = self._error_detail or "操作员终止(killed)"
        elif status == "error" or fatal:
            self._run_state = "error"
            self._goal_status = resolved_goal
            self._reason = self._error_detail or "run 异常终止"
        elif status == "cancelled":
            self._run_state = "cancelled"
            self._goal_status = resolved_goal
            self._reason = self._error_detail or "run 已取消"
        else:
            self._run_state = "unknown"
            self._goal_status = "unknown"
            self._reason = f"收到未识别终态:{status}"
        self._waiting_detail = self._reason

    def snapshot(self) -> RunViewSnapshot:
        return RunViewSnapshot(
            run_state=self._run_state,
            pause_requested=self._pause_requested,
            waiting_reason=self._waiting_reason,
            waiting_detail=self._waiting_detail,
            tool_activity=self._tool_activity,
            goal_status=self._goal_status,
            last_activity_kind=self._last_activity_kind,
            reason=self._reason,
            source=self._source,
            updated_at=self._updated_at,
            phase=self._phase,
            phase_source=self._phase_source,
            confirmation=self._confirmation,
            pending_sessions=self._pending_sessions,
            stop_reason=self._stop_reason,
            error_detail=self._error_detail,
        )


def status_bar_badge(snap: RunViewSnapshot) -> tuple[str, str]:
    """投影快照 → 顶栏右区短标签 + Rich 样式(与 80 列不粘连契约兼容)。

    注意:「已请求暂停」有意不包含「已暂停」子串,确保到达边界前绝不误显已暂停。
    """
    state = snap.run_state
    if state == "finished":
        return "✓ 已完成", "cyan"
    if state == "stopped":
        return "■ 预算停止", "yellow"
    if state == "killed":
        return "■ 已 kill", "red"
    if state == "error":
        return "✗ 出错", "red"
    if state == "cancelled":
        return "■ 已取消", "red"
    if state == "closing":
        return "⏳ 收尾中", "yellow"
    if state == "paused":
        return "⏸ 已暂停", "yellow"
    if snap.pause_requested:
        return "⏳ 已请求暂停", "yellow"
    if snap.confirmation is not None and snap.confirmation.active:
        return "⏳ 待确认", "yellow"
    if state == "standby":
        return "○ 待机", "dim"
    if state == "unknown":
        return "◌ unknown", "dim"
    if state == "idle":
        return "○ 待命", "dim"
    if state == "running":
        if snap.waiting_reason == "waiting_input":
            return "⏳ 待输入", "yellow"
        if snap.waiting_reason == "running_tool":
            return "● 工具运行", "cyan"
        if snap.waiting_reason == "retrying_model":
            return "↻ 重试模型", "yellow"
        if snap.waiting_reason == "waiting_model":
            return "● 等待模型", "green"
        return "● 运行中", "green"
    return f"◌ {state}", "dim"


def format_sidebar_activity_lines(snap: RunViewSnapshot) -> list[tuple[str, str]]:
    """投影快照 → 侧栏「运行态」紧凑多行文本,不生成无依据百分比。"""
    badge, style = status_bar_badge(snap)
    top_style = f"bold {style}" if style != "dim" else "dim"
    lines: list[tuple[str, str]] = [(badge, top_style)]

    if snap.pause_requested and snap.run_state != "paused":
        lines.append(("⏳ 已请求暂停(等边界;不停止工具网络)", "yellow"))
    elif snap.run_state == "paused":
        lines.append(("说明:仅停派发,未停止外部工具/网络", "dim"))

    if snap.confirmation is not None and snap.confirmation.active:
        stage_text = {
            "compiling": "编译中",
            "resolving": "解析主机名中",
            "ready": "待确认",
            "error": "编译错误",
        }.get(snap.confirmation.stage, snap.confirmation.stage or "进行中")
        confirm_line = f"⚠ 确认卡:{snap.confirmation.kind}({stage_text})"
        lines.append((confirm_line, "bold yellow"))
        lines.append((_clip_line(snap.confirmation.guard_posture, 28), "yellow"))

    if (
        snap.run_state in ("running", "closing")
        or snap.waiting_reason == "waiting_input"
    ):
        wait_label = _WAITING_LABELS.get(snap.waiting_reason, snap.waiting_reason)
        wait_style = "bold yellow" if snap.waiting_reason == "waiting_input" else "dim"
        lines.append((f"等待:{_clip_line(wait_label, 23)}", wait_style))

    if snap.pending_sessions:
        joined = ",".join(snap.pending_sessions)
        lines.append((f"⏳待输入会话:{_clip_line(joined, 18)}", "bold yellow"))

    if snap.tool_activity is not None:
        tool_marker, tool_style = {
            "running": ("●", "cyan"),
            "completed": ("✓", "green"),
            "denied": ("⊘", "red"),
            "error": ("✗", "red"),
            "warning": ("⚠", "yellow"),
        }.get(snap.tool_activity.state, ("·", "dim"))
        tool_detail = snap.tool_activity.summary or snap.tool_activity.detail
        lines.append(
            (
                f"{tool_marker} {_clip_line(snap.tool_activity.name, 14)}:"
                f"{_clip_line(tool_detail, 14)}",
                tool_style,
            )
        )

    if snap.run_state in _TERMINAL_STATES or snap.goal_status != "in_progress":
        goal_text = _GOAL_LABELS.get(snap.goal_status, snap.goal_status)
        goal_style = (
            "green"
            if snap.goal_status == "achieved"
            else (
                "yellow"
                if snap.goal_status in ("unfinished", "partial")
                else "dim"
            )
        )
        lines.append((f"目标:{_clip_line(goal_text, 23)}", goal_style))

    if snap.reason:
        lines.append((f"因:{_clip_line(snap.reason, 25)}", "dim"))
    ts_short = snap.updated_at[11:19] if len(snap.updated_at) >= 19 else snap.updated_at
    meta_ts = ts_short or "无时间"
    lines.append((f"源:{snap.last_activity_kind} @ {meta_ts}", "dim"))
    return lines


def build_scope_guard_context(
    *,
    mode: str,
    scope: Any | None,
    scope_sha256: str | None = None,
    execution_mode: str = "legacy",
    callback_ports: Sequence[int] = (),
) -> tuple[str, str]:
    """构造 scope 确认卡横幅与侧栏姿态说明(覆盖 scope_guard 与 target_only 两前态)。"""
    ports = sorted({int(p) for p in callback_ports})
    cb_banner = ""
    cb_posture = ""
    if execution_mode == "protected" and ports:
        ports_csv = ",".join(str(p) for p in ports)
        cb_banner = (
            f"\n受控入站回连端口: TCP {ports_csv}"
            "（确认冻结后仅允许所确认 scope CIDR 源地址入站，"
            "非授权源 IP 与其余端口严格阻断）"
        )
        cb_posture = f"·回连TCP:{ports_csv}"
    if mode == "update" and scope is not None:
        sha12 = (scope_sha256 or "")[:12] or "unknown"
        banner = (
            f"当前生效护栏: scope_guard(共 {len(scope.rules)} 条规则, "
            f"sha256:{sha12}) —— 编译与确认期间旧范围仍在执行,确认冻结后才换代。"
            f"{cb_banner}"
        )
        posture = f"scope_guard({len(scope.rules)}条,{sha12})旧范围仍在执行{cb_posture}"
        return banner, posture
    banner = (
        "当前执行态: target_only(尚未启用参数级硬护栏) —— "
        "编译与确认期间暂未启用参数级拦截,确认冻结后才生效。"
        f"{cb_banner}"
    )
    return banner, f"target_only(未启用硬护栏,冻结后生效){cb_posture}"


def _budget_resume_flag(stop_reason: str) -> str:
    return {
        "rounds": "--max-rounds <更大轮数>",
        "total_tokens": "--max-total-tokens <更大上限或 0>",
        "token_usage_unknown": "--max-total-tokens 0",
        "context_still_too_large": "--max-context-tokens <更大上下文上限>",
        "wall_time_seconds": "--max-wall-time <更大秒数或 0>",
        "wall_time_unknown": "--max-wall-time 0",
    }.get(stop_reason, "--max-rounds/--max-total-tokens/--max-wall-time")


def format_failure_recovery_notice(
    *,
    status: str,
    stop_reason: str = "",
    error: str = "",
    fatal: str = "",
    goal_status: str | None = None,
    engagement_dir: str = "",
    index_counts: dict[str, int] | None = None,
    manifest_info: dict[str, Any] | None = None,
) -> str:
    """生成失败/停止/kill 终态的保全结果与可选操作提示(不输出无依据百分比)。"""
    resolved_goal = (
        goal_status
        if goal_status in ("achieved", "partial", "unfinished", "unknown")
        else ("unfinished" if status == "stopped" else "unknown")
    )
    headline = {
        "stopped": f"预算停止(goal_status={resolved_goal}, 目标未完成)",
        "killed": f"运行已由操作员终止(goal_status={resolved_goal})",
        "error": f"运行因错误停止(goal_status={resolved_goal})",
        "cancelled": f"运行被取消(goal_status={resolved_goal})",
    }.get(status, f"运行异常结束 status={status}(goal_status={resolved_goal})")
    lines = [headline]
    cause = error or fatal or stop_reason
    if cause:
        lines.append(f"原因: {cause}")

    lines.append("已保全产物:")
    if engagement_dir:
        lines.append(f"  · 任务目录: {engagement_dir}")
        lines.append("  · 审计链与笔记: audit.jsonl · ENGAGEMENT.md")
        if index_counts is not None:
            summary = " · ".join(
                f"{k}={index_counts.get(k, 0)}"
                for k in ("hosts", "ports", "creds", "vulns", "loot", "notes")
            )
            lines.append(f"  · 结构化索引: index.sqlite ({summary})")
        else:
            lines.append("  · 结构化索引: index.sqlite (未采集或未打开)")
        if (
            manifest_info is not None
            and manifest_info.get("status", "written") == "written"
        ):
            chain_state = (
                "审计链完整" if manifest_info.get("chain_ok") else "审计链未通过校验"
            )
            lines.append(
                f"  · 证据清单: {manifest_info.get('manifest_name', '?')} / "
                f"{manifest_info.get('summary_name', '?')} ({chain_state})"
            )
    else:
        lines.append("  · 尚未创建完整任务目录(若已输出局部事件请先排查参数或环境)")

    lines.append("可选后续操作:")
    lines.append(
        "  · 只读排查: /status 查看状态与事实/线索分层 · /tasks 打开任务管理只读视图"
    )
    if engagement_dir:
        lines.append(f"  · 完整性核验: foam verify {engagement_dir}")
        if status == "stopped":
            flag = _budget_resume_flag(stop_reason)
            lines.append(
                f"  · 扩容继续: foam resume {engagement_dir} {flag}"
            )
        else:
            lines.append(f"  · 恢复继续: foam resume {engagement_dir}")
    else:
        lines.append("  · 修复错误后重发任务,或 /tasks 恢复已有任务")
    return "\n".join(lines)


def format_status_report(
    *,
    operator: str,
    backend_label: str,
    snap: RunViewSnapshot,
    guard_mode: str,
    execution_mode: str,
    budget_text: str,
    context_used: int | None,
    context_limit: int,
    engagement_root: str | None = None,
    index_counts: dict[str, int] | None = None,
    verification_summary: dict[str, dict[str, int]] | None = None,
    has_run: bool = True,
    callback_ports: Sequence[int] = (),
    host_bindings: Sequence[Any] = (),
) -> str:
    """构造 /status 通知内容:清晰分离执行投影、阶段来源、索引事实与模型表述。"""
    badge, _ = status_bar_badge(snap)
    lines = [
        f"呼号 {operator} · 用于审计链与任务元数据归属 · 后端 {backend_label}",
        (
            f"运行态 {snap.run_state}({badge}) · goal_status={snap.goal_status} · "
            f"pause_requested={snap.pause_requested}"
        ),
        (
            f"等待原因 {snap.waiting_reason} · 活动口径 {snap.last_activity_kind} · "
            f"来源 {snap.source} · 时间 {snap.updated_at or '无'}"
        ),
        f"状态原因 {snap.reason}",
    ]
    if snap.tool_activity is not None:
        lines.append(
            f"最近工具 {snap.tool_activity.name}[{snap.tool_activity.state}] "
            f"{snap.tool_activity.summary} ({snap.tool_activity.updated_at})"
        )
    if snap.confirmation is not None and snap.confirmation.active:
        lines.append(
            f"待确认 {snap.confirmation.kind}({snap.confirmation.stage}) · "
            f"{snap.confirmation.guard_posture}"
        )
    lines.append(f"业务阶段 {snap.phase or '未记录'} (来源 ENGAGEMENT.md)")
    lines.append(f"执行模式 {execution_mode} · 护栏 {guard_mode}")
    if execution_mode == "protected" and callback_ports:
        ports_csv = ",".join(str(p) for p in sorted({int(p) for p in callback_ports}))
        lines.append(
            f"受控回连端口 TCP {ports_csv}(仅允许当前已冻结 scope CIDR 源地址入站)"
        )
    if execution_mode == "protected" and host_bindings:
        parts: list[str] = []
        for item in host_bindings:
            if hasattr(item, "hostname") and hasattr(item, "ips"):
                parts.append(
                    f"{item.hostname}→{','.join(str(ip) for ip in item.ips)}"
                )
            elif isinstance(item, dict) and item.get("hostname"):
                ips_list = item.get("ips") or ()
                parts.append(
                    f"{item['hostname']}→{','.join(str(ip) for ip in ips_list)}"
                )
        if parts:
            lines.append(
                f"主机绑定 {'; '.join(parts)} (netns /etc/hosts 固化,DNS 漂移不扩权)"
            )
    if has_run:
        if context_used is not None:
            lines.append(f"context 估算 {context_used}/{context_limit} tokens")
        if engagement_root:
            lines.append(f"engagement {engagement_root}")
        if index_counts is not None:
            lines.append(
                "索引 "
                + " · ".join(
                    f"{name} {index_counts.get(name, 0)}"
                    for name in ("hosts", "ports", "creds", "vulns")
                )
            )
        if verification_summary is not None:
            vulns_s = verification_summary.get("vulns", {})
            creds_s = verification_summary.get("creds", {})
            lines.append(
                "事实与线索分层(来源 index.sqlite): "
                f"已验证事实(verified) vulns={vulns_s.get('verified', 0)} "
                f"creds={creds_s.get('verified', 0)} · "
                f"待验证线索(unverified/unknown) "
                f"vulns={vulns_s.get('unverified', 0) + vulns_s.get('unknown', 0)} "
                f"creds={creds_s.get('unverified', 0) + creds_s.get('unknown', 0)}"
            )
    else:
        lines.append("run 未开始(首条消息为 objective)")
    lines.append(f"预算 {budget_text}")
    lines.append(
        "来源边界: 模型正文/思考仅代表模型表述与下一步意图,不代表已执行或已验证状态"
    )
    return "\n".join(lines)


@dataclass(frozen=True)
class TerminalSummaryView:
    """R18-B 终态四维摘要展示模型(同屏分离 completion / goal / cleanup / 证据)。"""

    completion_status: str
    goal_status: str
    cleanup_status: str
    evidence_status: str
    text: str
    tone: str  # "ok" | "warn" | "fail"
    can_open_result: bool


def build_terminal_summary(
    *,
    completion_status: str,
    stop_reason: str = "",
    error: str = "",
    fatal: str = "",
    goal_status: str | None = None,
    cleanup_report: dict[str, Any] | None = None,
    manifest_info: dict[str, Any] | None = None,
    engagement_dir: str = "",
    can_open_result: bool | None = None,
) -> TerminalSummaryView:
    """汇总 R03 cleanup + R09 manifest + R12/R35 goal_status 的紧凑四维终态摘要。"""
    default_goal = "unfinished" if completion_status == "stopped" else "unknown"
    resolved_goal = (
        goal_status
        if goal_status in ("achieved", "partial", "unfinished", "unknown")
        else default_goal
    )
    completion_label = {
        "finished": "finished(正常结束 ≠ 达成目标)",
        "stopped": f"stopped(预算停止 · reason={stop_reason or 'budget'})",
        "killed": "killed(紧急终止)",
        "error": "error(运行错误停止)",
        "cancelled": "cancelled(运行已取消)",
        "assembly_failed": "assembly_failed(运行未启动 · 装配失败)",
    }.get(completion_status, completion_status)

    cleanup_state = (
        str((cleanup_report or {}).get("cleanup_status") or "unknown")
        if cleanup_report is not None
        else "unknown"
    )
    if cleanup_state == "partial":
        rem = len((cleanup_report or {}).get("remaining_resources") or ())
        errs = len((cleanup_report or {}).get("errors") or ())
        cleanup_label = (
            f"partial(cleanup_pending · 清理未全部完成:残留{rem}项/异常{errs}条,"
            "非完整关闭)"
        )
    elif cleanup_state == "ok":
        cleanup_label = "ok(本次收尾未报告残留)"
    else:
        cleanup_label = "unknown"

    m_kind = (manifest_info or {}).get("status")
    if m_kind == "written":
        chain_ok = bool((manifest_info or {}).get("chain_ok"))
        chain_label = "审计链完整" if chain_ok else "审计链未通过校验"
        evidence_label = (
            f"{manifest_info.get('manifest_name', '?')} / "
            f"{manifest_info.get('summary_name', '?')} ({chain_label} · 未外部锚定)"
        )
    elif m_kind == "error":
        err_msg = _clip_line(str((manifest_info or {}).get("error") or "未知错误"), 60)
        evidence_label = f"证据清单生成失败:{err_msg}(不反转执行状态)"
    elif m_kind == "missing_terminal":
        evidence_label = "无 run_finished 终态记录(未生成/不补造结项清单)"
    else:
        evidence_label = "无终态证据记录(unverified)"

    goal_label = {
        "achieved": "achieved(看板与证据已闭环)",
        "partial": "partial(部分完成,仍有待闭环项)",
        "unfinished": (
            "unfinished(预算耗尽,目标未完成)"
            if completion_status == "stopped"
            else "unfinished(目标未完成)"
        ),
    }.get(resolved_goal, "unknown(未独立验证达成)")

    lines = [
        (
            f"终态四维摘要 · completion={completion_label} · "
            f"goal_status={goal_label}"
        ),
        f"资源与证据 · cleanup_status={cleanup_label} · evidence={evidence_label}",
    ]
    cause = error or fatal
    if cause:
        lines.append(f"说明: {_clip_line(cause, 120)}")
    if engagement_dir:
        lines.append(f"目录: {engagement_dir}")

    has_error_tone = (
        completion_status in ("error", "assembly_failed")
        or cleanup_state == "partial"
        or m_kind == "error"
        or (m_kind == "written" and not (manifest_info or {}).get("chain_ok"))
    )
    tone = (
        "fail"
        if has_error_tone
        else ("ok" if completion_status == "finished" else "warn")
    )
    openable = (
        bool(engagement_dir) and completion_status != "assembly_failed"
        if can_open_result is None
        else can_open_result
    )
    return TerminalSummaryView(
        completion_status=completion_status,
        goal_status=resolved_goal,
        cleanup_status=cleanup_state,
        evidence_status=evidence_label,
        text="\n".join(lines),
        tone=tone,
        can_open_result=openable,
    )
