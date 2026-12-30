"""主界面组件(WP-09):工具卡紧凑流、折叠思考块、阶段分隔条、侧栏、输入坞。

观感纪律(规格 + 2026-08-22 定案):

- 工具卡紧凑流(Q2):运行中 spinner + 命令一行;完成折叠为
  「文字标记 + 命令 + 状态摘要」一行;Enter/点击展开 WP-01 head+tail 截断视图;
  护栏拒绝 / 非零退出 / 错误 / 待输入提示一律自动展开。
- 思考块(Q6):动态旋转指示 + 流式微缩预览(最多 3 行),完成后默认折叠为
  「▸ 思考 Ns · M 字符 · 摘要」,Enter/点击展开原文。
- 语义色 + 文字标记双通道(D4):不只靠颜色传达状态。
- 模型文本一律 ``markup=False`` 渲染(方括号等内容不得被当作 console 标记)。

挂载时序约定:textual 的 ``mount()`` 异步完成(compose 子节点稍后才有),
因此可交互组件一律走「状态先进内存、``_ready`` 后才落 DOM」模式——
消息处理函数里 mount 完立刻 feed/finalize 也安全。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from rich.text import Text
from textual import events
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.events import Click
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Input, Label, ListItem, ListView, Static, TextArea
from textual.widgets.text_area import Selection

from foam import __app_name__
from foam.agent.scope_compiler import ScopeCompilation
from foam.tui.banner import render_animated_wordmark
from foam.tui.bridge import tool_call_display
from foam.tui.status_model import (
    RunViewSnapshot,
    TerminalSummaryView,
    format_sidebar_activity_lines,
    status_bar_badge,
)
from foam.tui.theme import palette, themed_text

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 展示辅助
# ---------------------------------------------------------------------------

#: spinner 帧(braille 逐帧旋转;仅运行中卡片使用)。
_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
#: 卡片头命令展示上限:一行预算 ≈ 主区宽(≥108)− 标记 − 摘要(~22 列),
#: 超长此限的命令截断显示,全文在展开体/落盘文件。
_CARD_DISPLAY_LIMIT = 88
#: 卡片展开体字符上限(模型视图已被 WP-01 head+tail 截断,这里再兜一道)。
_CARD_BODY_LIMIT = 6_000


def format_bytes(n: int | None) -> str:
    """字节数的人性化格式(卡片摘要/侧栏用)。"""
    if n is None:
        return "-"
    value = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(value)}{unit}"
            return f"{value:.1f}{unit}"
        value /= 1024
    return f"{n}B"  # pragma: no cover - 不可达


def format_tokens(n: int) -> str:
    """token 估算值的紧凑格式:12345 → 12.3k。"""
    if n >= 1000:
        return f"{n / 1000:.1f}k"
    return str(n)


def format_duration_ms(ms: int | None) -> str:
    if ms is None:
        return "-"
    return f"{ms / 1000:.1f}s"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "…"


# ---------------------------------------------------------------------------
# 叙述流块:模型正文 / 思考 / 阶段分隔 / 通知 / 插话
# ---------------------------------------------------------------------------


class StreamBlock(Static):
    """模型正文流式块:增量累积,纯文本渲染(markup 关闭)。"""

    def __init__(self, text: str = "") -> None:
        super().__init__(text, markup=False, classes="stream")
        self._text = text

    @property
    def text(self) -> str:
        return self._text

    def feed(self, delta: str) -> None:
        self._text += delta
        self.update(self._text)  # update 在挂载前调用安全(只写内容置脏)


_THINKING_SPINNER = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_THINKING_TICK_SECONDS = 0.10


def _thinking_preview_lines(
    text: str, *, max_lines: int = 3, max_chars: int = 76
) -> str:
    """提取思考流尾部最多 ``max_lines`` 非空行供实时预览;末行附 `↳` 前缀。"""
    if not text.strip():
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    tail = lines[-max_lines:]
    rendered: list[str] = []
    for idx, line in enumerate(tail):
        if idx == len(tail) - 1:
            clipped = (
                "…" + line[-(max_chars - 1) :]
                if len(line) > max_chars
                else line
            )
            rendered.append(f"↳ {clipped}")
        else:
            clipped = (
                line[: max_chars - 1] + "…"
                if len(line) > max_chars
                else line
            )
            rendered.append(f"  {clipped}")
    return "\n".join(rendered)


def _thinking_summary_excerpt(text: str, max_chars: int = 28) -> str:
    """将思考内容压成单行短摘要供完成折叠态头部展示。"""
    collapsed = " ".join(text.split())
    if not collapsed:
        return ""
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 1] + "…"


def _render_thinking_header(
    *,
    done: bool,
    expanded: bool,
    elapsed: float,
    chars: int,
    tick: int,
    text: str,
) -> Text:
    """渲染 ThinkingBlock 标题行(全程用 Text.append 免疫 Rich markup 注入)。"""
    colors = palette()
    muted = colors.variables["foreground-muted"]
    out = Text()
    if not done:
        spinner = _THINKING_SPINNER[tick % len(_THINKING_SPINNER)]
        out.append(f"{spinner} ", style=f"bold {colors.primary}")
        wave = tick % 6
        for i, ch in enumerate("思考中"):
            if i == wave:
                style = f"bold {colors.foreground}"
            elif abs(i - wave) == 1:
                style = colors.primary
            else:
                style = muted
            out.append(ch, style=style)
        dots = "." * ((tick // 3) % 4)
        out.append(f"{dots:<3}", style=colors.primary)
        out.append(f" {elapsed:.1f}s · {chars} 字符", style=muted)
        out.append("  [Enter 收起]" if expanded else "  [Enter 展开全文]", style=muted)
        return out

    out.append("▾ " if expanded else "▸ ", style=colors.primary)
    out.append(f"思考 {elapsed:.1f}s · {chars} 字符", style=muted)
    if not expanded:
        excerpt = _thinking_summary_excerpt(text, 28)
        if excerpt:
            out.append(f" · {excerpt}", style=f"italic {muted}")
    out.append("  [Enter 收起]" if expanded else "  [Enter 展开]", style=muted)
    return out


class ThinkingBlock(Vertical):
    """动态思考块:生成期显示旋转指示与实时尾部预览,结束后折叠为摘要一行。

    内容只进界面与 loop 的审计哈希,不落任何明文文件。
    """

    can_focus = True
    BINDINGS = [Binding("enter", "toggle", "展开/折叠思考", show=False)]

    def __init__(
        self,
        *,
        text: str = "",
        done: bool = False,
        elapsed: float = 0.0,
        expanded: bool = False,
    ) -> None:
        classes = "thinking done" if done else "thinking active"
        super().__init__(classes=classes)
        self._text = text
        self._started = time.monotonic()
        self._elapsed = elapsed
        self._done = done
        self._expanded = expanded
        self._ready = False
        self._tick = 0
        self._timer = None
        self._redraw_pending = False

    def compose(self):
        yield Static(classes="thinking-header")
        yield Static("", markup=False, classes="thinking-preview")
        yield Static("", markup=False, classes="thinking-body")

    def on_mount(self) -> None:
        if self._pruning:
            return
        self._ready = True
        if not self._done:
            self._timer = self.set_interval(_THINKING_TICK_SECONDS, self._on_tick)
        else:
            self.remove_class("active", "pulse")
            self.add_class("done")
        self._redraw_pending = False
        # 高频挂卸的块须能主动退订，避免下次换主题前一直被应用持有。
        self.app.theme_changed_signal.subscribe(self, lambda _: self._redraw())
        self._redraw()

    def stop_timers(self) -> None:
        """停止思考流定时器（卸载与窗口裁剪前调用）。"""
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def on_unmount(self) -> None:
        self.app.theme_changed_signal.unsubscribe(self)
        self.stop_timers()

    @property
    def text(self) -> str:
        return self._text

    @property
    def done(self) -> bool:
        return self._done

    @property
    def elapsed(self) -> float:
        return self._elapsed

    @property
    def expanded(self) -> bool:
        return self._expanded

    def _on_tick(self) -> None:
        if self._done:
            self.stop_timers()
            return
        self._tick += 1
        self.set_class((self._tick // 5) % 2 == 1, "pulse")
        self._redraw()

    def _schedule_redraw(self) -> None:
        if not self._ready or self._pruning or self._redraw_pending:
            return
        self._redraw_pending = True
        self.call_after_refresh(self._flush_scheduled_redraw)

    def _flush_scheduled_redraw(self) -> None:
        self._redraw_pending = False
        self._redraw()

    def feed(self, delta: str) -> None:
        self._text += delta
        if self.is_attached and self._ready:
            self._schedule_redraw()
        else:
            self._redraw()

    def finish(self) -> None:
        """思考流结束(后续出现正文/工具等其他事件时由叙述流调用)。"""
        if self._done:
            return
        self._done = True
        self._elapsed = time.monotonic() - self._started
        self.stop_timers()
        self.remove_class("active", "pulse")
        self.add_class("done")
        self._redraw_pending = False
        self._redraw()

    def _redraw(self) -> None:
        if not self._ready or self._pruning:
            return
        try:
            elapsed = (
                self._elapsed if self._done else time.monotonic() - self._started
            )
            self.query_one(".thinking-header", Static).update(
                _render_thinking_header(
                    done=self._done,
                    expanded=self._expanded,
                    elapsed=elapsed,
                    chars=len(self._text),
                    tick=self._tick,
                    text=self._text,
                )
            )
            preview_text = (
                _thinking_preview_lines(self._text)
                if not self._done and not self._expanded
                else ""
            )
            preview = self.query_one(".thinking-preview", Static)
            preview.update(preview_text)
            preview.display = bool(preview_text)
            body = self.query_one(".thinking-body", Static)
            body.update(self._text)
            body.display = self._expanded
        except (NoMatches, RuntimeError, ValueError) as exc:
            logger.warning("ThinkingBlock 局部重绘失败: %s", exc)

    def action_toggle(self) -> None:
        self._expanded = not self._expanded
        self._redraw_pending = False
        self._redraw()

    def on_click(self, event: Click) -> None:
        event.stop()
        self.action_toggle()


class PhaseDivider(Static):
    """阶段分隔条(Q3):ENGAGEMENT.md 阶段字段变化时由主界面挂载。"""

    def __init__(self, phase: str) -> None:
        super().__init__(f"── {phase} ──", classes="phase-divider")
        self.phase = phase


#: 通知/事件块的「文字标记 + CSS 类」双通道表(D4)。
_NOTICE_KINDS: dict[str, tuple[str, str]] = {
    "correction": ("⚠", "warn"),
    "retry": ("↻", "warn"),
    "compressed": ("▣", "dim"),
    "error": ("✗", "fail"),
    "info": ("ℹ", "dim"),
    "help": ("?", "phase"),
    "success": ("✓", "ok"),
    "objective": ("❯", "blue"),
    "interject": ("❯", "blue"),
    "final": ("─", "phase"),
}


class NoticeBlock(Static):
    """叙述流里的单行/多行事件块(纠正、重试、压缩、插话回显、帮助等)。"""

    def __init__(self, kind: str, text: str) -> None:
        marker, tone = _NOTICE_KINDS.get(kind, ("·", "dim"))
        super().__init__(
            f"{marker} {text}", markup=False, classes=f"notice {tone} {kind}"
        )
        self.kind = kind


# ---------------------------------------------------------------------------
# 工具卡(Q2 紧凑流)
# ---------------------------------------------------------------------------


def summarize_result(name: str, result: dict[str, Any]) -> tuple[str, str, str, bool]:
    """工具结果 → (文字标记, 色调类, 一行摘要, 是否自动展开)。

    自动展开(Q2):护栏拒绝 / 非零退出 / error 字段 / 会话待输入提示。
    """
    if result.get("status") == "denied_by_scope_guard":
        violations = "、".join(str(v) for v in result.get("violations", []))
        return "⊘", "denied", f"护栏拒绝:越界目标 {violations}", True
    if "error" in result:
        return "✗", "fail", f"error: {_clip(str(result['error']), 80)}", True
    if name == "run_command":
        status = str(result.get("status", ""))
        exit_code = result.get("exit_code")
        duration = format_duration_ms(result.get("duration_ms"))
        size = format_bytes(result.get("total_bytes"))
        if status == "completed" and exit_code == 0:
            return "✓", "ok", f"exit 0 · {duration} · {size}", False
        if status == "timeout":
            reason = result.get("timeout_reason") or "wall_clock_deadline"
            deadline = result.get("timeout_seconds")
            detail = f" · deadline {deadline}s" if deadline is not None else ""
            return (
                "⏱",
                "warn",
                f"超时强杀({reason}){detail} · {duration} · {size}",
                True,
            )
        if status == "killed":
            return "⚠", "warn", f"被终止 · {duration} · {size}", True
        note = result.get("exit_note") or ""
        summary = f"exit {exit_code} · {duration} · {size}"
        if note:
            summary += f"({_clip(str(note), 40)})"
        return "✗", "fail", summary, True
    if name == "read_output":
        more = ",还有" if result.get("has_more") else ""
        return (
            "✓",
            "ok",
            f"{format_bytes(result.get('bytes_read'))} "
            f"@ {result.get('offset', 0)}{more}",
            False,
        )
    if name == "list_jobs":
        return "✓", "ok", f"{result.get('count', 0)} 个 job", False
    if name == "session_open":
        return "✓", "ok", f"会话 {result.get('session_id')} 已开", False
    if name == "session_read":
        events = result.get("events") or []
        if events:
            kinds = "、".join(str(e.get("type", "?")) for e in events)
            return "⏳", "warn", f"会话等待输入({kinds})", True
        return (
            "✓",
            "ok",
            f"{format_bytes(result.get('new_bytes'))} 新输出",
            False,
        )
    if name == "session_send":
        return "✓", "ok", f"已写入 {result.get('session_id', '?')}", False
    if name == "session_close":
        return "✓", "ok", f"会话 {result.get('session_id')} 已关", False
    if name == "session_list":
        return "✓", "ok", f"{result.get('count', 0)} 个会话", False
    if name == "state_query":
        return "✓", "ok", f"{result.get('total', 0)} 行", False
    if name in ("state_add_note", "state_add_loot"):
        return "✓", "ok", "已记录", False
    return "✓", "ok", "完成", False


def build_card_body(name: str, result: dict[str, Any]) -> str:
    """卡片展开体:优先 WP-01 截断视图,其余工具给紧凑 JSON(双截断兜底)。"""
    parts: list[str] = []
    if result.get("status") == "denied_by_scope_guard":
        parts.append(str(result.get("reason", "")))
    primary = ""
    for key in ("output_view", "text", "new_output"):
        val = result.get(key)
        if isinstance(val, str) and val:
            primary = val
            break
    if primary:
        if len(primary) > _CARD_BODY_LIMIT:
            raw_len = len(primary)
            primary = (
                primary[: _CARD_BODY_LIMIT - 80]
                + f"\n…(卡片内截断,原片段 {raw_len} 字符,完整内容见落盘文件)…"
            )
        parts.append(primary)
    elif not parts:
        raw_json = json.dumps(result, ensure_ascii=False, indent=2)
        if len(raw_json) > _CARD_BODY_LIMIT:
            raw_json = raw_json[: _CARD_BODY_LIMIT - 40] + "\n…(JSON 过长已截断)…"
        parts.append(raw_json)
    if result.get("storage_error"):
        err_note = f"[存储告警] {result['storage_error']}"
        if err_note not in parts[-1]:
            parts.append(err_note)
    meta: list[str] = []
    if result.get("output_path"):
        meta.append(f"落盘 {result['output_path']}")
    if result.get("sha256"):
        meta.append(f"sha256:{str(result['sha256'])[:12]}…")
    if result.get("exit_note"):
        meta.append(str(result["exit_note"]))
    body = "\n".join(parts)
    if meta:
        body += "\n[" + " · ".join(meta) + "]"
    if len(body) > _CARD_BODY_LIMIT + 80:
        body = body[:_CARD_BODY_LIMIT] + "\n…(卡片内截断,完整内容见落盘文件)…"
    return body


class ToolCard(Vertical):
    """工具卡:运行中 spinner 一行 → 完成折叠一行;Enter/点击展开。"""

    can_focus = True
    BINDINGS = [Binding("enter", "toggle", "展开/折叠", show=False)]

    def __init__(self, name: str, display: str) -> None:
        super().__init__(classes="toolcard running")
        self.tool_name = name
        self.card_display = _clip(display, _CARD_DISPLAY_LIMIT)
        # 注意:不能叫 _running——那是 textual MessagePump 的泵状态字段,
        # 挂载时会被框架覆写(实测:finalize 先于 mount 完成时被盖回 True)。
        self._spinning = True
        self._expanded = False
        #: 护栏拒绝时由主界面置 True(on_guard 先于结果到达),自动展开。
        self.force_expand = False
        self._ready = False
        self._timer = None
        self._frame = 0
        self._tone = "running"
        self._output_path: str | None = None
        self._sha256: str | None = None
        self.summary = ""
        self._header = f"⠋ {self.card_display}"
        self._body = ""

    @classmethod
    def from_archive(
        cls,
        *,
        name: str,
        display: str,
        tone: str,
        summary: str,
        header: str,
        body: str,
        expanded: bool,
        force_expand: bool = False,
        output_path: str | None = None,
        sha256: str | None = None,
    ) -> ToolCard:
        """从归档记录重建已完成工具卡（不启动 spinner 定时器）。"""
        card = cls.__new__(cls)
        classes = f"toolcard {tone}" + (" expanded" if expanded else "")
        Vertical.__init__(card, classes=classes)
        card.tool_name = name
        card.card_display = display
        card._spinning = False
        card._expanded = expanded
        card.force_expand = force_expand
        card._ready = False
        card._timer = None
        card._frame = 0
        card._tone = tone
        card._output_path = output_path
        card._sha256 = sha256
        card.summary = summary
        card._header = header
        card._body = body
        return card

    def compose(self):
        yield Static(self._header, classes="card-header")
        yield Static("", markup=False, classes="card-body")

    def on_mount(self) -> None:
        if self._pruning:
            return
        self._ready = True
        self._redraw()
        if self._spinning:
            self._timer = self.set_interval(0.12, self._spin)

    def stop_timers(self) -> None:
        """停止卡片旋转定时器（卸载与窗口裁剪前调用）。"""
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def on_unmount(self) -> None:
        self.stop_timers()

    @property
    def running(self) -> bool:
        return self._spinning

    @property
    def expanded(self) -> bool:
        return self._expanded

    def _redraw(self) -> None:
        if not self._ready or self._pruning:
            return
        try:
            self.query_one(".card-header", Static).update(self._header)
            body = self.query_one(".card-body", Static)
            body.update(self._body)
            body.display = self._expanded
        except (NoMatches, RuntimeError, ValueError) as exc:
            logger.warning("ToolCard 局部重绘失败: %s", exc)

    def _spin(self) -> None:
        if not self._spinning:
            return  # finalize 后滞留在消息队列里的最后一帧不得盖回 spinner
        frame = _SPINNER_FRAMES[self._frame % len(_SPINNER_FRAMES)]
        self._frame += 1
        self._header = f"{frame} {self.card_display}"
        self._redraw()

    def finalize(self, result: dict[str, Any]) -> None:
        """收卡:停 spinner、折叠为一行摘要,异常自动展开。"""
        self._spinning = False
        self.stop_timers()
        marker, tone, summary, auto_expand = summarize_result(self.tool_name, result)
        self._tone = tone
        self.summary = summary
        self._output_path = (
            str(result["output_path"]) if result.get("output_path") else None
        )
        self._sha256 = str(result["sha256"]) if result.get("sha256") else None
        self.remove_class("running")
        self.add_class(tone)
        self._header = f"{marker} {self.card_display} — {summary}"
        self._body = build_card_body(self.tool_name, result)
        self._expanded = bool(auto_expand or self.force_expand)
        self.set_class(self._expanded, "expanded")
        self._redraw()

    def action_toggle(self) -> None:
        if not self._spinning:
            self._expanded = not self._expanded
            self.set_class(self._expanded, "expanded")
            self._redraw()

    def on_click(self, event: Click) -> None:
        event.stop()
        self.action_toggle()


# ---------------------------------------------------------------------------
# 叙述流容器（R20-A: 有界 UI 实例窗口 + 按需向前加载）
# ---------------------------------------------------------------------------

#: 叙述流默认保留的最近受管块数量上限。
DEFAULT_MAX_MOUNTED_BLOCKS = 200
#: 按需向前加载历史时的默认单页条数。
DEFAULT_HISTORY_PAGE_SIZE = 100


@dataclass
class NarrativeEntry:
    """叙述流中单条受管块的内存归档记录（思考文本绝不落明文盘）。"""

    seq: int
    kind: str  # "stream" | "thinking" | "tool" | "phase" | "notice"
    text: str = ""
    done: bool = True
    elapsed: float = 0.0
    expanded: bool = False
    tool_name: str = ""
    display: str = ""
    tone: str = "running"
    summary: str = ""
    header: str = ""
    body: str = ""
    running: bool = False
    force_expand: bool = False
    output_path: str | None = None
    sha256: str | None = None
    phase: str = ""
    notice_kind: str = "info"


class HistoryLoadBar(Static):
    """归档历史按需加载栏:显示已归档条数,Enter 或点击向前加载一页。"""

    can_focus = True
    BINDINGS = [Binding("enter", "load_older", "加载更早历史", show=False)]

    def __init__(self) -> None:
        super().__init__("", markup=False, classes="history-load-bar")

    def update_counts(
        self, hidden: int, page_size: int, max_mounted: int
    ) -> None:
        next_batch = min(hidden, page_size)
        self.update(
            f"▲ 另有 {hidden} 条更早记录已归档"
            f"（视图保留最近 {max_mounted} 条；"
            f"Enter / 点击加载前 {next_batch} 条）"
        )

    def action_load_older(self) -> None:
        if isinstance(self.parent, NarrativeView):
            self.parent.load_older()

    def on_click(self, event: Click) -> None:
        event.stop()
        self.action_load_older()


class ScrollJumpRequested(Message):
    """用户通过滚动提示栏请求跳回叙述流底部并清未读。"""


class ScrollStatusBar(Static):
    """叙述流上翻暂停跟随 / 自动滚动状态与未读计数提示栏(不依赖颜色)。"""

    can_focus = True
    BINDINGS = [Binding("enter", "jump_bottom", "跳回底部", show=False)]

    def __init__(self) -> None:
        super().__init__("", id="scroll-bar", markup=False)
        self.display = False

    def update_scroll_state(
        self, *, auto_scroll: bool, paused_by_scroll: bool, unread: int
    ) -> None:
        should_show = (not auto_scroll) or paused_by_scroll or unread > 0
        self.display = should_show
        if not should_show:
            return
        if paused_by_scroll:
            prefix = "↑ 已上翻暂停自动跟随"
        elif not auto_scroll:
            prefix = "⏸ 自动滚动已关闭"
        else:
            prefix = "↓ 自动跟随"
        unread_text = (
            f" · 未读 {unread} 条(Enter/点击回底 · F4 切换)"
            if unread > 0
            else " · F4 切换 · 滚至底部恢复"
        )
        self.update(prefix + unread_text)

    def action_jump_bottom(self) -> None:
        self.post_message(ScrollJumpRequested())

    def on_click(self, event: Click) -> None:
        event.stop()
        self.action_jump_bottom()


class NarrativeView(VerticalScroll):
    """主区叙述流:管理「当前正文块 / 当前思考块 / 在飞工具卡」与有界 DOM 窗口。

    loop 单线程语义保证任何时刻至多一张在飞工具卡(逐个执行);思考块与
    正文块互斥——任一其他事件到达都会为思考块收尾。受管块超出窗口上限时
    自动从顶部卸载旧 UI 实例并保留内存归档记录，可通过顶部提示栏按需加载；
    裁剪绝不删除底层审计或落盘工具产物，也不把思考文本落盘。
    用户上翻时暂停强拉到底并独立计数未读，回到底部清零未读且保持 F4 开关独立。
    """

    class ScrollStateChanged(Message):
        """叙述流自动滚动开关/上翻暂停/未读数变化消息。"""

        def __init__(
            self, *, auto_scroll: bool, paused_by_scroll: bool, unread: int
        ) -> None:
            super().__init__()
            self.auto_scroll = auto_scroll
            self.paused_by_scroll = paused_by_scroll
            self.unread = unread

    def __init__(
        self,
        *,
        max_mounted: int = DEFAULT_MAX_MOUNTED_BLOCKS,
        history_page_size: int = DEFAULT_HISTORY_PAGE_SIZE,
    ) -> None:
        if max_mounted < 1:
            raise ValueError("max_mounted 必须大于等于 1")
        if history_page_size < 1:
            raise ValueError("history_page_size 必须大于等于 1")
        super().__init__(id="narrative")
        self._max_mounted = int(max_mounted)
        self._history_page_size = int(history_page_size)
        self._live_window_limit = self._max_mounted
        self._entries: list[NarrativeEntry] = []
        self._mounted: deque[tuple[NarrativeEntry, Widget]] = deque()
        self._window_start = 0
        self._next_seq = 1
        self._history_bar: HistoryLoadBar | None = None
        self._pending_removals: list[Widget] = []
        self._inflight_remove_tasks: set[asyncio.Task[None]] = set()
        self._auto_scroll = True
        self._user_scrolled_up = False
        self._unread_count = 0
        self._pending_scroll_to_end = False
        self._programmatic_scroll = False
        self._force_scroll_once = False
        self._render_error_count = 0
        self._in_error_recovery = False

        self.stream: StreamBlock | None = None
        self.thinking: ThinkingBlock | None = None
        self.pending_card: ToolCard | None = None
        self._stream_entry: NarrativeEntry | None = None
        self._thinking_entry: NarrativeEntry | None = None
        self._pending_entry: NarrativeEntry | None = None

    def on_mount(self) -> None:
        if self._pending_removals:
            self._dispatch_removals()
        self._emit_scroll_state()

    @property
    def max_mounted(self) -> int:
        return self._max_mounted

    @property
    def history_page_size(self) -> int:
        return self._history_page_size

    @property
    def mounted_block_count(self) -> int:
        return len(self._mounted)

    @property
    def archived_older_count(self) -> int:
        return self._window_start

    @property
    def total_entry_count(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> list[NarrativeEntry]:
        return list(self._entries)

    @property
    def mounted_blocks(self) -> list[Widget]:
        return [widget for _, widget in self._mounted]

    @property
    def history_bar(self) -> HistoryLoadBar | None:
        return self._history_bar

    @property
    def auto_scroll(self) -> bool:
        return self._auto_scroll

    @property
    def user_scrolled_up(self) -> bool:
        return self._user_scrolled_up

    @property
    def following_bottom(self) -> bool:
        return self._auto_scroll and not self._user_scrolled_up

    @property
    def unread_count(self) -> int:
        return self._unread_count

    @property
    def render_error_count(self) -> int:
        return self._render_error_count

    def _emit_scroll_state(self) -> None:
        self.post_message(
            self.ScrollStateChanged(
                auto_scroll=self._auto_scroll,
                paused_by_scroll=self._user_scrolled_up,
                unread=self._unread_count,
            )
        )

    def watch_scroll_y(self, old_value: float, new_value: float) -> None:
        super().watch_scroll_y(old_value, new_value)
        if self._programmatic_scroll:
            return
        max_y = self.max_scroll_y
        if max_y <= 0 or new_value >= max_y - 0.5:
            changed = self._user_scrolled_up or self._unread_count > 0
            self._user_scrolled_up = False
            self._unread_count = 0
            if changed:
                self._emit_scroll_state()
            return
        if new_value < old_value and not self._user_scrolled_up:
            self._user_scrolled_up = True
            self._emit_scroll_state()

    def set_auto_scroll(self, enabled: bool) -> bool:
        """设置自动滚动总开关(不改变未读数归零条件)。"""
        target = bool(enabled)
        if target == self._auto_scroll:
            return self._auto_scroll
        self._auto_scroll = target
        if target and not self._user_scrolled_up:
            self._unread_count = 0
            self._schedule_scroll_to_end()
        self._emit_scroll_state()
        return self._auto_scroll

    def toggle_auto_scroll(self) -> bool:
        """F4: 切换自动滚动开关。"""
        return self.set_auto_scroll(not self._auto_scroll)

    def jump_to_bottom(self) -> None:
        """跳回叙述流最底并清空未读(不强改 F4 自动滚动开关)。"""
        self._user_scrolled_up = False
        self._unread_count = 0
        self._force_scroll_once = True
        self._scroll_to_end_immediate()
        self.call_after_refresh(self._run_forced_scroll_to_end)
        self._emit_scroll_state()

    def _new_entry(self, kind: str, **fields: Any) -> NarrativeEntry:
        entry = NarrativeEntry(seq=self._next_seq, kind=kind, **fields)
        self._next_seq += 1
        return entry

    def _mount_block(
        self, widget: Widget, *, notify_scroll: bool = True
    ) -> None:
        if not self.is_attached or self._closing:
            return
        self.mount(widget)
        if notify_scroll:
            self._record_output_activity()

    def _mount_managed(
        self, entry: NarrativeEntry, widget: Widget, *, notify_scroll: bool = True
    ) -> None:
        self._entries.append(entry)
        self._mounted.append((entry, widget))
        self._mount_block(widget, notify_scroll=notify_scroll)
        self._trim_mounted()

    @staticmethod
    def _sync_entry_from_widget(entry: NarrativeEntry, widget: Widget) -> None:
        if isinstance(widget, StreamBlock):
            entry.text = widget.text
        elif isinstance(widget, ThinkingBlock):
            entry.text = widget.text
            entry.done = widget.done
            entry.elapsed = widget.elapsed
            entry.expanded = widget.expanded
        elif isinstance(widget, ToolCard):
            entry.tool_name = widget.tool_name
            entry.display = widget.card_display
            entry.tone = widget._tone
            entry.summary = widget.summary
            entry.header = widget._header
            entry.body = widget._body
            entry.running = widget.running
            entry.expanded = widget.expanded
            entry.force_expand = widget.force_expand
            entry.output_path = widget._output_path
            entry.sha256 = widget._sha256

    @staticmethod
    def _build_widget(entry: NarrativeEntry) -> Widget:
        if entry.kind == "stream":
            return StreamBlock(entry.text)
        if entry.kind == "thinking":
            return ThinkingBlock(
                text=entry.text,
                done=entry.done,
                elapsed=entry.elapsed,
                expanded=entry.expanded,
            )
        if entry.kind == "tool":
            return ToolCard.from_archive(
                name=entry.tool_name,
                display=entry.display,
                tone=entry.tone,
                summary=entry.summary,
                header=entry.header,
                body=entry.body,
                expanded=entry.expanded,
                force_expand=entry.force_expand,
                output_path=entry.output_path,
                sha256=entry.sha256,
            )
        if entry.kind == "phase":
            return PhaseDivider(entry.phase)
        return NoticeBlock(entry.notice_kind, entry.text)

    def _dispatch_removals(self) -> None:
        if not self.is_mounted or not self._pending_removals:
            return
        batch = [w for w in self._pending_removals if w.parent is self]
        self._pending_removals.clear()
        if not batch:
            return
        await_remove = self.remove_children(batch)
        try:
            task = asyncio.create_task(self._await_remove(await_remove))
        except RuntimeError:
            return
        self._inflight_remove_tasks.add(task)
        task.add_done_callback(self._inflight_remove_tasks.discard)

    @staticmethod
    async def _await_remove(await_remove: Any) -> None:
        try:
            await await_remove
        except Exception as exc:
            logger.debug("卸载归档组件收尾异常: %r", exc)

    async def flush_pruning(self) -> None:
        """等待所有待卸载旧卡片与历史提示栏从 DOM 移除完成。"""
        self._dispatch_removals()
        while self._inflight_remove_tasks:
            tasks = list(self._inflight_remove_tasks)
            await asyncio.gather(*tasks, return_exceptions=True)
            self._dispatch_removals()

    def _sync_history_bar(self) -> None:
        hidden = self._window_start
        if hidden > 0:
            if self._history_bar is None:
                if not self._mounted:
                    return
                bar = HistoryLoadBar()
                self._history_bar = bar
                self.mount(bar, before=self._mounted[0][1])
            self._history_bar.update_counts(
                hidden, self._history_page_size, self._max_mounted
            )
            return
        if self._history_bar is not None:
            old_bar = self._history_bar
            self._history_bar = None
            self._pending_removals.append(old_bar)
            self._dispatch_removals()

    def _trim_mounted(self) -> int:
        removed = 0
        while len(self._mounted) > self._live_window_limit:
            oldest_entry, oldest_widget = self._mounted[0]
            if oldest_widget in (self.stream, self.thinking, self.pending_card):
                break
            self._mounted.popleft()
            self._window_start += 1
            self._sync_entry_from_widget(oldest_entry, oldest_widget)
            if hasattr(oldest_widget, "stop_timers"):
                oldest_widget.stop_timers()
            self._pending_removals.append(oldest_widget)
            removed += 1
        if removed:
            self._dispatch_removals()
        self._sync_history_bar()
        return removed

    def load_older(self, limit: int | None = None) -> int:
        """从内存归档向前加载一页已卸载块到顶部历史栏下方，返回加载条数。"""
        if self._window_start <= 0:
            return 0
        page = (
            self._history_page_size
            if limit is None
            else max(1, int(limit))
        )
        new_start = max(0, self._window_start - page)
        slice_entries = self._entries[new_start : self._window_start]
        if not slice_entries:
            return 0
        restored: list[tuple[NarrativeEntry, Widget]] = []
        for entry in slice_entries:
            try:
                widget = self._build_widget(entry)
            except (NoMatches, RuntimeError, ValueError, OSError) as exc:
                self._render_error_count += 1
                logger.warning("重建归档叙述块失败(#%s): %s", entry.seq, exc)
                widget = NoticeBlock(
                    "error",
                    f"历史条目 #{entry.seq} ({entry.kind}) 局部渲染异常已降级: {exc}",
                )
            restored.append((entry, widget))
        widgets = [widget for _, widget in restored]
        if self._mounted:
            self.mount(*widgets, before=self._mounted[0][1])
        else:
            self.mount(*widgets)
        for entry, widget in reversed(restored):
            self._mounted.appendleft((entry, widget))
        self._window_start = new_start
        self._live_window_limit = max(
            self._live_window_limit, len(self._mounted)
        )
        self._sync_history_bar()
        return len(restored)

    def collapse_history(self) -> int:
        """将已展开的历史窗口重新收窄到默认最近上限，返回卸载条数。"""
        self._live_window_limit = self._max_mounted
        return self._trim_mounted()

    def _scroll_to_end_immediate(self) -> None:
        if not self.is_attached or self._closing:
            return
        self._programmatic_scroll = True
        try:
            self.scroll_end(animate=False, immediate=True)
        finally:
            self._programmatic_scroll = False

    def _run_forced_scroll_to_end(self) -> None:
        if not self._force_scroll_once:
            return
        self._force_scroll_once = False
        self._scroll_to_end_immediate()

    def _run_scheduled_scroll_to_end(self) -> None:
        self._pending_scroll_to_end = False
        if not self.following_bottom:
            return
        self._scroll_to_end_immediate()

    def _schedule_scroll_to_end(self) -> None:
        if not self.following_bottom:
            return
        if self._pending_scroll_to_end:
            return
        self._pending_scroll_to_end = True
        self.call_after_refresh(self._run_scheduled_scroll_to_end)

    def _scroll_to_end(self) -> None:
        if not self.following_bottom:
            return
        self._scroll_to_end_immediate()

    def _record_output_activity(self) -> None:
        if self.following_bottom:
            self._schedule_scroll_to_end()
            return
        self._unread_count += 1
        self._emit_scroll_state()

    def _handle_render_error(self, context: str, exc: Exception) -> None:
        self._render_error_count += 1
        logger.warning("叙述流局部渲染异常(%s): %s", context, exc)
        if self._in_error_recovery:
            return
        self._in_error_recovery = True
        try:
            fallback = NoticeBlock("error", f"局部渲染降级({context}): {exc}")
            entry = self._new_entry("notice", notice_kind="error", text=str(exc))
            self._entries.append(entry)
            self._mounted.append((entry, fallback))
            if self.is_attached and not self._closing:
                self.mount(fallback)
                self._record_output_activity()
            self._trim_mounted()
        except Exception as inner:
            logger.debug("叙述流降级通知挂载失败: %s", inner)
        finally:
            self._in_error_recovery = False

    def _close_thinking(self) -> None:
        if self.thinking is not None:
            try:
                self.thinking.finish()
            except (NoMatches, RuntimeError, ValueError) as exc:
                logger.warning("思考块收尾异常: %s", exc)
            if self._thinking_entry is not None:
                self._sync_entry_from_widget(self._thinking_entry, self.thinking)
            self.thinking = None
            self._thinking_entry = None

    def feed_text(self, delta: str) -> None:
        try:
            self._close_thinking()
            created = False
            if self.stream is None:
                self.stream = StreamBlock()
                entry = self._new_entry("stream")
                self._stream_entry = entry
                self._mount_managed(entry, self.stream, notify_scroll=False)
                created = True
            self.stream.feed(delta)
            if self._stream_entry is not None:
                self._stream_entry.text = self.stream.text
            if created or delta:
                self._record_output_activity()
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self.stream = None
            self._stream_entry = None
            self._handle_render_error("正文流", exc)

    def feed_thinking(self, delta: str) -> None:
        try:
            self.stream = None
            self._stream_entry = None
            created = False
            if self.thinking is None:
                self.thinking = ThinkingBlock()
                entry = self._new_entry("thinking", done=False)
                self._thinking_entry = entry
                self._mount_managed(entry, self.thinking, notify_scroll=False)
                created = True
            self.thinking.feed(delta)
            if self._thinking_entry is not None:
                self._thinking_entry.text = self.thinking.text
            if created or delta:
                self._record_output_activity()
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self.thinking = None
            self._thinking_entry = None
            self._handle_render_error("思考流", exc)

    def open_card(self, name: str, arguments: dict[str, Any]) -> ToolCard:
        self.stream = None
        self._stream_entry = None
        self._close_thinking()
        card = ToolCard(name, tool_call_display(name, arguments))
        entry = self._new_entry(
            "tool",
            tool_name=name,
            display=card.card_display,
            header=card._header,
            running=True,
        )
        self.pending_card = card
        self._pending_entry = entry
        try:
            self._mount_managed(entry, card)
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self.pending_card = None
            self._pending_entry = None
            self._handle_render_error(f"工具卡开卡 {name}", exc)
        return card

    def close_card(self, name: str, result: dict[str, Any]) -> ToolCard | None:
        card = self.pending_card
        entry = self._pending_entry
        self.pending_card = None
        self._pending_entry = None
        if card is None:
            return None  # 契约外序列(如无卡结果):调用方落通知块,不炸渲染
        try:
            card.finalize(result)
            if entry is not None:
                self._sync_entry_from_widget(entry, card)
            self._record_output_activity()
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self._handle_render_error(f"工具卡收卡 {name}", exc)
        return card

    def mark_pending_denied(self) -> None:
        if self.pending_card is not None:
            self.pending_card.force_expand = True
        if self._pending_entry is not None:
            self._pending_entry.force_expand = True

    def add_phase(self, phase: str) -> PhaseDivider:
        self.stream = None
        self._stream_entry = None
        self._close_thinking()
        divider = PhaseDivider(phase)
        entry = self._new_entry("phase", phase=phase)
        try:
            self._mount_managed(entry, divider)
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self._handle_render_error(f"阶段分隔 {phase}", exc)
        return divider

    def add_notice(self, kind: str, text: str) -> NoticeBlock:
        self.stream = None
        self._stream_entry = None
        self._close_thinking()
        block = NoticeBlock(kind, text)
        entry = self._new_entry("notice", notice_kind=kind, text=text)
        try:
            self._mount_managed(entry, block)
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            self._handle_render_error(f"通知块 {kind}", exc)
        return block

    def mount_scope_card(self, card: ScopeConfirmCard) -> None:
        """挂载 scope 确认卡(WP-14c:仪式 worker 唯一挂载点;与正文/思考块互斥)。"""
        self.stream = None
        self._stream_entry = None
        self._close_thinking()
        self._mount_block(card)

    def mount_model_card(self, card: ModelPickerCard) -> None:
        """挂载模型选择器卡(与正文/思考块互斥)。"""
        self.stream = None
        self._stream_entry = None
        self._close_thinking()
        self._mount_block(card)


# ---------------------------------------------------------------------------
# 侧栏(D3):阶段 → 索引计数 → token 预算 → jobs → sessions
# ---------------------------------------------------------------------------

#: 侧栏状态摘要各表的行首标签(与 WP-06 六表对应)。
_COUNT_LABELS = ("hosts", "ports", "creds", "vulns", "loot", "notes")


def _budget_text(used: int | None, budget: int) -> Text:
    """token 预算条(D2):10 格块条 + 数值;用量走高变色(配文字数值)。"""
    if used is None:
        return Text("—(run 未开始)", style="dim")
    cells = 10
    ratio = min(1.0, used / budget) if budget > 0 else 1.0
    filled = round(ratio * cells)
    style = "green" if ratio < 0.7 else ("yellow" if ratio < 0.95 else "red")
    text = Text()
    text.append("▓" * filled + "░" * (cells - filled), style=style)
    text.append(f" {format_tokens(used)}/{format_tokens(budget)}", style=style)
    return text


class AnimatedWordmark(Static):
    """迎宾屏动态大号字标:海沫波纹扫光 + 立体投影 + 上浮微气泡。"""

    def __init__(
        self, *, id: str = "landing-logo", interval: float = 0.11
    ) -> None:
        super().__init__(id=id)
        self._frame = 0
        self._interval = interval
        self._timer = None

    @property
    def frame(self) -> int:
        return self._frame

    def on_mount(self) -> None:
        self.watch(self.app, "theme", self._draw_frame)
        self._timer = self.set_interval(self._interval, self.advance_frame)

    def on_unmount(self) -> None:
        self.stop_animation()

    def stop_animation(self) -> None:
        timer = self._timer
        self._timer = None
        if timer is not None:
            timer.stop()

    def advance_frame(self) -> None:
        self._frame += 1
        self._draw_frame()

    def _draw_frame(self) -> None:
        self.update(
            render_animated_wordmark(__app_name__, self._frame, dark=palette().dark)
        )


class WelcomeBanner(Vertical):
    """主界面内联紧凑欢迎条(Strix 对齐:不阻塞首屏,仅占数行高度)。"""

    DEFAULT_CSS = """
    WelcomeBanner {
        height: auto;
    }
    """

    def __init__(self, *, title: str, meta: str, hint: str) -> None:
        super().__init__(id="welcome-banner")
        self._title = title
        self._meta = meta
        self._hint = hint

    def compose(self):
        yield Static(self._title, id="banner-title", markup=False)
        meta = Static(self._meta, id="banner-meta", markup=False)
        meta.display = bool(self._meta)
        yield meta
        if self._hint:
            yield Static(self._hint, id="banner-hint", markup=False)

    def set_meta(self, meta: str) -> None:
        self._meta = meta
        widget = self.query_one("#banner-meta", Static)
        widget.update(meta)
        widget.display = bool(meta)


class _StatusLabel(Static):
    """保留状态原文与语义色，切换时无须重取数据或重建组件。"""

    def __init__(self, text: Text, *, id: str) -> None:
        super().__init__(id=id)
        self._status_text = text

    def on_mount(self) -> None:
        self.watch(self.app, "theme", self._refresh_colors)

    def set_text(self, text: Text) -> None:
        self._status_text = text
        self._refresh_colors()

    def _refresh_colors(self) -> None:
        self.update(themed_text(self._status_text))


class SidebarPane(VerticalScroll):
    """右侧栏(~30 列):全部内容为本项目生成的结构化文本(可放心用样式)。"""

    def __init__(self) -> None:
        super().__init__(id="sidebar")
        self.model_label = ""
        self.phase = ""
        self.targets: list[str] = []
        self.instruction = ""
        self.status_snapshot: RunViewSnapshot | None = None
        self.counts: dict[str, int] = {}
        self.jobs: list[dict[str, Any]] = []
        self.sessions: list[dict[str, Any]] = []

    def compose(self):
        yield Static("模型", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-model")
        yield Static("目标", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-targets")
        yield Static("运行态", classes="side-title")
        yield _StatusLabel(Text("○ 待机", style="dim"), id="side-activity")
        yield Static("阶段", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-phase")
        yield Static("索引", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-counts")
        yield Static("预算", classes="side-title")
        yield _StatusLabel(_budget_text(None, 1), id="side-budget")
        yield Static("jobs", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-jobs")
        yield Static("sessions", classes="side-title")
        yield _StatusLabel(Text("—", style="dim"), id="side-sessions")

    def set_model(self, label: str) -> None:
        self.model_label = label
        widget = self.query_one("#side-model", _StatusLabel)
        if not label:
            widget.set_text(Text("—", style="dim"))
            return
        if " · " in label:
            provider, model_id = label.split(" · ", 1)
            widget.set_text(
                Text.assemble(
                    (_clip(model_id, 27), "bold cyan"),
                    "\n",
                    (_clip(provider, 27), "dim"),
                )
            )
            return
        widget.set_text(Text(_clip(label, 27), style="bold cyan"))

    def set_targets(self, targets: list[str], instruction: str = "") -> None:
        self.targets = [t.strip() for t in targets if t and t.strip()]
        self.instruction = instruction.strip()
        widget = self.query_one("#side-targets", _StatusLabel)
        if not self.targets and not self.instruction:
            widget.set_text(Text("—", style="dim"))
            return
        text = Text()
        for idx, item in enumerate(self.targets):
            if idx:
                text.append("\n")
            text.append(f"• {_clip(item, 26)}", style="cyan")
        if self.instruction:
            if self.targets:
                text.append("\n")
            text.append(f"» {_clip(self.instruction, 26)}", style="dim")
        widget.set_text(text)

    def set_phase(self, phase: str) -> None:
        self.phase = phase
        self.query_one("#side-phase", _StatusLabel).set_text(
            Text(phase or "—", style="bold cyan")
        )

    def set_activity(self, snapshot: RunViewSnapshot) -> None:
        """按只读事件投影刷新侧栏「运行态」区块(不含无依据百分比)。"""
        self.status_snapshot = snapshot
        lines = format_sidebar_activity_lines(snapshot)
        text = Text()
        for index, (line, style) in enumerate(lines):
            if index:
                text.append("\n")
            text.append(line, style=style)
        self.query_one("#side-activity", _StatusLabel).set_text(text)

    def set_counts(self, counts: dict[str, int]) -> None:
        self.counts = dict(counts)
        text = Text()
        for index, name in enumerate(_COUNT_LABELS):
            value = counts.get(name, 0)
            if index:
                text.append("\n")
            style = "dim" if value == 0 else "bold"
            text.append(f"{name} {value}", style=style)
        self.query_one("#side-counts", _StatusLabel).set_text(text)

    def set_budget(self, used: int | None, budget: int) -> None:
        self.query_one("#side-budget", _StatusLabel).set_text(
            _budget_text(used, budget)
        )

    def set_jobs(self, jobs: list[dict[str, Any]]) -> None:
        self.jobs = list(jobs)
        target = self.query_one("#side-jobs", _StatusLabel)
        if not jobs:
            target.set_text(Text("(无)", style="dim"))
            return
        text = Text()
        for index, job in enumerate(jobs):
            marker, style = {
                "running": ("●", "cyan"),
                "completed": ("✓", "green"),
                "timeout": ("⏱", "yellow"),
                "killed": ("⚠", "yellow"),
            }.get(str(job.get("status")), ("✗", "red"))
            command = _clip(str(job.get("command", "")), 20)
            elapsed = job.get("elapsed_seconds", "?")
            remaining = job.get("timeout_remaining_seconds")
            tail = f" 剩{remaining:.0f}s" if isinstance(remaining, float) else ""
            quiet = job.get("quiet_seconds")
            quiet_tail = (
                f" · 静默{quiet}s(非 idle timeout)"
                if job.get("status") == "running"
                and isinstance(quiet, int | float)
                else ""
            )
            if index:
                text.append("\n")
            text.append(f"{marker} {command}", style=style)
            text.append(f"  {elapsed}s{tail}{quiet_tail}", style="dim")
        target.set_text(text)

    def set_sessions(self, sessions: list[dict[str, Any]]) -> None:
        self.sessions = list(sessions)
        target = self.query_one("#side-sessions", _StatusLabel)
        if not sessions:
            target.set_text(Text("(无)", style="dim"))
            return
        text = Text()
        for index, session in enumerate(sessions):
            marker, style = {
                "running": ("◆", "green"),
                "exited": ("○", "dim"),
                "closed": ("□", "dim"),
            }.get(str(session.get("status")), ("?", "red"))
            command = _clip(str(session.get("command", "")), 20)
            if index:
                text.append("\n")
            text.append(f"{marker} {command}", style=style)
            if session.get("pending_events"):
                # WP-05 提示识别有待处置事件:黄色文字标记高亮(D4 双通道)
                text.append(" ⏳待输入", style="bold yellow")
        target.set_text(text)


# ---------------------------------------------------------------------------
# 顶栏状态条
# ---------------------------------------------------------------------------

#: run 状态的「文字标记 + 色调」表(D4;侧栏/通知块同理)。
#: idle = loop 待命态(WP-09 更正当:终答后等插话续段);run 前的初始
#: 状态在 compose 里写死「待机」,不走本表——两者文案有意区分。
_STATUS_STYLES: dict[str, tuple[str, str]] = {
    "standby": ("○ 待机", "dim"),
    "idle": ("○ 待命", "dim"),
    "running": ("● 运行中", "green"),
    "paused": ("⏸ 已暂停", "yellow"),
    "closing": ("⏳ 收尾中", "yellow"),
    "stopped": ("■ 预算停止", "yellow"),
    "killed": ("■ 已 kill", "red"),
    "cancelled": ("■ 已取消", "red"),
    "finished": ("✓ 已完成", "cyan"),
    "error": ("✗ 出错", "red"),
    "unknown": ("◌ unknown", "dim"),
}


class StatusBar(Horizontal):
    """顶栏:左=字标/版本/后端,中=engagement 与呼号,右=run 状态。"""

    def __init__(self, left: str) -> None:
        super().__init__(id="statusbar")
        self._left = left
        self._engagement = ""
        self._operator = ""
        self.status = "idle"

    def compose(self):
        yield Static(self._left, id="sb-left", markup=False)
        yield Static("", id="sb-center", markup=False)
        # run 前初始态写死「待机」;loop 的 idle 是待命态(_STATUS_STYLES)。
        yield _StatusLabel(Text("○ 待机", style="dim"), id="sb-right")

    def set_left(self, left: str) -> None:
        self._left = left
        self.query_one("#sb-left", Static).update(left)

    def set_engagement(self, engagement_id: str, operator: str) -> None:
        self._engagement = engagement_id
        self._operator = operator
        self.query_one("#sb-center", Static).update(
            f"{engagement_id} · 呼号 {operator}"
        )

    def set_status(self, status: str) -> None:
        self.status = status
        label, style = _STATUS_STYLES.get(status, (status, "dim"))
        self.query_one("#sb-right", _StatusLabel).set_text(Text(label, style=style))

    def set_projection(self, snapshot: RunViewSnapshot) -> None:
        """按 R16 状态投影更新顶栏右区短标签。"""
        self.status = snapshot.run_state
        label, style = status_bar_badge(snapshot)
        self.query_one("#sb-right", _StatusLabel).set_text(Text(label, style=style))


# ---------------------------------------------------------------------------
# scope 确认卡(WP-14c:启动与 /scope 共用同一仪式实现,定案 Q5)
# ---------------------------------------------------------------------------


class ScopeCardAction(Message):
    """operator 在 scope 确认卡上的动作:confirm / correct(带修正文本)/ cancel。

    修正文本只进编译上下文(corrections 重编译),**不经过主输入坞、不进主环
    模型上下文**(定案 D4 隔离:主环模型只能经 ENGAGEMENT.md 动态段看到确认后
    的规则)。
    """

    def __init__(self, action: str, correction: str = "") -> None:
        super().__init__()
        self.action = action
        self.correction = correction


class ScopeConfirmCard(Vertical):
    """scope 确认卡:canonical 规则逐行 + 计数 + sha256 短哈希 + 来源 +
    三操作(确认冻结 / NL 修正重编译 / 取消)。

    - 状态先进内存、``_ready`` 后才落 DOM(与工具卡同一挂载时序约定:worker
      mount 后立刻 set_compiling/update_compilation 也安全);
    - 编译中按钮与修正框禁用并示「编译中…」;
    - 空 rules 醒目文案「(空——任何网络目标都会被拒)」(定案 Q9,文字 + CSS
      类双通道);
    - 编译失败进错误态:确认禁用(无合法产物可确认),修正/取消可用,
      中文可行动报错原文上卡;
    - 关闭后由主界面留通知块摘要(仪式 worker 负责)。
    """

    BINDINGS = [Binding("escape", "cancel", "取消", show=False)]

    def __init__(
        self, *, guard_context: str = "", confirm_only: bool = False
    ) -> None:
        super().__init__(id="scopecard")
        self._guard_context = guard_context
        self._confirm_only = confirm_only
        self._ready = False
        self._compiling = not confirm_only
        self._resolving_hosts = False
        self._attempts = 0
        self._compilation: ScopeCompilation | None = None
        self._static_rules: tuple[str, ...] = ()
        self._static_source = ""
        self._static_sha12 = ""
        self._host_block = ""
        self._host_error = ""
        self._error = ""
        self._hint = ""

    def compose(self):
        yield Static("", id="scope-card-title", markup=False)
        ctx = Static(self._guard_context, id="scope-card-context", markup=False)
        ctx.display = bool(self._guard_context)
        yield ctx
        yield Static("", id="scope-card-body", markup=False)
        hosts = Static("", id="scope-card-hosts", markup=False)
        hosts.display = False
        yield hosts
        yield Static("", id="scope-card-status", markup=False)
        with Horizontal(id="scope-card-buttons"):
            yield Button(
                "确认固定 IP 并启动" if self._confirm_only else "确认冻结",
                id="scope-confirm",
                variant="success",
            )
            correct_btn = Button("按修正重编译", id="scope-correct", variant="primary")
            correct_btn.display = not self._confirm_only
            yield correct_btn
            yield Button("取消", id="scope-cancel")
        corr_input = Input(
            placeholder="修正意见(自然语言;只进编译上下文,不进主对话)",
            id="scope-correction",
        )
        corr_input.display = not self._confirm_only
        yield corr_input

    def on_mount(self) -> None:
        self._ready = True
        self._redraw()

    # ---------- 仪式 worker 驱动的状态 ----------

    def set_compiling(self) -> None:
        """进入编译中状态(初次与每次重编译前):按钮/修正框禁用。"""
        self._compiling = True
        self._resolving_hosts = False
        self._host_block = ""
        self._host_error = ""
        self._hint = ""
        self._redraw()

    def set_static_scope(
        self, rules: Sequence[str], *, source: str, sha12: str
    ) -> None:
        """confirm_only 模式下设置已冻结/待确认的静态 scope 规则。"""
        self._static_rules = tuple(rules)
        self._static_source = source
        self._static_sha12 = sha12
        self._compiling = False
        self._error = ""
        self._redraw()

    def set_resolving_hosts(
        self, message: str = "正在宿主机控制面有界解析精确主机名/URL host…"
    ) -> None:
        """进入主机名有界解析态:禁用确认按钮直至解析结果回填。"""
        self._resolving_hosts = True
        self._host_error = ""
        self._host_block = message
        self._redraw()

    def update_host_bindings(self, block: str) -> None:
        """回填固定 IP 清单与共享主机风险说明(空串则隐藏该区)。"""
        self._resolving_hosts = False
        self._host_error = ""
        self._host_block = block
        self._redraw()

    def update_host_error(self, message: str) -> None:
        """主机名解析/校验失败:明确报错并禁用确认按钮。"""
        self._resolving_hosts = False
        self._host_error = message
        self._host_block = ""
        self._redraw()

    def update_compilation(
        self,
        compilation: ScopeCompilation,
        attempts: int,
        *,
        resolving_hosts: bool = False,
    ) -> None:
        """编译成功:重渲染规则/计数/短哈希并清空修正框。"""
        self._compilation = compilation
        self._attempts = attempts
        self._error = ""
        self._compiling = False
        self._resolving_hosts = resolving_hosts
        self._host_error = ""
        self._host_block = (
            "正在宿主机控制面有界解析精确主机名/URL host…"
            if resolving_hosts
            else ""
        )
        self._hint = ""
        if self._ready:
            self.query_one("#scope-correction", Input).value = ""
        self._redraw()

    def update_error(self, message: str, attempts: int) -> None:
        """编译/规则校验失败:错误态上卡(确认禁用),引导修正或取消。"""
        self._error = message
        self._attempts = attempts
        self._compiling = False
        self._resolving_hosts = False
        self._host_block = ""
        self._host_error = ""
        self._hint = ""
        self._redraw()

    # ---------- 内部 ----------

    @staticmethod
    def _sha12(compilation: ScopeCompilation) -> str:
        data = compilation.canonical_text.encode("utf-8")
        return hashlib.sha256(data).hexdigest()[:12]

    def _redraw(self) -> None:
        if not self._ready or self._pruning:
            return
        title = self.query_one("#scope-card-title", Static)
        ctx_widget = self.query_one("#scope-card-context", Static)
        ctx_widget.update(self._guard_context)
        ctx_widget.display = bool(self._guard_context)
        body = self.query_one("#scope-card-body", Static)
        hosts_widget = self.query_one("#scope-card-hosts", Static)
        status = self.query_one("#scope-card-status", Static)
        body.set_class(False, "scope-empty", "scope-error")
        if self._compiling:
            title.update("scope 确认仪式——编译中…")
            if self._compilation is None and not self._error:
                body.update("(等待编译结果…)")
            status.update(f"编译中…(第 {self._attempts + 1} 次编译)")
        elif self._error:
            title.update("scope 编译/校验失败——请填修正意见重编译,或取消")
            body.set_class(True, "scope-error")
            body.update(self._error)
            status.update(f"第 {self._attempts} 次编译失败;修正意见只进编译上下文")
        elif self._confirm_only and self._compilation is None:
            title.update(
                "protected 固定 IP 边界确认——解析主机名中…"
                if self._resolving_hosts
                else "确认 protected 固定 IP 边界"
            )
            if self._static_rules:
                body.update("\n".join(self._static_rules))
            else:
                body.set_class(True, "scope-empty")
                body.update("(空——任何网络目标都会被拒)")
            status.update(
                f"来源:{self._static_source} · 共 {len(self._static_rules)} 条"
                f" · sha256:{self._static_sha12}"
                + (f"\n⚠ {self._hint}" if self._hint else "")
            )
        else:
            compilation = self._compilation
            if compilation is None:
                return  # 三态之一必有产物;防御兜底(初始必为编译中态)
            title.update(
                f"确认授权 scope(第 {self._attempts} 次编译结果——解析主机名中…)"
                if self._resolving_hosts
                else f"确认授权 scope(第 {self._attempts} 次编译结果)"
            )
            if compilation.rules:
                body.update("\n".join(compilation.rules))
            else:
                # 定案 Q9:空规则集合法(fail-closed),醒目双通道
                body.set_class(True, "scope-empty")
                body.update("(空——任何网络目标都会被拒)")
            status.update(
                f"来源:自然语言声明(NL 编译)· 共 {len(compilation.rules)} 条"
                f" · canonical sha256:{self._sha12(compilation)}"
                + (f"\n⚠ {self._hint}" if self._hint else "")
            )
        if self._host_error:
            hosts_widget.set_class(True, "hosts-error")
            hosts_widget.update(f"✗ {self._host_error}")
            hosts_widget.display = True
        elif self._host_block:
            hosts_widget.set_class(False, "hosts-error")
            hosts_widget.update(self._host_block)
            hosts_widget.display = True
        else:
            hosts_widget.set_class(False, "hosts-error")
            hosts_widget.update("")
            hosts_widget.display = False

        has_target = (self._compilation is not None) or self._confirm_only
        busy = self._compiling or self._resolving_hosts
        confirm = self.query_one("#scope-confirm", Button)
        confirm.disabled = (
            busy or (not has_target) or bool(self._error) or bool(self._host_error)
        )
        self.query_one("#scope-correct", Button).disabled = busy or self._confirm_only
        self.query_one("#scope-cancel", Button).disabled = busy
        self.query_one("#scope-correction", Input).disabled = busy or self._confirm_only

    def _post_action(self, action: str, correction: str = "") -> None:
        if self._compiling or self._resolving_hosts:
            return  # 编译/解析中按钮虽禁用,快捷键/消息路径同样拦一道
        has_target = (self._compilation is not None) or self._confirm_only
        if action == "confirm" and (
            (not has_target) or self._error or self._host_error
        ):
            return  # 无合法产物可确认
        if action == "correct":
            if self._confirm_only:
                return
            if not correction.strip():
                self._hint = "先填修正意见再点「按修正重编译」"
                self._redraw()
                return
        self.post_message(ScopeCardAction(action, correction.strip()))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button_id = event.button.id
        if button_id == "scope-confirm":
            self._post_action("confirm")
        elif button_id == "scope-correct":
            correction = self.query_one("#scope-correction", Input).value
            self._post_action("correct", correction)
        elif button_id == "scope-cancel":
            self._post_action("cancel")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        # 修正框内回车 = 按修正重编译(D4:不经过主输入坞)
        event.stop()
        if event.input.id == "scope-correction":
            self._post_action("correct", event.value)

    def action_cancel(self) -> None:
        self._post_action("cancel")


# ---------------------------------------------------------------------------
# 模型选择器卡(/model 交互选择与自定义模型 ID 输入)
# ---------------------------------------------------------------------------


class ModelPickerAction(Message):
    """模型选择器回传给 MainScreen 的动作。"""

    def __init__(self, action: str, value: str = "") -> None:
        super().__init__()
        self.action = action
        self.value = value


class ModelOptionItem(ListItem):
    """模型选择列表单条候选项(`kind`: 'model' 或 'profile')。"""

    def __init__(self, kind: str, value: str, label: str) -> None:
        super().__init__(Label(label, markup=False))
        self.kind = kind
        self.value = value


class ModelPickerCard(Vertical):
    """内联交互式模型/profile 选择卡;支持方向键选择、自定义输入与 Esc 取消。"""

    BINDINGS = [Binding("escape", "cancel", "取消", show=False)]

    def __init__(self) -> None:
        super().__init__(id="modelcard")
        self.mounted_event = asyncio.Event()

    def on_mount(self) -> None:
        self.mounted_event.set()

    def compose(self):
        yield Static("模型与 Profile 选择", id="model-card-title")
        yield Static(
            "正在读取本地与后端模型列表…", id="model-card-status", markup=False
        )
        yield ListView(id="model-list")
        yield Input(
            placeholder="或直接输入模型 ID / @profile 回车切换",
            id="model-custom-input",
        )
        with Horizontal(id="model-card-buttons"):
            yield Button("切换", id="model-apply", variant="primary")
            yield Button("取消", id="model-cancel")

    async def set_options(
        self, options: list[tuple[str, str, str]], *, status: str
    ) -> None:
        self.query_one("#model-card-status", Static).update(status)
        lv = self.query_one("#model-list", ListView)
        await lv.clear()
        if options:
            await lv.extend(
                ModelOptionItem(kind, value, label) for kind, value, label in options
            )
            lv.index = 0

    def _emit_selection(self, item: ModelOptionItem) -> None:
        action = "select_profile" if item.kind == "profile" else "select_model"
        self.post_message(ModelPickerAction(action, item.value))

    def _emit_raw(self, raw: str) -> None:
        cleaned = raw.strip()
        if not cleaned:
            return
        if cleaned.startswith("@") and len(cleaned) > 1:
            self.post_message(ModelPickerAction("select_profile", cleaned[1:].strip()))
        else:
            self.post_message(ModelPickerAction("select_model", cleaned))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        event.stop()
        if isinstance(event.item, ModelOptionItem):
            self._emit_selection(event.item)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "model-custom-input":
            event.stop()
            self._emit_raw(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "model-cancel":
            self.action_cancel()
            return
        if event.button.id == "model-apply":
            custom = self.query_one("#model-custom-input", Input).value.strip()
            if custom:
                self._emit_raw(custom)
                return
            child = self.query_one("#model-list", ListView).highlighted_child
            if isinstance(child, ModelOptionItem):
                self._emit_selection(child)

    def action_cancel(self) -> None:
        self.post_message(ModelPickerAction("cancel", ""))


# ---------------------------------------------------------------------------
# 输入坞:斜杠命令补全 + 输入框(Q4 双通道)
# ---------------------------------------------------------------------------

#: 斜杠命令表;描述进补全候选与 /help。
SLASH_COMMANDS: list[tuple[str, str]] = [
    ("/help", "命令与快捷键帮助"),
    ("/tasks", "任务列表(新建/恢复/只读查看)"),
    ("/findings", "只读成果与发现工作台(过滤/证据/复现)"),
    ("/verify-finding", "操作员确认发现/凭证为 verified(落审计链)"),
    ("/pause", "暂停 agent(turn 边界生效)"),
    ("/resume", "继续运行"),
    ("/finish", "正常结束当前任务(停派发并出结项摘要)"),
    ("/kill", "kill switch(二次确认)"),
    ("/jobs", "列出后台 job"),
    ("/sessions", "列出 PTY 会话"),
    ("/status", "run 状态与索引摘要"),
    ("/budget", "查看/显式修改总预算"),
    ("/model", "查看/切换模型或 profile"),
    ("/theme", "查看主题来源或切换 auto|light|dark"),
    ("/target", "查看/设定授权目标(-t)"),
    ("/scope", "查看/启用可选 scope 护栏"),
    ("/exit", "退出 TUI(若任务仍在跑将触发 kill)"),
]


class CompletionItem(ListItem):
    """一条补全候选;``command`` 为接受后填入输入框的命令名。"""

    def __init__(self, command: str, description: str) -> None:
        super().__init__(Label(f"{command}  {description}"))
        self.command = command


_DEFAULT_INPUT_HINT = (
    "Enter 发送 · Ctrl+J 换行 · ↑/↓ 历史 · Esc 取消草稿(Ctrl+R 恢复)"
)

_TEXTAREA_REBOUND_ACTIONS = {
    "cut": "super+x",
    "copy": "super+c",
    "delete_right": "delete",
}


def _textarea_bindings_without_safety() -> list[Binding]:
    """保留 TextArea 编辑键位,移除 ctrl+c/ctrl+x/ctrl+d 让安全与退出快捷键优先。"""
    cleaned: list[Binding] = []
    for b in TextArea.BINDINGS:
        rebound_key = _TEXTAREA_REBOUND_ACTIONS.get(b.action)
        if rebound_key is not None:
            cleaned.append(
                Binding(
                    rebound_key,
                    b.action,
                    b.description,
                    show=b.show,
                    key_display=b.key_display,
                    priority=b.priority,
                    tooltip=b.tooltip,
                    id=b.id,
                    system=b.system,
                    group=b.group,
                )
            )
        elif b.key not in ("ctrl+c", "ctrl+x", "ctrl+d"):
            cleaned.append(b)
    cleaned.append(Binding("ctrl+r", "restore_draft", "恢复草稿", show=False))
    return cleaned


class PromptTextArea(TextArea):
    """共享多行输入底座(R19-A):Enter 提交、Ctrl+J/Shift+Enter 换行、
    粘贴只插入不提交。
    """

    BINDINGS = _textarea_bindings_without_safety()

    class Submitted(Message):
        """显式提交当前缓冲区文本。"""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    class PasteNotice(Message):
        """bracketed paste 只入缓冲区不自动发送的通知。"""

        def __init__(self, lines: int, chars: int) -> None:
            super().__init__()
            self.lines = lines
            self.chars = chars

    class DraftStateChanged(Message):
        """草稿取消/恢复提示状态通知。"""

        def __init__(self, kind: str, text: str = "") -> None:
            super().__init__()
            self.kind = kind
            self.text = text

    def __init__(
        self,
        *,
        id: str,
        placeholder: str = "",
        min_rows: int = 1,
        max_rows: int = 5,
        border_rows: int = 0,
        allow_empty_submit: bool = False,
    ) -> None:
        super().__init__(
            text="",
            soft_wrap=True,
            tab_behavior="focus",
            show_cursor=True,
            show_line_numbers=False,
            compact=True,
            highlight_cursor_line=False,
            placeholder=placeholder,
            id=id,
        )
        self._min_rows = min_rows
        self._max_rows = max_rows
        self._border_rows = border_rows
        self._allow_empty_submit = allow_empty_submit
        self._cancelled_draft: str | None = None
        self._last_line_count = 1
        self._sync_height()

    @property
    def value(self) -> str:
        return self.text

    @value.setter
    def value(self, text: str) -> None:
        normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
        if self.text != normalized:
            self.load_text(normalized)
        self._sync_height()
        self.action_end()

    @property
    def cancelled_draft(self) -> str | None:
        return self._cancelled_draft

    def action_end(self) -> None:
        self.move_cursor(self.document.end)

    def _sync_height(self) -> None:
        lines = max(1, int(self.document.line_count))
        self._last_line_count = lines
        clamped = max(self._min_rows, min(self._max_rows, lines))
        self.styles.height = clamped + self._border_rows

    def _submit_now(self) -> None:
        text = self.text.strip()
        if not text and not self._allow_empty_submit:
            return
        self._cancelled_draft = None
        if self.text:
            self.load_text("")
        self._sync_height()
        self.post_message(self.Submitted(text))

    def cancel_draft(self) -> str | None:
        """清空未发送草稿并暂存以便 Ctrl+R / Ctrl+Z 恢复。"""
        if not self.text:
            return None
        draft = self.text
        self._cancelled_draft = draft
        self.replace("", (0, 0), self.document.end, maintain_selection_offset=False)
        self._sync_height()
        self.post_message(self.DraftStateChanged("cancelled", draft))
        return draft

    def action_restore_draft(self) -> None:
        """Ctrl+R: 恢复最近取消的未发送草稿。"""
        if not self._cancelled_draft:
            return
        restored = self._cancelled_draft
        self.replace(
            restored, (0, 0), self.document.end, maintain_selection_offset=False
        )
        self._sync_height()
        self.action_end()
        self.post_message(self.DraftStateChanged("restored", restored))

    def undo(self) -> None:
        """规避 Textual `_undo_batch` 先刷新滚动条再恢复选区导致的越界。"""
        if getattr(self.history, "_undo_stack", None):
            self.selection = Selection.cursor((0, 0))
        super().undo()
        self._sync_height()

    def redo(self) -> None:
        """规避 Textual `_redo_batch` 先刷新滚动条再更新选区导致的越界。"""
        if getattr(self.history, "_redo_stack", None):
            self.selection = Selection.cursor((0, 0))
        super().redo()
        self._sync_height()

    async def _on_paste(self, event: events.Paste) -> None:
        """粘贴保护: stop 冒泡防重复粘贴,规范换行后只进缓冲区,绝不自动发送。"""
        event.stop()
        event.prevent_default()
        if self.disabled or self.read_only:
            return
        normalized = event.text.replace("\r\n", "\n").replace("\r", "\n")
        if not normalized:
            return
        if result := self._replace_via_keyboard(normalized, *self.selection):
            self.move_cursor(result.end_location)
        self._sync_height()
        self.post_message(
            self.PasteNotice(normalized.count("\n") + 1, len(normalized))
        )

    async def _on_key(self, event: events.Key) -> None:
        if event.key in ("ctrl+j", "shift+enter", "alt+enter"):
            event.stop()
            event.prevent_default()
            self.insert("\n")
            self._sync_height()
            return
        if event.key == "enter":
            event.stop()
            event.prevent_default()
            self._submit_now()
            return
        await super()._on_key(event)
        if self.document.line_count != self._last_line_count:
            self._sync_height()


class LandingPromptInput(PromptTextArea):
    """迎宾首屏主输入框(与主屏共用多行/粘贴保护/草稿取消恢复契约)。"""

    def __init__(self) -> None:
        super().__init__(
            id="landing-input",
            placeholder="Describe what to test, or name a target...",
            min_rows=1,
            max_rows=4,
            border_rows=0,
            allow_empty_submit=True,
        )


class CommandInput(PromptTextArea):
    """底部多行输入框:补全接管 ↑/↓/Tab/Enter/Esc;无补全时首/末行 ↑/↓ 翻内存历史。"""

    def __init__(self) -> None:
        super().__init__(
            id="input",
            placeholder="输入目标或对话开始(/ 查看命令;Ctrl+J 换行)",
            min_rows=1,
            max_rows=5,
            border_rows=2,
            allow_empty_submit=False,
        )
        #: 由 InputDock 挂载时注入;弹层可见时按键先给弹层。
        self.dock: InputDock | None = None

    async def _on_key(self, event: events.Key) -> None:
        dock = self.dock
        if dock is not None and dock.popup_visible:
            if event.key == "up":
                dock.move_highlight(-1)
            elif event.key == "down":
                dock.move_highlight(1)
            elif event.key == "tab":
                dock.accept_highlight()
            elif event.key == "escape":
                dock.hide_popup()
            elif event.key == "enter" and not dock.exact_command(self.value):
                dock.accept_highlight()
            else:
                await super()._on_key(event)
                return
            event.stop()
            event.prevent_default()
            return

        if dock is not None and event.key in ("alt+up", "alt+down"):
            delta = -1 if event.key == "alt+up" else 1
            if dock.navigate_history(delta):
                event.stop()
                event.prevent_default()
                return

        if dock is not None and event.key == "up" and self.cursor_location[0] == 0:
            if dock.navigate_history(-1):
                event.stop()
                event.prevent_default()
                return

        if (
            dock is not None
            and event.key == "down"
            and dock.browsing_history
            and self.cursor_location[0] >= self.document.line_count - 1
        ):
            if dock.navigate_history(1):
                event.stop()
                event.prevent_default()
                return

        await super()._on_key(event)


class InputDock(Vertical):
    """输入坞:补全弹层(上) + 多行输入框(中) + 键位/草稿提示条(下)。

    - 弹层规则:单行值以 ``/`` 开头且不含空格时按前缀过滤展示;多行不误触发。
    - 会话历史仅存本实例内存(上限 200 条),绝不写共享 config.json。
    """

    MAX_HISTORY = 200

    class Submitted(Message):
        """操作员显式提交了文本(单行斜杠命令或普通多行任务/插话)。"""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    def __init__(self) -> None:
        super().__init__(id="inputdock")
        self.popup_visible = False
        self._history: list[str] = []
        self._history_index: int | None = None
        self._history_stash: str = ""
        self._hint_override: str = ""

    def compose(self):
        yield ListView(id="completion")
        yield CommandInput()
        yield Static(_DEFAULT_INPUT_HINT, id="input-hint", markup=False)

    def on_mount(self) -> None:
        popup = self.popup
        popup.display = False
        self.input_box.dock = self

    @property
    def input_box(self) -> CommandInput:
        return self.query_one("#input", CommandInput)

    @property
    def popup(self) -> ListView:
        return self.query_one("#completion", ListView)

    @property
    def hint_bar(self) -> Static:
        return self.query_one("#input-hint", Static)

    @property
    def browsing_history(self) -> bool:
        return self._history_index is not None

    @staticmethod
    def exact_command(value: str) -> bool:
        """单行输入是否已是一条完整命令(多行带 '/' 不按斜杠命令截胡)。"""
        if "\n" in value:
            return False
        head = value.strip().split(maxsplit=1)[0] if value.strip() else ""
        return any(head == command for command, _ in SLASH_COMMANDS)

    def _update_hint(self, text: str | None = None) -> None:
        if text is not None:
            self._hint_override = text
        if self._hint_override:
            display_hint = self._hint_override
        else:
            current = self.input_box.text
            if "\n" in current:
                line_n = self.input_box.document.line_count
                display_hint = (
                    f"多行草稿({line_n} 行,未发送)· Enter 发送 / "
                    "Ctrl+J 换行 / Esc 取消"
                )
            else:
                display_hint = _DEFAULT_INPUT_HINT
        try:
            self.hint_bar.update(display_hint)
        except NoMatches:
            return

    def navigate_history(self, delta: int) -> bool:
        """在会话内存历史间往返(保留未发草稿暂存)。"""
        if not self._history:
            return False
        box = self.input_box
        if self._history_index is None:
            if delta >= 0:
                return False
            self._history_stash = box.value
            self._history_index = len(self._history) - 1
            box.value = self._history[self._history_index]
            self._update_hint(
                f"历史 {self._history_index + 1}/{len(self._history)} · ↓ 返回草稿"
            )
            return True
        next_idx = self._history_index + delta
        if next_idx < 0:
            self._history_index = 0
            return True
        if next_idx >= len(self._history):
            self._history_index = None
            box.value = self._history_stash
            self._hint_override = ""
            self._update_hint()
            return True
        self._history_index = next_idx
        box.value = self._history[next_idx]
        self._update_hint(
            f"历史 {self._history_index + 1}/{len(self._history)} · ↑/↓ 浏览"
        )
        return True

    def cancel_draft(self) -> bool:
        """Esc 取消当前未发送草稿并给出恢复指引。"""
        cancelled = self.input_box.cancel_draft()
        if cancelled is None:
            return False
        self._history_index = None
        self._history_stash = ""
        self.hide_popup()
        return True

    async def on_text_area_changed(self, event: TextArea.Changed) -> None:
        if event.text_area.id != "input":
            return
        value = event.text_area.text
        self._hint_override = ""
        self._update_hint()
        if (
            "\n" not in value
            and value.startswith("/")
            and " " not in value.strip()
            and not self.exact_command(value)
        ):
            matches = [
                (command, description)
                for command, description in SLASH_COMMANDS
                if command.startswith(value)
            ]
            if matches:
                await self._show_popup(matches)
                return
        self.hide_popup()

    def on_prompt_text_area_paste_notice(
        self, msg: PromptTextArea.PasteNotice
    ) -> None:
        msg.stop()
        self._update_hint(
            f"已粘贴 {msg.lines} 行 / {msg.chars} 字(未发送)· "
            "Enter 发送 / Ctrl+J 换行 / Esc 取消"
        )

    def on_prompt_text_area_draft_state_changed(
        self, msg: PromptTextArea.DraftStateChanged
    ) -> None:
        msg.stop()
        if msg.kind == "cancelled":
            self._update_hint("已取消草稿(按 Ctrl+R 或 Ctrl+Z 恢复)")
        elif msg.kind == "restored":
            self._update_hint("已恢复取消的草稿(未发送)· Enter 发送")

    async def _show_popup(self, matches: list[tuple[str, str]]) -> None:
        # clear/extend 返回 AwaitComplete:await 后子节点才真实就位,
        # index 高亮才不落空(快速连续打字时消息泵串行处理,无乱序)。
        popup = self.popup
        await popup.clear()
        await popup.extend(
            CompletionItem(command, description)
            for command, description in matches
        )
        popup.index = 0
        popup.display = True
        self.popup_visible = True

    def hide_popup(self) -> None:
        self.popup.display = False
        self.popup_visible = False

    def move_highlight(self, delta: int) -> None:
        popup = self.popup
        count = len(popup.children)
        if count:
            popup.index = ((popup.index or 0) + delta) % count

    def accept_highlight(self) -> None:
        item = self.popup.highlighted_child
        if isinstance(item, CompletionItem):
            input_box = self.input_box
            input_box.value = item.command
            input_box.action_end()
        self.hide_popup()

    def on_prompt_text_area_submitted(
        self, msg: PromptTextArea.Submitted
    ) -> None:
        msg.stop()
        self.hide_popup()
        text = msg.text.strip()
        self._history_index = None
        self._history_stash = ""
        self._hint_override = ""
        self._update_hint()
        if text:
            if not self._history or self._history[-1] != text:
                self._history.append(text)
                if len(self._history) > self.MAX_HISTORY:
                    del self._history[0]
            self.post_message(self.Submitted(text))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if isinstance(event.item, CompletionItem):
            self.input_box.value = event.item.command
            self.input_box.action_end()
            self.hide_popup()
            self.input_box.focus()


class KillConfirmBar(Static):
    """kill 二次确认条(Ctrl-X/Ctrl-C 第一次按下时出现;红色,文字明示)。"""

    def __init__(self) -> None:
        super().__init__(
            "⚠ 再次按 Ctrl-X 确认 KILL:立即中断当前 turn、杀全部活动 job、"
            "写 kill_switch 审计 · Esc 取消",
            id="killbar",
        )
        self.display = False


class TerminalAction(Message):
    """R18-B 终态摘要条上的只读导航动作(result / tasks)。"""

    def __init__(self, action: str) -> None:
        super().__init__()
        self.action = action


class TerminalSummaryBar(Vertical):
    """R18-B 终态四维摘要与统一成果屏导航条(复用 TaskResultScreen 与 /tasks)。"""

    def __init__(self) -> None:
        super().__init__(id="terminal-bar")
        self.display = False

    def compose(self):
        yield Static("", id="terminal-summary-text", markup=False)
        with Horizontal(id="terminal-actions"):
            yield Button("查看结项成果", id="btn-terminal-result", variant="primary")
            yield Button("打开任务列表 (/tasks)", id="btn-terminal-tasks")

    def show_summary(self, view: TerminalSummaryView) -> None:
        self.set_class(view.tone == "ok", "ok")
        self.set_class(view.tone == "warn", "warn")
        self.set_class(view.tone == "fail", "fail")
        self.query_one("#terminal-summary-text", Static).update(view.text)
        self.query_one("#btn-terminal-result", Button).disabled = (
            not view.can_open_result
        )
        self.display = True

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        btn_id = event.button.id
        if btn_id == "btn-terminal-result":
            self.post_message(TerminalAction("result"))
        elif btn_id == "btn-terminal-tasks":
            self.post_message(TerminalAction("tasks"))
