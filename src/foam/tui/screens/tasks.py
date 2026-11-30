"""R15 任务统一入口屏幕:新建 / 恢复 / 只读查看结果。

本模块严格保持只读浏览与列表发现零副作用:
- 列表渲染只复用 R13 ``collect_status``(不建锁、不调 ``Engagement.open``);
- 不将 Enter 隐式绑定到恢复动作,确保三种动作边界清晰;
- 只读结果屏仅读取 ``load_task_result_ro`` 快照,不启动 LLM 或写者锁。
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.screen import Screen
from textual.widgets import Button, Label, ListItem, ListView, Static

from foam.tasks import (
    TaskDiscoveryResult,
    TaskEntry,
    TaskResultSnapshot,
    discover_tasks,
    load_task_result_ro,
)

if TYPE_CHECKING:
    from foam.tui.app import TuiApp

logger = logging.getLogger(__name__)


def _format_task_row(entry: TaskEntry) -> str:
    if entry.corrupt:
        return f"[损坏] {entry.name} · {entry.diagnostic}"
    mode_tag = entry.guard_mode or "unknown"
    target_desc = (
        ",".join(entry.targets)
        if entry.targets
        else (entry.objective or "(无目标描述)")
    )
    if len(target_desc) > 32:
        target_desc = target_desc[:29] + "..."
    last_at = entry.last_activity_at[:19] if entry.last_activity_at else "(未知时间)"
    running_tag = " [运行中]" if entry.is_running_hint else ""
    return (
        f"[{entry.run_state}/{entry.liveness}] {entry.name} · "
        f"{mode_tag} · {target_desc} · {last_at}{running_tag}"
    )


def _format_task_detail(entry: TaskEntry) -> str:
    mode_desc = {
        "scope_guard": "scope_guard(已启用参数级硬护栏)",
        "target_only": "target_only(未启用参数级硬护栏)",
    }.get(entry.guard_mode or "", "unknown(未知)")
    lines = [
        f"目录: {entry.root}",
        f"目标(objective): {entry.objective or '(未知)'}",
        "关注目标(targets): "
        + (", ".join(entry.targets) if entry.targets else "(未设定)"),
        f"护栏模式: {mode_desc}",
    ]
    if entry.scope is not None:
        lines.append(
            f"scope: {entry.scope.get('source') or '(未知)'}"
            f" sha256:{entry.scope.get('sha256') or '(未知)'}"
        )
    elif entry.guard_mode == "target_only":
        lines.append("scope: (未启用,按 Target + Instruction 模式运行)")
    else:
        lines.append("scope: (未知)")

    status_line = f"状态: run_state={entry.run_state} · liveness={entry.liveness}"
    if entry.is_running_hint:
        status_line += " · 检测到对端活动/锁占用(恢复将被 R28 单写者锁拒绝)"
    lines.append(status_line)

    activity = entry.status.last_activity if entry.status else None
    if activity:
        lines.append(
            f"最后活动: {activity.get('at') or '(未知)'}"
            f" ({activity.get('source')}/{activity.get('kind')})"
        )
    else:
        lines.append("最后活动: (未知)")

    counts = entry.counts
    shown_counts = "/".join(
        str(counts[k]) if counts.get(k) is not None else "unknown"
        for k in ("vulns", "creds", "loot")
    )
    lines.append(f"成果统计(发现/凭证/loot): {shown_counts}")
    if entry.diagnostic:
        lines.append(f"诊断: {entry.diagnostic}")
    return "\n".join(lines)


class TaskListItem(ListItem):
    """任务列表单行条目(持有只读 TaskEntry,不覆写 Widget.name)。"""

    def __init__(self, entry: TaskEntry) -> None:
        super().__init__(Label(_format_task_row(entry), markup=False))
        self.task_entry = entry


class TasksScreen(Screen):
    """新建 / 最近任务 / 恢复 / 只读查看统一入口屏(R15-A/B)。"""

    BINDINGS = [
        Binding("n", "new_task", "新建任务", show=False),
        Binding("r", "resume_task", "恢复任务", show=False),
        Binding("v", "view_result", "只读查看", show=False),
        Binding("f5", "refresh_tasks", "刷新", show=False),
        Binding("escape", "go_back", "返回", show=False),
    ]

    def __init__(
        self,
        roots: Sequence[Path],
        *,
        allow_write_actions: bool = True,
    ) -> None:
        super().__init__()
        self._roots = tuple(roots)
        self._allow_write_actions = allow_write_actions
        self._discovery: TaskDiscoveryResult | None = None
        self.entries: tuple[TaskEntry, ...] = ()
        self._busy = False
        self.mounted_event = asyncio.Event()

    @property
    def tui(self) -> TuiApp:
        return self.app  # type: ignore[return-value]

    def _scan_sync(self) -> TaskDiscoveryResult:
        result = discover_tasks(self._roots)
        self._discovery = result
        self.entries = result.entries
        return result

    def compose(self) -> ComposeResult:
        result = self._scan_sync()
        roots_text = ", ".join(str(r) for r in self._roots) or "(未配置)"
        with Vertical(id="tasks-shell"):
            yield Static(
                f"任务中心(新建 / 最近任务 / 恢复 / 只读查看) · 扫描目录: {roots_text}",
                id="tasks-header",
                markup=False,
            )
            yield Static("", id="tasks-warnings", markup=False)
            yield ListView(
                *(TaskListItem(entry) for entry in result.entries),
                id="tasks-list",
            )
            yield Static(
                "当前目录暂无历史任务;可按 N 新建任务或 Esc 返回。",
                id="tasks-empty",
                markup=False,
            )
            with VerticalScroll(id="tasks-detail-scroll"):
                yield Static("", id="tasks-detail", markup=False)
            yield Static("", id="tasks-feedback", markup=False)
            with Horizontal(id="tasks-actions"):
                yield Button("新建任务 [N]", id="btn-task-new", variant="primary")
                yield Button("恢复任务 [R]", id="btn-task-resume")
                yield Button("只读查看结果 [V]", id="btn-task-readonly")
                yield Button("刷新 [F5]", id="btn-task-refresh")
                yield Button("返回 [Esc]", id="btn-task-back")

    def on_mount(self) -> None:
        self._sync_ui_after_scan()
        lv = self.query_one("#tasks-list", ListView)
        if self.entries:
            lv.focus()
        else:
            self.query_one("#btn-task-new", Button).focus()
        self.mounted_event.set()

    def _sync_ui_after_scan(self) -> None:
        warnings = self._discovery.warnings if self._discovery else ()
        warn_box = self.query_one("#tasks-warnings", Static)
        if warnings:
            warn_box.update("\n".join(warnings))
            warn_box.display = True
        else:
            warn_box.display = False

        lv = self.query_one("#tasks-list", ListView)
        empty = self.query_one("#tasks-empty", Static)
        detail = self.query_one("#tasks-detail", Static)
        has_entries = bool(self.entries)
        lv.display = has_entries
        empty.display = not has_entries
        if has_entries:
            if lv.index is None or lv.index >= len(self.entries):
                lv.index = 0
            selected = self.entries[lv.index]
            detail.update(_format_task_detail(selected))
        else:
            detail.update("未选中任务;选择「新建任务」即可开始。")

    def _selected_entry(self) -> TaskEntry | None:
        try:
            lv = self.query_one("#tasks-list", ListView)
        except NoMatches:
            return None
        idx = lv.index
        if idx is None or idx < 0 or idx >= len(self.entries):
            return None
        return self.entries[idx]

    def _set_feedback(self, text: str) -> None:
        try:
            self.query_one("#tasks-feedback", Static).update(text)
        except NoMatches:
            logger.debug("tasks feedback widget missing: %s", text)

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if event.list_view.id != "tasks-list":
            return
        if isinstance(event.item, TaskListItem):
            self.query_one("#tasks-detail", Static).update(
                _format_task_detail(event.item.task_entry)
            )
            self._set_feedback("")

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id != "tasks-list":
            return
        # Enter 仅刷新详情并提示选择明确动作,绝不隐式触发恢复(AC01)
        if isinstance(event.item, TaskListItem):
            self.query_one("#tasks-detail", Static).update(
                _format_task_detail(event.item.task_entry)
            )
            self._set_feedback(
                "请选择明确动作: [N]新建任务 / [R]恢复任务 / [V]只读查看结果"
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        btn_id = event.button.id
        if btn_id == "btn-task-new":
            self.action_new_task()
        elif btn_id == "btn-task-resume":
            self.action_resume_task()
        elif btn_id == "btn-task-readonly":
            self.action_view_result()
        elif btn_id == "btn-task-refresh":
            self.action_refresh_tasks()
        elif btn_id == "btn-task-back":
            self.action_go_back()

    def action_refresh_tasks(self) -> None:
        self.app.run_worker(self._refresh_async())

    async def _refresh_async(self) -> None:
        result = self._scan_sync()
        lv = self.query_one("#tasks-list", ListView)
        await lv.clear()
        if result.entries:
            await lv.extend(TaskListItem(entry) for entry in result.entries)
        self._sync_ui_after_scan()
        self._set_feedback("任务列表已刷新")

    def action_new_task(self) -> None:
        if self._busy:
            return
        self.app.run_worker(self._new_task_async())

    async def _new_task_async(self) -> None:
        if not self._allow_write_actions:
            self._set_feedback(
                "当前已有活动任务,不能并发新建;可先只读查看或退出当前会话"
            )
            return
        self._busy = True
        try:
            error = await self.tui.start_new_task_from_tasks()
            if error:
                self._set_feedback(error)
        finally:
            self._busy = False

    def action_resume_task(self) -> None:
        if self._busy:
            return
        if not self._allow_write_actions:
            self._set_feedback(
                "当前已有活动任务,不能并发恢复;可先只读查看或退出当前会话"
            )
            return
        entry = self._selected_entry()
        if entry is None:
            self._set_feedback("当前没有选中的可恢复任务")
            return
        if entry.corrupt:
            self._set_feedback(f"已拒绝恢复损坏任务:{entry.diagnostic}")
            return
        self.app.run_worker(self._resume_async(entry.root))

    async def _resume_async(self, root: Path) -> None:
        self._busy = True
        try:
            error = await self.tui.resume_task_from_tasks(root)
            if error:
                self._set_feedback(error)
        finally:
            self._busy = False

    def action_view_result(self) -> None:
        entry = self._selected_entry()
        if entry is None:
            self._set_feedback("当前没有可只读查看的任务")
            return
        self.app.run_worker(self.app.push_screen(TaskResultScreen(entry.root)))

    def action_go_back(self) -> None:
        self.app.run_worker(self._go_back_async())

    async def _go_back_async(self) -> None:
        await self.tui.close_tasks_screen()


def _format_ro_meta(snap: TaskResultSnapshot) -> str:
    st = snap.status
    mode_desc = {
        "scope_guard": "scope_guard(已启用参数级硬护栏)",
        "target_only": "target_only(未启用参数级硬护栏)",
    }.get(st.guard_mode or "", "unknown")
    online_desc = (
        "进程活性:对端心跳过期前仍在线(当前为只读快照,不抢写锁)"
        if st.liveness == "alive"
        else "进程在线状态:已结束或离线(不渲染假在线)"
    )
    lines = [
        f"目录: {snap.root}",
        f"运行结局: {st.run_state} · 活性(R13): {st.liveness}",
        online_desc,
        snap.prior_sessions_note,
        f"目标(objective): {st.objective or '(未知)'}",
        "关注目标(targets): "
        + (", ".join(st.targets) if st.targets else "(未设定)"),
        f"护栏模式: {mode_desc}",
    ]
    if st.scope is not None:
        lines.append(
            f"scope: {st.scope.get('source') or '(未知)'}"
            f" sha256:{st.scope.get('sha256') or '(未知)'}"
        )
    elif st.guard_mode == "target_only":
        lines.append("scope: (未启用,Target + Instruction 模式)")
    else:
        lines.append("scope: (未知)")
    if st.last_activity:
        lines.append(
            f"最近活动: {st.last_activity.get('at') or '(未知)'}"
            f" ({st.last_activity.get('source')}/{st.last_activity.get('kind')})"
        )
    if st.budget is not None:
        lines.append(
            "结项预算快照: " + json.dumps(st.budget, ensure_ascii=False, sort_keys=True)
        )
    created = st.created_at or "(未知)"
    closed = st.closed_at or "(未结项)"
    lines.append(f"创建时间: {created} · 结项时间: {closed}")
    return "\n".join(lines)


def _format_ro_findings(snap: TaskResultSnapshot) -> str:
    if not snap.index_available:
        counts = snap.status.counts
        return (
            "只读索引不可用(缺 index.sqlite 或存在热日志;未触发写迁移)\n"
            f"状态计数(发现/凭证/loot): {counts.get('vulns')}/"
            f"{counts.get('creds')}/{counts.get('loot')}"
        )
    lines = [
        f"主机 {len(snap.hosts)} · 发现 {len(snap.vulns)} · "
        f"凭证 {len(snap.creds)} · loot {len(snap.loot)}"
    ]
    if snap.hosts:
        lines.append("主机:")
        for h in snap.hosts[:20]:
            host_name = f" ({h['hostname']})" if h.get("hostname") else ""
            lines.append(f"  - {h.get('ip')}{host_name}")
    if snap.vulns:
        lines.append("发现:")
        for v in snap.vulns[:30]:
            ev = f" · 证据:{v['evidence_path']}" if v.get("evidence_path") else ""
            lines.append(
                f"  - [{v.get('verification_status')}] "
                f"{v.get('host') or '?'} {v.get('kind')}: {v.get('title')}{ev}"
            )
    if snap.creds:
        lines.append("凭证(只读视图已脱敏):")
        for c in snap.creds[:30]:
            lines.append(
                f"  - [{c.get('verification_status')}] "
                f"{c.get('host') or '?'} {c.get('username')}:{c.get('masked_value')}"
                f" (来源:{c.get('source') or '未知'})"
            )
    if snap.loot:
        lines.append("loot:")
        for item in snap.loot[:20]:
            lines.append(
                f"  - {item.get('path')} ({item.get('kind') or 'file'}, "
                f"{item.get('size_bytes') or 0}B)"
            )
    return "\n".join(lines)


class TaskResultScreen(Screen):
    """R15-C 严格只读结果浏览屏(零写入/零锁/零 LLM)。"""

    BINDINGS = [Binding("escape", "go_back", "返回", show=False)]

    def __init__(
        self, root: Path, *, back_label: str = "返回任务列表 [Esc]"
    ) -> None:
        super().__init__()
        self._root = Path(root)
        self._back_label = back_label
        self.mounted_event = asyncio.Event()

    def compose(self) -> ComposeResult:
        with Vertical(id="result-shell"):
            yield Static(
                f"[只读结果视图] {self._root} · 未持写者锁 · 未修改目录文件 · "
                "未启动 LLM",
                id="result-banner",
                markup=False,
            )
            with VerticalScroll(id="result-scroll"):
                yield Static("", id="result-meta", markup=False)
                yield Static("", id="result-chain", markup=False)
                yield Static("", id="result-findings", markup=False)
                yield Static("", id="result-summary", markup=False)
                yield Static("", id="result-timeline", markup=False)
            with Horizontal(id="result-actions"):
                yield Button(self._back_label, id="btn-result-back")

    def on_mount(self) -> None:
        snap = load_task_result_ro(self._root)
        self.query_one("#result-meta", Static).update(_format_ro_meta(snap))
        chain_lines = [
            f"审计链状态: {snap.chain_state} · {snap.chain_detail}",
            f"说明: {snap.anchor_note}",
        ]
        if snap.warnings:
            chain_lines.append("只读读取告警: " + "; ".join(snap.warnings))
        self.query_one("#result-chain", Static).update("\n".join(chain_lines))
        self.query_one("#result-findings", Static).update(_format_ro_findings(snap))

        summary_parts = []
        if snap.summary_text:
            summary_parts.append(f"=== 结项摘要 ({snap.summary_name}) ===")
            summary_parts.append(snap.summary_text)
        else:
            summary_parts.append("=== 结项摘要 ===\n(无结项摘要)")
        if snap.notes_text:
            summary_parts.append("=== ENGAGEMENT.md ===")
            summary_parts.append(snap.notes_text)
        self.query_one("#result-summary", Static).update("\n\n".join(summary_parts))

        if snap.timeline_lines:
            tl_text = "=== 最近审计时间线 ===\n" + "\n".join(snap.timeline_lines)
        else:
            tl_text = "=== 最近审计时间线 ===\n(无审计时间线记录)"
        self.query_one("#result-timeline", Static).update(tl_text)
        self.query_one("#btn-result-back", Button).focus()
        self.mounted_event.set()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-result-back":
            event.stop()
            self.action_go_back()

    def action_go_back(self) -> None:
        self.app.run_worker(self._pop_back())

    async def _pop_back(self) -> None:
        if len(self.app.screen_stack) > 1:
            await self.app.pop_screen()
