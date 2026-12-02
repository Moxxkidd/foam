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
from textual.widgets import Button, Input, Label, ListItem, ListView, Static

from foam.findings import (
    CRED_MASK_EXPORT_NOTE,
    DEFAULT_PAGE_SIZE,
    EvidencePreview,
    FindingDetail,
    FindingsFilter,
    FindingsPage,
    FindingSummary,
    get_finding_detail_ro,
    load_audit_context_ro,
    query_findings_ro,
)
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
                yield Button("新建[N]", id="btn-task-new", variant="primary")
                yield Button("恢复[R]", id="btn-task-resume")
                yield Button("查看[V]", id="btn-task-readonly")
                yield Button("刷新[F5]", id="btn-task-refresh")
                yield Button("返回[Esc]", id="btn-task-back")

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
    totals = snap.category_totals
    total_hosts = totals.get("hosts", len(snap.hosts))
    total_vulns = totals.get("vulns", len(snap.vulns))
    total_creds = totals.get("creds", len(snap.creds))
    total_loot = totals.get("loot", len(snap.loot))
    v_breakdown = snap.verification_summary.get("vulns") or {}
    c_breakdown = snap.verification_summary.get("creds") or {}
    lines = [
        f"全库真实计数 · 主机 {total_hosts} · 发现 {total_vulns} "
        f"(已核验 {v_breakdown.get('verified', 0)}/待核验 "
        f"{v_breakdown.get('unverified', 0)}/未知 {v_breakdown.get('unknown', 0)}) · "
        f"凭证 {total_creds} (已核验 {c_breakdown.get('verified', 0)}/待核验 "
        f"{c_breakdown.get('unverified', 0)}/未知 {c_breakdown.get('unknown', 0)}) · "
        f"loot {total_loot}"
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
        lines.append(f"凭证({CRED_MASK_EXPORT_NOTE}):")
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


_CAT_LABELS: dict[str, str] = {
    "vulns": "发现",
    "creds": "凭证",
    "hosts": "主机",
    "loot": "Loot",
}
_STATUS_CYCLE: tuple[str, ...] = ("", "unverified", "verified", "unknown")


def _format_finding_row(item: FindingSummary) -> str:
    if item.category == "vulns":
        return (
            f"[{item.verification_status}] {item.host or '-'} "
            f"{item.kind} · {item.title}"
        )
    if item.category == "creds":
        return (
            f"[{item.verification_status}] {item.host or '-'} "
            f"{item.username}:{item.masked_secret} ({item.source})"
        )
    if item.category == "hosts":
        return f"{item.host} ({item.hostname})" if item.hostname else item.host
    size_desc = f"{item.size_bytes}B" if item.size_bytes is not None else "?B"
    return f"{item.title} ({item.kind}, {size_desc})"


def _format_finding_detail(
    detail: FindingDetail | None, fallback: FindingSummary | None
) -> str:
    if fallback is None:
        return "未选中记录;可切换分类或重置筛选条件。"
    s = detail.summary if detail is not None else fallback
    lines = [
        f"ID: {s.record_id} · 目标: {s.host or '(无主机关联)'} · 类别: {s.kind}",
        f"标题: {s.title}",
        f"severity: {s.severity} · confidence: {s.confidence} · "
        f"verification_status: {s.verification_status}",
        f"来源: {s.source} · 观测时间: {s.observed_at or '(未知)'}",
        f"状态边界说明: {detail.export_note if detail else CRED_MASK_EXPORT_NOTE}",
    ]
    if s.category == "creds":
        lines.append(
            f"凭证(默认脱敏): {s.username}:{s.masked_secret} · "
            f"sensitive={s.sensitive}"
        )
    if s.reproduction:
        lines.append(f"复现步骤: {s.reproduction}")
    if s.category == "loot":
        lines.append(
            f"文件大小: {s.size_bytes if s.size_bytes is not None else '?'} 字节 · "
            f"登记 sha256: {s.sha256[:12] if s.sha256 else '(无快照)'}"
        )
        if s.note:
            lines.append(f"备注: {s.note}")

    if detail is not None:
        lines.append("")
        if detail.evidence_previews:
            lines.append(f"证据引用 ({len(detail.evidence_previews)} 项):")
            for idx, ev in enumerate(detail.evidence_previews):
                lines.append(
                    f"  [{idx + 1}] ({ev.status}/{ev.manifest_status}) "
                    f"{ev.ref} · {ev.diagnostic}"
                )
        else:
            lines.append("证据引用: (未登记证据路径)")

        lines.append("")
        if detail.verification_history:
            lines.append("操作员核验审计:")
            lines.extend(f"  - {line}" for line in detail.verification_history)
        else:
            lines.append("操作员核验审计: (尚无 /verify-finding 人工核验记录)")

        lines.append("")
        if detail.linked_commands:
            lines.append(f"关联命令/会话与时间线 ({len(detail.linked_commands)} 条):")
            for cmd in detail.linked_commands[-6:]:
                lines.append(f"  - {cmd.summary}")
        else:
            lines.append("关联命令/会话与时间线: (无直接匹配审计记录)")
        if detail.warnings:
            lines.append("详情读取告警: " + "; ".join(detail.warnings))
    return "\n".join(lines)


def _format_evidence_preview(
    previews: tuple[EvidencePreview, ...], index: int
) -> str:
    if not previews:
        return "该记录未附带证据文件引用(按 c 可生成只读纯引用)。"
    safe_idx = index % len(previews)
    ev = previews[safe_idx]
    lines = [
        f"=== 证据只读预览 ({safe_idx + 1}/{len(previews)}): {ev.ref} ===",
        f"状态: {ev.status} · 清单核验: {ev.manifest_status}",
        f"诊断: {ev.diagnostic}",
    ]
    if ev.rel_path:
        lines.append(f"界内规范路径: {ev.rel_path}")
    if ev.content:
        lines.append("--- 内容 ---")
        lines.append(ev.content)
    return "\n".join(lines)


class FindingListItem(ListItem):
    """成果工作台列表单行项。"""

    def __init__(self, summary: FindingSummary) -> None:
        super().__init__(Label(_format_finding_row(summary), markup=False))
        self.summary = summary


class TaskResultScreen(Screen):
    """R15/R17 统一只读成果与发现工作台(零写入/零锁/零 LLM)。"""

    BINDINGS = [
        Binding("1", "select_category('vulns')", "漏洞", show=False),
        Binding("2", "select_category('creds')", "凭证", show=False),
        Binding("3", "select_category('hosts')", "主机", show=False),
        Binding("4", "select_category('loot')", "Loot", show=False),
        Binding("f", "focus_host_filter", "按目标过滤", show=False),
        Binding("s", "cycle_status_filter", "核验状态过滤", show=False),
        Binding("o", "cycle_source_filter", "来源过滤", show=False),
        Binding("x", "reset_filters", "重置过滤", show=False),
        Binding("n", "next_page", "下一页", show=False),
        Binding("p", "prev_page", "上一页", show=False),
        Binding("e", "view_evidence", "预览证据", show=False),
        Binding("v", "next_evidence", "切换证据", show=False),
        Binding("c", "copy_reference", "复制引用", show=False),
        Binding("escape", "go_back", "返回", show=False),
    ]

    def __init__(
        self,
        root: Path,
        *,
        back_label: str = "返回任务列表 [Esc]",
        initial_category: str = "vulns",
        initial_host_filter: str = "",
    ) -> None:
        super().__init__()
        self._root = Path(root)
        self._back_label = back_label
        self._category = (
            initial_category if initial_category in _CAT_LABELS else "vulns"
        )
        self._host_filter = initial_host_filter.strip()
        self._status_filter = ""
        self._source_filter = ""
        self._available_sources: tuple[str, ...] = ()
        self._offset = 0
        self._page: FindingsPage | None = None
        self._current_items: tuple[FindingSummary, ...] = ()
        self._current_detail: FindingDetail | None = None
        self._evidence_index = 0
        self._audit_records: list[dict] = []
        self._expected_hashes: dict[str, str] = {}
        self._audit_warnings: list[str] = []
        self._list_lock = asyncio.Lock()
        self._reload_gen = 0
        self._reloading_list = False
        self._unmounted = False
        self.mounted_event = asyncio.Event()

    def on_unmount(self) -> None:
        self._unmounted = True

    def compose(self) -> ComposeResult:
        with Vertical(id="result-shell"):
            yield Static(
                f"[只读成果与发现工作台] {self._root} · 未持写者锁 · 未修改目录文件 · "
                "未启动 LLM",
                id="result-banner",
                markup=False,
            )
            with Vertical(id="findings-toolbar"):
                with Horizontal(id="findings-cat-row"):
                    yield Button("[1]发现", id="btn-cat-vulns", classes="compact-btn")
                    yield Button("[2]凭证", id="btn-cat-creds", classes="compact-btn")
                    yield Button("[3]主机", id="btn-cat-hosts", classes="compact-btn")
                    yield Button("[4]Loot", id="btn-cat-loot", classes="compact-btn")
                with Horizontal(id="findings-filter-row"):
                    yield Input(
                        value=self._host_filter,
                        placeholder="目标IP [f]过滤 回车确认",
                        id="filter-host",
                    )
                    yield Button(
                        "状态:全部 [s]",
                        id="btn-filter-status",
                        classes="compact-btn",
                    )
                    yield Button(
                        "来源:全部 [o]",
                        id="btn-filter-source",
                        classes="compact-btn",
                    )
                    yield Button(
                        "重置 [x]", id="btn-filter-reset", classes="compact-btn"
                    )
            with Horizontal(id="findings-pager"):
                yield Button("◀ 上页 [p]", id="btn-page-prev", classes="compact-btn")
                yield Static("加载中…", id="findings-page-info", markup=False)
                yield Button("下页 [n] ▶", id="btn-page-next", classes="compact-btn")
            with Horizontal(id="findings-workbench"):
                with Vertical(id="findings-list-pane"):
                    yield ListView(id="findings-list")
                    yield Static("", id="findings-empty", markup=False)
                with VerticalScroll(id="findings-detail-pane"):
                    yield Static("", id="finding-detail", markup=False)
                    with Horizontal(id="finding-detail-actions"):
                        yield Button(
                            "预览证据 [e]",
                            id="btn-view-evidence",
                            classes="compact-btn",
                        )
                        yield Button(
                            "下一证据 [v]",
                            id="btn-next-evidence",
                            classes="compact-btn",
                        )
                        yield Button(
                            "复制引用 [c]", id="btn-copy-ref", classes="compact-btn"
                        )
                    yield Static("", id="finding-evidence-preview", markup=False)
                    yield Static("", id="finding-feedback", markup=False)
            with VerticalScroll(id="result-scroll"):
                yield Static("", id="result-meta", markup=False)
                yield Static("", id="result-chain", markup=False)
                yield Static("", id="result-findings", markup=False)
                yield Static("", id="result-summary", markup=False)
                yield Static("", id="result-timeline", markup=False)
            with Horizontal(id="result-actions"):
                yield Button(self._back_label, id="btn-result-back")

    async def on_mount(self) -> None:
        snap = load_task_result_ro(self._root)
        self._audit_records, self._expected_hashes, self._audit_warnings = (
            load_audit_context_ro(self._root)
        )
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

        self._reload_gen += 1
        await self._reload_page(self._reload_gen, reset_detail=True)
        self._focus_list_or_back()
        self.mounted_event.set()

    def _current_filter(self) -> FindingsFilter:
        return FindingsFilter(
            host_ip=self._host_filter,
            verification_status=self._status_filter,
            source=self._source_filter,
        )

    def _focus_list_or_back(self) -> None:
        if self._unmounted:
            return
        try:
            lv = self.query_one("#findings-list", ListView)
            if self._current_items and lv.display:
                lv.focus()
            else:
                self.query_one("#btn-result-back", Button).focus()
        except NoMatches:
            return

    def _schedule_reload(self, *, reset_detail: bool = True) -> None:
        self._reload_gen += 1
        gen = self._reload_gen
        self.app.run_worker(self._reload_page(gen, reset_detail=reset_detail))

    def _sync_toolbar_widgets(self, page: FindingsPage) -> None:
        cat_btn_ids = {
            "vulns": "#btn-cat-vulns",
            "creds": "#btn-cat-creds",
            "hosts": "#btn-cat-hosts",
            "loot": "#btn-cat-loot",
        }
        for cat, btn_id in cat_btn_ids.items():
            btn = self.query_one(btn_id, Button)
            btn.set_class(cat == page.category, "active")
            count = page.category_totals.get(cat, 0)
            idx_num = {"vulns": 1, "creds": 2, "hosts": 3, "loot": 4}[cat]
            btn.label = f"[{idx_num}]{_CAT_LABELS[cat]}({count})"

        status_lbl = self._status_filter or "全部"
        self.query_one("#btn-filter-status", Button).label = f"状态:{status_lbl} [s]"
        src_lbl = self._source_filter or "全部"
        self.query_one("#btn-filter-source", Button).label = f"来源:{src_lbl} [o]"

        start = page.offset + 1 if page.items else 0
        end = page.offset + len(page.items)
        vb = page.verification_breakdown
        vs_info = (
            f" · 核验(已/待/未知): {vb['verified']}/{vb['unverified']}/{vb['unknown']}"
            if page.category in {"vulns", "creds"}
            else ""
        )
        self.query_one("#findings-page-info", Static).update(
            f"{_CAT_LABELS[page.category]}: 第 {start}–{end} / {page.total} 项"
            f"(全库 {page.unfiltered_total} 项{vs_info})"
        )
        self.query_one("#btn-page-prev", Button).disabled = not page.has_prev
        self.query_one("#btn-page-next", Button).disabled = not page.has_next

    async def _reload_page(self, gen: int, *, reset_detail: bool) -> None:
        async with self._list_lock:
            if self._unmounted or gen != self._reload_gen:
                return
            flt = self._current_filter()
            page = query_findings_ro(
                self._root,
                category=self._category,
                filters=flt,
                limit=DEFAULT_PAGE_SIZE,
                offset=self._offset,
            )
            if self._unmounted or gen != self._reload_gen:
                return
            self._page = page
            self._current_items = page.items
            if page.available_sources:
                self._available_sources = page.available_sources

            try:
                self._sync_toolbar_widgets(page)
                lv = self.query_one("#findings-list", ListView)
                empty = self.query_one("#findings-empty", Static)
                self._reloading_list = True
                try:
                    await lv.clear()
                    if page.items:
                        await lv.extend(FindingListItem(item) for item in page.items)
                        lv.index = 0
                finally:
                    self._reloading_list = False
                if self._unmounted or gen != self._reload_gen:
                    return
                has_items = bool(page.items)
                lv.display = has_items
                empty.display = not has_items
                if not page.index_available:
                    empty.update(
                        "只读索引不可用(缺 index.sqlite 或存在热日志;未触发写迁移)"
                    )
                elif not has_items:
                    cat_lbl = _CAT_LABELS[page.category]
                    if flt.has_active_filter():
                        empty.update(
                            f"当前筛选条件命中 0 条{cat_lbl}记录"
                            f"(全库共 {page.unfiltered_total} 条,"
                            "不等同于 unverified;按 x 重置)"
                        )
                    else:
                        empty.update(
                            f"{cat_lbl}共 0 条记录(空库 0 条,不等同于 unverified)"
                        )
                if reset_detail:
                    self._evidence_index = 0
                    self._show_selected_detail(0 if has_items else -1)
            except NoMatches:
                return

    def _show_selected_detail(self, index: int) -> None:
        if self._unmounted:
            return
        try:
            detail_box = self.query_one("#finding-detail", Static)
            preview_box = self.query_one("#finding-evidence-preview", Static)
            feedback_box = self.query_one("#finding-feedback", Static)
        except NoMatches:
            return
        if index < 0 or index >= len(self._current_items):
            self._current_detail = None
            detail_box.update("无匹配记录(0 条);可调整筛选条件或切换分类。")
            preview_box.update("")
            feedback_box.update("")
            return
        summary = self._current_items[index]
        try:
            detail = get_finding_detail_ro(
                self._root,
                summary.record_id,
                audit_records=self._audit_records,
                expected_hashes=self._expected_hashes,
            )
            self._current_detail = detail
            self._evidence_index = 0
            detail_box.update(_format_finding_detail(detail, summary))
            preview_box.update(
                "按 e 预览首条证据 / 按 v 轮换证据 / 按 c 复制只读纯引用"
                if summary.evidence_refs
                else "当前条目无证据路径引用;按 c 可生成纯引用。"
            )
            feedback_box.update("")
        except (OSError, ValueError, RuntimeError) as exc:
            logger.warning("渲染发现详情失败: %s", exc)
            self._current_detail = None
            detail_box.update(
                f"发现详情渲染异常(已保留左侧发现列表，未丢失记录): {exc}"
            )
            preview_box.update("")
            feedback_box.update("详情局部降级: 可切换其他条目或返回列表")

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if event.list_view.id != "findings-list" or self._reloading_list:
            return
        idx = event.list_view.index
        if idx is not None and 0 <= idx < len(self._current_items):
            self._show_selected_detail(idx)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "filter-host":
            return
        event.stop()
        self._host_filter = event.value.strip()
        self._offset = 0
        self._focus_list_or_back()
        self._schedule_reload(reset_detail=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        btn_id = event.button.id
        if btn_id == "btn-result-back":
            self._pop_now()
        elif btn_id == "btn-cat-vulns":
            self.action_select_category("vulns")
        elif btn_id == "btn-cat-creds":
            self.action_select_category("creds")
        elif btn_id == "btn-cat-hosts":
            self.action_select_category("hosts")
        elif btn_id == "btn-cat-loot":
            self.action_select_category("loot")
        elif btn_id == "btn-filter-status":
            self.action_cycle_status_filter()
        elif btn_id == "btn-filter-source":
            self.action_cycle_source_filter()
        elif btn_id == "btn-filter-reset":
            self.action_reset_filters()
        elif btn_id == "btn-page-prev":
            self.action_prev_page()
        elif btn_id == "btn-page-next":
            self.action_next_page()
        elif btn_id == "btn-view-evidence":
            self.action_view_evidence()
        elif btn_id == "btn-next-evidence":
            self.action_next_evidence()
        elif btn_id == "btn-copy-ref":
            self.action_copy_reference()

    def action_select_category(self, category: str) -> None:
        if isinstance(self.focused, Input):
            return
        if category not in _CAT_LABELS or category == self._category:
            return
        self._category = category
        self._offset = 0
        self._source_filter = ""
        self._schedule_reload(reset_detail=True)

    def action_focus_host_filter(self) -> None:
        if isinstance(self.focused, Input):
            return
        try:
            self.query_one("#filter-host", Input).focus()
        except NoMatches:
            return

    def action_cycle_status_filter(self) -> None:
        if isinstance(self.focused, Input):
            return
        idx = (
            _STATUS_CYCLE.index(self._status_filter)
            if self._status_filter in _STATUS_CYCLE
            else 0
        )
        self._status_filter = _STATUS_CYCLE[(idx + 1) % len(_STATUS_CYCLE)]
        self._offset = 0
        self._schedule_reload(reset_detail=True)

    def action_cycle_source_filter(self) -> None:
        if isinstance(self.focused, Input):
            return
        choices = ("", *self._available_sources)
        idx = (
            choices.index(self._source_filter)
            if self._source_filter in choices
            else 0
        )
        self._source_filter = choices[(idx + 1) % len(choices)]
        self._offset = 0
        self._schedule_reload(reset_detail=True)

    def action_reset_filters(self) -> None:
        if isinstance(self.focused, Input):
            return
        self._host_filter = ""
        self._status_filter = ""
        self._source_filter = ""
        self._offset = 0
        try:
            self.query_one("#filter-host", Input).value = ""
        except NoMatches:
            pass
        self._schedule_reload(reset_detail=True)

    def action_next_page(self) -> None:
        if isinstance(self.focused, Input):
            return
        if self._page is not None and self._page.has_next:
            self._offset += self._page.limit
            self._schedule_reload(reset_detail=True)

    def action_prev_page(self) -> None:
        if isinstance(self.focused, Input):
            return
        if self._offset > 0:
            step = self._page.limit if self._page is not None else DEFAULT_PAGE_SIZE
            self._offset = max(0, self._offset - step)
            self._schedule_reload(reset_detail=True)

    def action_view_evidence(self) -> None:
        if isinstance(self.focused, Input):
            return
        detail = self._current_detail
        if detail is None:
            return
        try:
            preview = _format_evidence_preview(
                detail.evidence_previews, self._evidence_index
            )
            self.query_one("#finding-evidence-preview", Static).update(preview)
        except NoMatches:
            return
        except (OSError, ValueError, RuntimeError) as exc:
            logger.warning("预览证据局部失败: %s", exc)
            try:
                self.query_one("#finding-feedback", Static).update(
                    f"证据预览降级(已保留发现列表): {exc}"
                )
            except NoMatches:
                pass

    def action_next_evidence(self) -> None:
        if isinstance(self.focused, Input):
            return
        detail = self._current_detail
        if detail is None:
            return
        if detail.evidence_previews:
            self._evidence_index = (self._evidence_index + 1) % len(
                detail.evidence_previews
            )
        try:
            preview = _format_evidence_preview(
                detail.evidence_previews, self._evidence_index
            )
            self.query_one("#finding-evidence-preview", Static).update(preview)
        except NoMatches:
            return
        except (OSError, ValueError, RuntimeError) as exc:
            logger.warning("切换证据预览局部失败: %s", exc)
            try:
                self.query_one("#finding-feedback", Static).update(
                    f"切换证据失败(已保留列表): {exc}"
                )
            except NoMatches:
                pass

    def action_copy_reference(self) -> None:
        if isinstance(self.focused, Input):
            return
        detail = self._current_detail
        if detail is None:
            return
        ref_text = detail.reference_text
        try:
            self.app.copy_to_clipboard(ref_text)
        except Exception as exc:
            logger.debug("clipboard copy unavailable: %s", exc)
        try:
            self.query_one("#finding-feedback", Static).update(
                f"已复制只读纯引用(未执行任何命令): {ref_text}"
            )
        except NoMatches:
            return

    def _pop_now(self) -> None:
        self.app.run_worker(self._pop_back())

    def action_go_back(self) -> None:
        if isinstance(self.focused, Input):
            self._focus_list_or_back()
            return
        self._pop_now()

    async def _pop_back(self) -> None:
        if len(self.app.screen_stack) > 1:
            await self.app.pop_screen()
