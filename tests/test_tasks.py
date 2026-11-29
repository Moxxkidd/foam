"""R15 新建/最近任务/恢复统一入口测试(覆盖 R15-AC01 至 R15-AC07)。"""

from __future__ import annotations

import asyncio
import hashlib
import os
import stat
from pathlib import Path

import pytest
from textual.widgets import Button, ListView, Static

from foam.agent.backends.base import (
    ConnectionProbeResult,
    LLMBackend,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.cli import main as cli_main
from foam.diagnostics import collect_status
from foam.guard.audit import (
    KIND_EXEC_DENIED,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_TARGET_DECLARED,
    AuditLog,
    verify,
)
from foam.guard.scope import parse_scope, scope_payload
from foam.replay import read_records
from foam.state.files import Engagement, acquire_engagement_lock
from foam.tui import TuiApp, TUIConfig

SCOPE_TEXT = "127.0.0.0/8\nlocalhost\n"


class _ScriptedBackend(LLMBackend):
    provider = "fake-k3"

    def __init__(
        self,
        script=(),
        *,
        forbid_chat: bool = False,
        forbid_probe: bool = False,
    ):
        self._script = list(script)
        self.calls: list[list] = []
        self.probe_calls = 0
        self.aclose_calls = 0
        self._forbid_chat = forbid_chat
        self._forbid_probe = forbid_probe

    async def aclose(self) -> None:
        self.aclose_calls += 1

    async def probe_connection(self) -> ConnectionProbeResult:
        self.probe_calls += 1
        if self._forbid_probe:
            raise AssertionError("TESTONLY 只读浏览不得调用 probe_connection")
        return ConnectionProbeResult(
            status="verified", detail="ok", models=("k3-fake",)
        )

    def chat(self, messages, tools=None):
        if self._forbid_chat:
            raise AssertionError("TESTONLY 只读浏览不得调用 LLM")
        self.calls.append(list(messages))
        return self._stream()

    async def _stream(self):
        events = (
            self._script.pop(0)
            if self._script
            else [TextDelta("done"), Usage(1, 1)]
        )
        if callable(events):
            events = await events(self.calls[-1])
        for event in events:
            yield event


def _tree_snapshot(root: Path) -> dict[str, dict]:
    snapshot: dict[str, dict] = {}
    for path in [root, *sorted(root.rglob("*"))]:
        rel = "." if path == root else str(path.relative_to(root))
        info = path.lstat()
        entry = {
            "kind": (
                "dir"
                if stat.S_ISDIR(info.st_mode)
                else "file"
                if stat.S_ISREG(info.st_mode)
                else "other"
            ),
            "mode": stat.S_IMODE(info.st_mode),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }
        if entry["kind"] == "file":
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        snapshot[rel] = entry
    return snapshot


async def _wait_for(predicate) -> None:
    timeout = float(os.environ.get("FOAM_TEST_WAIT_TIMEOUT", "10"))
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("wait_for 超时:条件未达成")


async def _wait_screen(app: TuiApp, pilot, screen_cls: type):
    def ready() -> bool:
        screen = app.screen
        if not isinstance(screen, screen_cls) or not screen.is_mounted:
            return False
        mounted = getattr(screen, "mounted_event", None)
        return mounted is None or mounted.is_set()

    await _wait_for(ready)
    await pilot.pause(0.05)
    return app.screen


def _widget_text(widget: Static) -> str:
    return str(widget.render())


def _create_scope_guard_engagement(
    parent: Path,
    *,
    objective: str = "scope lab",
    engagement_id: str = "20261129-scope-lab",
    scope_file: Path | None = None,
    targets: tuple[str, ...] = ("127.0.0.1",),
    with_results: bool = False,
) -> tuple[Path, Path]:
    if scope_file is None:
        scope_file = parent.parent / f"{engagement_id}.scope"
        scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    scope_bytes = scope_file.read_bytes()
    scope = parse_scope(scope_bytes.decode("utf-8"))
    scope_digest = hashlib.sha256(scope_bytes).hexdigest()

    eng = Engagement.create(
        parent,
        objective,
        scope_path=scope_file.resolve(),
        engagement_id=engagement_id,
        scope_bytes=scope_bytes,
        targets=targets,
        instruction="核查本地 Web 服务",
        guard_mode="scope_guard",
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append("scope_loaded", scope_payload(scope, str(scope_file)))
    confirm_rec = audit.append(
        KIND_SCOPE_CONFIRMED,
        {
            "source": "file",
            "path": str(scope_file),
            "canonical_sha256": scope_digest,
            **scope.summary(),
        },
    )
    audit.append(
        KIND_TARGET_DECLARED,
        {
            "targets": list(targets),
            "instruction": "核查本地 Web 服务",
            "guard_mode": "scope_guard",
        },
    )
    audit.append(
        KIND_RUN_STARTED,
        {
            "run_id": "run-prev",
            "objective": objective,
            "budget_opening": {
                "limits": {"context_tokens": 128000},
                "measured_input_tokens": 12,
                "measured_output_tokens": 8,
                "measured_total_tokens": 20,
                "rounds": 1,
                "request_count": 1,
            },
        },
    )
    audit.append(
        KIND_RUN_FINISHED,
        {
            "run_id": "run-prev",
            "status": "stopped",
            "stop_reason": "rounds",
            "goal_status": "unfinished",
            "budget": {
                "limits": {"context_tokens": 128000},
                "measured_total_tokens": 20,
                "rounds": 1,
            },
        },
    )
    audit.close()
    eng.commit_revision(
        scope={"path": str(scope_file.resolve()), "sha256": scope_digest},
        objective=objective,
        marker=confirm_rec,
    )
    if with_results:
        loot = eng.paths.loot / "note.txt"
        loot.write_text("TESTONLY loot data", encoding="utf-8")
        eng.index.add_vuln(
            "127.0.0.1", "misconfig", "TESTONLY 目录列表开启"
        )
        eng.index.add_cred("127.0.0.1", "testuser", "TESTONLY-RO-SECRET")
        eng.index.add_loot(
            "loot/note.txt", kind="note", size_bytes=loot.stat().st_size
        )
        (eng.paths.evidence / "summary-run-prev.md").write_text(
            "# 结项摘要\n\n- 发现 TESTONLY 目录列表开启\n", encoding="utf-8"
        )
    root = eng.paths.root
    eng.close()
    return root, scope_file


def _create_target_only_engagement(
    parent: Path,
    *,
    objective: str = "target only lab",
    engagement_id: str = "20261129-target-only",
) -> Path:
    eng = Engagement.create(
        parent,
        objective,
        scope_path=None,
        engagement_id=engagement_id,
        targets=("example.com",),
        instruction="只读信息收集",
        guard_mode="target_only",
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append(
        KIND_TARGET_DECLARED,
        {
            "targets": ["example.com"],
            "instruction": "只读信息收集",
            "guard_mode": "target_only",
        },
    )
    audit.append(KIND_RUN_STARTED, {"run_id": "run-to", "objective": objective})
    audit.append(
        KIND_RUN_FINISHED,
        {"run_id": "run-to", "status": "stopped", "goal_status": "unfinished"},
    )
    audit.close()
    root = eng.paths.root
    eng.close()
    return root


# ---------------------------------------------------------------------------
# R15-A: StatusResult 扩展 + 有界任务发现 + 损坏项单条诊断
# ---------------------------------------------------------------------------


def test_status_result_exposes_targets_and_guard_mode(tmp_path):
    """R15 §2.1: collect_status 向后兼容暴露 targets 与 guard_mode 且零副作用。"""
    parent = tmp_path / "engagements"
    parent.mkdir()
    scope_root, _ = _create_scope_guard_engagement(parent)
    target_root = _create_target_only_engagement(parent)

    before_scope = _tree_snapshot(scope_root)
    st_scope = collect_status(scope_root)
    assert _tree_snapshot(scope_root) == before_scope
    d_scope = st_scope.to_dict()
    assert d_scope["schema"] == "foam.status/1"
    assert d_scope["targets"] == ["127.0.0.1"]
    assert d_scope["guard_mode"] == "scope_guard"
    assert "scope_guard" in st_scope.render_human()

    before_target = _tree_snapshot(target_root)
    st_target = collect_status(target_root)
    assert _tree_snapshot(target_root) == before_target
    d_target = st_target.to_dict()
    assert d_target["schema"] == "foam.status/1"
    assert d_target["targets"] == ["example.com"]
    assert d_target["guard_mode"] == "target_only"
    assert "target_only" in st_target.render_human()


async def test_task_list_with_corrupt_entry(tmp_path, monkeypatch):
    """R15-A (AC01/AC02/AC06): 损坏项单条诊断不阻断列表; 不递归扫 $HOME。"""
    from foam.tasks import discover_tasks
    from foam.tui.screens.tasks import TasksScreen

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    # 在 $HOME 下放一个深藏目录: 即使传父目录也绝不被扫到
    home_eng = _create_target_only_engagement(
        fake_home / "elsewhere", engagement_id="20261129-secret-home"
    )
    assert home_eng.is_dir()

    parent = tmp_path / "engagements"
    parent.mkdir()
    _create_scope_guard_engagement(parent)
    _create_target_only_engagement(parent)

    # 损坏项 1: engagement.json 损坏
    bad_meta_dir = parent / "20261129-bad-json"
    bad_meta_dir.mkdir()
    (bad_meta_dir / "engagement.json").write_text("{bad json\n", encoding="utf-8")
    (bad_meta_dir / "audit.jsonl").write_text("", encoding="utf-8")

    # 损坏项 2: audit.jsonl 链尾损坏
    bad_audit_dir = Engagement.create(
        parent,
        "broken audit",
        engagement_id="20261129-bad-audit",
        targets=("192.0.2.9",),
        guard_mode="target_only",
    )
    bad_audit_dir.close()
    (parent / "20261129-bad-audit" / "audit.jsonl").write_text(
        "{not json\n", encoding="utf-8"
    )

    # 深度 2 嵌套目录: 不得递归扫描进入列表
    nested = parent / "nested"
    nested.mkdir()
    _create_target_only_engagement(nested, engagement_id="20261129-deep-nested")

    # 直接传 $HOME: R15-AC06 明确拒绝递归扫描家目录
    home_scan = discover_tasks([fake_home])
    assert home_scan.entries == ()
    assert any("家目录" in w for w in home_scan.warnings)

    result = discover_tasks([parent])
    names = {e.name for e in result.entries}
    assert names == {
        "20261129-scope-lab",
        "20261129-target-only",
        "20261129-bad-json",
        "20261129-bad-audit",
    }
    assert "20261129-deep-nested" not in names

    bad_json_entry = next(e for e in result.entries if e.name == "20261129-bad-json")
    bad_audit_entry = next(e for e in result.entries if e.name == "20261129-bad-audit")
    scope_entry = next(e for e in result.entries if e.name == "20261129-scope-lab")
    target_entry = next(e for e in result.entries if e.name == "20261129-target-only")
    assert bad_json_entry.corrupt and bad_json_entry.diagnostic
    assert bad_audit_entry.corrupt and bad_audit_entry.diagnostic
    assert not scope_entry.corrupt
    assert not target_entry.corrupt

    backend = _ScriptedBackend(forbid_chat=True, forbid_probe=True)
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg",
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        screen = await _wait_screen(app, pilot, TasksScreen)
        lv = screen.query_one("#tasks-list", ListView)
        assert len(lv.children) == 4
        # 三种动作按钮必须同时明确存在(AC01)
        assert screen.query_one("#btn-task-new", Button)
        assert screen.query_one("#btn-task-resume", Button)
        assert screen.query_one("#btn-task-readonly", Button)

        # 选中坏条目点击恢复 -> 拒绝并显示单条诊断,列表不崩溃
        bad_idx = next(
            idx
            for idx, entry in enumerate(screen.entries)
            if entry.name == "20261129-bad-json"
        )
        lv.index = bad_idx
        await pilot.pause(0.05)
        detail = _widget_text(screen.query_one("#tasks-detail", Static))
        assert "损坏" in detail or "无法解析" in detail
        await pilot.click("#btn-task-resume")
        await _wait_for(
            lambda: "损坏" in _widget_text(screen.query_one("#tasks-feedback", Static))
            or "无法" in _widget_text(screen.query_one("#tasks-feedback", Static))
        )
        assert isinstance(app.screen, TasksScreen)
        assert app.run_handle is None
    assert backend.probe_calls == 0


# ---------------------------------------------------------------------------
# R15-B: 共享恢复服务(scope_guard / drift 拒绝 / target_only / R28 锁) + --workdir 统一
# ---------------------------------------------------------------------------


async def test_tui_resume_uses_frozen_scope(tmp_path):
    """R15-B (AC03/AC04/AC07): TUI/CLI 共用 prepare_resume; 覆盖四类恢复边界。"""
    from foam.tui.app import MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
    from foam.tui.widgets import NoticeBlock

    parent = tmp_path / "engagements"
    parent.mkdir()
    scope_root, scope_file = _create_scope_guard_engagement(parent)
    target_root = _create_target_only_engagement(parent)

    # 1) scope_guard 恢复: 走冻结 scope,越界命令仍被护栏拒绝,且提示旧 PTY/job 已不存在
    backend_guard = _ScriptedBackend(
        [
            [ToolCall("c1", "run_command", {"command": "echo 8.8.8.8"}), Usage(2, 1)],
            [TextDelta("已恢复并完成核查"), Usage(3, 1)],
        ]
    )
    app1 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend_guard,
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg1",
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    async with app1.run_test(headless=True, size=(120, 38)) as pilot:
        screen = await _wait_screen(app1, pilot, TasksScreen)
        lv = screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(screen.entries) if e.root == scope_root
        )
        await pilot.pause(0.05)
        await pilot.click("#btn-task-resume")
        await _wait_screen(app1, pilot, MainScreen)
        await _wait_for(lambda: app1._final_result is not None)

        main = app1._main
        assert main is not None
        assert app1.config.scope is not None
        notices = [
            w.content
            for w in main.narrative.children
            if isinstance(w, NoticeBlock)
        ]
        assert any("PTY" in text and "不存在" in text for text in notices)
        assert any(
            "scope_guard" in text or "已恢复冻结 scope" in text for text in notices
        )

        # 注入的简报必须包含旧 PTY/job 不可恢复声明
        first_call_msgs = backend_guard.calls[0]
        assert any(
            "不复存在" in str(m.content or "") and "PTY" in str(m.content or "")
            for m in first_call_msgs
        )
        records = read_records(scope_root / "audit.jsonl")
        assert any(r["kind"] == KIND_EXEC_DENIED for r in records)
        # plain resume 不得伪造额外 scope_confirmed
        assert sum(1 for r in records if r["kind"] == KIND_SCOPE_CONFIRMED) == 1
        assert any(r["kind"] == KIND_SCOPE_LOADED for r in records)
        assert verify(scope_root / "audit.jsonl")

    # 2) R28 单写者锁生效时拒绝第二写者(AC04),只读查看结果仍可行
    lock = acquire_engagement_lock(scope_root)
    audit_before_lock = (scope_root / "audit.jsonl").read_bytes()
    app_locked = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ScriptedBackend(forbid_chat=True, forbid_probe=True),
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg_lock",
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    try:
        async with app_locked.run_test(headless=True, size=(120, 38)) as pilot:
            screen = await _wait_screen(app_locked, pilot, TasksScreen)
            lv = screen.query_one("#tasks-list", ListView)
            lv.index = next(
                i for i, e in enumerate(screen.entries) if e.root == scope_root
            )
            await pilot.pause(0.05)
            await pilot.click("#btn-task-resume")
            await _wait_for(
                lambda: "写者"
                in _widget_text(screen.query_one("#tasks-feedback", Static))
            )
            assert app_locked.run_handle is None
            assert (scope_root / "audit.jsonl").read_bytes() == audit_before_lock
            # 只读查看依然被允许
            await pilot.click("#btn-task-readonly")
            await _wait_screen(app_locked, pilot, TaskResultScreen)
    finally:
        lock.release()

    # 3) frozen scope 文件漂移: 不可一键绕过(AC03)
    scope_file.write_text("198.51.100.0/24\n", encoding="utf-8")
    audit_before_drift = (scope_root / "audit.jsonl").read_bytes()
    app_drift = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ScriptedBackend(forbid_chat=True, forbid_probe=True),
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg_drift",
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    async with app_drift.run_test(headless=True, size=(120, 38)) as pilot:
        screen = await _wait_screen(app_drift, pilot, TasksScreen)
        lv = screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(screen.entries) if e.root == scope_root
        )
        await pilot.pause(0.05)
        await pilot.click("#btn-task-resume")
        await _wait_for(
            lambda: "sha256"
            in _widget_text(screen.query_one("#tasks-feedback", Static))
        )
        assert isinstance(app_drift.screen, TasksScreen)
        assert app_drift.run_handle is None
        assert (scope_root / "audit.jsonl").read_bytes() == audit_before_drift

    # 4) target_only 恢复: 成功恢复但不伪装成已启用参数级硬护栏(AC03)
    app_target = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ScriptedBackend([[TextDelta("ok"), Usage(1, 1)]]),
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg_target",
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    async with app_target.run_test(headless=True, size=(120, 38)) as pilot:
        screen = await _wait_screen(app_target, pilot, TasksScreen)
        lv = screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(screen.entries) if e.root == target_root
        )
        await pilot.pause(0.05)
        await pilot.click("#btn-task-resume")
        await _wait_screen(app_target, pilot, MainScreen)
        await _wait_for(lambda: app_target._final_result is not None)
        assert app_target.config.scope is None
        main = app_target._main
        assert main is not None
        notices = [
            w.content
            for w in main.narrative.children
            if isinstance(w, NoticeBlock)
        ]
        assert any(
            "target_only" in text and "未启用参数级硬护栏" in text for text in notices
        )
        assert "scope:" not in app_target.banner_meta
        assert verify(target_root / "audit.jsonl")


def test_workdir_unification_and_legacy_migration(tmp_path, monkeypatch, capsys):
    """R15-B: CLI/TUI 统一 --workdir 为精确目录, --workdir-parent + 迁移提示。"""
    import foam.tui.app as tui_app
    from foam.tasks import validate_tui_workdir_args

    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-workdir")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com/v1")

    # 1) CLI run --workdir-parent 在指定父目录下按自动 ID 建子目录
    custom_parent = tmp_path / "cli-parent"
    rc_parent = cli_main(
        [
            "run",
            "--workdir-parent",
            str(custom_parent),
            "--objective",
            "parent run",
        ],
        backend_factory=lambda _a: _ScriptedBackend([[TextDelta("ok"), Usage(1, 1)]]),
    )
    assert rc_parent == 0
    children = [p for p in custom_parent.iterdir() if p.is_dir()]
    assert len(children) == 1
    assert (children[0] / "engagement.json").is_file()

    # --workdir 与 --workdir-parent 冲突 -> rc 2
    rc_conflict = cli_main(
        [
            "run",
            "--workdir",
            str(tmp_path / "exact"),
            "--workdir-parent",
            str(custom_parent),
            "--objective",
            "conflict",
        ],
        backend_factory=lambda _a: _ScriptedBackend([]),
    )
    assert rc_conflict == 2
    assert "不能同时指定" in capsys.readouterr().err

    # 2) TUI --workdir 作为精确目录; --workdir-parent 作为父目录
    captured_configs: list[TUIConfig] = []
    monkeypatch.setattr(
        tui_app, "run_tui", lambda cfg: captured_configs.append(cfg) or 0
    )
    exact_tui_dir = tmp_path / "exact-tui-eng"
    assert cli_main(["tui", "--workdir", str(exact_tui_dir)]) == 0
    assert captured_configs[-1].workdir == exact_tui_dir
    assert cli_main(["--workdir", str(exact_tui_dir)]) == 0
    assert captured_configs[-1].workdir == exact_tui_dir

    # TUI app._resolve_new_engagement_target 与精确目录绑定
    app_exact = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ScriptedBackend([]),
            workdir=exact_tui_dir,
            engagements_dir=exact_tui_dir.parent,
            config_home=tmp_path / "h_exact",
        )
    )
    base_dir, resolved_id, resolved_root = app_exact._resolve_new_engagement_target(
        "recon"
    )
    assert resolved_root == exact_tui_dir
    assert (base_dir, resolved_id) == (exact_tui_dir.parent, "exact-tui-eng")

    parent_tui_dir = tmp_path / "tui-parent"
    assert cli_main(["tui", "--workdir-parent", str(parent_tui_dir)]) == 0
    assert captured_configs[-1].workdir is None
    assert captured_configs[-1].engagements_dir == parent_tui_dir

    # 3) 旧 TUI --workdir <父目录> 迁移拒绝: 含子任务的父目录或名为 engagements
    legacy_parent = tmp_path / "legacy-parent"
    legacy_parent.mkdir()
    _create_target_only_engagement(legacy_parent, engagement_id="20261129-child")
    before_legacy = _tree_snapshot(legacy_parent)
    rc_legacy = cli_main(["tui", "--workdir", str(legacy_parent)])
    assert rc_legacy == 2
    err = capsys.readouterr().err
    assert "--workdir-parent" in err
    assert "精确" in err
    assert _tree_snapshot(legacy_parent) == before_legacy

    named_engagements = tmp_path / "engagements"
    named_engagements.mkdir()
    with pytest.raises(ValueError, match="--workdir-parent"):
        validate_tui_workdir_args(named_engagements, None)


# ---------------------------------------------------------------------------
# R15-C: 只读结果入口(零写入 + 脱敏 + 诚实活性 + 禁用 LLM/probe)
# ---------------------------------------------------------------------------


async def test_open_result_no_writes(tmp_path):
    """R15-C (AC05/AC07): 只读打开结果前后 tree_snapshot 一致, 零写锁/零 LLM。"""
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

    parent = tmp_path / "ro-parent"
    parent.mkdir()
    root, _ = _create_scope_guard_engagement(parent, with_results=True)
    # 设置只读目录权限并快照
    root.chmod(0o555)
    try:
        before = _tree_snapshot(root)
        backend = _ScriptedBackend(forbid_chat=True, forbid_probe=True)
        app = TuiApp(
            TUIConfig(
                scope=None,
                scope_source="",
                backend=backend,
                model_label="k3-fake",
                engagements_dir=parent,
                config_home=tmp_path / "cfg_ro",
                wait_on_finish=False,
                initial_screen="tasks",
            )
        )
        async with app.run_test(headless=True, size=(120, 40)) as pilot:
            await _wait_screen(app, pilot, TasksScreen)
            await pilot.click("#btn-task-readonly")
            res_screen = await _wait_screen(app, pilot, TaskResultScreen)

            banner = _widget_text(res_screen.query_one("#result-banner", Static))
            meta_txt = _widget_text(res_screen.query_one("#result-meta", Static))
            chain_txt = _widget_text(res_screen.query_one("#result-chain", Static))
            findings_txt = _widget_text(
                res_screen.query_one("#result-findings", Static)
            )
            summary_txt = _widget_text(res_screen.query_one("#result-summary", Static))

            assert "只读" in banner
            assert "stopped" in meta_txt
            assert "none" in meta_txt  # 不渲染假在线(R15-AC07)
            assert "PTY" in meta_txt and "不复存在" in meta_txt
            assert "未外部锚定" in chain_txt
            assert "TESTONLY 目录列表开启" in findings_txt
            assert "TESTONLY-RO-SECRET" not in findings_txt
            assert "***" in findings_txt
            assert "结项摘要" in summary_txt

            await pilot.click("#btn-result-back")
            await _wait_screen(app, pilot, TasksScreen)

        assert _tree_snapshot(root) == before
        assert not (root / "engagement.lock").exists()
        assert not list(root.glob("index.sqlite-*"))
        assert backend.probe_calls == 0
    finally:
        root.chmod(0o700)


# ---------------------------------------------------------------------------
# 入口衔接: LandingScreen(/tasks, ctrl+t) + 新建任务 + MainScreen(/tasks)
# ---------------------------------------------------------------------------


async def test_landing_and_main_slash_tasks_entry(tmp_path):
    """LandingScreen /tasks 与 ctrl+t 可进 TasksScreen; 新建进空白 MainScreen。"""
    from foam.tui.app import LandingScreen, MainScreen
    from foam.tui.screens.tasks import TasksScreen

    parent = tmp_path / "engagements"
    parent.mkdir()
    _create_target_only_engagement(parent)

    backend = _ScriptedBackend([[TextDelta("ready"), Usage(1, 1)]])
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-fake",
            engagements_dir=parent,
            config_home=tmp_path / "cfg_nav",
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        await _wait_screen(app, pilot, LandingScreen)
        await pilot.press("ctrl+t")
        await _wait_screen(app, pilot, TasksScreen)
        await pilot.press("escape")
        await _wait_screen(app, pilot, LandingScreen)
        await pilot.press(*"/tasks")
        await pilot.press("enter")
        await _wait_screen(app, pilot, TasksScreen)

        await pilot.click("#btn-task-new")
        await _wait_screen(app, pilot, MainScreen)
        assert app._main is not None
        assert app.run_handle is None

        # 运行中切进 /tasks 时禁止并发恢复/新建,允许返回
        await pilot.press(*"check localhost")
        await pilot.press("enter")
        await _wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )
        app._main.execute_command("/tasks")
        await _wait_screen(app, pilot, TasksScreen)
        await pilot.click("#btn-task-resume")
        await _wait_for(
            lambda: "活动"
            in _widget_text(app.screen.query_one("#tasks-feedback", Static))
            or "当前"
            in _widget_text(app.screen.query_one("#tasks-feedback", Static))
        )
        assert isinstance(app.screen, TasksScreen)
        await pilot.click("#btn-task-back")
        await _wait_screen(app, pilot, MainScreen)
        app.active_loop.kill("TESTONLY cleanup")
        await _wait_for(lambda: app._final_result is not None)
