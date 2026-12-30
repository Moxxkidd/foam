"""R16-A/B 状态事件投影与确认/失败呈现测试。

覆盖规格 docs/items/R16.md §4-§5：
- R16-AC01：UI 状态由事件驱动，含原因、来源与时间；缺事件或未知态显示 unknown；
  与 R13 心跳 `last_activity.kind` 保持同名（status/model/tool_call/tool_result）。
- R16-AC02：pause 尚未到达 turn 边界时不提前显示「已暂停」，仅显示「已请求暂停」
  且明确不停止工具与网络；到达边界触发 on_status("paused") 后才显示「已暂停」。
- R16-AC03：scope 编译/确认期间保留工具与活动状态可见；已有 scope_guard 热换时
  明示旧范围仍在执行直至确认换代，target_only 首次 /scope 时明示尚未启用参数级
  硬护栏、确认冻结后才生效。
- R16-AC04：stopped / error / killed 等失败与终止状态列出已保全产物与后续可用操作。
- R16-AC05：模型正文/思考文本绝不覆盖执行状态或阶段；阶段仅来自 ENGAGEMENT.md；
  确认事实、待验证线索与模型文本保持分离。
- R16-AC06：无依据不显示百分比进度（零 `%`）。
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Button

from foam.agent.backends.base import (
    BackendError,
    LLMBackend,
    Message,
    ReasoningDelta,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.loop import AgentLoop, LoopObserver, ToolRegistry
from foam.guard.audit import AuditLog
from foam.guard.scope import parse_scope, render_canonical_rules
from foam.state.files import Engagement
from foam.state.heartbeat import HeartbeatObserver, HeartbeatWriter
from foam.tools.bash import TOOL_SCHEMAS, BashTool
from foam.tui import TuiApp, TUIConfig, default_loop_factory
from foam.tui.status_model import (
    LAST_ACTIVITY_KINDS,
    RunStatusProjection,
    format_sidebar_activity_lines,
    status_bar_badge,
)
from foam.tui.widgets import ScopeConfirmCard
from tests.test_tui import (
    SCOPE_TEXT,
    ScriptedBackend,
    enter_main,
    notices_containing,
    wait_for,
    wait_scope_card,
)


class _RoutedScopeBackend(LLMBackend):
    """按系统提示区分主环对话与 scope 编译器调用，均走真实异步流契约。"""

    provider = "fake-routed"

    def __init__(self, main_handler, compile_rules_json: str) -> None:
        self._main_handler = main_handler
        self._compile_rules_json = compile_rules_json
        self.main_calls: list[list[Message]] = []
        self.compile_calls: list[list[Message]] = []

    async def aclose(self) -> None:
        pass

    def chat(self, messages, tools=None):
        snapshot = list(messages)
        is_compiler = (
            tools is None
            and snapshot
            and "JSON" in snapshot[0].content
            and "rules" in snapshot[0].content
        )

        async def _stream():
            if is_compiler:
                self.compile_calls.append(snapshot)
                yield TextDelta(self._compile_rules_json)
                yield Usage(5, 3)
                return
            self.main_calls.append(snapshot)
            events = self._main_handler(len(self.main_calls), snapshot)
            if asyncio.iscoroutine(events):
                events = await events
            for event in events:
                yield event

        return _stream()


class _RecordingObserver(LoopObserver):
    """记录 LoopObserver 全部回调顺序，用于 R16-A 与 HeartbeatObserver 联合校验。"""

    def __init__(self) -> None:
        self.events: list[tuple[str, Any]] = []

    def on_status(self, status: str) -> None:
        self.events.append(("status", status))

    def on_pause_requested(self, requested: bool, reason: str = "") -> None:
        self.events.append(("pause_requested", (requested, reason)))

    def on_activity(self, kind: str, detail: dict[str, Any]) -> None:
        self.events.append(("activity", (kind, detail)))

    def on_tool_call(self, call: ToolCall) -> None:
        self.events.append(("tool_call", call.name))

    def on_tool_result(self, name: str, result: dict[str, Any]) -> None:
        self.events.append(("tool_result", name))

    def on_retry(self, attempt: int, error: str) -> None:
        self.events.append(("retry", (attempt, error)))


# ---------------------------------------------------------------------------
# R16-A · test_pause_requested_before_boundary
# ---------------------------------------------------------------------------


async def test_pause_requested_before_boundary(tmp_path: Path) -> None:
    """pause 尚未到 turn 边界时不提前显示已暂停，迟到工具事件不破坏状态。"""
    ticks = iter([f"2026-11-30T10:00:{i:02d}+00:00" for i in range(20)])
    proj = RunStatusProjection(clock=lambda: next(ticks))

    # 1. 初始无事件 → unknown，可追踪原因，无伪造时间/完成率
    init_snap = proj.snapshot()
    assert init_snap.run_state == "unknown"
    assert init_snap.goal_status == "unknown"
    assert init_snap.last_activity_kind == "unknown"
    assert init_snap.source == "none"
    assert init_snap.reason
    assert init_snap.updated_at == ""

    # 未知状态字符串也降级 unknown，不伪造合法状态
    proj.apply_status("alien_state", source="test.unknown")
    assert proj.snapshot().run_state == "unknown"
    assert "alien_state" in proj.snapshot().reason
    assert proj.snapshot().updated_at

    # 2. running → tool_call → pause_requested(True) → 迟到 tool_result → paused
    proj.apply_status("running")
    proj.apply_tool_call("run_command", {"command": "echo delayed-1"})
    proj.apply_pause_requested(True, reason="operator_pause")
    pending_snap = proj.snapshot()
    assert pending_snap.run_state == "running"
    assert pending_snap.pause_requested is True
    badge_text, _ = status_bar_badge(pending_snap)
    assert "已请求暂停" in badge_text
    assert "已暂停" not in badge_text

    # 迟到工具结果：只更新 tool_activity，不得提前转为 paused
    proj.apply_tool_result(
        "run_command",
        {"status": "completed", "exit_code": 0},
        summary="exit 0 · 10ms · 12B",
    )
    after_late_tool = proj.snapshot()
    assert after_late_tool.run_state == "running"
    assert after_late_tool.pause_requested is True
    assert after_late_tool.tool_activity is not None
    assert after_late_tool.tool_activity.state == "completed"
    badge_after_late, _ = status_bar_badge(after_late_tool)
    assert "已请求暂停" in badge_after_late
    assert "已暂停" not in badge_after_late
    sidebar_lines = format_sidebar_activity_lines(after_late_tool)
    sidebar_text = "\n".join(line for line, _ in sidebar_lines)
    assert "已请求暂停" in sidebar_text
    assert "不停止" in sidebar_text or "未停止" in sidebar_text
    assert "%" not in sidebar_text

    # 到达 turn 边界：loop 真正发出 on_status("paused")
    proj.apply_status("paused")
    paused_snap = proj.snapshot()
    assert paused_snap.run_state == "paused"
    assert paused_snap.pause_requested is False
    assert "已暂停" in status_bar_badge(paused_snap)[0]
    assert "未停止" in paused_snap.reason

    # 3. 真实 TUI + AgentLoop 集成：双工具延迟放行验证边界前/后状态切换
    t1_started = asyncio.Event()
    t1_release = asyncio.Event()
    t2_started = asyncio.Event()
    t2_release = asyncio.Event()

    def make_gated_factory(ctx):
        handle = default_loop_factory(ctx)
        orig_dispatch = handle.loop._registry.dispatch
        call_index = 0

        async def gated_dispatch(name: str, arguments: dict[str, Any]):
            nonlocal call_index
            call_index += 1
            if call_index == 1:
                t1_started.set()
                await t1_release.wait()
            elif call_index == 2:
                t2_started.set()
                await t2_release.wait()
            return await orig_dispatch(name, arguments)

        handle.loop._registry.dispatch = gated_dispatch  # type: ignore[method-assign]
        return handle

    script = [
        [
            ToolCall(id="c1", name="run_command", arguments={"command": "echo one"}),
            ToolCall(id="c2", name="run_command", arguments={"command": "echo two"}),
            Usage(4, 2),
        ],
        [TextDelta("边界恢复后完成。"), Usage(2, 1)],
    ]
    cfg = TUIConfig(
        scope=parse_scope(SCOPE_TEXT),
        scope_source=str(tmp_path / "lab.scope"),
        backend=ScriptedBackend(script),
        model_label="k3-fake",
        engagements_dir=tmp_path / "engagements",
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
        loop_factory=make_gated_factory,
    )
    (tmp_path / "lab.scope").write_text(SCOPE_TEXT, encoding="utf-8")
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("delayed boundary pause check")
        await wait_for(lambda: t1_started.is_set())

        # 工具 c1 在途时按 Ctrl-P：仅申请暂停，不提前显示「已暂停」
        await pilot.press("ctrl+p")
        await wait_for(lambda: app.run_handle.loop.pause_requested)
        assert app.run_handle.loop.status == "running"
        await wait_for(
            lambda: "已请求暂停" in str(main.query_one("#sb-right").render())
        )
        assert "已暂停" not in str(main.query_one("#sb-right").render())
        await wait_for(
            lambda: "run_command" in str(main.query_one("#side-activity").render())
        )
        side_rendered = str(main.query_one("#side-activity").render())
        assert "已请求暂停" in side_rendered
        assert "run_command" in side_rendered

        # 放行迟到的 c1：收到 tool_result 后 c2 开始，仍停在边界前，不可显「已暂停」
        t1_release.set()
        await wait_for(lambda: t2_started.is_set())
        await pilot.pause(0.1)
        assert app.run_handle.loop.status == "running"
        assert app.run_handle.loop.pause_requested is True
        sb_between = str(main.query_one("#sb-right").render())
        assert "已请求暂停" in sb_between
        assert "已暂停" not in sb_between

        # 放行 c2 到达 turn 边界：这才正式进入 paused 并显示「已暂停」
        t2_release.set()
        await wait_for(lambda: app.run_handle.loop.status == "paused")
        await wait_for(
            lambda: "已暂停" in str(main.query_one("#sb-right").render())
        )

        # 再按 Ctrl-P 恢复跑完
        await pilot.press("ctrl+p")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"

    # 4. 边界前再按一次 Ctrl-P 可取消暂停申请而不触发 paused
    cancel_started = asyncio.Event()
    cancel_release = asyncio.Event()

    def make_cancel_factory(ctx):
        handle = default_loop_factory(ctx)
        orig_exec = handle.loop._execute_tool

        async def gated_exec(call: ToolCall):
            cancel_started.set()
            await cancel_release.wait()
            return await orig_exec(call)

        handle.loop._execute_tool = gated_exec  # type: ignore[method-assign]
        return handle

    sub2 = tmp_path / "cancel_case"
    sub2.mkdir()
    (sub2 / "lab.scope").write_text(SCOPE_TEXT, encoding="utf-8")
    app2 = TuiApp(
        TUIConfig(
            scope=parse_scope(SCOPE_TEXT),
            scope_source=str(sub2 / "lab.scope"),
            backend=ScriptedBackend(
                [
                    [
                        ToolCall(
                            id="k1",
                            name="run_command",
                            arguments={"command": "echo keep-going"},
                        ),
                        Usage(2, 1),
                    ],
                    [TextDelta("已取消暂停后直接完成。"), Usage(2, 1)],
                ]
            ),
            model_label="k3-fake",
            engagements_dir=sub2 / "engagements",
            config_home=sub2 / "home",
            wait_on_finish=False,
            show_landing=False,
            loop_factory=make_cancel_factory,
        )
    )
    async with app2.run_test(headless=True, size=(140, 40)) as pilot:
        main2 = await enter_main(app2, pilot)
        app2.submit_text("cancel pause request before boundary")
        await wait_for(lambda: cancel_started.is_set())
        await pilot.press("ctrl+p")
        await wait_for(lambda: app2.run_handle.loop.pause_requested)
        # 边界前再次 Ctrl-P：取消暂停申请
        await pilot.press("ctrl+p")
        await wait_for(lambda: not app2.run_handle.loop.pause_requested)
        await wait_for(lambda: notices_containing(main2, "已取消暂停申请") != [])
        cancel_release.set()
        await wait_for(lambda: app2._final_result is not None)
        assert app2._final_result.status == "finished"


# ---------------------------------------------------------------------------
# R16-A · test_model_text_cannot_override_execution_state
# ---------------------------------------------------------------------------


async def test_model_text_cannot_override_execution_state(tmp_path: Path) -> None:
    """模型正文/思考不得覆盖运行状态、等待原因、阶段或注入无依据百分比。"""
    gate = asyncio.Event()
    round1_done = asyncio.Event()

    class _MisleadingStreamBackend(LLMBackend):
        provider = "fake-k3"

        def __init__(self) -> None:
            self.turn = 0

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            self.turn += 1
            current = self.turn

            async def _gen():
                if current == 1:
                    # 故意输出混淆运行态与阶段的模型文本
                    yield ReasoningDelta("正在完成 100%，状态已是 paused")
                    yield TextDelta(
                        "当前已暂停，进度 85%，当前阶段: 提权完成，正在等待用户输入。"
                    )
                    round1_done.set()
                    await gate.wait()
                    yield ToolCall(
                        id="p1",
                        name="run_command",
                        arguments={"command": "echo phase-probe"},
                    )
                    yield Usage(5, 3)
                    return
                yield TextDelta("阶段刷新完成 99%")
                yield Usage(3, 1)

            return _gen()

    from tests.test_tui import make_config

    cfg = make_config(
        tmp_path, [], backend=_MisleadingStreamBackend(), wait_on_finish=False
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY model text isolation")
        await wait_for(lambda: round1_done.is_set())
        await pilot.pause(0.1)

        snap = main.status_projection.snapshot()
        assert snap.run_state == "running"
        assert snap.pause_requested is False
        assert snap.waiting_reason == "waiting_model"
        assert snap.phase == ""
        assert "已暂停" not in str(main.query_one("#sb-right").render())
        assert "提权完成" not in str(main.query_one("#side-phase").render())

        # 在 ENGAGEMENT.md 写入真实阶段并插入确认态/未验证态索引条目
        eng = app.engagement
        assert eng is not None
        progress = eng.paths.progress_md
        progress.write_text(
            progress.read_text(encoding="utf-8") + "\n- 当前阶段: 枚举\n",
            encoding="utf-8",
        )
        host_id = eng.index.upsert_host("127.0.0.1")
        eng.index.add_vuln(
            host_id,
            "banner",
            "TESTONLY unverified lead",
            source="test_probe",
            verification_status="unverified",
        )
        # 无百分比泄露检查
        assert "%" not in str(main.query_one("#sb-right").render())
        assert "%" not in str(main.query_one("#side-activity").render())
        assert "%" not in str(main.query_one("#side-budget").render())

        gate.set()
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"

        snap_done = main.status_projection.snapshot()
        assert snap_done.phase == "枚举"
        assert snap_done.phase_source == "ENGAGEMENT.md"
        assert "枚举" in str(main.query_one("#side-phase").render())

        # /status 明确区分执行状态、ENGAGEMENT.md 阶段与索引已验证/待验证状态
        app.submit_text("/status")
        await wait_for(lambda: notices_containing(main, "呼号 nightowl") != [])
        status_text = notices_containing(main, "呼号 nightowl")[-1].content
        assert "ENGAGEMENT.md" in status_text
        assert "待验证线索" in status_text or "unverified" in status_text
        assert "模型" in status_text and "不代表已执行" in status_text
        assert "%" not in status_text


# ---------------------------------------------------------------------------
# R16-A · 等待原因与 R13 last_activity_kind 同名投影
# ---------------------------------------------------------------------------


async def test_waiting_reasons_and_activity_projection(tmp_path: Path) -> None:
    """覆盖等待模型/工具运行/等待输入/重试/待命/收尾，及 R13 同名投影。"""
    ticks = iter([f"2026-11-30T11:00:{i:02d}+00:00" for i in range(30)])
    proj = RunStatusProjection(clock=lambda: next(ticks))

    proj.mark_standby()
    assert proj.snapshot().run_state == "standby"
    assert proj.snapshot().waiting_reason == "standby"

    proj.apply_status("running")
    proj.apply_activity("model", {"round": 1, "attempt": 0})
    s = proj.snapshot()
    assert s.waiting_reason == "waiting_model"
    assert s.last_activity_kind == "model"
    assert s.last_activity_kind in LAST_ACTIVITY_KINDS
    assert "等待模型" in status_bar_badge(s)[0]

    proj.apply_retry(1, "429 rate limited")
    s = proj.snapshot()
    assert s.waiting_reason == "retrying_model"
    assert s.last_activity_kind in LAST_ACTIVITY_KINDS

    proj.apply_tool_call("session_open", {"command": "nc -nv 127.0.0.1 9999"})
    s = proj.snapshot()
    assert s.waiting_reason == "running_tool"
    assert s.last_activity_kind == "tool_call"

    proj.apply_activity(
        "waiting_input",
        {"session_id": "s1", "pattern_kind": "password", "hint": "Password:"},
    )
    s = proj.snapshot()
    assert s.waiting_reason == "waiting_input"
    assert s.pending_sessions == ("s1",)
    assert s.last_activity_kind in LAST_ACTIVITY_KINDS
    assert "待输入" in status_bar_badge(s)[0]

    proj.apply_tool_result(
        "session_send", {"session_id": "s1", "status": "sent"}
    )
    s = proj.snapshot()
    assert s.pending_sessions == ()
    assert s.last_activity_kind == "tool_result"

    proj.apply_status("idle")
    s = proj.snapshot()
    assert s.run_state == "idle"
    assert s.waiting_reason == "waiting_interjection"
    assert "待命" in status_bar_badge(s)[0]

    proj.apply_activity("closing", {"target_status": "finished"})
    s = proj.snapshot()
    assert s.run_state == "closing"
    assert s.waiting_reason == "closing_resources"
    assert s.last_activity_kind == "status"

    proj.apply_run_finished(status="finished")
    s = proj.snapshot()
    assert s.run_state == "finished"
    assert s.goal_status == "unknown"
    assert s.waiting_reason == "ended"

    # 真实 AgentLoop + HeartbeatObserver 联合事件顺序校验
    eng = Engagement.create(
        tmp_path / "engagements",
        "activity hooks check",
        engagement_id="act-hooks",
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    bash = BashTool(eng.paths.outputs)
    registry = ToolRegistry()
    registry.register_module(TOOL_SCHEMAS, bash.dispatch)
    rec = _RecordingObserver()
    writer = HeartbeatWriter(
        eng.paths.root,
        run_id="test-act",
        entry="tui",
        interval_s=60.0,
    )
    hb_obs = HeartbeatObserver(rec, writer)

    backend_calls = 0

    class _RetryOnceBackend(LLMBackend):
        provider = "fake-flaky"

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            nonlocal backend_calls
            backend_calls += 1
            turn = backend_calls

            async def _gen():
                if turn == 1:
                    err = BackendError("temporary 503", provider="fake")
                    err.retryable = True
                    raise err
                if turn == 2:
                    yield ToolCall(
                        id="b1", name="run_command", arguments={"command": "echo hi"}
                    )
                    yield Usage(2, 1)
                    return
                yield TextDelta("完成。")
                yield Usage(2, 1)

            return _gen()

    loop = AgentLoop(
        backend=_RetryOnceBackend(),
        bash=bash,
        scope=None,
        registry=registry,
        audit=audit,
        workdir=tmp_path,
        system_prompt="TESTONLY system",
        engagement=eng,
        observer=hb_obs,
        max_retries=1,
    )
    try:
        # 会话提示回调通知 on_activity("waiting_input")
        loop._audit_session_prompt(
            "sess-1",
            {
                "prompt_type": "password",
                "offset": 10,
                "text": "Password:",
                "hint": "输入密码",
            },
        )
        loop.pause()
        loop.resume()
        res = await loop.run("verify activity observer")
        assert res.status == "finished"
        kinds = [e[0] for e in rec.events]
        assert "pause_requested" in kinds
        act_kinds = [
            (k, v[0] if k == "activity" else None) for k, v in rec.events
        ]
        assert ("activity", "model") in act_kinds
        assert ("activity", "waiting_input") in act_kinds
        assert ("activity", "closing") in act_kinds
        assert "retry" in kinds
        # closing 在 finished status 之前触发
        closing_idx = [
            i
            for i, (k, v) in enumerate(rec.events)
            if k == "activity" and v[0] == "closing"
        ][0]
        finished_idx = rec.events.index(("status", "finished"))
        assert closing_idx < finished_idx
    finally:
        await writer.aclose()
        await bash.aclose()
        audit.close()
        eng.close()


# ---------------------------------------------------------------------------
# R16-B · test_scope_confirmation_preserves_activity_visibility
# ---------------------------------------------------------------------------


async def test_scope_confirmation_preserves_activity_visibility(
    tmp_path: Path,
) -> None:
    """scope 编译/确认期间保留工具与活动状态可见，并明示两种前态护栏姿态。"""
    # 子场景 1：已有 scope_guard，运行中热换 /scope
    tool_started = asyncio.Event()
    tool_release = asyncio.Event()
    sg_round2_release = asyncio.Event()

    def make_factory_sg(ctx):
        handle = default_loop_factory(ctx)
        orig_dispatch = handle.loop._registry.dispatch

        async def gated_dispatch(name: str, arguments: dict[str, Any]):
            tool_started.set()
            await tool_release.wait()
            return await orig_dispatch(name, arguments)

        handle.loop._registry.dispatch = gated_dispatch  # type: ignore[method-assign]
        return handle

    async def sg_round2():
        await sg_round2_release.wait()
        return [TextDelta("热换后结束。"), Usage(2, 1)]

    def sg_handler(turn: int, _messages):
        if turn == 1:
            return [
                ToolCall(
                    id="sg1",
                    name="run_command",
                    arguments={"command": "echo active-scan 127.0.0.1"},
                ),
                Usage(3, 2),
            ]
        return sg_round2()

    sg_dir = tmp_path / "sg"
    sg_dir.mkdir()
    scope_file = sg_dir / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    orig_scope = parse_scope(SCOPE_TEXT)
    expected_sha12 = hashlib.sha256(scope_file.read_bytes()).hexdigest()[:12]

    app_sg = TuiApp(
        TUIConfig(
            scope=orig_scope,
            scope_source=str(scope_file),
            backend=_RoutedScopeBackend(sg_handler, '{"rules": ["10.20.0.0/16"]}'),
            model_label="k3-fake",
            engagements_dir=sg_dir / "engagements",
            config_home=sg_dir / "home",
            wait_on_finish=False,
            show_landing=False,
            loop_factory=make_factory_sg,
        )
    )
    async with app_sg.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app_sg, pilot)
        app_sg.submit_text("TESTONLY scope_guard ceremony visibility")
        await wait_for(lambda: tool_started.is_set())

        # 工具运行期间发起 /scope 热换
        app_sg.submit_text("/scope expand to 10.20.0.0/16")
        card: ScopeConfirmCard = await wait_scope_card(main)

        ctx_text = card.query_one("#scope-card-context").content
        assert "scope_guard" in ctx_text
        assert f"{len(orig_scope.rules)} 条规则" in ctx_text
        assert expected_sha12 in ctx_text
        assert "旧范围仍在执行" in ctx_text

        # 确认卡开启期间，侧栏仍同时展示「确认态」与「正在运行/最近工具」
        await wait_for(
            lambda: (
                "run_command" in (s := str(main.query_one("#side-activity").render()))
                and "确认" in s
            )
        )
        side_during = str(main.query_one("#side-activity").render())
        assert "确认" in side_during
        assert "run_command" in side_during
        assert "%" not in side_during

        # 放行工具在卡仍挂着时收卡，侧栏实时刷新工具结果且不丢确认叠加
        tool_release.set()
        await wait_for(
            lambda: (
                main.status_projection.snapshot().tool_activity is not None
                and main.status_projection.snapshot().tool_activity.state == "completed"
                and "确认" in (s := str(main.query_one("#side-activity").render()))
                and "run_command" in s
            )
        )
        side_after_tool = str(main.query_one("#side-activity").render())
        assert "确认" in side_after_tool
        assert "run_command" in side_after_tool

        card.query_one("#scope-cancel", Button).press()
        await wait_for(lambda: main.status_projection.snapshot().confirmation is None)
        sg_round2_release.set()
        await wait_for(lambda: app_sg._final_result is not None)
        assert app_sg._final_result.status == "finished"

    # 子场景 2：默认 target_only 模式，运行中首次 /scope 启用硬护栏
    to_started = asyncio.Event()
    to_release = asyncio.Event()
    to_round2_release = asyncio.Event()

    def make_factory_to(ctx):
        handle = default_loop_factory(ctx)
        orig_dispatch = handle.loop._registry.dispatch

        async def gated_dispatch(name: str, arguments: dict[str, Any]):
            to_started.set()
            await to_release.wait()
            return await orig_dispatch(name, arguments)

        handle.loop._registry.dispatch = gated_dispatch  # type: ignore[method-assign]
        return handle

    async def to_round2():
        await to_round2_release.wait()
        return [TextDelta("首次启用后结束。"), Usage(2, 1)]

    def to_handler(turn: int, _messages):
        if turn == 1:
            return [
                ToolCall(
                    id="to1",
                    name="run_command",
                    arguments={"command": "echo target-only-step"},
                ),
                Usage(3, 2),
            ]
        return to_round2()

    to_dir = tmp_path / "target_only"
    to_dir.mkdir()
    app_to = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            targets=["10.0.0.1"],
            backend=_RoutedScopeBackend(to_handler, '{"rules": ["10.0.0.1"]}'),
            model_label="k3-fake",
            engagements_dir=to_dir / "engagements",
            config_home=to_dir / "home",
            wait_on_finish=False,
            show_landing=False,
            loop_factory=make_factory_to,
        )
    )
    async with app_to.run_test(headless=True, size=(140, 40)) as pilot:
        main_to = await enter_main(app_to, pilot)
        app_to.submit_text("TESTONLY target_only scope opt-in")
        await wait_for(lambda: to_started.is_set())

        app_to.submit_text("/scope only 10.0.0.1")
        card_to = await wait_scope_card(main_to)
        ctx_to = card_to.query_one("#scope-card-context").content
        assert "target_only" in ctx_to
        assert "尚未启用参数级硬护栏" in ctx_to
        assert "确认冻结后才生效" in ctx_to
        await wait_for(
            lambda: "run_command" in str(main_to.query_one("#side-activity").render())
        )
        assert "run_command" in str(main_to.query_one("#side-activity").render())

        card_to.query_one("#scope-confirm", Button).press()
        await wait_for(lambda: app_to.config.scope is not None)
        to_release.set()
        to_round2_release.set()
        await wait_for(lambda: app_to._final_result is not None)
        assert app_to.config.scope is not None
        assert app_to.config.scope.rules == ("10.0.0.1",)
        assert (
            hashlib.sha256(
                render_canonical_rules(app_to.config.scope.rules).encode("utf-8")
            ).hexdigest()[:12]
            in notices_containing(main_to, "scope 已确认冻结")[-1].content
        )


# ---------------------------------------------------------------------------
# R16-B · test_failure_and_stop_show_preserved_results_and_actions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", ["stopped", "error", "killed"])
async def test_failure_and_stop_show_preserved_results_and_actions(
    tmp_path: Path, case: str
) -> None:
    """stopped / error / killed 均列出已保全产物、目标状态与可选操作,零百分比。"""
    gate = asyncio.Event()
    kill_started = asyncio.Event()

    if case == "stopped":
        cfg_overrides: dict[str, Any] = {"max_rounds": 1}
        script: Any = [
            [
                ToolCall(
                    id="tc-s1",
                    name="run_command",
                    arguments={"command": "echo SHOULD_NOT_RUN"},
                ),
                Usage(2, 1),
            ]
        ]
    elif case == "error":
        cfg_overrides = {}

        async def fatal_round(_messages):
            raise BackendError(
                "authentication rejected TESTONLY", provider="fake-k3", status_code=401
            )

        script = [fatal_round]
    else:  # killed
        cfg_overrides = {}

        async def blocking_round(_messages):
            kill_started.set()
            await gate.wait()
            yield TextDelta("unreachable")
            yield Usage(1, 1)

        def make_blocking_backend():
            class _BlockingBackend(LLMBackend):
                provider = "fake-k3"

                async def aclose(self) -> None:
                    pass

                def chat(self, messages, tools=None):
                    return blocking_round(messages)

            return _BlockingBackend()

        script = []
        cfg_overrides["backend"] = make_blocking_backend()

    sub = tmp_path / case
    sub.mkdir()
    scope_file = sub / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    backend = cfg_overrides.pop("backend", ScriptedBackend(script))
    app = TuiApp(
        TUIConfig(
            scope=parse_scope(SCOPE_TEXT),
            scope_source=str(scope_file),
            backend=backend,
            model_label="k3-fake",
            engagements_dir=sub / "engagements",
            config_home=sub / "home",
            wait_on_finish=False,
            show_landing=False,
            **cfg_overrides,
        )
    )

    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text(f"TESTONLY failure recovery {case}")
        if case == "killed":
            await wait_for(lambda: kill_started.is_set())
            await pilot.press("ctrl+x")
            await pilot.press("ctrl+x")
        await wait_for(lambda: app._final_result is not None)
        await wait_for(lambda: notices_containing(main, "已保全产物") != [])

        assert app._final_result.status == case
        snap = main.status_projection.snapshot()
        assert snap.run_state == case
        assert snap.goal_status == ("unfinished" if case == "stopped" else "unknown")

        recovery = notices_containing(main, "已保全产物")[-1].content
        eng_dir = str(app.engagement.paths.root)
        assert eng_dir in recovery
        assert "audit.jsonl" in recovery
        assert "ENGAGEMENT.md" in recovery
        assert "index.sqlite" in recovery
        assert "/status" in recovery
        assert "/tasks" in recovery
        assert "foam verify" in recovery
        assert "foam resume" in recovery
        if case == "stopped":
            assert "--max-rounds" in recovery
        assert "%" not in recovery
        assert "%" not in str(main.query_one("#side-activity").render())
