"""R18-A/B 正常结束与终态导航回归测试。

覆盖 docs/items/R18.md §4-§5：
- R18-AC01：正常结束 ≠ 达成目标，终态同屏显示 completion status 与 goal_status。
- R18-AC02：不额外询问 LLM 也能保存结果（确定性 manifest/summary）。
- R18-AC03：清理失败（含首轮 _finish 部分清理）绝不显示「全部关闭」。
- R18-AC04：kill/预算耗尽/错误/装配失败均有清晰终态与成果或恢复说明。
- R18-AC05：多次结束（finish/finish/kill/预算停止并发）仅落单条 run_finished。
- R18-AC06：保留 Ctrl-C/Ctrl-X 二次确认紧急终止路径，且可立即抢占宽限等待。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from textual.widgets import Button, Static

import foam.tui.app as tui_app_mod
from foam.agent.backends.base import (
    BackendError,
    LLMBackend,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.loop import AgentLoop, LoopObserver, ToolRegistry
from foam.evidence import write_manifest
from foam.guard.audit import AuditLog, verify
from foam.guard.scope import parse_scope
from foam.runtime import merge_cleanup_reports
from foam.state.files import Engagement
from foam.tools.bash import TOOL_SCHEMAS, BashTool
from foam.tui import TuiApp, TUIConfig, default_loop_factory
from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
from tests.test_tui import (
    SCOPE_TEXT,
    ScriptedBackend,
    audit_records,
    enter_main,
    notices_containing,
    wait_for,
)


def _cfg(tmp_path: Path, script, **overrides) -> TUIConfig:
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    kwargs: dict[str, Any] = {
        "scope": parse_scope(SCOPE_TEXT),
        "scope_source": str(scope_file),
        "backend": (
            script if isinstance(script, LLMBackend) else ScriptedBackend(script)
        ),
        "model_label": "k3-fake",
        "engagements_dir": tmp_path / "engagements",
        "config_home": tmp_path / "home",
        "wait_on_finish": True,
        "show_landing": False,
    }
    kwargs.update(overrides)
    return TUIConfig(**kwargs)


# ---------------------------------------------------------------------------
# R18-A · test_finish_twice_single_terminal_event
# ---------------------------------------------------------------------------


async def test_finish_twice_single_terminal_event(tmp_path: Path) -> None:
    """并发 finish/kill、在途停派发宽限收尾、超宽限收割及预算停止并发。"""
    # 子场景 A：idle 待命态并发调用 finish/finish/kill 与 /finish，只落一条终态
    dir_a = tmp_path / "case_a"
    dir_a.mkdir()
    app_a = TuiApp(
        _cfg(dir_a, [[TextDelta("阶段结论，等待指令。"), Usage(3, 2)]])
    )
    async with app_a.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app_a, pilot)
        app_a.submit_text("TESTONLY concurrent finish while idle")
        await wait_for(
            lambda: (
                app_a.run_handle is not None
                and app_a.run_handle.loop._rounds >= 1
                and app_a.run_handle.loop.status == "idle"
            )
        )
        loop = app_a.run_handle.loop
        first = loop.finish("first")
        second = loop.finish("second")
        app_a.submit_text("/finish duplicate-command")
        await asyncio.sleep(0)
        loop.kill("late kill ignored")

        assert first is True
        assert second is False
        await wait_for(lambda: app_a._final_result is not None)
        assert app_a._final_result.status == "finished"
        assert app_a._exit_code() == 0

        root = app_a.engagement.paths.root
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["status"] == "closed"
        records = audit_records(app_a)
        finished_recs = [r for r in records if r["kind"] == "run_finished"]
        assert len(finished_recs) == 1
        assert finished_recs[0]["payload"]["run_id"] == loop._run_id
        assert finished_recs[0]["payload"]["goal_status"] == "unfinished"
        assert verify(app_a.engagement.paths.audit_jsonl)
        assert (root / "evidence" / f"manifest-{loop._run_id}.json").is_file()
        assert (root / "evidence" / f"summary-{loop._run_id}.md").is_file()

        # 已结束再 Ctrl-Q 退出保持幂等（aclose 只调用 1 次、退出码 0）
        await app_a.action_quit()
        assert app_a.config.backend.aclose_calls == 1
        assert app_a._exit_code() == 0

    # 子场景 B：工具在途期间 /finish —— 停止后续工具派发、宽限内放行首工具后收口
    dir_b = tmp_path / "case_b"
    dir_b.mkdir()
    c1_started = asyncio.Event()
    c1_release = asyncio.Event()

    def make_factory_b(ctx):
        handle = default_loop_factory(ctx)
        orig_dispatch = handle.loop._registry.dispatch
        call_no = 0

        async def gated_dispatch(name: str, arguments: dict[str, Any]):
            nonlocal call_no
            call_no += 1
            if call_no == 1:
                c1_started.set()
                await c1_release.wait()
            return await orig_dispatch(name, arguments)

        handle.loop._registry.dispatch = gated_dispatch  # type: ignore[method-assign]
        return handle

    app_b = TuiApp(
        _cfg(
            dir_b,
            [
                [
                    ToolCall(
                        id="c1",
                        name="run_command",
                        arguments={"command": "echo first-ok"},
                    ),
                    ToolCall(
                        id="c2",
                        name="run_command",
                        arguments={"command": "echo SHOULD_NOT_RUN"},
                    ),
                    Usage(4, 2),
                ],
                [TextDelta("unreachable"), Usage(1, 1)],
            ],
            loop_factory=make_factory_b,
        )
    )
    async with app_b.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app_b, pilot)
        app_b.submit_text("TESTONLY stop dispatch on finish")
        await wait_for(lambda: c1_started.is_set())

        app_b.submit_text("/finish --grace 3.0 operator-stop")
        await wait_for(lambda: app_b.run_handle.loop.finish_requested)
        c1_release.set()

        await wait_for(lambda: app_b._final_result is not None)
        assert app_b._final_result.status == "finished"
        assert app_b._final_result.error is None
        assert app_b.config.backend.chat_count == 1
        recs_b = audit_records(app_b)
        assert len([r for r in recs_b if r["kind"] == "run_finished"]) == 1
        assert not any(
            r["kind"] == "exec_request"
            and "SHOULD_NOT_RUN" in str(r["payload"].get("command", ""))
            for r in recs_b
        )

    # 子场景 C：在途动作超过宽限上界 → 超时取消并走收割落单条终态
    dir_c = tmp_path / "case_c"
    dir_c.mkdir()
    stuck_started = asyncio.Event()
    stuck_forever = asyncio.Event()

    def make_factory_c(ctx):
        handle = default_loop_factory(ctx)

        async def stuck_dispatch(_name: str, _arguments: dict[str, Any]):
            stuck_started.set()
            await stuck_forever.wait()
            return {"status": "completed", "exit_code": 0}

        handle.loop._registry.dispatch = stuck_dispatch  # type: ignore[method-assign]
        return handle

    app_c = TuiApp(
        _cfg(
            dir_c,
            [
                [
                    ToolCall(
                        id="hang1",
                        name="run_command",
                        arguments={"command": "echo hang"},
                    ),
                    Usage(2, 1),
                ]
            ],
            loop_factory=make_factory_c,
        )
    )
    async with app_c.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app_c, pilot)
        app_c.submit_text("TESTONLY finish grace timeout")
        await wait_for(lambda: stuck_started.is_set())

        app_c.submit_text("/finish --grace 0.15 too-slow")
        await wait_for(lambda: app_c._final_result is not None)
        res_c = app_c._final_result
        assert res_c.status == "finished"
        assert res_c.error and "宽限" in res_c.error
        assert res_c.cleanup is not None
        assert res_c.cleanup["cleanup_status"] == "ok"
        recs_c = audit_records(app_c)
        assert len([r for r in recs_c if r["kind"] == "run_finished"]) == 1
        assert verify(app_c.engagement.paths.audit_jsonl)

    # 子场景 D：finish 与 _BudgetStop 并发竞争，只落单条 run_finished
    dir_d = tmp_path / "case_d"
    dir_d.mkdir()
    eng = Engagement.create(
        dir_d / "engagements", "budget vs finish", engagement_id="race-d"
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    bash = BashTool(eng.paths.outputs)
    reg = ToolRegistry()
    reg.register_module(TOOL_SCHEMAS, bash.dispatch)
    try:
        loop_d = AgentLoop(
            backend=ScriptedBackend(
                [
                    [
                        ToolCall(
                            id="d1",
                            name="run_command",
                            arguments={"command": "echo step1"},
                        ),
                        Usage(2, 1),
                    ],
                    [TextDelta("unreachable"), Usage(1, 1)],
                ]
            ),
            bash=bash,
            scope=None,
            audit=audit,
            workdir=dir_d,
            system_prompt="TESTONLY race",
            registry=reg,
            engagement=eng,
            max_rounds=1,
        )
        res_d = await loop_d.run("budget stop race")
        # 终态后再调用 finish 必须返回 False 且不重复落 run_finished
        assert loop_d.finish("late after budget stop") is False
        assert res_d.status == "stopped"
        raw_lines = [
            json.loads(line)
            for line in eng.paths.audit_jsonl.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len([r for r in raw_lines if r["kind"] == "run_finished"]) == 1
        assert verify(eng.paths.audit_jsonl)
    finally:
        await bash.aclose()
        audit.close()
        eng.close()


# ---------------------------------------------------------------------------
# R18-B · test_finish_without_model
# ---------------------------------------------------------------------------


async def test_finish_without_model(tmp_path: Path) -> None:
    """断开模型后端仍生成确定性摘要；同屏四维状态并一键跳转 TaskResultScreen。"""
    # 子场景 A：idle 待命后若再调模型即报错，/finish 零额外 LLM 完成并用按钮导航
    dir_a = tmp_path / "offline_tui"
    dir_a.mkdir()

    class _DisconnectAfterFirstTurn(LLMBackend):
        provider = "fake-disconnect"

        def __init__(self) -> None:
            self.chat_count = 0

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            self.chat_count += 1
            current = self.chat_count

            async def _gen():
                if current == 1:
                    yield TextDelta("已完成初步探测。")
                    yield Usage(4, 2)
                    return
                raise BackendError(
                    "model disconnected TESTONLY", provider=self.provider
                )

            return _gen()

    backend_a = _DisconnectAfterFirstTurn()
    app = TuiApp(_cfg(dir_a, backend_a))
    async with app.run_test(headless=True, size=(140, 42)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY finish without extra llm")
        await wait_for(
            lambda: (
                app.run_handle is not None
                and app.run_handle.loop._rounds >= 1
                and app.run_handle.loop.status == "idle"
            )
        )

        app.submit_text("/finish 用户主动收尾")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"
        assert backend_a.chat_count == 1

        await wait_for(lambda: main.query_one("#terminal-bar").display)
        summary_text = main.query_one("#terminal-summary-text", Static).content
        assert "finished" in summary_text
        assert "正常结束 ≠ 达成目标" in summary_text
        assert "goal_status=unfinished" in summary_text
        assert "cleanup_status=ok" in summary_text
        assert "未外部锚定" in summary_text
        assert "%" not in summary_text

        # 一键打开 R15/R17 统一只读 TaskResultScreen，不另造第三套页面
        main.query_one("#btn-terminal-result", Button).press()
        await wait_for(lambda: isinstance(app.screen, TaskResultScreen))
        await app.screen.mounted_event.wait()
        result_meta = str(app.screen.query_one("#result-summary", Static).content)
        assert f"summary-{app.run_handle.loop._run_id}.md" in result_meta
        await pilot.press("escape")
        await wait_for(lambda: app.screen is main)

        # 一键打开 /tasks 任务列表
        main.query_one("#btn-terminal-tasks", Button).press()
        await wait_for(lambda: isinstance(app.screen, TasksScreen))
        await app.screen.mounted_event.wait()
        await pilot.press("escape")
        await wait_for(lambda: app.screen is main)

    # 子场景 B：模型退避重试中调用 finish() 立即脱困并可生成确定性摘要
    dir_b = tmp_path / "retry_finish"
    dir_b.mkdir()
    eng_b = Engagement.create(
        dir_b / "engagements", "finish during retry", engagement_id="retry-b"
    )
    audit_b = AuditLog(eng_b.paths.audit_jsonl)
    bash_b = BashTool(eng_b.paths.outputs)
    try:
        class _AlwaysRetryableBackend(LLMBackend):
            provider = "fake-down"

            async def aclose(self) -> None:
                pass

            def chat(self, messages, tools=None):
                async def _gen():
                    err = BackendError("503 down TESTONLY", provider=self.provider)
                    err.retryable = True
                    raise err
                    yield  # pragma: no cover

                return _gen()

        class _FinishOnRetryObserver(LoopObserver):
            def __init__(self) -> None:
                self.loop: AgentLoop | None = None

            def on_retry(self, attempt: int, error: str) -> None:
                if self.loop is not None:
                    self.loop.finish("backend unreachable", grace_seconds=0.1)

        obs = _FinishOnRetryObserver()
        loop_b = AgentLoop(
            backend=_AlwaysRetryableBackend(),
            bash=bash_b,
            scope=None,
            audit=audit_b,
            workdir=dir_b,
            system_prompt="TESTONLY offline finish",
            engagement=eng_b,
            observer=obs,
            max_retries=2,
        )
        obs.loop = loop_b
        res_b = await loop_b.run("unreachable backend finish")
        assert res_b.status == "finished"
        audit_b.close()
        eng_b.close()
        written = write_manifest(eng_b.paths.root)
        assert written is not None
        assert written[0].is_file() and written[1].is_file()
    finally:
        await bash_b.aclose()
        audit_b.close()
        eng_b.close()


# ---------------------------------------------------------------------------
# R18-B · test_cleanup_failure_visible
# ---------------------------------------------------------------------------


async def test_cleanup_failure_visible(tmp_path: Path) -> None:
    """首轮收割 partial 后二次幂等返回 ok 时，仍保留 partial 警示且绝不称全部关闭。"""
    # 1. merge_cleanup_reports 单测：partial 不被后续 ok 覆盖
    merged = merge_cleanup_reports(
        {
            "cleanup_status": "partial",
            "remaining_resources": [{"kind": "job", "job_id": "j1", "pid": 99999}],
            "errors": ["job j1 sigkill timeout"],
        },
        {"cleanup_status": "ok", "remaining_resources": [], "errors": []},
    )
    assert merged["cleanup_status"] == "partial"
    assert len(merged["remaining_resources"]) == 1
    assert merged["errors"] == ["job j1 sigkill timeout"]

    # 2. TUI 集成：bash.aclose 首次 partial、第二次 ok（close_run），界面如实显 partial
    def make_partial_factory(ctx):
        handle = default_loop_factory(ctx)
        orig_aclose = handle.bash.aclose
        close_calls = 0

        async def flaky_aclose():
            nonlocal close_calls
            close_calls += 1
            base = await orig_aclose()
            if close_calls == 1:
                return {
                    "cleanup_status": "partial",
                    "remaining_resources": [
                        {"kind": "job", "job_id": "job-stuck", "pid": 42424}
                    ],
                    "errors": ["TESTONLY process still alive"],
                }
            return base

        handle.bash.aclose = flaky_aclose  # type: ignore[method-assign]
        return handle

    app = TuiApp(
        _cfg(
            tmp_path,
            [[TextDelta("准备结束。"), Usage(2, 1)]],
            loop_factory=make_partial_factory,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY partial cleanup visibility")
        await wait_for(
            lambda: (
                app.run_handle is not None
                and app.run_handle.loop._rounds >= 1
                and app.run_handle.loop.status == "idle"
            )
        )
        app.submit_text("/finish check-cleanup")
        await wait_for(lambda: app._final_result is not None)
        await wait_for(lambda: main.query_one("#terminal-bar").display)
        await wait_for(lambda: notices_containing(main, "清理未全部完成") != [])

        summary_text = main.query_one("#terminal-summary-text", Static).content
        assert "cleanup_status=partial" in summary_text
        assert "cleanup_pending" in summary_text or "未全部完成" in summary_text
        for forbidden in ("全部已关闭", "全部关闭", "清理全部完成"):
            assert forbidden not in summary_text


# ---------------------------------------------------------------------------
# R18-B · 紧急 kill 抢占 + 装配失败无终态 + write_manifest 容错
# ---------------------------------------------------------------------------


async def test_emergency_kill_and_missing_terminal_paths(
    tmp_path: Path, monkeypatch
) -> None:
    """覆盖 Ctrl-X 抢占 /finish 宽限、装配失败无 run_finished 与写 manifest 失败。"""
    # 子场景 A：/finish --grace 10.0 等待期间按两次 Ctrl-X 立即抢占进入 killed
    dir_a = tmp_path / "kill_preempt"
    dir_a.mkdir()
    started = asyncio.Event()
    hang = asyncio.Event()

    def make_hang_factory(ctx):
        handle = default_loop_factory(ctx)

        async def stuck_dispatch(_name: str, _args: dict[str, Any]):
            started.set()
            await hang.wait()
            return {"status": "completed", "exit_code": 0}

        handle.loop._registry.dispatch = stuck_dispatch  # type: ignore[method-assign]
        return handle

    app_a = TuiApp(
        _cfg(
            dir_a,
            [
                [
                    ToolCall(
                        id="k1",
                        name="run_command",
                        arguments={"command": "echo hang"},
                    ),
                    Usage(2, 1),
                ]
            ],
            loop_factory=make_hang_factory,
        )
    )
    async with app_a.run_test(headless=True, size=(140, 40)) as pilot:
        main_a = await enter_main(app_a, pilot)
        app_a.submit_text("TESTONLY emergency kill overrides finish")
        await wait_for(lambda: started.is_set())

        app_a.submit_text("/finish --grace 10.0 slow-close")
        await wait_for(lambda: app_a.run_handle.loop.finish_requested)

        # Ctrl-X 二次确认紧急终止，不得傻等 10s 宽限
        await pilot.press("ctrl+x")
        await pilot.press("ctrl+x")
        await wait_for(lambda: app_a._final_result is not None)
        assert app_a._final_result.status == "killed"
        assert app_a._exit_code() == 130
        await wait_for(lambda: main_a.query_one("#terminal-bar").display)
        summary_a = main_a.query_one("#terminal-summary-text", Static).content
        assert "killed" in summary_a
        assert "goal_status=unfinished" in summary_a
        assert not main_a.query_one("#btn-terminal-result", Button).disabled
        recs = audit_records(app_a)
        kinds = [r["kind"] for r in recs]
        assert kinds.count("run_finished") == 1
        assert kinds.index("kill_switch") < kinds.index("run_finished")

    # 子场景 B：装配失败无 run_finished → 不补造 manifest、明确提示缺失并可打开 /tasks
    dir_b = tmp_path / "assembly_fail"
    dir_b.mkdir()

    def failing_factory(_ctx):
        raise RuntimeError("TESTONLY assembly boom")

    app_b = TuiApp(_cfg(dir_b, [], loop_factory=failing_factory))
    async with app_b.run_test(headless=True, size=(140, 40)) as pilot:
        main_b = await enter_main(app_b, pilot)
        app_b.submit_text("TESTONLY broken assembly")
        await wait_for(lambda: main_b.query_one("#terminal-bar").display)
        summary_b = main_b.query_one("#terminal-summary-text", Static).content
        assert "assembly_failed" in summary_b
        assert "无 run_finished" in summary_b
        assert "不补造" in summary_b
        assert main_b.query_one("#btn-terminal-result", Button).disabled is True
        assert main_b.query_one("#btn-terminal-tasks", Button).disabled is False

    # 子场景 C：write_manifest 抛出 OSError 时不反转 finished 退出码且诚实呈报证据异常
    dir_c = tmp_path / "manifest_err"
    dir_c.mkdir()

    def broken_manifest(_root: Path):
        raise OSError("No space left TESTONLY")

    monkeypatch.setattr(tui_app_mod, "write_manifest", broken_manifest)
    app_c = TuiApp(_cfg(dir_c, [[TextDelta("完成收工。"), Usage(2, 1)]]))
    async with app_c.run_test(headless=True, size=(140, 40)) as pilot:
        main_c = await enter_main(app_c, pilot)
        app_c.submit_text("TESTONLY manifest write fail")
        await wait_for(
            lambda: (
                app_c.run_handle is not None
                and app_c.run_handle.loop._rounds >= 1
                and app_c.run_handle.loop.status == "idle"
            )
        )
        app_c.submit_text("/finish")
        await wait_for(lambda: app_c._final_result is not None)
        assert app_c._final_result.status == "finished"
        assert app_c._exit_code() == 0
        await wait_for(lambda: main_c.query_one("#terminal-bar").display)
        summary_c = main_c.query_one("#terminal-summary-text", Static).content
        assert "finished" in summary_c
        assert "证据清单生成失败" in summary_c
