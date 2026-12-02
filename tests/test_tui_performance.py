"""R20-A 性能基线与叙述流有界视图回归。

固定合成负载（10,000 事件 = 1,000 轮 × 10 事件/轮）：
每轮向真实 ``MainScreen`` 消息处理链投递：
- 2× ThinkingMsg
- 2× NarrativeMsg
- 1× ToolCallMsg + 1× GuardMsg + 1× ToolResultMsg（含 256B output_view）
- 2× NarrativeMsg
- 1× PhaseMsg（每 50 轮）或 NarrativeMsg

可通过 ``PYTHONPATH=src .venv/bin/python tests/test_tui_performance.py`` 直接运行，
输出单次 10,000 事件基准 JSON 以便对比基线与后续变更。
"""

from __future__ import annotations

import asyncio
import builtins
import errno
import hashlib
import json
import math
import os
import platform
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

import textual
from textual.widgets import Static

from foam.agent.backends.base import LLMBackend, TextDelta, Usage
from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.evidence import write_manifest
from foam.guard.audit import (
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    AuditLog,
    verify,
)
from foam.guard.scope import GuardDecision, parse_scope
from foam.state.files import Engagement
from foam.tools.bash import BashTool
from foam.tools.output import OutputRecorder
from foam.tui.app import TuiApp, TUIConfig
from foam.tui.bridge import (
    ActivityMsg,
    GuardMsg,
    NarrativeMsg,
    PhaseMsg,
    RetryMsg,
    StatusMsg,
    ThinkingMsg,
    ToolCallMsg,
    ToolResultMsg,
    TuiObserver,
)
from foam.tui.widgets import (
    NarrativeView,
    NoticeBlock,
    PhaseDivider,
    ScopeConfirmCard,
    StreamBlock,
    ThinkingBlock,
    ToolCard,
    WelcomeBanner,
)

SYNTHETIC_CYCLES = 1_000
EVENTS_PER_CYCLE = 10
SYNTHETIC_EVENT_COUNT = SYNTHETIC_CYCLES * EVENTS_PER_CYCLE
FIXED_OUTPUT_BYTES = 256
TERMINAL_SIZE = (120, 40)
EXPECTED_TOTAL_BLOCKS = 4_020

_MANAGED_TYPES = (
    StreamBlock,
    ThinkingBlock,
    ToolCard,
    PhaseDivider,
    NoticeBlock,
)


class _BenchmarkBackend(LLMBackend):
    """零网络基准桩后端。"""

    provider = "fake-benchmark"

    async def aclose(self) -> None:
        pass

    def chat(self, messages, tools=None):
        async def _stream():
            yield Usage(1, 1)

        return _stream()


def _managed_dom_widgets(narrative: NarrativeView) -> list[Any]:
    return [w for w in narrative.children if isinstance(w, _MANAGED_TYPES)]


async def run_synthetic_replay_benchmark(
    base_dir: Path,
    *,
    cycles: int = SYNTHETIC_CYCLES,
    yield_every: int = 50,
) -> dict[str, Any]:
    """运行固定合成事件重放并采集耗时、内存、DOM 与输入延迟指标。"""
    cfg = TUIConfig(
        scope=parse_scope("127.0.0.0/8\n"),
        scope_source="synthetic",
        backend=_BenchmarkBackend(),
        model_label="fake-bench",
        engagements_dir=base_dir / "engagements",
        config_home=base_dir / "home",
        wait_on_finish=False,
        show_landing=False,
    )
    app = TuiApp(cfg)
    payload = "x" * FIXED_OUTPUT_BYTES
    digest = "a" * 64

    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await pilot.pause(0.1)
        main = app._main
        assert main is not None
        narrative = main.narrative

        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            events = 0
            for i in range(cycles):
                main.on_thinking_msg(ThinkingMsg(f"plan-{i}-a " + "t" * 48))
                main.on_thinking_msg(ThinkingMsg(f"plan-{i}-b " + "t" * 48))
                main.on_narrative_msg(NarrativeMsg(f"step-{i}-a " + "n" * 48))
                main.on_narrative_msg(NarrativeMsg(f"step-{i}-b " + "n" * 48))
                main.on_tool_call_msg(
                    ToolCallMsg(
                        "run_command",
                        {"command": f"echo probe-{i} 127.0.0.1"},
                    )
                )
                main.on_guard_msg(
                    GuardMsg(
                        allowed=True,
                        targets=["127.0.0.1"],
                        violations=[],
                        reason="ok",
                    )
                )
                main.on_tool_result_msg(
                    ToolResultMsg(
                        "run_command",
                        {
                            "status": "completed",
                            "exit_code": 0,
                            "duration_ms": 12,
                            "total_bytes": FIXED_OUTPUT_BYTES,
                            "output_view": payload,
                            "output_path": f"outputs/job-{i}.log",
                            "sha256": digest,
                        },
                    )
                )
                main.on_narrative_msg(NarrativeMsg(f"done-{i}-a " + "r" * 48))
                main.on_narrative_msg(NarrativeMsg(f"done-{i}-b " + "r" * 48))
                if i % 50 == 0:
                    main.on_phase_msg(PhaseMsg(f"phase-{i // 50}"))
                else:
                    main.on_narrative_msg(NarrativeMsg(f"tail-{i}\n"))
                events += EVENTS_PER_CYCLE
                if yield_every and (i + 1) % yield_every == 0:
                    await asyncio.sleep(0)

            if hasattr(narrative, "flush_pruning"):
                await narrative.flush_pruning()
            await pilot.pause(0.05)
            elapsed_seconds = time.perf_counter() - t0
            current_bytes, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        input_box = main.input_dock.input_box
        input_box.focus()
        latencies_ms: list[float] = []
        for ch in "benchinput":
            ks = time.perf_counter()
            await pilot.press(ch)
            latencies_ms.append((time.perf_counter() - ks) * 1000.0)

        ordered = sorted(latencies_ms)
        p50_ms = ordered[len(ordered) // 2]
        p95_idx = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
        p95_ms = ordered[p95_idx]

        dom_managed = len(_managed_dom_widgets(narrative))
        mounted_blocks = getattr(narrative, "mounted_block_count", dom_managed)
        total_entries = getattr(narrative, "total_entry_count", dom_managed)
        archived_older = getattr(narrative, "archived_older_count", 0)

        return {
            "events": events,
            "cycles": cycles,
            "output_bytes": FIXED_OUTPUT_BYTES,
            "terminal_size": list(TERMINAL_SIZE),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "textual_version": textual.__version__,
            "elapsed_seconds": round(elapsed_seconds, 4),
            "current_memory_mb": round(current_bytes / (1024 * 1024), 3),
            "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
            "mounted_children": len(narrative.children),
            "mounted_blocks": mounted_blocks,
            "dom_managed_blocks": dom_managed,
            "total_entries": total_entries,
            "archived_older": archived_older,
            "input_latency_ms": [round(v, 3) for v in latencies_ms],
            "input_latency_p50_ms": round(p50_ms, 3),
            "input_latency_p95_ms": round(p95_ms, 3),
            "input_latency_max_ms": round(max(ordered), 3),
        }


async def test_card_window_is_bounded(tmp_path: Path) -> None:
    """R20-AC02：DOM 窗口上限为 200，按 100 条向前加载不丢事件且不删思考红线。"""
    from foam.tui.widgets import (
        DEFAULT_HISTORY_PAGE_SIZE,
        DEFAULT_MAX_MOUNTED_BLOCKS,
        HistoryLoadBar,
    )

    assert DEFAULT_MAX_MOUNTED_BLOCKS == 200
    assert DEFAULT_HISTORY_PAGE_SIZE == 100

    cfg = TUIConfig(
        scope=parse_scope("127.0.0.0/8\n"),
        scope_source="synthetic",
        backend=_BenchmarkBackend(),
        model_label="fake-bench",
        engagements_dir=tmp_path / "engagements",
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await pilot.pause(0.1)
        main = app._main
        assert main is not None
        narrative = main.narrative

        scope_card = ScopeConfirmCard()
        narrative.mount_scope_card(scope_card)

        expected: list[tuple[type, str, bool | None]] = []
        for i in range(100):
            narrative.feed_thinking(f"think-{i:03d}")
            expected.append((ThinkingBlock, f"think-{i:03d}", False))

            narrative.feed_text(f"stream-{i:03d}")
            expected.append((StreamBlock, f"stream-{i:03d}", None))

            exit_code = 2 if i % 10 == 0 else 0
            narrative.open_card(
                "run_command", {"command": f"echo cmd-{i:03d} 127.0.0.1"}
            )
            narrative.close_card(
                "run_command",
                {
                    "status": "completed",
                    "exit_code": exit_code,
                    "duration_ms": 5,
                    "total_bytes": 16,
                    "output_view": f"out-{i:03d}",
                    "output_path": f"outputs/c-{i:03d}.log",
                    "sha256": f"{i:064x}",
                },
            )
            expected.append((ToolCard, f"echo cmd-{i:03d} 127.0.0.1", exit_code != 0))

            narrative.add_phase(f"phase-{i:03d}")
            expected.append((PhaseDivider, f"phase-{i:03d}", None))

            narrative.add_notice("info", f"notice-{i:03d}")
            expected.append((NoticeBlock, f"notice-{i:03d}", None))

        for j in range(20):
            narrative.add_notice("info", f"extra-{j:03d}")
            expected.append((NoticeBlock, f"extra-{j:03d}", None))

        assert len(expected) == 520
        await narrative.flush_pruning()
        await pilot.pause(0.05)

        assert narrative.total_entry_count == 520
        assert narrative.mounted_block_count == 200
        assert narrative.archived_older_count == 320
        assert len(_managed_dom_widgets(narrative)) == 200
        assert main.query_one("#welcome-banner", WelcomeBanner) in narrative.children
        assert scope_card in narrative.children

        bar = narrative.history_bar
        assert isinstance(bar, HistoryLoadBar)
        assert bar in narrative.children
        bar_text = str(bar.content)
        assert "320" in bar_text
        assert "100" in bar_text

        # 通过键盘交互聚焦历史栏并回车加载第一页（100 条）。
        bar.focus()
        await pilot.press("enter")
        await pilot.pause(0.05)
        assert narrative.archived_older_count == 220
        assert narrative.mounted_block_count == 300
        assert len(_managed_dom_widgets(narrative)) == 300

        # 继续加载剩余 320 - 100 = 220 条（100, 100, 20, 0）。
        assert narrative.load_older() == 100
        assert narrative.load_older() == 100
        assert narrative.load_older() == 20
        assert narrative.load_older() == 0
        await pilot.pause(0.05)

        assert narrative.archived_older_count == 0
        assert narrative.mounted_block_count == 520
        assert narrative.history_bar is None
        assert not any(isinstance(w, HistoryLoadBar) for w in narrative.children)

        restored = _managed_dom_widgets(narrative)
        assert len(restored) == 520
        for idx, (widget, (exp_cls, marker, exp_expanded)) in enumerate(
            zip(restored, expected, strict=True)
        ):
            assert isinstance(widget, exp_cls), f"index {idx} type mismatch"
            if exp_cls is ThinkingBlock:
                assert widget.text == marker
                assert widget.done is True
                assert widget.expanded is False
                assert widget._timer is None
            elif exp_cls is StreamBlock:
                assert widget.text == marker
            elif exp_cls is ToolCard:
                assert marker in widget.card_display
                assert widget.running is False
                assert widget.expanded is bool(exp_expanded)
                assert widget._timer is None
            elif exp_cls is PhaseDivider:
                assert widget.phase == marker
            elif exp_cls is NoticeBlock:
                assert marker in str(widget.content)

        # 守住思考内容不落明文盘红线：tmp_path 下无思考文本文件。
        for file_path in tmp_path.rglob("*"):
            if file_path.is_file():
                assert "think-000" not in file_path.read_text(
                    encoding="utf-8", errors="ignore"
                )

        # 收起历史窗口后回到最近 200 条。
        collapsed = narrative.collapse_history()
        await narrative.flush_pruning()
        await pilot.pause(0.05)
        assert collapsed == 320
        assert narrative.mounted_block_count == 200
        assert narrative.archived_older_count == 320
        assert len(_managed_dom_widgets(narrative)) == 200
        assert narrative.history_bar is not None


async def test_small_session_has_no_history_bar(tmp_path: Path) -> None:
    """短会话不超过上限时不挂载历史加载栏。"""
    from foam.tui.widgets import HistoryLoadBar

    cfg = TUIConfig(
        scope=parse_scope("127.0.0.0/8\n"),
        scope_source="synthetic",
        backend=_BenchmarkBackend(),
        model_label="fake-bench",
        engagements_dir=tmp_path / "engagements",
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await pilot.pause(0.1)
        main = app._main
        assert main is not None
        narrative = main.narrative
        for i in range(10):
            narrative.add_notice("info", f"short-{i}")
        await narrative.flush_pruning()
        await pilot.pause(0.05)

        assert narrative.total_entry_count == 10
        assert narrative.mounted_block_count == 10
        assert narrative.archived_older_count == 0
        assert narrative.history_bar is None
        assert not any(isinstance(w, HistoryLoadBar) for w in narrative.children)


async def test_pruning_preserves_disk_evidence_and_audit(tmp_path: Path) -> None:
    """UI 窗口裁剪绝不删除或修改审计链与落盘输出产物。"""
    engagement = Engagement.create(tmp_path, "evidence preservation test")
    audit = AuditLog(engagement.paths.audit_jsonl)
    sample_output = engagement.paths.outputs / "sample.log"
    sample_bytes = b"port 80/tcp open http\n"
    sample_output.write_bytes(sample_bytes)
    sample_sha = hashlib.sha256(sample_bytes).hexdigest()
    audit.append(
        KIND_EXEC_REQUEST,
        {"command": "echo scan 127.0.0.1", "targets": ["127.0.0.1"]},
    )
    audit.close()

    audit_before = engagement.paths.audit_jsonl.read_bytes()
    output_before = sample_output.read_bytes()

    cfg = TUIConfig(
        scope=parse_scope("127.0.0.0/8\n"),
        scope_source="synthetic",
        backend=_BenchmarkBackend(),
        model_label="fake-bench",
        engagements_dir=tmp_path,
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await pilot.pause(0.1)
        bounded = NarrativeView(max_mounted=20, history_page_size=10)
        assert app._main is not None
        await app._main.mount(bounded)
        for i in range(60):
            bounded.open_card("run_command", {"command": f"echo scan-{i} 127.0.0.1"})
            bounded.close_card(
                "run_command",
                {
                    "status": "completed",
                    "exit_code": 0,
                    "duration_ms": 3,
                    "total_bytes": len(sample_bytes),
                    "output_view": sample_bytes.decode("utf-8"),
                    "output_path": str(sample_output),
                    "sha256": sample_sha,
                },
            )
        await bounded.flush_pruning()
        await pilot.pause(0.05)

        assert bounded.mounted_block_count == 20
        assert bounded.archived_older_count == 40

    assert engagement.paths.audit_jsonl.read_bytes() == audit_before
    assert sample_output.read_bytes() == output_before
    assert verify(engagement.paths.audit_jsonl) is True
    engagement.close()


async def test_synthetic_10000_event_replay_records_metrics(tmp_path: Path) -> None:
    """R20-AC01/AC02：固定 10,000 合成事件重放记录耗时、内存与输入延迟。"""
    from foam.tui.widgets import DEFAULT_MAX_MOUNTED_BLOCKS

    metrics = await run_synthetic_replay_benchmark(tmp_path, cycles=SYNTHETIC_CYCLES)
    assert metrics["events"] == SYNTHETIC_EVENT_COUNT
    assert metrics["total_entries"] == EXPECTED_TOTAL_BLOCKS
    assert metrics["mounted_blocks"] == DEFAULT_MAX_MOUNTED_BLOCKS
    assert metrics["dom_managed_blocks"] == DEFAULT_MAX_MOUNTED_BLOCKS
    assert (
        metrics["archived_older"] == EXPECTED_TOTAL_BLOCKS - DEFAULT_MAX_MOUNTED_BLOCKS
    )
    assert metrics["elapsed_seconds"] > 0
    assert metrics["peak_memory_mb"] > 0
    assert len(metrics["input_latency_ms"]) == 10
    assert metrics["input_latency_p50_ms"] > 0
    assert metrics["input_latency_p95_ms"] > 0
    assert metrics["input_latency_max_ms"] >= metrics["input_latency_p95_ms"]


# ---------- R20-B · 滚动防抢拉、独立未读计数、高频刷新合并 ----------


class _RecordingPump:
    """记录 TuiObserver 投递顺序的轻量 MessagePump 替身。"""

    def __init__(self) -> None:
        self.messages: list[Any] = []

    def post_message(self, message: Any) -> bool:
        self.messages.append(message)
        return True


async def test_scrollback_not_yanked(tmp_path: Path) -> None:
    """R20-AC03：上翻后持续输出不拉底；回底清未读且与 F4 开关独立；合并高频刷新。"""
    from foam.tui.widgets import ScrollStatusBar

    cfg = TUIConfig(
        scope=parse_scope("127.0.0.0/8\n"),
        scope_source="synthetic",
        backend=_BenchmarkBackend(),
        model_label="fake-bench",
        engagements_dir=tmp_path / "engagements",
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await pilot.pause(0.1)
        main = app._main
        assert main is not None
        narrative = main.narrative
        scroll_bar = main.query_one("#scroll-bar", ScrollStatusBar)

        for i in range(80):
            narrative.add_notice("info", f"pad-history-line-{i}")
        await pilot.pause(0.1)
        assert narrative.max_scroll_y > 10

        # 模拟操作员向上翻看历史，视口停留在顶部附近
        narrative.scroll_to(y=2, animate=False)
        await pilot.pause(0.05)
        assert narrative.user_scrolled_up is True
        assert narrative.auto_scroll is True
        saved_y = narrative.scroll_y
        assert saved_y < narrative.max_scroll_y - 5

        # 持续注入正文、思考、工具卡与通知：绝不强拉到底，且独立累记未读
        main.on_narrative_msg(NarrativeMsg("stream-while-scrolled-up\n"))
        main.on_thinking_msg(ThinkingMsg("thinking-while-scrolled-up"))
        main.on_tool_call_msg(
            ToolCallMsg("run_command", {"command": "echo stay-up 127.0.0.1"})
        )
        main.on_tool_result_msg(
            ToolResultMsg(
                "run_command",
                {
                    "status": "completed",
                    "exit_code": 0,
                    "duration_ms": 4,
                    "total_bytes": 12,
                    "output_view": "ok",
                    "output_path": "outputs/up.log",
                    "sha256": "b" * 64,
                },
            )
        )
        narrative.add_notice("info", "notice-while-scrolled-up")
        await pilot.pause(0.1)

        assert narrative.scroll_y <= saved_y + 1.0
        assert narrative.scroll_y < narrative.max_scroll_y - 5
        assert narrative.unread_count >= 3
        assert scroll_bar.display is True
        bar_txt = str(scroll_bar.content)
        assert str(narrative.unread_count) in bar_txt
        assert any(sym in bar_txt for sym in ("↑", "↓", "⏸"))

        # F4 切换 auto_scroll=False；手动滚底仅清未读，不重开 auto_scroll
        main.input_dock.input_box.focus()
        await pilot.press("f4")
        await pilot.pause(0.05)
        assert narrative.auto_scroll is False

        narrative.scroll_to(y=narrative.max_scroll_y, animate=False)
        await pilot.pause(0.05)
        assert narrative.unread_count == 0
        assert narrative.user_scrolled_up is False
        assert narrative.auto_scroll is False

        # auto_scroll 关闭态再次输出，仍保留未读提示且不自动追底
        for j in range(6):
            narrative.add_notice("info", f"extra-paused-auto-{j}")
        await pilot.pause(0.08)
        assert narrative.auto_scroll is False
        assert narrative.unread_count >= 6
        assert scroll_bar.display is True

        # 点击/调用 jump_to_bottom 跳回最底并清未读；再按 F4 恢复自动滚动
        narrative.jump_to_bottom()
        await pilot.pause(0.08)
        assert narrative.unread_count == 0
        assert narrative.is_vertical_scroll_end
        await pilot.press("f4")
        await pilot.pause(0.05)
        assert narrative.auto_scroll is True

        # 高频刷新合并：连发 45 次非紧急活动事件触发 coalescing，随后安全事件立即直刷
        draws_before = main._status_sync_draws
        coalesced_before = main._status_sync_coalesced
        for i in range(45):
            main.on_activity_msg(ActivityMsg("model", {"round": i}))
        await pilot.pause(0.12)
        assert (main._status_sync_coalesced - coalesced_before) > 0
        assert (main._status_sync_draws - draws_before) < 40

        # 安全与错误状态必须绕过节流窗立即同步直刷（在节流窗内依然 0 延迟）
        main.on_activity_msg(ActivityMsg("model", {"round": 999}))
        main.on_guard_msg(
            GuardMsg(
                allowed=False,
                targets=["198.51.100.99"],
                violations=["198.51.100.99"],
                reason="目标越界",
            )
        )
        main.on_status_msg(StatusMsg("paused"))
        main.on_retry_msg(RetryMsg(1, "backend timeout"))

        assert main.status_projection.snapshot().run_state == "paused"
        assert main.statusbar.status == "paused"
        sb_right = str(main.statusbar.query_one("#sb-right", Static).render())
        assert "已暂停" in sb_right
        side_act = str(main.sidebar.query_one("#side-activity", Static).render())
        assert "越界" in side_act or "暂停" in side_act

    # TuiObserver 因果顺序：缓冲的 TextDelta 在收到 Guard/Status 时先 flush
    pump = _RecordingPump()
    obs = TuiObserver(pump, coalesce_seconds=0.05)  # type: ignore[arg-type]
    obs.on_text_delta("alpha-")
    obs.on_text_delta("beta")
    obs.on_guard(
        GuardDecision(
            command="echo 198.51.100.99",
            allowed=False,
            targets=["198.51.100.99"],
            violations=["198.51.100.99"],
            reason="blocked",
        )
    )
    obs.on_status("paused")
    assert [type(m) for m in pump.messages] == [NarrativeMsg, GuardMsg, StatusMsg]
    assert pump.messages[0].text == "alpha-beta"


# ---------- R20-C · 重启找回已落盘成果（复用 R15/R17） ----------


async def test_restart_recovers_persisted_artifacts(tmp_path: Path) -> None:
    """R20-AC04：重启全新 TuiApp 实例经 /tasks 与 TaskResultScreen 找回全部成果。"""
    from foam.tasks import ResumeRequest, prepare_resume
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
    from tests.test_tui import enter_main, wait_for

    eng_dir = tmp_path / "engagements"
    eng_dir.mkdir()
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("192.0.2.0/24\n", encoding="utf-8")
    eng = Engagement.create(
        eng_dir,
        "restart recovery check",
        engagement_id="20261202-r20-restart",
        scope_path=scope_file,
        targets=("192.0.2.50",),
        guard_mode="scope_guard",
    )
    scan_log = eng.paths.outputs / "scan.log"
    scan_log.write_text("80/tcp open http nginx\n", encoding="utf-8")
    loot_file = eng.paths.loot / "loot.txt"
    loot_file.write_text("TESTONLY-PERSISTED-LOOT\n", encoding="utf-8")
    scan_sha = hashlib.sha256(scan_log.read_bytes()).hexdigest()

    eng.index.add_vuln(
        "192.0.2.50",
        "sqli",
        "TESTONLY Restart Recovery Vuln",
        confidence="high",
        source="nuclei",
        evidence_refs=["outputs/scan.log"],
        reproduction="curl -i http://192.0.2.50/?id=1",
    )
    eng.index.add_cred(
        "192.0.2.50",
        "admin",
        "TESTONLY-SECRET-RESTART-123",
        source="manual",
        evidence_refs=["outputs/scan.log"],
    )
    eng.index.add_loot(
        "loot/loot.txt",
        kind="note",
        size_bytes=loot_file.stat().st_size,
        sha256=hashlib.sha256(loot_file.read_bytes()).hexdigest(),
    )
    eng.paths.progress_md.write_text("# Target\n192.0.2.50\n", encoding="utf-8")

    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append(KIND_RUN_STARTED, {"run_id": "run-r20", "objective": "restart"})
    audit.append(
        KIND_EXEC_RESULT_META,
        {
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 9,
            "total_bytes": scan_log.stat().st_size,
            "sha256": scan_sha,
            "output_path": "outputs/scan.log",
        },
    )
    audit.append(KIND_RUN_FINISHED, {"run_id": "run-r20", "status": "finished"})
    audit.close()
    root = eng.paths.root
    eng.close()
    write_manifest(root)

    # 模拟重启：全新 TuiApp 实例经 /tasks 发现并进入只读工作台核对发现与证据
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_BenchmarkBackend(),
            model_label="fake-bench",
            engagements_dir=eng_dir,
            config_home=tmp_path / "home_new",
            wait_on_finish=False,
            show_landing=False,
        )
    )
    async with app.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await enter_main(app, pilot)
        await pilot.press(*"/tasks")
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app.screen, TasksScreen))
        tasks_scr = app.screen
        assert isinstance(tasks_scr, TasksScreen)
        await wait_for(lambda: len(tasks_scr.entries) == 1)

        await pilot.press("v")
        await wait_for(lambda: isinstance(app.screen, TaskResultScreen))
        res_scr = app.screen
        assert isinstance(res_scr, TaskResultScreen)
        await wait_for(lambda: len(res_scr._current_items) == 1)
        assert "TESTONLY Restart Recovery Vuln" in res_scr._current_items[0].title

        await pilot.press("e")
        await wait_for(
            lambda: "80/tcp open http nginx"
            in str(res_scr.query_one("#finding-evidence-preview", Static).render())
        )

    plan = prepare_resume(ResumeRequest(engagement_dir=root))
    try:
        assert plan.guard_mode == "scope_guard"
        assert "192.0.2.50" in plan.targets
        assert verify(root / "audit.jsonl") is True
    finally:
        plan.lock.release()
        plan.engagement.close()


# ---------- R20-C · ENOSPC / 单条超大输出 / 不可读 / 局部重绘异常 ----------


async def test_extreme_io_enospc_large_output_unreadable_and_redraw_fault(
    tmp_path: Path, monkeypatch
) -> None:
    """R20-AC05：极端 I/O 与局部重绘故障有清晰提示，绝不崩溃或将成果清空为空白。"""
    from foam.findings import inspect_evidence_file_ro
    from foam.tui.screens.tasks import TaskResultScreen
    from foam.tui.widgets import _CARD_BODY_LIMIT, ToolCard
    from tests.test_tui import enter_main, notices_containing, wait_for

    # (a) 单条 >1MB 超大单行无换行输出：落盘完整 + 视图与 ToolCard 体均严格有界
    out_dir = tmp_path / "bash_out"
    bash = BashTool(out_dir)
    res_big = await bash.run_command(
        "python3 -c 'import sys; sys.stdout.write(\"Z\" * (1200 * 1024))'"
    )
    assert res_big["status"] == "completed"
    assert res_big["total_bytes"] == 1200 * 1024
    assert len(res_big["output_view"]) < 20_000
    assert Path(res_big["output_path"]).stat().st_size == 1200 * 1024

    # (b1) run_command 启动建 OutputRecorder 遇 ENOSPC：结构化错误而非未捕获异常
    class _InitEnospcRecorder(OutputRecorder):
        def __init__(self, *args, **kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("foam.tools.bash.OutputRecorder", _InitEnospcRecorder)
    res_init_full = await bash.run_command("echo won-not-run")
    assert res_init_full["status"] == "error"
    assert res_init_full["error_kind"] == "disk_full"
    assert "ENOSPC" in res_init_full["error"]
    monkeypatch.undo()

    # (b2) 运行中写盘遇 ENOSPC：管道排空结束不挂死，提示明确并保留尾部预览
    real_open = builtins.open

    def enospc_mid_open(file, mode="r", *args, **kwargs):
        fh = real_open(file, mode, *args, **kwargs)
        if str(file).endswith("mid.log") or (
            isinstance(file, str | os.PathLike)
            and str(file).startswith(str(out_dir))
            and str(file).endswith(".log")
            and "wb" in str(mode)
        ):

            class _MidFail:
                def __init__(self, raw) -> None:
                    self._raw = raw
                    self._n = 0

                def write(self, data: bytes) -> int:
                    self._n += 1
                    if self._n >= 1:
                        raise OSError(errno.ENOSPC, "No space left on device")
                    return self._raw.write(data)

                def close(self) -> None:
                    self._raw.close()

            return _MidFail(fh)
        return fh

    monkeypatch.setattr(builtins, "open", enospc_mid_open)
    res_mid_full = await bash.run_command("echo tail-preview-on-enospc")
    monkeypatch.undo()
    assert res_mid_full["status"] == "completed"
    assert "ENOSPC" in res_mid_full.get("storage_error", "")
    assert res_mid_full.get("dropped_bytes", 0) > 0
    assert "ENOSPC" in res_mid_full["output_view"]
    assert "tail-preview-on-enospc" in res_mid_full["output_view"]

    # (c1) read_output 文件不可读：返回结构化 file_unreadable
    def unreadable_open(file, mode="r", *args, **kwargs):
        if str(file) == res_big["output_path"] and "rb" in str(mode):
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", unreadable_open)
    ro_err = await bash.read_output(res_big["job_id"])
    monkeypatch.undo()
    assert ro_err["error_kind"] == "file_unreadable"
    assert "权限" in ro_err["error"] or "不可读" in ro_err["error"]

    # (c2) 证据文件界内但不可读：inspect_evidence_file_ro 标 unreadable 且不清空列表
    eng_dir = tmp_path / "eng_unreadable"
    eng_dir.mkdir()
    eng = Engagement.create(
        eng_dir,
        "unreadable test",
        engagement_id="20261202-r20-unreadable",
        targets=("192.0.2.77",),
    )
    sec_log = eng.paths.outputs / "locked.log"
    sec_log.write_text("cannot read me\n", encoding="utf-8")
    eng.index.add_vuln(
        "192.0.2.77",
        "config",
        "TESTONLY Unreadable Evidence Finding",
        evidence_refs=["outputs/locked.log"],
    )
    root = eng.paths.root
    eng.close()

    real_os_open = os.open

    def deny_locked_open(path, flags, *args, **kwargs):
        if Path(path) == sec_log.resolve():
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr("foam.findings.os.open", deny_locked_open)
    ev = inspect_evidence_file_ro(root, "outputs/locked.log")
    assert ev.status == "unreadable"
    assert "不可读" in ev.diagnostic or "权限" in ev.diagnostic

    # TaskResultScreen 预览不可读证据时不清空已有发现列表
    app_res = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_BenchmarkBackend(),
            model_label="fake-bench",
            engagements_dir=eng_dir,
            config_home=tmp_path / "home_res",
            wait_on_finish=False,
            show_landing=False,
        )
    )
    async with app_res.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        await enter_main(app_res, pilot)
        await app_res.push_screen(TaskResultScreen(root))
        await wait_for(lambda: isinstance(app_res.screen, TaskResultScreen))
        scr = app_res.screen
        assert isinstance(scr, TaskResultScreen)
        await wait_for(lambda: len(scr._current_items) == 1)
        await pilot.press("e")
        await wait_for(
            lambda: "unreadable"
            in str(scr.query_one("#finding-evidence-preview", Static).render())
        )
        assert len(scr._current_items) == 1
    monkeypatch.undo()

    # (b3 + d) write_manifest ENOSPC + 侧栏与 load_older 局部重绘异常不把成果清零为空白
    class _SingleTurnBackend(LLMBackend):
        provider = "fake-single"

        def __init__(self) -> None:
            self.n = 0

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            self.n += 1

            async def _stream():
                yield TextDelta(f"preserved answer turn {self.n}")
                yield Usage(2, 2)

            return _stream()

    def fail_manifest_enospc(_root):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("foam.tui.app.write_manifest", fail_manifest_enospc)
    eng_tui_dir = tmp_path / "eng_tui_faults"
    eng_tui_dir.mkdir()
    fault_scope = tmp_path / "fault_scope.txt"
    fault_scope.write_text("127.0.0.0/8\n", encoding="utf-8")
    app_fault = TuiApp(
        TUIConfig(
            scope=parse_scope("127.0.0.0/8\n"),
            scope_source=str(fault_scope),
            backend=_SingleTurnBackend(),
            model_label="fake-bench",
            engagements_dir=eng_tui_dir,
            config_home=tmp_path / "home_fault",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app_fault.run_test(headless=True, size=TERMINAL_SIZE) as pilot:
        main = await enter_main(app_fault, pilot)
        # 注入巨大单条 ToolResultMsg 校验 ToolCard 体严格有界
        main.on_tool_call_msg(ToolCallMsg("run_command", {"command": "echo big"}))
        main.on_tool_result_msg(
            ToolResultMsg(
                "run_command",
                {
                    "status": "completed",
                    "exit_code": 1,
                    "duration_ms": 5,
                    "total_bytes": 2_000_000,
                    "output_view": "B" * 200_000,
                    "output_path": "outputs/huge.log",
                    "sha256": "c" * 64,
                },
            )
        )
        cards = [w for w in main.narrative.children if isinstance(w, ToolCard)]
        assert len(cards) == 1
        assert len(cards[0]._body) <= _CARD_BODY_LIMIT + 100

        # 触发一次 run + /finish 测试 manifest 写盘 ENOSPC 保留盘上文件并上屏告警
        app_fault.submit_text("check 127.0.0.1")
        await wait_for(
            lambda: (
                app_fault.active_loop is not None
                and app_fault.active_loop.status == "idle"
            )
        )
        app_fault.submit_text("/finish done")
        await wait_for(lambda: app_fault._final_result is not None)
        await wait_for(lambda: notices_containing(main, "ENOSPC") != [])
        assert app_fault.engagement is not None
        assert (app_fault.engagement.paths.root / "engagement.json").is_file()

        # 局部重绘异常 1：SidebarPane.set_activity 抛错不炸屏、不擦除既有叙述块
        count_before_sb_err = len(_managed_dom_widgets(main.narrative))
        assert count_before_sb_err >= 2

        def boom_sidebar(_snap):
            raise RuntimeError("boom-sidebar")

        monkeypatch.setattr(main.sidebar, "set_activity", boom_sidebar)
        main.on_status_msg(StatusMsg("running"))
        assert len(_managed_dom_widgets(main.narrative)) >= count_before_sb_err

        # 局部重绘异常 2：NarrativeView._build_widget 对单条历史记录抛错不清空已有历史
        bounded = main.narrative
        for i in range(215):
            bounded.add_notice("info", f"archive-keep-{i}")
        await bounded.flush_pruning()
        assert bounded.archived_older_count > 0
        total_before = bounded.total_entry_count
        orig_build = bounded._build_widget

        target_seq = bounded._entries[max(0, bounded.archived_older_count - 1)].seq

        def fail_first_entry(entry):
            if entry.seq == target_seq:
                raise RuntimeError("boom-entry-render")
            return orig_build(entry)

        monkeypatch.setattr(bounded, "_build_widget", fail_first_entry)
        loaded = bounded.load_older(5)
        assert loaded >= 1
        assert bounded.total_entry_count == total_before
        assert bounded.render_error_count >= 1
        assert len(_managed_dom_widgets(bounded)) >= 200


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        metrics = asyncio.run(run_synthetic_replay_benchmark(Path(td)))
    print(json.dumps(metrics, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
