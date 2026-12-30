"""R34-B 回归测试:4 级统一结构化事件协议(foam.event.v1)、异步 EventBus、
脱敏 events.jsonl 持久化与 LoopObserver 兼容桥接。

覆盖 R34-AC04 及脱敏/单调顺序/错误隔离自检。
"""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path
from typing import Any

import pytest

from foam.agent.backends.base import ToolCall
from foam.agent.loop import LoopObserver
from foam.guard.scope import GuardDecision
from foam.tools.bash import JobExitEvent


def test_event_schema_v1_validation_and_roundtrip(tmp_path: Path):
    """R34-AC04:契约字段完整、4 级枚举强校验、events.jsonl 0600 落盘且续号单调递增。"""
    from foam.events import (
        EVENT_LEVELS,
        EVENT_SCHEMA_VERSION,
        EventBus,
        FoamEvent,
        read_events,
    )

    assert EVENT_SCHEMA_VERSION == "foam.event.v1"
    assert EVENT_LEVELS == frozenset(
        {"milestone", "tool_activity", "board_update", "agent_lifecycle"}
    )

    events_file = tmp_path / "events.jsonl"
    with EventBus(run_id="run-r34b", events_path=events_file) as bus:
        e1 = bus.emit_milestone("asset_discovered", {"ip": "192.0.2.10"})
        e2 = bus.emit_tool_activity("tool_started", {"tool": "nmap", "port": 80})
        e3 = bus.emit_board_update(
            "task_claimed",
            {"task_id": "t-1", "status": "in_progress"},
            agent_id="sub-1",
        )
        e4 = bus.emit_agent_lifecycle(
            "agent_started", {"model": "deepseek-flash"}, agent_id="sub-1"
        )

        # 非法 level / 空 kind / 非 dict payload 必须拒绝
        with pytest.raises(ValueError, match="level"):
            bus.emit("debug_raw", "something", {})
        with pytest.raises(ValueError, match="kind"):
            bus.emit("milestone", "   ", {})
        with pytest.raises(TypeError, match="payload"):
            bus.emit("milestone", "bad_payload", "not-a-dict")  # type: ignore[arg-type]

    assert [e.seq for e in (e1, e2, e3, e4)] == [1, 2, 3, 4]
    assert all(e.schema_version == "foam.event.v1" for e in (e1, e2, e3, e4))
    assert all(e.run_id == "run-r34b" for e in (e1, e2, e3, e4))
    assert e3.agent_id == "sub-1"
    assert stat.S_IMODE(events_file.stat().st_mode) == 0o600

    # 重开续写必须从 tail seq + 1 继续,绝不回退或重复
    with EventBus(run_id="run-r34b-2", events_path=events_file) as bus2:
        e5 = bus2.emit_milestone("goal_evaluated", {"goal_status": "achieved"})
        assert e5.seq == 5

    loaded = read_events(events_file)
    assert [ev.seq for ev in loaded] == [1, 2, 3, 4, 5]
    assert {ev.level for ev in loaded} == EVENT_LEVELS
    assert FoamEvent.from_dict(loaded[0].to_dict()) == loaded[0]

    # 坏尾行必须显式报错,拒绝静默在损坏文件上续写
    with open(events_file, "a", encoding="utf-8") as fh:
        fh.write("{corrupt-half-line\n")
    with pytest.raises(ValueError):
        EventBus(run_id="run-bad", events_path=events_file)


async def test_event_bus_async_pubsub_filtering_fault_isolation_and_concurrency(
    tmp_path: Path,
):
    """异步订阅过滤、并发发布严格单调递增、慢/坏监听器不拖垮总线与其他订阅者。"""
    from foam.events import EventBus, read_events

    events_file = tmp_path / "events.jsonl"
    sync_seen: list[int] = []
    async_seen: list[int] = []

    def bad_sync_listener(_ev):
        raise RuntimeError("TESTONLY simulated sync listener crash")

    async def bad_async_listener(_ev):
        raise RuntimeError("TESTONLY simulated async listener crash")

    def good_sync_listener(ev):
        sync_seen.append(ev.seq)

    async def good_async_listener(ev):
        await asyncio.sleep(0)
        async_seen.append(ev.seq)

    with EventBus(run_id="run-conc", events_path=events_file, max_history=10) as bus:
        bus.add_listener(bad_sync_listener)
        bus.add_listener(bad_async_listener)
        bus.add_listener(good_sync_listener, levels={"milestone"})
        bus.add_listener(good_async_listener, agent_ids={"sub-2"})

        async with (
            bus.subscribe(levels={"milestone", "board_update"}) as sub_filtered,
            bus.subscribe() as sub_all,
        ):
            async def _worker(agent_idx: int):
                aid = f"sub-{agent_idx}"
                for step in range(5):
                    levels_cycle = (
                        "milestone",
                        "tool_activity",
                        "board_update",
                        "agent_lifecycle",
                    )
                    level = levels_cycle[(agent_idx + step) % 4]
                    await bus.publish(
                        level,
                        f"evt_{step}",
                        {"worker": agent_idx, "step": step},
                        agent_id=aid,
                    )

            await asyncio.gather(*(_worker(i) for i in range(6)))

            all_events = [await sub_all.get() for _ in range(30)]
            assert [e.seq for e in all_events] == list(range(1, 31))

            expected_filtered = [
                e.seq for e in all_events if e.level in {"milestone", "board_update"}
            ]
            filtered_events = [
                await sub_filtered.get() for _ in range(len(expected_filtered))
            ]
            assert [e.seq for e in filtered_events] == expected_filtered

        # 有界历史窗口仅保留最近 max_history 条
        hist = bus.history()
        assert len(hist) == 10
        assert [e.seq for e in hist] == list(range(21, 31))

    assert sync_seen == [e.seq for e in all_events if e.level == "milestone"]
    assert async_seen == [e.seq for e in all_events if e.agent_id == "sub-2"]
    persisted = read_events(events_file)
    assert [e.seq for e in persisted] == list(range(1, 31))


def test_events_jsonl_redaction_zero_secrets_and_preserves_benign_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R34-AC04 脱敏防线 + 对照检查:events.jsonl 与订阅视图零 API key/零 TESTONLY
    口令明文,同时不误伤 nmap -p 80,443 或 token 计数字段。"""
    from foam.events import EventBus

    env_key = "TESTONLY-ENV-API-KEY-9999"
    cred_secret = "TESTONLY-CRED-PASS-8888"
    cli_pass = "TESTONLY-CLI-PASS-7777"
    ssh_pass = "TESTONLY-SSH-PASS-6666"
    url_pass = "TESTONLY-URL-PASS-5555"
    bearer_tok = "TESTONLY-BEARER-4444"
    sk_key = "sk-TESTONLY1234567890abcdef"
    cookie_val = "session=TESTONLY-COOKIE-3333"

    monkeypatch.setenv("FOAM_LLM_API_KEY", env_key)

    events_file = tmp_path / "events.jsonl"
    received = []
    with EventBus(
        run_id="run-redact",
        events_path=events_file,
        extra_secrets=[cred_secret],
    ) as bus:
        bus.add_listener(received.append)
        bus.emit_tool_activity(
            "tool_started",
            {
                "tool": "run_command",
                "command": (
                    f"sshpass -p {ssh_pass} ssh admin@192.0.2.10 && "
                    f"curl -H 'Authorization: Bearer {bearer_tok}' "
                    f"-H 'Cookie: {cookie_val}' "
                    f"https://admin:{url_pass}@example.com/api?token=TESTONLY-QS "
                    f"--password {cli_pass} && nmap -p 80,443 192.0.2.10"
                ),
                "api_key": env_key,
                "secret": cred_secret,
                "nested": {
                    "password": "TESTONLY-NESTED-PASS",
                    "x-api-key": sk_key,
                    "note": f"leaked {sk_key} and {env_key} and {cred_secret}",
                    "input_tokens": 1234,
                    "output_tokens": 567,
                    "total_tokens": 1801,
                },
            },
        )

    raw_text = events_file.read_text(encoding="utf-8")
    for forbidden in (
        env_key,
        cred_secret,
        cli_pass,
        ssh_pass,
        url_pass,
        bearer_tok,
        sk_key,
        "TESTONLY-COOKIE-3333",
        "TESTONLY-NESTED-PASS",
        "TESTONLY-QS",
    ):
        assert forbidden not in raw_text, f"events.jsonl 泄露明文: {forbidden}"
        assert forbidden not in json.dumps(received[0].to_dict(), ensure_ascii=False)

    # 对照检查:无害命令参数与 token 统计数值保留不被误伤
    payload = received[0].payload
    assert "nmap -p 80,443 192.0.2.10" in payload["command"]
    assert payload["nested"]["input_tokens"] == 1234
    assert payload["nested"]["output_tokens"] == 567
    assert payload["nested"]["total_tokens"] == 1801


def test_loop_observer_bridge_maps_all_hooks_and_forwards_downstream(tmp_path: Path):
    """LoopObserver 兼容桥接:映射全部 4 级事件,透传全部 14 钩子到既有 downstream,
    不把高频 text/reasoning delta 刷进 events.jsonl,且 session_send 文本脱敏。"""
    from foam.events import EventBus, EventBusLoopObserver, read_events

    forwarded: list[tuple[str, Any]] = []

    class _RecordingObserver(LoopObserver):
        def on_status(self, status: str) -> None:
            forwarded.append(("status", status))

        def on_text_delta(self, text: str) -> None:
            forwarded.append(("text_delta", text))

        def on_reasoning_delta(self, text: str) -> None:
            forwarded.append(("reasoning_delta", text))

        def on_phase(self, phase: str) -> None:
            forwarded.append(("phase", phase))

        def on_tool_call(self, call: ToolCall) -> None:
            forwarded.append(("tool_call", call.name))

        def on_guard(self, decision: GuardDecision) -> None:
            forwarded.append(("guard", decision.allowed))

        def on_tool_result(self, name: str, result: dict[str, Any]) -> None:
            forwarded.append(("tool_result", name))

        def on_job_exit(self, event: JobExitEvent) -> None:
            forwarded.append(("job_exit", event.job_id))

        def on_correction(self, reason: str) -> None:
            forwarded.append(("correction", reason))

        def on_retry(self, attempt: int, error: str) -> None:
            forwarded.append(("retry", attempt))

        def on_compressed(self, info: dict[str, Any]) -> None:
            forwarded.append(("compressed", info))

        def on_pause_requested(self, requested: bool, reason: str = "") -> None:
            forwarded.append(("pause_requested", requested))

        def on_activity(self, kind: str, detail: dict[str, Any]) -> None:
            forwarded.append(("activity", kind))

        def on_fallback(self, info: dict[str, Any]) -> None:
            forwarded.append(("fallback", info))

    events_file = tmp_path / "events.jsonl"
    with EventBus(run_id="run-bridge", events_path=events_file) as bus:
        bridge = EventBusLoopObserver(
            bus, agent_id="main", downstream=_RecordingObserver()
        )
        bridge.on_status("running")
        bridge.on_phase("recon")
        bridge.on_text_delta("hello delta")
        bridge.on_reasoning_delta("thinking delta")
        bridge.on_tool_call(
            ToolCall(
                id="c1",
                name="session_send",
                arguments={"session_id": "s-1", "text": "TESTONLY-TTY-SECRET\n"},
            )
        )
        bridge.on_guard(
            GuardDecision(
                allowed=False,
                command="nmap 198.51.100.99",
                targets=["198.51.100.99"],
                violations=["198.51.100.99"],
                reason="越界目标",
            )
        )
        bridge.on_tool_result(
            "state_add_vuln",
            {"added": True, "record_id": "vulns/1", "deduplicated": False},
        )
        bridge.on_tool_result(
            "state_add_cred",
            {
                "added": True,
                "record_id": "creds/1",
                "username": "admin",
                "secret": "TE********SS",
                "deduplicated": False,
            },
        )
        bridge.on_tool_result(
            "session_open", {"session_id": "s-1", "command": "bash"}
        )
        bridge.on_tool_result(
            "board_claim",
            {"task_id": "t-1", "status": "in_progress", "owner_agent_id": "main"},
        )
        bridge.on_job_exit(
            JobExitEvent(
                event_id="evt-1",
                job_id="job-1",
                run_id="run-bridge",
                reason="completed",
                exit_code=0,
                duration_ms=120,
                ended_at="2026-12-30T10:00:00+00:00",
                command="nmap -p 80 192.0.2.10",
                output_path="outputs/nmap.log",
                sha256="ab" * 32,
                stdout_path="outputs/nmap.stdout",
                stdout_sha256="cd" * 32,
                stderr_path="outputs/nmap.stderr",
                stderr_sha256="ef" * 32,
                total_bytes=64,
                total_lines=4,
            )
        )
        bridge.on_correction("malformed_tool_call")
        bridge.on_retry(1, "HTTP 429 Too Many Requests")
        bridge.on_compressed({"estimated_tokens_before": 120000})
        bridge.on_pause_requested(True, "operator pause")
        bridge.on_activity("model", {"round": 1})
        bridge.on_fallback({"to_profile": "backup"})
        bridge.on_status("finished")

    # 全部 14 种钩子都已透传 downstream
    seen_hooks = {name for name, _ in forwarded}
    assert seen_hooks == {
        "status",
        "text_delta",
        "reasoning_delta",
        "phase",
        "tool_call",
        "guard",
        "tool_result",
        "job_exit",
        "correction",
        "retry",
        "compressed",
        "pause_requested",
        "activity",
        "fallback",
    }

    events = read_events(events_file)
    # 顺序严格单调递增
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    # 4 个事件级别全覆盖
    assert {e.level for e in events} == {
        "milestone",
        "tool_activity",
        "board_update",
        "agent_lifecycle",
    }
    # 关键里程碑完整映射
    milestone_kinds = {e.kind for e in events if e.level == "milestone"}
    assert {
        "phase_changed",
        "guard_denied",
        "vuln_recorded",
        "cred_discovered",
        "shell_obtained",
        "run_completed",
    } <= milestone_kinds
    # 429 识别为 rate_limit_backoff
    assert any(
        e.level == "agent_lifecycle" and e.kind == "rate_limit_backoff"
        for e in events
    )
    # 高频文本/思考 delta 不刷盘;session_send 口令明文绝不落盘
    raw = events_file.read_text(encoding="utf-8")
    assert "hello delta" not in raw
    assert "thinking delta" not in raw
    assert "TESTONLY-TTY-SECRET" not in raw


async def test_agent_loop_with_event_bus_persists_redacted_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """端到端校验:AgentLoop 挂载 EventBus 自动桥接并落盘脱敏 events.jsonl。"""
    from foam.agent.backends.base import LLMBackend, TextDelta, Usage
    from foam.agent.loop import AgentLoop
    from foam.events import EventBus, read_events
    from foam.guard.audit import AuditLog
    from foam.guard.scope import parse_scope
    from foam.state.files import Engagement
    from foam.tools.bash import BashTool

    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY-LOOP-KEY-1234")

    class _ScriptedBackend(LLMBackend):
        provider = "test"
        model = "test-model"

        def __init__(self) -> None:
            self._turn = 0

        async def chat(self, messages, tools=None, *, system=""):
            self._turn += 1
            if self._turn == 1:
                yield ToolCall(
                    id="tc-1",
                    name="run_command",
                    arguments={"command": "echo TESTONLY-ok"},
                )
                yield Usage(10, 5)
            else:
                yield TextDelta("全部检查完成")
                yield Usage(12, 6)

        async def aclose(self) -> None:
            return None

    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY event loop e2e", engagement_id="r34b-e2e"
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    bash = BashTool(output_dir=eng.paths.outputs)
    scope = parse_scope("192.0.2.0/24\n")

    with EventBus(run_id="run-e2e", events_path=eng.paths.events_jsonl) as bus:
        loop = AgentLoop(
            backend=_ScriptedBackend(),
            bash=bash,
            scope=scope,
            audit=audit,
            workdir=eng.paths.root,
            system_prompt="TESTONLY system",
            engagement=eng,
            event_bus=bus,
            agent_id="main",
        )
        res = await loop.run("检查 192.0.2.10")
        assert res.status == "finished"

    await bash.aclose()
    audit.close()

    assert eng.paths.events_jsonl.is_file()
    events = read_events(eng.paths.events_jsonl)
    assert len(events) >= 4
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    assert any(
        e.level == "tool_activity" and e.kind == "tool_started" for e in events
    )
    assert any(
        e.level == "tool_activity" and e.kind == "tool_finished" for e in events
    )
    assert any(
        e.level == "milestone" and e.kind == "run_completed" for e in events
    )
    raw = eng.paths.events_jsonl.read_text(encoding="utf-8")
    assert "TESTONLY-LOOP-KEY-1234" not in raw


async def test_event_bus_register_secret_close_sentinel_and_redaction_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """动态 register_secret、close 唤醒 async for 退出及脱敏失败对照突变自检。"""
    import foam.events as events_mod
    from foam.events import EventBus

    events_file = tmp_path / "events.jsonl"
    dyn_secret = "TESTONLY-DYNAMIC-LOOT-SECRET"
    with EventBus(run_id="run-dyn", events_path=events_file) as bus:
        bus.register_secret(dyn_secret)
        sub = bus.subscribe()
        await bus.publish("milestone", "cred_discovered", {"note": f"got {dyn_secret}"})
        bus.close()
        received = [ev async for ev in sub]
        assert len(received) == 1
        assert dyn_secret not in json.dumps(received[0].to_dict(), ensure_ascii=False)
        with pytest.raises(RuntimeError, match="已关闭"):
            bus.emit_milestone("after_close", {})

    assert dyn_secret not in events_file.read_text(encoding="utf-8")

    # 失败对照突变自检:若关闭 redact_payload(身份透传),同类载荷必然暴露明文,
    # 证明脱敏测试绝非同义反复。
    mut_file = tmp_path / "mut-events.jsonl"
    monkeypatch.setattr(events_mod, "redact_payload", lambda v, **_kw: v)
    with EventBus(
        run_id="run-mut", events_path=mut_file, extra_secrets=[dyn_secret]
    ) as bus:
        bus.emit_milestone("cred_discovered", {"secret": dyn_secret})
    assert dyn_secret in mut_file.read_text(encoding="utf-8")
