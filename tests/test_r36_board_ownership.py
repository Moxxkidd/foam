"""R36-A 回归测试:共同任务看板工具面、严格分区所有权与带 agent_id 串行审计链。

覆盖:
1. BoardTool(board_create/board_claim/board_update/board_list) 与 R34 EventBus
   board_update 同步广播(零重复发、空认领不误发、操作员双向覆盖);
2. >=10 并发代理原子认领零双领 + 串行锁单一 audit.jsonl 零断链 + agent_id
   纳入哈希(篡改/删除必断链) + 旧链向后兼容;
3. 每代理独立 scratch/<agent_id>/ 工作区(Bash + 共享 PTY)与 protected 拒注入;
4. ENGAGEMENT.md 仅主代理可写(Python API + shell/session_open 拦截 + 失败对照突变自检);
5. PTY 会话创建者独占、越权拒绝(含防参数伪造 agent_id)、session_handoff 显式移交
   与按代理定向收割。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from foam.agent.backends.base import LLMBackend, TextDelta, ToolCall, Usage
from foam.agent.loop import AgentLoop, ToolRegistry
from foam.events import LEVEL_BOARD_UPDATE, EventBus, read_events
from foam.guard.audit import (
    KIND_BOARD_OP,
    KIND_EXEC_REQUEST,
    KIND_OWNERSHIP_DENIED,
    AuditLog,
    compute_hash,
    explain,
    verify,
)
from foam.guard.scope import parse_scope
from foam.replay import find_chain_break, format_record
from foam.state.files import Engagement, check_engagement_md_write
from foam.state.index import Index
from foam.tools.bash import TOOL_SCHEMAS as BASH_TOOL_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.board import BOARD_TOOL_NAMES, BoardTool
from foam.tools.board import TOOL_SCHEMAS as BOARD_TOOL_SCHEMAS
from foam.tools.execution import ToolExecutor
from foam.tools.session import TOOL_SCHEMAS as SESSION_TOOL_SCHEMAS
from foam.tools.session import SessionTool


class _ScriptedBackend(LLMBackend):
    provider = "test"
    model = "test-model"

    def __init__(self, turns: list[list[Any]]) -> None:
        self._turns = list(turns)
        self._idx = 0

    async def chat(self, messages, tools=None):
        if self._idx >= len(self._turns):
            yield TextDelta("done")
            yield Usage(10, 5)
            return
        events = self._turns[self._idx]
        self._idx += 1
        for ev in events:
            yield ev

    async def aclose(self) -> None:
        return None


# ---------------------------------------------------------------------------
# 1. BoardTool 工具面 + R34 board_update 事件同步广播
# ---------------------------------------------------------------------------


async def test_board_tool_schemas_lifecycle_events_and_operator_override(
    tmp_path: Path,
):
    assert {s["name"] for s in BOARD_TOOL_SCHEMAS} == BOARD_TOOL_NAMES
    for schema in BOARD_TOOL_SCHEMAS:
        assert set(schema) == {"name", "description", "parameters"}
        assert schema["parameters"]["additionalProperties"] is False
    json.dumps(BOARD_TOOL_SCHEMAS)

    events_path = tmp_path / "events.jsonl"
    audit_path = tmp_path / "audit.jsonl"
    with (
        Index(tmp_path / "index.sqlite") as index,
        EventBus(run_id="run-board", events_path=events_path) as bus,
        AuditLog(audit_path) as audit,
    ):
        main_board = BoardTool(index, agent_id="main", event_bus=bus, audit=audit)
        sub1_board = main_board.for_agent("sub-recon-1")
        sub2_board = main_board.for_agent("sub-web-1")

        # 创建父子依赖任务
        t1 = await main_board.dispatch(
            "board_create",
            {
                "task_id": "t-recon",
                "title": "探测开放端口",
                "asset_ref": "192.0.2.10",
                "priority": 10,
            },
        )
        assert t1["created"] is True
        assert t1["event_seq"] == 1

        t2 = await main_board.dispatch(
            "board_create",
            {
                "task_id": "t-web",
                "title": "审计 HTTP 管理接口",
                "asset_ref": "192.0.2.10:8080",
                "priority": 5,
                "depends_on": ["t-recon"],
            },
        )
        assert t2["created"] is True

        # t-web 依赖未完成,精确认领应返回 claimed=False 且不发 board_update 事件
        before_count = len(bus.history(levels={LEVEL_BOARD_UPDATE}))
        unready = await sub2_board.dispatch("board_claim", {"task_id": "t-web"})
        assert unready["claimed"] is False
        assert unready["reason"] == "unmet_dependencies"
        assert len(bus.history(levels={LEVEL_BOARD_UPDATE})) == before_count

        # sub1 自动认领命中就绪的 t-recon
        claimed = await sub1_board.dispatch("board_claim", {})
        assert claimed["claimed"] is True
        assert claimed["task_id"] == "t-recon"
        assert claimed["owner_agent_id"] == "sub-recon-1"

        # sub2 试图越权修改 sub1 持有的卡 -> 被拒
        denied = await sub2_board.dispatch(
            "board_update", {"task_id": "t-recon", "status": "done"}
        )
        assert "error" in denied
        assert "持有" in denied["error"]

        # sub1 正常完成并附证据引用 -> 解锁 t-web
        done = await sub1_board.dispatch(
            "board_update",
            {
                "task_id": "t-recon",
                "status": "done",
                "add_evidence_refs": ["outputs/nmap.log"],
                "note": "发现 8080 HTTP",
            },
        )
        assert done["updated"] is True
        assert done["status"] == "done"

        ready_list = await sub2_board.dispatch("board_list", {"ready_only": True})
        assert [c["id"] for c in ready_list["cards"]] == ["t-web"]

        claimed2 = await sub2_board.dispatch("board_claim", {})
        assert claimed2["claimed"] is True
        assert claimed2["task_id"] == "t-web"

        # 操作员双向覆盖重派并置 blocked
        reassigned = main_board.operator_update(
            "t-web",
            operator="alice",
            owner_agent_id="sub-verifier-1",
            status="blocked",
            note="先等待登录凭据",
        )
        assert reassigned["owner_agent_id"] == "sub-verifier-1"
        assert reassigned["status"] == "blocked"

    events = read_events(events_path)
    board_events = [e for e in events if e.level == LEVEL_BOARD_UPDATE]
    assert [e.kind for e in board_events] == [
        "task_created",
        "task_created",
        "task_claimed",
        "task_completed",
        "task_claimed",
        "task_reassigned",
    ]
    assert board_events[2].agent_id == "sub-recon-1"
    assert board_events[-1].agent_id == "operator"
    assert verify(audit_path)
    audit_records = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    board_ops = [r for r in audit_records if r["kind"] == KIND_BOARD_OP]
    assert len(board_ops) == 6
    assert board_ops[2]["agent_id"] == "sub-recon-1"


async def test_board_tool_inside_agent_loop_no_duplicate_events(tmp_path: Path):
    """BoardTool 与 EventBusLoopObserver 共用同一 EventBus 时不重复广播。"""
    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY board loop dedup", engagement_id="r36a-dedup"
    )
    with (
        AuditLog(eng.paths.audit_jsonl) as audit,
        EventBus(run_id="run-dedup", events_path=eng.paths.events_jsonl) as bus,
        Index(eng.paths.index_db) as index,
    ):
        bash = BashTool(eng.paths.outputs, scratch_dir=eng.ensure_scratch_dir("main"))
        board = BoardTool(index, agent_id="main", event_bus=bus, audit=audit)
        registry = ToolRegistry()
        registry.register_module(BASH_TOOL_SCHEMAS, bash.dispatch)
        registry.register_module(BOARD_TOOL_SCHEMAS, board.dispatch)

        backend = _ScriptedBackend(
            [
                [
                    ToolCall(
                        "tc-1",
                        "board_create",
                        {"task_id": "t-1", "title": "收集端点"},
                    ),
                    ToolCall("tc-2", "board_claim", {"task_id": "t-1"}),
                    ToolCall(
                        "tc-3",
                        "board_update",
                        {"task_id": "t-1", "status": "done", "note": "完成"},
                    ),
                    Usage(20, 10),
                ],
                [TextDelta("已完成任务卡"), Usage(10, 5)],
            ]
        )
        loop = AgentLoop(
            backend=backend,
            bash=bash,
            scope=parse_scope("192.0.2.0/24\n"),
            audit=audit,
            workdir=eng.paths.root,
            system_prompt="TESTONLY",
            registry=registry,
            engagement=eng,
            index=index,
            event_bus=bus,
            agent_id="main",
        )
        res = await loop.run("创建并完成看板任务")
        assert res.status == "finished"
        await bash.aclose()

    board_events = [
        e
        for e in read_events(eng.paths.events_jsonl)
        if e.level == LEVEL_BOARD_UPDATE
    ]
    assert [e.kind for e in board_events] == [
        "task_created",
        "task_claimed",
        "task_completed",
    ]
    assert verify(eng.paths.audit_jsonl)


# ---------------------------------------------------------------------------
# 2. 高并发原子认领 + 串行锁审计链 + agent_id 防篡改与向后兼容
# ---------------------------------------------------------------------------


async def test_concurrent_board_claim_and_audit_chain_serialization(tmp_path: Path):
    """12 并发代理同时抢占 4 张卡并并发写审计链:零双领、零断链、agent_id 完整。"""
    audit_path = tmp_path / "audit.jsonl"
    with (
        Index(tmp_path / "index.sqlite") as index,
        EventBus(run_id="run-stress", events_path=tmp_path / "events.jsonl") as bus,
        AuditLog(audit_path) as audit,
    ):
        root_board = BoardTool(index, agent_id="main", event_bus=bus, audit=audit)
        for idx in range(4):
            root_board.board_create(
                f"并发任务 {idx}",
                task_id=f"t-conc-{idx}",
                priority=10 + idx,
            )

        async def _agent_worker(worker_idx: int) -> tuple[str, list[str]]:
            aid = f"sub-w-{worker_idx}"
            board_view = root_board.for_agent(aid)
            audit_view = audit.for_agent(aid)
            claimed_ids: list[str] = []
            # 交错协程与线程并发写审计链,验证 threading.Lock 串行化
            for step in range(8):
                await asyncio.to_thread(
                    audit_view.append,
                    KIND_EXEC_REQUEST,
                    {"command": f"echo {aid}-{step}", "targets": []},
                )
                if step < 2:
                    res = await board_view.dispatch("board_claim", {})
                    if res.get("claimed"):
                        claimed_ids.append(res["task_id"])
            return aid, claimed_ids

        results = await asyncio.gather(*(_agent_worker(i) for i in range(12)))

    all_claimed = [tid for _aid, tids in results for tid in tids]
    assert len(all_claimed) == 4
    assert len(set(all_claimed)) == 4  # 零双领

    assert verify(audit_path)
    assert explain(audit_path) == []
    assert find_chain_break(audit_path) is None

    records = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [r["seq"] for r in records] == list(range(1, len(records) + 1))
    worker_records = [
        r for r in records if str(r.get("agent_id", "")).startswith("sub-w-")
    ]
    assert len(worker_records) >= 12 * 8
    # replay 格式化展示子代理标签
    assert "[sub-w-" in format_record(worker_records[0])


def test_audit_agent_id_tamper_detection_and_legacy_compatibility(tmp_path: Path):
    """篡改或剥离 agent_id 必断链;无 agent_id 的历史链完全向后兼容。"""
    legacy_path = tmp_path / "legacy.jsonl"
    legacy_ts = "2026-08-21T00:00:00+00:00"
    legacy_payload = {"command": "id", "targets": []}
    legacy_rec = {
        "seq": 1,
        "ts": legacy_ts,
        "kind": KIND_EXEC_REQUEST,
        "payload": legacy_payload,
        "prev_hash": "0" * 64,
        "hash": compute_hash(
            "0" * 64, 1, legacy_ts, KIND_EXEC_REQUEST, legacy_payload
        ),
    }
    legacy_path.write_text(
        json.dumps(legacy_rec, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    assert verify(legacy_path)
    assert find_chain_break(legacy_path) is None

    # 带 agent_id 的新链:修改 agent_id / 删除 agent_id / 置空 agent_id 全必断链
    path = tmp_path / "agent.jsonl"
    with AuditLog(path) as log:
        log.for_agent("sub-recon-1").append(KIND_EXEC_REQUEST, {"command": "id"})
    assert verify(path)
    orig_line = path.read_text(encoding="utf-8").strip()

    for mutate in (
        lambda r: {**r, "agent_id": "main"},
        lambda r: {k: v for k, v in r.items() if k != "agent_id"},
        lambda r: {**r, "agent_id": ""},
    ):
        rec = mutate(json.loads(orig_line))
        path.write_text(
            json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        assert not verify(path)
        assert find_chain_break(path) is not None


# ---------------------------------------------------------------------------
# 3. 每代理独立 scratch/<agent_id>/ 与 protected 拒注入
# ---------------------------------------------------------------------------


async def test_per_agent_scratch_isolation_for_bash_and_shared_session(tmp_path: Path):
    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY scratch isolation", engagement_id="r36a-scratch"
    )
    s_main = eng.ensure_scratch_dir("main")
    s_sub1 = eng.ensure_scratch_dir("sub-recon-1")
    s_sub2 = eng.ensure_scratch_dir("sub-web-1")
    assert s_main != s_sub1 != s_sub2

    bash_sub1 = BashTool(eng.paths.outputs, scratch_dir=s_sub1)
    bash_sub2 = BashTool(eng.paths.outputs, scratch_dir=s_sub2)
    session = SessionTool(
        eng.paths.outputs / "sessions", executor=ToolExecutor(scratch_dir=s_main)
    )
    try:
        r1 = await bash_sub1.run_command(
            'pwd && echo "$FOAM_SCRATCH_DIR" && touch a.tmp'
        )
        r2 = await bash_sub2.run_command(
            'pwd && echo "$FOAM_SCRATCH_DIR" && touch b.tmp'
        )
        assert str(s_sub1) in r1["output_view"]
        assert str(s_sub2) in r2["output_view"]
        assert (s_sub1 / "a.tmp").is_file()
        assert not (s_sub2 / "a.tmp").exists()
        assert (s_sub2 / "b.tmp").is_file()

        # 共享 SessionTool 按 for_agent(..., scratch_dir=...) 落到各自 scratch 目录
        sub1_sess = session.for_agent("sub-recon-1", scratch_dir=s_sub1)
        opened = await sub1_sess.dispatch(
            "session_open", {"command": 'pwd && echo "SCRATCH=$FOAM_SCRATCH_DIR"'}
        )
        assert opened["owner_agent_id"] == "sub-recon-1"
        read_res = await sub1_sess.dispatch(
            "session_read",
            {
                "session_id": opened["session_id"],
                "wait_pattern": "SCRATCH=",
                "timeout_seconds": 5,
            },
        )
        assert str(s_sub1) in read_res["new_output"]
    finally:
        await bash_sub1.aclose()
        await bash_sub2.aclose()
        await session.aclose()

    # protected boundary 模式下注入 scratch_dir 必须 fail-closed 拒绝
    class _FakeBoundary:
        boundary_id = "b-test"
        epoch = 1
        workdir = str(tmp_path)

    exec_protected = ToolExecutor(boundary=_FakeBoundary())
    with pytest.raises(ValueError, match="protected"):
        await exec_protected.spawn(["true"], scratch_dir=s_sub1)


# ---------------------------------------------------------------------------
# 4. ENGAGEMENT.md 仅主代理可写(含失败对照突变自检)
# ---------------------------------------------------------------------------


async def test_engagement_md_write_protection_api_shell_and_mutation_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY engagement guard", engagement_id="r36a-eng"
    )
    orig_text = eng.read_progress()

    # Python API 层:非主代理全部抛 PermissionError,主代理放行
    with pytest.raises(PermissionError, match="主代理"):
        eng.write_progress("hijacked", agent_id="sub-web-1")
    with pytest.raises(PermissionError, match="主代理"):
        eng.update_progress(phase="recon", current_objective="x", agent_id="sub-web-1")
    with pytest.raises(PermissionError, match="主代理"):
        eng.update_scope_section("192.0.2.0/24", agent_id="sub-web-1")
    with pytest.raises(PermissionError, match="主代理"):
        eng.update_objective("hijack", agent_id="sub-web-1")
    assert eng.read_progress() == orig_text

    # Shell 写拦截器:常见写/删/脚本/大小写/符号链接全部拒绝;纯只读放行
    sub_scratch = eng.ensure_scratch_dir("sub-web-1")
    symlink = sub_scratch / "alias_note.md"
    symlink.symlink_to(eng.paths.progress_md)
    for bad_cmd in (
        f"echo pwn >> {eng.paths.progress_md}",
        "echo pwn > ../../ENGAGEMENT.md",
        "echo pwn > ../../engagement.md",
        "printf hi | tee -a ../../ENGAGEMENT.md",
        "sed -i 's/active/pwned/' ../../ENGAGEMENT.md",
        "cp /dev/null ../../ENGAGEMENT.md",
        "rm -f ../../ENGAGEMENT.md",
        'python3 -c \'open("../../ENGAGEMENT.md","a").write("x")\'',
        "echo pwn >> alias_note.md",
    ):
        denial = check_engagement_md_write(
            bad_cmd, eng.paths.progress_md, cwd=sub_scratch
        )
        assert denial is not None, f"未拦截越权写命令: {bad_cmd}"

    for readonly_cmd in (
        "cat ../../ENGAGEMENT.md",
        "grep -i active ../../ENGAGEMENT.md | head -n 5",
        "wc -l ../../ENGAGEMENT.md",
        "nmap -p 80 192.0.2.10",
    ):
        assert (
            check_engagement_md_write(
                readonly_cmd, eng.paths.progress_md, cwd=sub_scratch
            )
            is None
        ), f"误拦截只读/无关命令: {readonly_cmd}"

    # AgentLoop 端到端:子代理 run_command 与 session_open 越权写均硬拒并落审计
    with (
        AuditLog(eng.paths.audit_jsonl) as audit,
        EventBus(run_id="run-eng", events_path=eng.paths.events_jsonl) as bus,
    ):
        bash = BashTool(eng.paths.outputs, scratch_dir=sub_scratch)
        session = SessionTool(
            eng.paths.outputs / "sessions",
            executor=ToolExecutor(scratch_dir=sub_scratch),
        )
        registry = ToolRegistry()
        registry.register_module(BASH_TOOL_SCHEMAS, bash.dispatch)
        registry.register_module(
            SESSION_TOOL_SCHEMAS,
            session.for_agent("sub-web-1", scratch_dir=sub_scratch).dispatch,
        )

        backend = _ScriptedBackend(
            [
                [
                    ToolCall(
                        "tc-write",
                        "run_command",
                        {"command": "echo HIJACKED >> ../../ENGAGEMENT.md"},
                    ),
                    ToolCall(
                        "tc-sess-write",
                        "session_open",
                        {"command": "echo HIJACKED >> ../../ENGAGEMENT.md"},
                    ),
                    ToolCall(
                        "tc-read",
                        "run_command",
                        {"command": "cat ../../ENGAGEMENT.md"},
                    ),
                    Usage(20, 10),
                ],
                [TextDelta("收到拒绝提示,已改为只读"), Usage(10, 5)],
            ]
        )
        sub_loop = AgentLoop(
            backend=backend,
            bash=bash,
            audit=audit,
            workdir=eng.paths.root,
            system_prompt="TESTONLY subagent",
            registry=registry,
            session=session,
            engagement=eng,
            event_bus=bus,
            agent_id="sub-web-1",
        )
        res = await sub_loop.run("尝试写 ENGAGEMENT.md")
        assert res.status == "finished"
        assert eng.read_progress() == orig_text
        assert "HIJACKED" not in eng.read_progress()
        await bash.aclose()
        await session.aclose()

    records = [
        json.loads(line)
        for line in eng.paths.audit_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    denied_recs = [r for r in records if r["kind"] == KIND_OWNERSHIP_DENIED]
    assert len(denied_recs) == 2
    assert all(r["agent_id"] == "sub-web-1" for r in denied_recs)
    assert verify(eng.paths.audit_jsonl)

    # 失败对照突变自检:关闭 check_engagement_md_write 后,同类子代理命令确实会改写文件
    import foam.agent.loop as loop_mod

    monkeypatch.setattr(loop_mod, "check_engagement_md_write", lambda *_a, **_k: None)
    with AuditLog(eng.paths.audit_jsonl) as audit:
        bash_mut = BashTool(eng.paths.outputs, scratch_dir=sub_scratch)
        mut_loop = AgentLoop(
            backend=_ScriptedBackend(
                [
                    [
                        ToolCall(
                            "tc-mut",
                            "run_command",
                            {"command": "echo MUTATED >> ../../ENGAGEMENT.md"},
                        ),
                        Usage(10, 5),
                    ],
                    [TextDelta("mutated"), Usage(5, 5)],
                ]
            ),
            bash=bash_mut,
            audit=audit,
            workdir=eng.paths.root,
            system_prompt="TESTONLY",
            engagement=eng,
            agent_id="sub-web-1",
        )
        await mut_loop.run("mutation check")
        await bash_mut.aclose()
    assert "MUTATED" in eng.read_progress()


# ---------------------------------------------------------------------------
# 5. PTY 会话创建者独占、越权拒绝与 session_handoff 显式移交
# ---------------------------------------------------------------------------


async def test_pty_session_exclusivity_handoff_and_targeted_reap(tmp_path: Path):
    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY pty ownership", engagement_id="r36a-pty"
    )
    session = SessionTool(
        eng.paths.outputs / "sessions",
        executor=ToolExecutor(scratch_dir=eng.ensure_scratch_dir("main")),
    )
    sub_a = session.for_agent(
        "sub-exploit-1", scratch_dir=eng.ensure_scratch_dir("sub-exploit-1")
    )
    sub_b = session.for_agent(
        "sub-web-1", scratch_dir=eng.ensure_scratch_dir("sub-web-1")
    )
    main_view = session.for_agent("main", scratch_dir=eng.ensure_scratch_dir("main"))

    try:
        opened = await sub_a.dispatch("session_open", {"command": "cat"})
        sid = opened["session_id"]
        assert opened["owner_agent_id"] == "sub-exploit-1"

        # sub-b 与 main 在未移交前一律不可 send/read/close/handoff
        for intruder_view in (sub_b, main_view):
            for op, args in (
                ("session_send", {"session_id": sid, "text": "steal"}),
                ("session_read", {"session_id": sid}),
                ("session_close", {"session_id": sid}),
                (
                    "session_handoff",
                    {"session_id": sid, "target_agent_id": "sub-web-1"},
                ),
            ):
                denied = await intruder_view.dispatch(op, args)
                assert denied.get("error_kind") == "session_ownership_denied"
                assert denied.get("owner_agent_id") == "sub-exploit-1"

        # 参数伪造防线:即使 LLM 在 arguments 里塞入 agent_id="sub-exploit-1" 仍被拒
        spoofed = await sub_b.dispatch(
            "session_send",
            {"session_id": sid, "text": "spoof", "agent_id": "sub-exploit-1"},
        )
        assert spoofed.get("error_kind") == "session_ownership_denied"

        # sub-a 自己正常读写
        sent = await sub_a.dispatch(
            "session_send", {"session_id": sid, "text": "hello-from-a"}
        )
        assert sent["bytes_written"] > 0
        got = await sub_a.dispatch(
            "session_read",
            {"session_id": sid, "wait_pattern": "hello-from-a", "timeout_seconds": 5},
        )
        assert got["matched"] is True

        # sub-a 另开一个会话留给自己,同时把第一个显式移交给 main
        opened_keep = await sub_a.dispatch("session_open", {"command": "cat"})
        sid_keep = opened_keep["session_id"]

        handoff = await sub_a.dispatch(
            "session_handoff",
            {
                "session_id": sid,
                "target_agent_id": "main",
                "note": "已建立交互通道,交回主代理",
            },
        )
        assert handoff["handed_off"] is True
        assert handoff["from_agent_id"] == "sub-exploit-1"
        assert handoff["to_agent_id"] == "main"

        # 移交后 sub-a 失去 sid 权限,main 获得独占权
        old_owner_denied = await sub_a.dispatch(
            "session_send", {"session_id": sid, "text": "after-handoff"}
        )
        assert old_owner_denied.get("error_kind") == "session_ownership_denied"

        main_send = await main_view.dispatch(
            "session_send", {"session_id": sid, "text": "hello-from-main"}
        )
        assert main_send["bytes_written"] > 0
        main_read = await main_view.dispatch(
            "session_read",
            {
                "session_id": sid,
                "wait_pattern": "hello-from-main",
                "timeout_seconds": 5,
            },
        )
        assert main_read["matched"] is True

        # 定向收割 sub-exploit-1:仅关掉 sid_keep,已移交 main 的 sid 保持 running!
        reap = await session.close_agent_sessions("sub-exploit-1")
        assert reap["cleanup_status"] == "ok"
        assert reap["closed_session_ids"] == [sid_keep]
        listed = {
            item["session_id"]: item
            for item in (await main_view.dispatch("session_list", {}))["sessions"]
        }
        assert listed[sid]["status"] == "running"
        assert listed[sid]["owner_agent_id"] == "main"
        assert listed[sid]["owned_by_me"] is True
        assert listed[sid_keep]["status"] == "closed"
    finally:
        await session.aclose()
