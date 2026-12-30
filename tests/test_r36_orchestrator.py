"""R36-B 回归与高并发压测:单层异步子代理池、5 角色模板、按需 Skill、429 退避与原子收割。

覆盖 R36-AC01 / R36-AC02 / R36-AC03 及 protected scope 换代联动契约:
1. 内置 Markdown Skill 卡片目录、按需注入干净上下文(不膨胀主代理 prompt)与真实 wheel
   构建可读校验(零外部依赖);
2. 5 预置高频角色模板 + 自定义角色覆盖 + 按角色/profile 轻模型路由(缺省继承主模型)
   + 结构性硬禁递归派生 + 不设并发硬上限与子配额;
3. >=8(10 并发)子代理端到端高并发压测:原子认领零双领、各自独立 scratch/<agent_id>/、
   越权写 ENGAGEMENT.md 与抢占他人 PTY 拒绝、session_handoff 移交、单一 audit.jsonl
   零断链、foam verify 全维度 pass、共享全局总预算统计与恢复一致;
4. Provider 429 全局指数退避协调器(同波去重、跨波指数退避、防并发雪崩、成功归零);
5. 单子代理分级干预(interject/pause/resume/stop)互不干扰;
6. 全局 Kill、共享总预算耗尽与 protected scope 热换代的原子取消与零孤儿进程收割。
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from foam.agent.backends.base import (
    LLMBackend,
    RateLimitError,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.budget import BudgetLedger, BudgetLimits
from foam.agent.loop import AgentLoop, ToolRegistry
from foam.agent.orchestrator import (
    ORCHESTRATOR_TOOL_NAMES,
    ORCHESTRATOR_TOOL_SCHEMAS,
    ROLE_TEMPLATES,
    RateLimitCoordinator,
    SubagentOrchestrator,
)
from foam.agent.prompts import build_system_prompt
from foam.agent.skills import (
    available_skill_names,
    list_skills,
    load_skill,
    render_skills_for_prompt,
)
from foam.config import put_profile
from foam.events import (
    LEVEL_AGENT_LIFECYCLE,
    LEVEL_BOARD_UPDATE,
    EventBus,
    read_events,
)
from foam.evidence import render_human, verify_engagement, write_manifest
from foam.guard.audit import (
    KIND_OWNERSHIP_DENIED,
    KIND_SUBAGENT_LIFECYCLE,
    AuditLog,
    explain,
    verify,
)
from foam.guard.scope import Scope, parse_scope
from foam.replay import find_chain_break
from foam.runtime import RunRuntime, close_run
from foam.state.files import Engagement
from foam.state.index import Index
from foam.tools.bash import TOOL_SCHEMAS as BASH_TOOL_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.board import TOOL_SCHEMAS as BOARD_TOOL_SCHEMAS
from foam.tools.board import BoardTool
from foam.tools.execution import ToolExecutor
from foam.tools.session import TOOL_SCHEMAS as SESSION_TOOL_SCHEMAS
from foam.tools.session import SessionTool
from foam.tools.state import TOOL_SCHEMAS as STATE_TOOL_SCHEMAS
from foam.tools.state import StateTool


class _ScriptedBackend(LLMBackend):
    provider = "test-provider"

    def __init__(
        self,
        turns: list[list[Any]],
        *,
        model: str = "test-main-model",
        provider: str = "test-provider",
        delay_seconds: float = 0.0,
    ) -> None:
        self._turns = list(turns)
        self._idx = 0
        self._model = model
        self.provider = provider
        self._delay = delay_seconds
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    @property
    def model(self) -> str:
        return self._model

    async def chat(self, messages, tools=None):
        self.calls.append(
            {
                "messages": list(messages),
                "tools": [t.name for t in (tools or ())],
                "ts": time.monotonic(),
            }
        )
        if self._delay > 0:
            await asyncio.sleep(self._delay)
        if self._idx >= len(self._turns):
            yield TextDelta("done")
            yield Usage(10, 5)
            return
        events = self._turns[self._idx]
        self._idx += 1
        for ev in events:
            if isinstance(ev, Exception):
                raise ev
            yield ev

    async def aclose(self) -> None:
        self.closed = True


class _DispatchBackend(LLMBackend):
    """根据子代理 agent_id 或角色动态路由脚本响应(便于高并发压测)。"""

    provider = "test-provider"

    def __init__(
        self,
        handler: Any,
        *,
        model: str = "test-main-model",
        provider: str = "test-provider",
    ) -> None:
        self._handler = handler
        self._model = model
        self.provider = provider
        self.calls: list[dict[str, Any]] = []

    @property
    def model(self) -> str:
        return self._model

    async def chat(self, messages, tools=None):
        rec = {
            "messages": list(messages),
            "tools": [t.name for t in (tools or ())],
            "ts": time.monotonic(),
        }
        self.calls.append(rec)
        events = self._handler(messages, tools)
        if asyncio.iscoroutine(events):
            events = await events
        for ev in events:
            if isinstance(ev, Exception):
                raise ev
            yield ev

    async def aclose(self) -> None:
        return None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _build_env(
    tmp_path: Path,
    *,
    main_backend: LLMBackend,
    backend_factory: Any = None,
    role_model_profiles: dict[str, str] | None = None,
    budget: BudgetLedger | None = None,
    scope_text: str | None = "192.0.2.0/24\n",
    executor: ToolExecutor | None = None,
    rate_limiter: RateLimitCoordinator | None = None,
    max_sessions: int = 16,
    eng_id: str = "r36b-env",
) -> dict[str, Any]:
    eng = Engagement.create(tmp_path / "engs", "TESTONLY R36-B", engagement_id=eng_id)
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="run-r36b", events_path=eng.paths.events_jsonl)
    state = StateTool(eng)
    board = BoardTool(state.index, agent_id="main", event_bus=bus, audit=audit)
    if executor is None:
        executor = ToolExecutor(scratch_dir=eng.ensure_scratch_dir("main"))
    bash = BashTool(eng.paths.outputs, executor=executor)
    session = SessionTool(
        eng.paths.outputs / "sessions",
        executor=executor,
        max_sessions=max_sessions,
    )
    scope = parse_scope(scope_text) if scope_text is not None else None
    eff_budget = budget or BudgetLedger(BudgetLimits())
    orch = SubagentOrchestrator(
        main_backend=main_backend,
        engagement=eng,
        audit=audit,
        budget=eff_budget,
        executor=executor,
        index=state.index,
        state=state,
        board=board,
        session=session,
        scope=scope,
        event_bus=bus,
        rate_limiter=rate_limiter,
        backend_factory=backend_factory,
        role_model_profiles=role_model_profiles,
        max_retries=4,
    )
    registry = ToolRegistry()
    registry.register_module(BASH_TOOL_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_TOOL_SCHEMAS, session.dispatch)
    registry.register_module(STATE_TOOL_SCHEMAS, state.dispatch)
    registry.register_module(BOARD_TOOL_SCHEMAS, board.dispatch)
    registry.register_module(ORCHESTRATOR_TOOL_SCHEMAS, orch.dispatch)

    loop = AgentLoop(
        backend=main_backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=eng.paths.root,
        system_prompt=build_system_prompt(workdir=eng.paths.root),
        registry=registry,
        event_bus=bus,
        agent_id="main",
        session=session,
        engagement=eng,
        index=state.index,
        budget=eff_budget,
        rate_limiter=orch.rate_limiter,
        orchestrator=orch,
        max_retries=4,
    )
    bus.run_id = loop._run_id
    runtime = RunRuntime(
        bash=bash,
        session=session,
        orchestrator=orch,
        event_bus=bus,
        state=state,
        engagement=eng,
        audit=audit,
        backend=main_backend,
        loop=loop,
        boundary=executor.boundary,
    )
    return {
        "eng": eng,
        "audit": audit,
        "bus": bus,
        "state": state,
        "board": board,
        "bash": bash,
        "session": session,
        "executor": executor,
        "scope": scope,
        "budget": eff_budget,
        "orch": orch,
        "loop": loop,
        "runtime": runtime,
    }


# ---------------------------------------------------------------------------
# 1. 内置按需 Markdown Skill + 真实 wheel 可读校验 + 主代理 prompt 零膨胀
# ---------------------------------------------------------------------------


def test_skills_catalog_loader_on_demand_injection_and_wheel_readability(
    tmp_path: Path,
):
    """R36-AC01:内置 Markdown Skill 可读、按需注入、不膨胀主代理且随 wheel 可读。"""
    expected_skills = {
        "ad-kerberos-smb",
        "linux-privesc",
        "poc-repro",
        "sqli-blind-waf",
        "web-api-auth",
    }
    assert expected_skills <= set(available_skill_names())
    metas = list_skills()
    assert len(metas) >= 5
    for meta in metas:
        card = load_skill(meta.name)
        assert card.size_bytes > 100
        assert card.title
        assert card.summary

    # 非法名称/路径穿越与未知技能名 fail-closed 拒绝
    with pytest.raises(ValueError, match="非法 skill"):
        load_skill("../etc/passwd")
    with pytest.raises(KeyError, match="未知内置 skill"):
        load_skill("nonexistent-skill-card")

    # 渲染有界且去重
    rendered = render_skills_for_prompt(["web-api-auth", "web-api-auth", "poc-repro"])
    assert rendered.count("<!-- skill:web-api-auth -->") == 1
    assert "<!-- skill:poc-repro -->" in rendered
    assert "verified" in rendered  # 反自证门提醒在场
    bounded = render_skills_for_prompt(list(expected_skills), max_bytes=400)
    assert len(bounded.encode("utf-8")) <= 480

    # 主代理默认 system prompt 不包含任何技能卡片正文(绝不膨胀主代理 prompt)
    main_prompt = build_system_prompt(workdir=tmp_path)
    assert "<!-- skill:" not in main_prompt
    assert "KRB_AP_ERR_SKEW" not in main_prompt
    assert "BOLA / IDOR 必做双身份对照" not in main_prompt

    # 真实 wheel 打包自检(使用 hatchling PEP 517 build_wheel 真实打包并验证 wheel zip)
    repo_root = Path(__file__).resolve().parents[1]
    from hatchling import build as hatch_build

    old_cwd = os.getcwd()
    try:
        os.chdir(repo_root)
        wheel_name = hatch_build.build_wheel(str(tmp_path))
    finally:
        os.chdir(old_cwd)
    wheel_path = tmp_path / wheel_name
    assert wheel_path.is_file()
    with zipfile.ZipFile(wheel_path) as zf:
        names = set(zf.namelist())
        for skill in expected_skills:
            member = f"foam/agent/skills/{skill}.md"
            assert member in names, f"wheel 缺少内置 skill 文件: {member}"
            content = zf.read(member).decode("utf-8")
            assert len(content.strip()) > 100

    # 在子进程中直接把 wheel 挂上 PYTHONPATH 验证 importlib.resources 真实加载
    # 测试仅调用当前解释器与本机刚构建的临时 wheel 文件,无不可信外部输入。
    probe = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from foam.agent.skills import available_skill_names, load_skill; "
                "names = available_skill_names(); "
                "assert 'web-api-auth' in names and 'poc-repro' in names; "
                "assert len(load_skill('ad-kerberos-smb').content) > 100; "
                "print('WHEEL_OK')"
            ),
            str(wheel_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "WHEEL_OK" in probe.stdout


# ---------------------------------------------------------------------------
# 2. 5 高频角色模板 + 自定义角色 + 轻模型路由 + 硬禁递归派生 + 无并发上限
# ---------------------------------------------------------------------------


async def test_orchestrator_five_roles_custom_override_model_routing_and_no_recursion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R36-AC01:5 预置角色、自定义角色、轻模型路由、按需 Skill 注入与硬禁递归派生。"""
    assert set(ROLE_TEMPLATES.keys()) == {
        "recon",
        "web_auditor",
        "intranet_ad",
        "exploit_pty",
        "verifier",
    }
    assert {s["name"] for s in ORCHESTRATOR_TOOL_SCHEMAS} == ORCHESTRATOR_TOOL_NAMES

    # 准备配置文件中的轻量 profile(密钥仅走环境变量)
    fake_home = tmp_path / "home"
    put_profile(
        fake_home,
        "fast-flash",
        {
            "backend": "openai_compat",
            "model": "deepseek-flash",
            "base_url": "https://example.com/v1",
        },
    )
    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY-SUBAGENT-KEY-1234")

    sub_backends: dict[str, _ScriptedBackend] = {}

    def _factory(
        profile_name: str | None, model_name: str | None, main_be: LLMBackend
    ) -> LLMBackend:
        if profile_name is None and model_name is None:
            return main_be
        chosen_model = model_name or f"profile:{profile_name}"
        be = _ScriptedBackend(
            [[TextDelta(f"routed-ok:{chosen_model}"), Usage(8, 4)]],
            model=chosen_model,
        )
        sub_backends[chosen_model] = be
        return be

    # 主后端收到子代理尝试递归调用 spawn_subagent 时的脚本
    def _main_or_sub_handler(messages, tools):
        sys_msg = messages[0].content
        tool_names = [t.name for t in (tools or ())]
        # 结构性验证:子代理永远拿不到任何编排/派生工具
        if "# 子代理身份" in sys_msg:
            assert not (set(tool_names) & ORCHESTRATOR_TOOL_NAMES)
            # 模拟 verifier 角色试图调用禁止工具 spawn_subagent -> 必须被拒绝
            if "角色: `verifier`" in sys_msg and len(messages) == 2:
                return [
                    ToolCall(
                        "tc-recurse",
                        "spawn_subagent",
                        {"task": "尝试非法派生孙代理", "role": "recon"},
                    ),
                    Usage(10, 5),
                ]
            return [TextDelta("子代理已完成"), Usage(10, 5)]
        return [TextDelta("main ok"), Usage(5, 5)]

    main_be = _DispatchBackend(_main_or_sub_handler, model="main-pro-model")
    env = _build_env(
        tmp_path,
        main_backend=main_be,
        backend_factory=_factory,
        role_model_profiles={"recon": "fast-flash"},
        eng_id="r36b-roles",
    )
    orch: SubagentOrchestrator = env["orch"]

    try:
        # 派生全部 5 个预置角色 + 1 个自定义角色 + 1 个空 skills 覆盖 + 1 个显式 model
        r_recon = await orch.spawn_subagent("扫描 192.0.2.10", role="recon")
        r_web = await orch.spawn_subagent("审计 API 鉴权", role="web_auditor")
        r_ad = await orch.spawn_subagent("枚举 SMB/SPN", role="intranet_ad")
        r_pty = await orch.spawn_subagent("交互提权检查", role="exploit_pty")
        r_ver = await orch.spawn_subagent("核验候选发现", role="verifier")
        r_custom = await orch.spawn_subagent(
            "检查 GraphQL Schema",
            role="graphql_auditor",
            role_instructions="重点检查 Introspection 与批量查询限速。",
            skills=["web-api-auth"],
            model="light-graphql-v1",
        )
        r_noskill = await orch.spawn_subagent(
            "仅做轻量 curl 探测", role="web_auditor", skills=[]
        )

        # recon 通过 role_model_profiles 命中 fast-flash;web_auditor 继承主模型
        assert r_recon["spawned"] is True
        assert r_recon["model"] == "profile:fast-flash"
        assert r_recon["skills"] == []
        assert r_web["model"] == "main-pro-model"
        assert r_web["skills"] == ["web-api-auth", "sqli-blind-waf"]
        assert r_ad["skills"] == ["ad-kerberos-smb"]
        assert r_pty["skills"] == ["linux-privesc"]
        assert r_ver["skills"] == ["poc-repro"]
        assert r_custom["role"] == "graphql_auditor"
        assert r_custom["model"] == "light-graphql-v1"
        assert r_custom["skills"] == ["web-api-auth"]
        assert r_noskill["skills"] == []

        results = await orch.wait_all(timeout_seconds=15.0)
        assert len(results) == 7
        assert all(res.status == "finished" for res in results.values())

        # 检查每个子代理干净上下文(仅含自身所需技能,不含其他领域技能)
        web_entry = orch.subagents[r_web["agent_id"]]
        assert "<!-- skill:web-api-auth -->" in web_entry.loop._system_prompt
        assert "<!-- skill:sqli-blind-waf -->" in web_entry.loop._system_prompt
        assert "<!-- skill:ad-kerberos-smb -->" not in web_entry.loop._system_prompt

        noskill_entry = orch.subagents[r_noskill["agent_id"]]
        assert "<!-- skill:" not in noskill_entry.loop._system_prompt

        custom_entry = orch.subagents[r_custom["agent_id"]]
        assert "Introspection" in custom_entry.loop._system_prompt
        assert "<!-- skill:web-api-auth -->" in custom_entry.loop._system_prompt

        # verifier 尝试调用 spawn_subagent 返回未知工具错误,未产生任何第 8 个孙代理
        assert len(orch.subagents) == 7
        ver_entry = orch.subagents[r_ver["agent_id"]]
        tool_msgs = [m.content for m in ver_entry.loop.messages if m.role == "tool"]
        assert any("未知工具" in msg and "spawn_subagent" in msg for msg in tool_msgs)

        # 子代理独占的轻模型后端在完成后已被自动关闭
        assert sub_backends["profile:fast-flash"].closed is True
        assert sub_backends["light-graphql-v1"].closed is True
    finally:
        await close_run(env["runtime"], reason="test_done")

    # 验证默认 default_subagent_backend_factory 能真实读取 config_home 白名单 profile
    from foam.agent.orchestrator import default_subagent_backend_factory

    routed = default_subagent_backend_factory(
        "fast-flash", None, main_be, config_home=fake_home
    )
    assert routed.model == "deepseek-flash"
    await routed.aclose()


# ---------------------------------------------------------------------------
# 3. >=8 并发子代理(10 并发)高并发压测 + 看板/所有权/审计链/foam verify 全 pass
# ---------------------------------------------------------------------------


async def test_ten_concurrent_subagents_stress_board_audit_ownership_and_verify(
    tmp_path: Path,
):
    """R36-AC02:10 并发子代理压测——零双领、零断链、越权拒绝、PTY 移交与 verify pass。"""
    num_workers = 10
    num_cards = 6

    worker_step: dict[str, int] = {}
    worker_claimed: dict[str, str | None] = {}
    handoff_sid: list[str] = []
    pty_victim_sid: list[str] = []
    pty_victim_ready = asyncio.Event()
    pty_intruder_done = asyncio.Event()

    async def _handler(messages, tools):
        sys_msg = messages[0].content
        if "# 子代理身份" not in sys_msg:
            # 主代理脚本:派生 10 并发子代理 -> 等待完成 -> 接管 PTY -> 总结结束
            step = worker_step.get("main", 0)
            worker_step["main"] = step + 1
            if step == 0:
                calls = []
                for idx in range(num_workers):
                    role = (
                        "exploit_pty"
                        if idx == 0
                        else ("web_auditor" if idx % 2 else "recon")
                    )
                    calls.append(
                        ToolCall(
                            f"spawn-{idx}",
                            "spawn_subagent",
                            {
                                "agent_id": f"sub-w-{idx}",
                                "role": role,
                                "task": f"并发压测子任务 #{idx}",
                            },
                        )
                    )
                return [*calls, Usage(50, 40)]
            if step == 1:
                # 轮询等待直到全部 10 个子代理完成
                return [
                    ToolCall("list-wait", "list_subagents", {"wait_seconds": 5}),
                    Usage(20, 10),
                ]
            # 检查是否还有活跃子代理
            last_tool = messages[-1].content if messages[-1].role == "tool" else ""
            if '"active_count": 0' not in last_tool and step < 25:
                return [
                    ToolCall(
                        f"list-wait-{step}", "list_subagents", {"wait_seconds": 2}
                    ),
                    Usage(10, 5),
                ]
            if handoff_sid and step < 90:
                sid = handoff_sid.pop(0)
                return [
                    ToolCall(
                        "main-pty-send",
                        "session_send",
                        {"session_id": sid, "text": "echo MAIN_OWNS_NOW"},
                    ),
                    ToolCall(
                        "main-pty-read",
                        "session_read",
                        {
                            "session_id": sid,
                            "wait_pattern": "MAIN_OWNS_NOW",
                            "timeout_seconds": 5,
                        },
                    ),
                    ToolCall("main-pty-close", "session_close", {"session_id": sid}),
                    Usage(25, 15),
                ]
            return [TextDelta("10 个并发子代理已全部完成汇总"), Usage(20, 10)]

        # 提取子代理 agent_id
        marker = "- agent_id: `"
        aid = sys_msg.split(marker, 1)[1].split("`", 1)[0]
        step = worker_step.get(aid, 0)
        worker_step[aid] = step + 1

        if step == 0:
            # 全部 10 个子代理同时抢认领看板任务 + 各自在 scratch/<agent_id>/ 写文件
            calls = [
                ToolCall(f"{aid}-claim", "board_claim", {}),
                ToolCall(
                    f"{aid}-cmd",
                    "run_command",
                    {"command": f'pwd && touch "{aid}_marker"'},
                ),
            ]
            # sub-w-1 额外尝试越权写 ENGAGEMENT.md(必须被硬拒!)
            if aid == "sub-w-1":
                calls.append(
                    ToolCall(
                        f"{aid}-hijack",
                        "run_command",
                        {"command": "echo SUBAGENT_HIJACK >> ../../ENGAGEMENT.md"},
                    )
                )
            # sub-w-0 打开一个独占 PTY 会话
            if aid == "sub-w-0":
                calls.append(
                    ToolCall(f"{aid}-pty-open", "session_open", {"command": "cat"})
                )
            return [*calls, Usage(30, 20)]

        if step == 1:
            # 解析上轮工具结果
            tool_msgs = [m.content for m in messages if m.role == "tool"]
            claimed_id = None
            for tm in tool_msgs:
                try:
                    obj = json.loads(tm)
                except ValueError:
                    continue
                if obj.get("claimed") is True and obj.get("task_id"):
                    claimed_id = obj["task_id"]
                if aid == "sub-w-0" and obj.get("session_id"):
                    pty_victim_sid.append(obj["session_id"])
                    pty_victim_ready.set()
            worker_claimed[aid] = claimed_id

            calls = []
            if claimed_id is not None:
                calls.append(
                    ToolCall(
                        f"{aid}-done",
                        "board_update",
                        {
                            "task_id": claimed_id,
                            "status": "done",
                            "note": f"由 {aid} 并发完成",
                        },
                    )
                )
            # sub-w-2 等待 sub-w-0 打开 PTY 后尝试越权发送(必须被拒!)
            if aid == "sub-w-2":
                await asyncio.wait_for(pty_victim_ready.wait(), timeout=10.0)
                calls.append(
                    ToolCall(
                        f"{aid}-pty-steal",
                        "session_send",
                        {"session_id": pty_victim_sid[0], "text": "STEAL_ATTEMPT"},
                    )
                )
            if aid == "sub-w-0":
                # 等待 sub-w-2 越权尝试完毕后,显式移交 PTY 给 main
                await asyncio.wait_for(pty_intruder_done.wait(), timeout=10.0)
                sid = pty_victim_sid[0]
                handoff_sid.append(sid)
                calls.append(
                    ToolCall(
                        f"{aid}-pty-handoff",
                        "session_handoff",
                        {
                            "session_id": sid,
                            "target_agent_id": "main",
                            "note": "交由主代理收尾",
                        },
                    )
                )
            if calls:
                return [*calls, Usage(20, 10)]
            return [TextDelta(f"{aid} 无剩余卡,完成"), Usage(10, 5)]

        if aid == "sub-w-2":
            pty_intruder_done.set()
        return [TextDelta(f"{aid} 完成"), Usage(10, 5)]

    main_be = _DispatchBackend(_handler)
    env = _build_env(tmp_path, main_backend=main_be, eng_id="r36b-stress10")
    orig_eng_md = env["eng"].read_progress()

    # 预置 6 张就绪 todo 卡供 10 个并发子代理竞争认领
    for idx in range(num_cards):
        env["board"].board_create(
            f"压测任务卡 #{idx}",
            task_id=f"t-stress-{idx}",
            asset_ref=f"192.0.2.{10 + idx}",
            priority=10 + idx,
        )

    try:
        res = await env["loop"].run("启动 10 并发子代理完成全部压测卡")
        assert res.status == "finished"
    finally:
        await close_run(env["runtime"], reason="stress_done")

    eng: Engagement = env["eng"]
    # 1) 原子认领零双领,6 张卡全部 done
    claimed_list = [tid for tid in worker_claimed.values() if tid is not None]
    assert len(claimed_list) == num_cards
    assert len(set(claimed_list)) == num_cards
    with Index(eng.paths.index_db, read_only=True) as ro_idx:
        cards = ro_idx.list_task_cards()
        assert len(cards) == num_cards
        assert all(c["status"] == "done" for c in cards)

    # 2) 每子代理独立 scratch/<agent_id>/ 生效
    for idx in range(num_workers):
        aid = f"sub-w-{idx}"
        assert (eng.paths.scratch_dir(aid) / f"{aid}_marker").is_file()

    # 3) ENGAGEMENT.md 零篡改
    assert eng.read_progress() == orig_eng_md
    assert "SUBAGENT_HIJACK" not in eng.read_progress()

    # 4) 单一 audit.jsonl 零断链、包含全量 agent_id、仅 1 对顶层 run_started/finished
    assert verify(eng.paths.audit_jsonl)
    assert explain(eng.paths.audit_jsonl) == []
    assert find_chain_break(eng.paths.audit_jsonl) is None

    records = [
        json.loads(line)
        for line in eng.paths.audit_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    assert sum(1 for r in records if r["kind"] == "run_started") == 1
    assert sum(1 for r in records if r["kind"] == "run_finished") == 1
    sub_lifecycle = [r for r in records if r["kind"] == KIND_SUBAGENT_LIFECYCLE]
    started_subs = [
        r for r in sub_lifecycle if r["payload"].get("action") == "started"
    ]
    finished_subs = [
        r for r in sub_lifecycle if r["payload"].get("action") == "finished"
    ]
    assert len(started_subs) == num_workers
    assert len(finished_subs) == num_workers
    denied_recs = [r for r in records if r["kind"] == KIND_OWNERSHIP_DENIED]
    assert any(
        r["agent_id"] == "sub-w-1" and r["payload"].get("resource") == "ENGAGEMENT.md"
        for r in denied_recs
    )
    assert any(
        r["agent_id"] == "sub-w-2" and r["payload"].get("resource") == "pty_session"
        for r in denied_recs
    )

    # 5) 共享全局预算准确汇总主+全量子代理用量,且从审计链恢复一致
    snap = env["budget"].snapshot()
    restored = BudgetLedger.from_records(records).snapshot()
    assert snap["phase_request_counts"].get("subagent", 0) >= num_workers
    assert snap["rounds"] >= num_workers + 2
    assert restored["total_tokens"] == snap["total_tokens"]
    assert restored["rounds"] == snap["rounds"]

    # 6) 生成终态证据 manifest 后执行 foam verify 全维度 pass
    # (与 CLI/TUI 终态一致:manifest 对 PTY 转录留快照,bash 输出由审计+job_events 核验)
    write_manifest(eng.paths.root)
    report = verify_engagement(eng.paths.root)
    assert report.overall == "pass", render_human(report)
    assert report.dimensions["chain"].status == "pass"
    assert report.dimensions["files"].status == "pass"

    # 7) events.jsonl 严格单调递增且覆盖 4 级
    events = read_events(eng.paths.events_jsonl)
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    assert {e.level for e in events} >= {
        LEVEL_BOARD_UPDATE,
        LEVEL_AGENT_LIFECYCLE,
    }


# ---------------------------------------------------------------------------
# 4. Provider 429 全局指数退避协调器(防高并发雪崩)
# ---------------------------------------------------------------------------


async def test_global_429_rate_limit_backoff_waves_and_multi_subagent_coordination(
    tmp_path: Path,
):
    """R36-AC03:429 全局退避同波去重、跨波指数翻倍、成功归零并防并发雪崩。"""
    clock = [100.0]
    sleeps: list[float] = []

    async def _fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock[0] += sec

    bus = EventBus(run_id="run-429", events_path=tmp_path / "events.jsonl")
    coord = RateLimitCoordinator(
        base_delay=1.0,
        max_delay=8.0,
        monotonic=lambda: clock[0],
        sleep=_fake_sleep,
        event_bus=bus,
    )
    # 同一波次内 4 个并发 429 合并为 wave 1(delay=1.0,consecutive_hits=1)
    d1 = coord.report_rate_limit("openai_compat", agent_id="sub-1")
    d2 = coord.report_rate_limit("openai_compat", agent_id="sub-2")
    assert d1 == pytest.approx(1.0)
    assert d2 == pytest.approx(1.0)
    assert coord.snapshot()["openai_compat"]["consecutive_hits"] == 1

    waited = await coord.wait_if_backed_off("openai_compat", agent_id="sub-3")
    assert waited == pytest.approx(1.0)

    # 窗口过后再撞 429 -> 指数翻倍到 2.0,再下一波 4.0,封顶 8.0
    assert coord.report_rate_limit(
        "openai_compat", agent_id="sub-1"
    ) == pytest.approx(2.0)
    clock[0] += 2.0
    assert coord.report_rate_limit(
        "openai_compat", agent_id="sub-2"
    ) == pytest.approx(4.0)
    clock[0] += 4.0
    assert coord.report_rate_limit(
        "openai_compat", retry_after=999.0, agent_id="sub-3"
    ) == pytest.approx(8.0)  # Retry-After 封顶 max_delay
    clock[0] += 8.0
    coord.report_success("openai_compat")
    assert coord.snapshot()["openai_compat"]["consecutive_hits"] == 0
    bus.close()

    # 端到端多子代理联动:sub-1 触发 429(0.18s)后,其余并发子代理进入下轮前全部对齐等待
    t0 = time.monotonic()
    hit_429_at: list[float] = []
    sub_call_times: dict[str, list[float]] = {}
    first_429_done = False

    def _be_handler(messages, _tools):
        nonlocal first_429_done
        sys_msg = messages[0].content
        aid = sys_msg.split("- agent_id: `", 1)[1].split("`", 1)[0]
        now = time.monotonic() - t0
        sub_call_times.setdefault(aid, []).append(now)
        if aid == "sub-rl-1" and not first_429_done:
            first_429_done = True
            hit_429_at.append(now)
            return [
                RateLimitError(
                    "HTTP 429 Too Many Requests",
                    provider="test-rl",
                    retry_after=0.18,
                )
            ]
        return [TextDelta(f"{aid} ok"), Usage(5, 5)]

    shared_rl = RateLimitCoordinator(base_delay=0.15, max_delay=2.0)
    be = _DispatchBackend(_be_handler, provider="test-rl")
    env = _build_env(
        tmp_path,
        main_backend=be,
        rate_limiter=shared_rl,
        eng_id="r36b-rl-e2e",
    )
    orch: SubagentOrchestrator = env["orch"]
    try:
        await orch.spawn_subagent("触发 429", agent_id="sub-rl-1", role="recon")
        await asyncio.sleep(0.03)  # 让 sub-rl-1 先撞 429 设置全局退避窗口
        await orch.spawn_subagent(
            "同 provider 协同退避", agent_id="sub-rl-2", role="recon"
        )
        await orch.spawn_subagent(
            "同 provider 协同退避", agent_id="sub-rl-3", role="recon"
        )
        results = await orch.wait_all(timeout_seconds=10.0)
        assert all(r.status == "finished" for r in results.values())
    finally:
        await close_run(env["runtime"], reason="rl_done")

    assert len(hit_429_at) == 1
    # sub-rl-2 与 sub-rl-3 首次请求须落在全局退避窗口(>=0.15s)之后,证明未雪崩抢发
    assert sub_call_times["sub-rl-2"][0] >= hit_429_at[0] + 0.14
    assert sub_call_times["sub-rl-3"][0] >= hit_429_at[0] + 0.14
    assert any(
        ev.kind == "global_rate_limit_backoff"
        for ev in read_events(env["eng"].paths.events_jsonl)
    )


# ---------------------------------------------------------------------------
# 5. 单子代理分级干预(interject / pause / resume / stop)零相互干扰
# ---------------------------------------------------------------------------


async def test_single_subagent_interject_pause_resume_stop_isolated(tmp_path: Path):
    """R36-AC03:对单子代理暂停/插话/恢复/终止均不影响其他正常子代理。"""
    a_turn1_started = asyncio.Event()
    a_turn1_release = asyncio.Event()
    b_pid_file = tmp_path / "sub_b.pid"
    seen_interjection: list[str] = []
    counts: dict[str, int] = {}

    async def _handler(messages, _tools):
        sys_msg = messages[0].content
        aid = sys_msg.split("- agent_id: `", 1)[1].split("`", 1)[0]
        c = counts.get(aid, 0)
        counts[aid] = c + 1

        if aid == "sub-a":
            if c == 0:
                a_turn1_started.set()
                await a_turn1_release.wait()
                return [
                    ToolCall("a-1", "run_command", {"command": "echo turn1"}),
                    Usage(10, 5),
                ]
            for m in messages:
                if m.role == "user" and "改查 8443" in m.content:
                    seen_interjection.append(m.content)
            return [TextDelta("sub-a 收到插话后完成"), Usage(10, 5)]

        if aid == "sub-b":
            return [
                ToolCall(
                    "b-sleep",
                    "run_command",
                    {"command": f"echo $$ > {b_pid_file}; exec sleep 60"},
                ),
                Usage(10, 5),
            ]

        # sub-c 正常独立完成
        await asyncio.sleep(0.05)
        return [TextDelta("sub-c 独立完成"), Usage(10, 5)]

    be = _DispatchBackend(_handler)
    env = _build_env(tmp_path, main_backend=be, eng_id="r36b-control")
    orch: SubagentOrchestrator = env["orch"]

    try:
        await orch.spawn_subagent("任务 A", agent_id="sub-a", role="recon")
        await orch.spawn_subagent("任务 B(长跑)", agent_id="sub-b", role="recon")
        await orch.spawn_subagent("任务 C(正常)", agent_id="sub-c", role="recon")

        await asyncio.wait_for(a_turn1_started.wait(), timeout=5.0)
        # 仅暂停 sub-a,随后放行其第 1 轮工具,使其停在下一 turn 边界
        pause_res = await orch.dispatch(
            "message_subagent", {"agent_id": "sub-a", "action": "pause"}
        )
        assert pause_res["ok"] is True
        a_turn1_release.set()

        # 等待 sub-c 正常结束(证明暂停 sub-a 完全不影响 sub-c)
        res_c = await orch.wait_subagent("sub-c", timeout_seconds=5.0)
        assert res_c.status == "finished"

        # 等待 sub-a 进入 paused 态
        deadline = time.monotonic() + 5.0
        while orch.subagents["sub-a"].current_status() != "paused":
            assert time.monotonic() < deadline, "sub-a 未进入 paused 态"
            await asyncio.sleep(0.02)

        # 等待 sub-b 的 sleep 子进程落盘 PID,然后单独 stop_subagent("sub-b")
        deadline = time.monotonic() + 5.0
        while not b_pid_file.is_file() or not b_pid_file.read_text().strip():
            assert time.monotonic() < deadline, "sub-b 未写出 pid"
            await asyncio.sleep(0.02)
        b_pid = int(b_pid_file.read_text().strip())
        assert _pid_alive(b_pid)

        stop_res = await orch.dispatch(
            "stop_subagent",
            {"agent_id": "sub-b", "reason": "单独止损", "mode": "kill"},
        )
        assert stop_res["stopped"] is True
        assert not _pid_alive(b_pid)  # sub-b 子进程组已收割,零孤儿

        # sub-a 仍完好停在 paused,对它插话并恢复 -> 收到插话后正常结束
        assert orch.subagents["sub-a"].current_status() == "paused"
        interject_res = await orch.dispatch(
            "message_subagent",
            {
                "agent_id": "sub-a",
                "action": "interject",
                "message": "改查 8443 端口",
            },
        )
        assert interject_res["ok"] is True
        resume_res = await orch.dispatch(
            "message_subagent", {"agent_id": "sub-a", "action": "resume"}
        )
        assert resume_res["ok"] is True
        res_a = await orch.wait_subagent("sub-a", timeout_seconds=5.0)
        assert res_a.status == "finished"
        assert seen_interjection
    finally:
        await close_run(env["runtime"], reason="control_done")


# ---------------------------------------------------------------------------
# 6. 全局 Kill 零孤儿进程 + 共享总预算耗尽级联 + protected scope 换代联动
# ---------------------------------------------------------------------------


async def test_global_kill_and_shared_budget_exhaustion_reap_zero_orphans(
    tmp_path: Path,
):
    """R36-AC03:全局 Kill 与共享总预算耗尽均在有界时间内原子收割子代理与进程组。"""
    pid_dir = tmp_path / "pids"
    pid_dir.mkdir()
    num_subs = 4

    async def _kill_handler(messages, _tools):
        sys_msg = messages[0].content
        if "# 子代理身份" not in sys_msg:
            if len(messages) == 3:
                return [
                    *[
                        ToolCall(
                            f"sp-{i}",
                            "spawn_subagent",
                            {"agent_id": f"sub-k-{i}", "task": f"sleep {i}"},
                        )
                        for i in range(num_subs)
                    ],
                    Usage(20, 10),
                ]
            return [
                ToolCall("wait-forever", "run_command", {"command": "exec sleep 60"}),
                Usage(10, 5),
            ]
        aid = sys_msg.split("- agent_id: `", 1)[1].split("`", 1)[0]
        return [
            ToolCall(
                f"{aid}-sleep",
                "run_command",
                {"command": f"echo $$ > {pid_dir / aid}.pid; exec sleep 60"},
            ),
            Usage(10, 5),
        ]

    env = _build_env(
        tmp_path,
        main_backend=_DispatchBackend(_kill_handler),
        eng_id="r36b-kill",
    )
    run_task = asyncio.create_task(
        env["loop"].run("启动 4 个长跑子代理并测试全局 Kill")
    )

    # 等待 4 个子代理真实子进程全部启动
    deadline = time.monotonic() + 8.0
    pids: list[int] = []
    while True:
        found = sorted(pid_dir.glob("*.pid"))
        if len(found) == num_subs and all(p.read_text().strip() for p in found):
            pids = [int(p.read_text().strip()) for p in found]
            break
        assert time.monotonic() < deadline, "子代理测试进程未能全部启动"
        await asyncio.sleep(0.03)
    assert all(_pid_alive(p) for p in pids)

    # 触发主环全局 kill
    env["loop"].kill("emergency_global_kill")
    res = await asyncio.wait_for(run_task, timeout=10.0)
    assert res.status == "killed"
    close_res = await close_run(env["runtime"], reason="global_kill")
    assert close_res["cleanup_status"] == "ok"
    assert close_res["remaining_resources"] == []

    # 全部子进程零孤儿存活
    for pid in pids:
        assert not _pid_alive(pid), f"全局 Kill 后残留孤儿进程 pid={pid}"
    assert verify(env["eng"].paths.audit_jsonl)

    # --- 场景 B:共享全局总预算(rounds=3)被子代理耗尽时原子级联收口 ---
    budget_tight = BudgetLedger(BudgetLimits(rounds=3))

    async def _budget_handler(messages, _tools):
        sys_msg = messages[0].content
        if "# 子代理身份" not in sys_msg:
            if len(messages) == 3:
                return [
                    ToolCall(
                        "sp-b1",
                        "spawn_subagent",
                        {"agent_id": "sub-b-1", "task": "消耗预算 1"},
                    ),
                    ToolCall(
                        "sp-b2",
                        "spawn_subagent",
                        {"agent_id": "sub-b-2", "task": "消耗预算 2"},
                    ),
                    Usage(20, 10),
                ]
            await asyncio.sleep(0.1)
            return [
                ToolCall("m-list", "list_subagents", {"wait_seconds": 1}),
                Usage(10, 5),
            ]
        return [
            ToolCall("s-echo", "run_command", {"command": "echo work"}),
            Usage(20, 10),
        ]

    env_b = _build_env(
        tmp_path,
        main_backend=_DispatchBackend(_budget_handler),
        budget=budget_tight,
        eng_id="r36b-budget",
    )
    try:
        res_b = await asyncio.wait_for(
            env_b["loop"].run("测试全局总轮数共享耗尽"), timeout=10.0
        )
        assert res_b.status == "stopped"
        assert res_b.stop_reason == "rounds"
        assert budget_tight.snapshot()["rounds"] >= 3
        # 预算耗尽后禁止再派生新子代理
        denied_spawn = await env_b["orch"].spawn_subagent("超预算派生")
        assert denied_spawn["spawned"] is False
    finally:
        await close_run(env_b["runtime"], reason="budget_done")


async def test_protected_scope_transition_atomic_with_active_subagents(tmp_path: Path):
    """R36-AC03/AC04 离线契约:protected 共用同一 boundary,scope 换代原子联动。"""

    class _FakeProtectedBoundary:
        def __init__(self, workdir: Path) -> None:
            self.boundary_id = "b-r36-test"
            self.epoch = 1
            self.workdir = str(workdir)
            self.callback_ports: tuple[int, ...] = ()
            self.host_bindings: tuple[Any, ...] = ()
            self.effective_cidrs: tuple[Any, ...] = ()
            self.events: list[str] = []
            self.closed = False

        def capabilities(self) -> dict[str, Any]:
            return {
                "network": "isolated-netns",
                "environment": "clean",
                "scope": "nftables-enforced",
                "callback_ports": list(self.callback_ports),
            }

        def tool_argv(self, argv: list[str]) -> list[str]:
            return argv

        def tool_env(self, term: str | None = None) -> dict[str, str]:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            if term:
                env["TERM"] = term
            return env

        def spawn_kwargs(self) -> dict[str, Any]:
            return {}

        def retire_generation(self) -> None:
            self.events.append(f"retire:{self.epoch}")

        def apply_scope(self, scope: Scope, **_kwargs: Any) -> None:
            self.epoch += 1
            self.effective_cidrs = scope.cidrs
            self.events.append(f"apply:{self.epoch}")

        def aclose(self) -> dict[str, Any]:
            self.closed = True
            self.events.append("aclose")
            return {"cleanup_status": "ok", "remaining_resources": [], "errors": []}

    isolated_dir = tmp_path / "isolated_home"
    isolated_dir.mkdir()
    boundary = _FakeProtectedBoundary(isolated_dir)
    shared_exec = ToolExecutor(boundary=boundary)

    sub_started = asyncio.Event()
    sub_continue = asyncio.Event()
    sub_post_scope_result: list[str] = []

    async def _prot_handler(messages, _tools):
        sys_msg = messages[0].content
        if "# 子代理身份" not in sys_msg:
            return [TextDelta("main"), Usage(5, 5)]
        if len(messages) == 2:
            sub_started.set()
            await sub_continue.wait()
            # 换代后尝试访问已被收窄移出新 scope 的 192.0.2.200 -> 必须被新 scope 拒绝
            return [
                ToolCall(
                    "sub-after-swap",
                    "run_command",
                    {"command": "curl http://192.0.2.200/"},
                ),
                Usage(10, 5),
            ]
        sub_post_scope_result.append(messages[-1].content)
        return [TextDelta("done"), Usage(5, 5)]

    env = _build_env(
        tmp_path,
        main_backend=_DispatchBackend(_prot_handler),
        scope_text="192.0.2.0/24\n",
        executor=shared_exec,
        eng_id="r36b-protected",
    )
    orch: SubagentOrchestrator = env["orch"]
    main_loop: AgentLoop = env["loop"]
    main_loop._set_status("running")

    try:
        spawn_res = await orch.spawn_subagent(
            "protected 边界内子任务", agent_id="sub-prot-1", role="recon"
        )
        assert spawn_res["spawned"] is True
        # protected 模式下绝不向子代理暴露宿主机 scratch_dir,且共用同一 ToolExecutor
        assert spawn_res["scratch_dir"] is None
        sub_entry = orch.subagents["sub-prot-1"]
        assert sub_entry.executor is shared_exec
        assert sub_entry.executor.boundary is boundary

        await asyncio.wait_for(sub_started.wait(), timeout=5.0)
        # 主环执行 protected scope 热收窄(仅保留 192.0.2.10/32)
        narrow_scope = parse_scope("192.0.2.10/32\n")
        await main_loop.replace_scope(narrow_scope, digest="narrow-digest")
        assert boundary.epoch == 2
        assert boundary.events[:2] == ["retire:1", "apply:2"]
        assert sub_entry.loop._scope is narrow_scope

        # 放行子代理:访问已被移出 scope 的 192.0.2.200 立即被新 scope 拒绝
        sub_continue.set()
        res_sub = await orch.wait_subagent("sub-prot-1", timeout_seconds=5.0)
        assert res_sub.status == "finished"
        assert sub_post_scope_result
        assert "denied_by_scope_guard" in sub_post_scope_result[0]
    finally:
        main_loop._set_status("finished")
        close_res = await close_run(env["runtime"], reason="protected_done")
        assert close_res["cleanup_status"] == "ok"
        assert boundary.closed is True
