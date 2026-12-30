"""R35-B 目标意图解析、看板播种、结项自检门与真实 goal_status 单测。"""

from __future__ import annotations

from pathlib import Path

from foam import __app_name__
from foam.agent.intent import (
    CLOSING_GATE_MAX_BYTES,
    GOAL_STATUS_ACHIEVED,
    GOAL_STATUS_PARTIAL,
    GOAL_STATUS_UNFINISHED,
    evaluate_goal_status,
    inspect_closing_gaps,
    parse_objective_intent,
    render_closing_gate_reminder,
    seed_initial_task_board,
)
from foam.agent.tool_catalog import (
    PROFILE_HYBRID,
    PROFILE_INTRANET_AD,
    PROFILE_WEB_API,
)


def test_parse_intent_clear_web_api_runs_without_confirmation():
    """R35-AC03:清晰常规 Web/API 输入抽出资产、画像、标准与草案卡,零阻塞直跑。"""
    intent = parse_objective_intent(
        "测试 http://192.0.2.10:3000 登录 API 与后台接口越权和 SQL 注入,获取 flag",
    )
    assert intent.assets == ("http://192.0.2.10:3000",)
    assert intent.profile == PROFILE_WEB_API
    assert intent.is_greeting_only is False
    assert intent.confirmation_required is False
    assert intent.confirmation_reasons == ()
    assert intent.ambiguities == ()
    assert intent.high_risk_flags == ()
    assert len(intent.success_criteria) >= 2
    assert any("flag" in c.lower() or "战利品" in c for c in intent.success_criteria)
    assert 2 <= len(intent.draft_cards) <= 5
    assert all(c.priority <= 30 for c in intent.draft_cards)

    # 零品牌字面量且不含固定工具 playbook
    rendered = intent.render_echo() + "\n" + intent.render_prompt_section()
    assert __app_name__.lower() not in rendered.lower()
    assert "kali" not in rendered.lower()
    assert "必须先跑" not in rendered


def test_parse_intent_multi_ip_url_and_intranet_ad_scenario():
    """R35-AC03:多 IP/URL 大段文本与企业内网/AD 场景稳定抽出资产并正确判定画像。"""
    ad_text = (
        "背景材料: 本次授权评估某企业内网测试域,入口跳板机 192.0.2.5,"
        "域控主机 dc01.corp.local (10.10.20.10),目标网段 10.10.20.0/24。"
        "重点排查 SMB 共享、Kerberoasting、AS-REP 弱口令与 AD 域管横向路径,"
        "最终拿到域管凭据并整理证据(注意勿误把 report.json 或 flag.txt 当域名)。"
    )
    ad_intent = parse_objective_intent(ad_text)
    assert ad_intent.profile == PROFILE_INTRANET_AD
    assert "192.0.2.5" in ad_intent.assets
    assert "dc01.corp.local" in ad_intent.assets
    assert "10.10.20.10" in ad_intent.assets
    assert "10.10.20.0/24" in ad_intent.assets
    # 不把文件名或版本误当目标域名
    assert "report.json" not in ad_intent.assets
    assert "flag.txt" not in ad_intent.assets
    assert ad_intent.confirmation_required is False
    assert any("凭据" in c or "域" in c for c in ad_intent.success_criteria)
    assert len(ad_intent.draft_cards) >= 2

    # 混合场景(公网 Web URL + 内网网段/AD 关键词) -> hybrid
    hybrid_intent = parse_objective_intent(
        "先评估 https://portal.example.com/api/v1 和 https://admin.example.com,"
        "拿到入口后沿内网 10.20.30.0/24 排查 SMB 与域控路径",
        targets=("192.0.2.88",),
    )
    assert hybrid_intent.profile == PROFILE_HYBRID
    assert "192.0.2.88" in hybrid_intent.assets
    assert "https://portal.example.com/api/v1" in hybrid_intent.assets
    assert "https://admin.example.com" in hybrid_intent.assets
    assert "10.20.30.0/24" in hybrid_intent.assets
    assert hybrid_intent.confirmation_required is False


def test_parse_intent_ambiguity_high_risk_scope_and_protected_trigger_gate():
    """R35-AC03:模糊中文目标、超大网段、高危意图、scope 与 protected 均触发确认门。"""
    # 1. 模糊中文目标(无具体资产)
    vague = parse_objective_intent("帮我看看那个测试环境有没有什么安全问题")
    assert vague.assets == ()
    assert vague.confirmation_required is True
    assert "missing_or_ambiguous_target" in vague.confirmation_reasons
    assert vague.ambiguities
    assert vague.draft_cards

    # 2. 超大网段
    broad = parse_objective_intent("扫描 10.0.0.0/8 全内网寻找薄弱点")
    assert "10.0.0.0/8" in broad.assets
    assert broad.confirmation_required is True
    assert "broad_target_scope" in broad.confirmation_reasons

    # 3. 高危/破坏性操作意图
    risky = parse_objective_intent(
        "对生产环境 prod.example.com 做 DDoS 压测打挂并尝试删库验证影响"
    )
    assert risky.confirmation_required is True
    assert "high_risk_intent" in risky.confirmation_reasons
    assert risky.high_risk_flags

    # 4. scope 模式:触发确认门且确认文案明确不绕过 scope 冻结仪式
    scoped = parse_objective_intent(
        "测试 http://192.0.2.10:3000 Web 漏洞",
        guard_enabled=True,
    )
    assert scoped.confirmation_required is True
    assert "scope_mode" in scoped.confirmation_reasons
    confirm_text = scoped.render_confirmation_prompt()
    assert "scope" in confirm_text.lower()
    assert __app_name__.lower() not in confirm_text.lower()

    # 5. protected 模式
    protected = parse_objective_intent(
        "测试 192.0.2.10:8080 API",
        guard_enabled=True,
        execution_mode="protected",
    )
    assert protected.confirmation_required is True
    assert "protected_mode" in protected.confirmation_reasons

    # 6. 纯寒暄问候:常规模式下零阻塞直跑且不强塞看板草案
    greeting = parse_objective_intent("你好")
    assert greeting.is_greeting_only is True
    assert greeting.confirmation_required is False
    assert greeting.draft_cards == ()


def test_seed_initial_task_board_idempotent_and_inspect_gaps(tmp_path: Path):
    """R35-B:草案卡幂等落盘 task_board,结项自检识别高优卡、未登记 loot 与待复验漏洞。"""
    from foam.state.index import Index

    idx = Index(tmp_path / "index.sqlite")
    try:
        intent = parse_objective_intent(
            "测试 http://192.0.2.10:3000 Web API 漏洞并导出凭证"
        )
        created = seed_initial_task_board(idx, intent)
        assert len(created) == len(intent.draft_cards)
        assert all(c["created_by"] == "intent" for c in created)
        assert all(c["status"] == "todo" for c in created)

        # 二次播种必须幂等跳过(resume 场景不重复建卡)
        second = seed_initial_task_board(idx, intent)
        assert second == []
        assert len(idx.list_task_cards()) == len(created)

        # 新增一条未复验漏洞 + 模拟磁盘未登记 loot 文件
        vid, _ = idx.add_vuln(
            "192.0.2.10", "sqli", "TESTONLY 登录 SQLi", confidence="high"
        )
        gaps = inspect_closing_gaps(
            idx, unregistered_loot_files=("loot/dump.txt",)
        )
        assert gaps.has_gaps is True
        assert len(gaps.pending_high_priority_tasks) == len(created)
        assert gaps.unregistered_loot_files == ("loot/dump.txt",)
        assert len(gaps.unverified_vulns) == 1
        assert gaps.unverified_vulns[0]["id"] == vid

        reminder = render_closing_gate_reminder(gaps, trigger="premature_finish")
        assert len(reminder.encode("utf-8")) <= CLOSING_GATE_MAX_BYTES
        assert "loot/dump.txt" in reminder
        assert "state_add_loot" in reminder
        assert __app_name__.lower() not in reminder.lower()
        assert "kali" not in reminder.lower()

        # 完成所有看板卡、登记 loot、由独立复验器标 verified -> gaps 清零
        for card in created:
            idx.update_task_card(
                card["id"], status="done", operator_override=True
            )
        idx.add_loot("loot/dump.txt", kind="file", note="TESTONLY")
        idx.verify_finding(
            "vuln", vid, status="verified", source="harness_poc_verifier"
        )
        clean_gaps = inspect_closing_gaps(idx, unregistered_loot_files=())
        assert clean_gaps.has_gaps is False
    finally:
        idx.close()


def test_evaluate_goal_status_real_tri_state_and_anti_self_verification(tmp_path: Path):
    """R35-AC04:基于看板与证据闭环产出 achieved/partial/unfinished,不恒为 unknown。"""
    from foam.state.index import Index

    idx = Index(tmp_path / "index.sqlite")
    try:
        # 1. 空跑无工具调用无证据 -> unfinished(非 unknown)
        assert (
            evaluate_goal_status("finished", index=idx, had_tool_calls=False)
            == GOAL_STATUS_UNFINISHED
        )
        # 2. 预算耗尽且零完成卡 -> unfinished
        assert (
            evaluate_goal_status("stopped", index=idx, had_tool_calls=True)
            == GOAL_STATUS_UNFINISHED
        )

        # 3. 写入两张看板卡,仅完成一张 -> partial
        c1 = idx.create_task_card("暴露面评估", priority=10)
        c2 = idx.create_task_card("证据收尾", priority=20)
        idx.update_task_card(c1["id"], status="done", operator_override=True)
        assert (
            evaluate_goal_status("finished", index=idx, had_tool_calls=True)
            == GOAL_STATUS_PARTIAL
        )
        # 预算耗尽但已有部分卡片完成 -> partial(绝非 achieved)
        assert (
            evaluate_goal_status("stopped", index=idx, had_tool_calls=True)
            == GOAL_STATUS_PARTIAL
        )

        # 4. 全部看板卡 done 且有 loot,但漏洞仍 unverified -> 仍判 partial(反自证)
        idx.update_task_card(c2["id"], status="done", operator_override=True)
        idx.add_loot("loot/note.txt", kind="file", note="TESTONLY")
        vid, _ = idx.add_vuln("192.0.2.10", "idor", "TESTONLY IDOR")
        assert (
            evaluate_goal_status("finished", index=idx, had_tool_calls=True)
            == GOAL_STATUS_PARTIAL
        )

        # 5. 漏洞经 harness_poc_verifier 验真,但磁盘仍有未登记 loot -> 仍为 partial
        idx.verify_finding(
            "vuln", vid, status="verified", source="harness_poc_verifier"
        )
        assert (
            evaluate_goal_status(
                "finished",
                index=idx,
                unregistered_loot_files=("loot/unreg.txt",),
                had_tool_calls=True,
            )
            == GOAL_STATUS_PARTIAL
        )

        # 6. 全部看板卡 done + 漏洞独立验真 + 无未登记 loot -> achieved!
        assert (
            evaluate_goal_status(
                "finished",
                index=idx,
                unregistered_loot_files=(),
                had_tool_calls=True,
            )
            == GOAL_STATUS_ACHIEVED
        )
    finally:
        idx.close()


async def test_r35b_loop_closing_gate_intercepts_once_and_writes_real_goal_status(
    tmp_path: Path,
):
    """R35-AC04:提前结束时有界拦截一次并提醒收尾;落盘真实三态 goal_status。"""
    from foam.agent.backends.base import LLMBackend, TextDelta, ToolCall, Usage
    from foam.agent.intent import KIND_CLOSING_GATE
    from foam.agent.loop import KIND_RUN_FINISHED, AgentLoop, ToolRegistry
    from foam.evidence import build_manifest
    from foam.guard.audit import AuditLog
    from foam.state.files import Engagement
    from foam.tools.bash import TOOL_SCHEMAS as BASH_SCHEMAS
    from foam.tools.bash import BashTool
    from foam.tools.state import TOOL_SCHEMAS as STATE_SCHEMAS
    from foam.tools.state import StateTool

    class _ScriptBackend(LLMBackend):
        provider = "fake"
        model = "fake-r35b"

        def __init__(self, script):
            self._script = list(script)
            self.calls = []

        async def chat(self, messages, tools):
            self.calls.append(list(messages))
            for ev in self._script.pop(0):
                yield ev

        async def aclose(self) -> None:
            return None

    # 场景 A: 存在未完成高优看板卡 + 未登记 loot 文件 -> 提前结束被精确拦截 1 次;
    # 模型复呼仍拒绝调工具 -> 绝不死循环,直接结束并落盘 goal_status="partial"
    eng_a = Engagement.create(
        tmp_path / "engs",
        "测试 http://192.0.2.10:3000 Web API 漏洞",
        engagement_id="r35b-gate-bounded",
    )
    (eng_a.paths.loot / "flag.txt").write_text("TESTONLY-FLAG", encoding="utf-8")
    state_a = StateTool(eng_a)
    intent_a = parse_objective_intent("测试 http://192.0.2.10:3000 Web API 漏洞")
    seed_initial_task_board(state_a.index, intent_a)
    audit_a = AuditLog(eng_a.paths.audit_jsonl)
    bash_a = BashTool(eng_a.paths.outputs)
    reg_a = ToolRegistry()
    reg_a.register_module(BASH_SCHEMAS, bash_a.dispatch)
    reg_a.register_module(STATE_SCHEMAS, state_a.dispatch)
    backend_a = _ScriptBackend(
        [
            [ToolCall("tc-1", "run_command", {"command": "echo recon"}), Usage(5, 3)],
            [TextDelta("我准备结束了。"), Usage(5, 3)],
            [TextDelta("即使被提醒也直接总结结束。"), Usage(5, 3)],
        ]
    )
    loop_a = AgentLoop(
        backend=backend_a,
        bash=bash_a,
        scope=None,
        audit=audit_a,
        workdir=eng_a.paths.root,
        system_prompt="sys",
        registry=reg_a,
        engagement=eng_a,
        index=state_a.index,
        intent=intent_a,
    )
    try:
        res_a = await loop_a.run("测试 http://192.0.2.10:3000 Web API 漏洞")
    finally:
        await bash_a.aclose()
        state_a.close()
        eng_a.close()
        audit_a.close()

    assert res_a.status == "finished"
    assert res_a.goal_status == GOAL_STATUS_PARTIAL
    assert len(backend_a.calls) == 3  # 1 tool + 1 premature finish + 1 bounded retry
    assert any(
        m.role == "user" and "结项自检" in m.content and "loot/flag.txt" in m.content
        for m in backend_a.calls[2]
    )
    import json

    recs_a = [
        json.loads(line)
        for line in eng_a.paths.audit_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    gate_recs = [r for r in recs_a if r["kind"] == KIND_CLOSING_GATE]
    assert len(gate_recs) == 1
    assert gate_recs[0]["payload"]["intercepted"] is True
    fin_a = [r for r in recs_a if r["kind"] == KIND_RUN_FINISHED][-1]
    assert fin_a["payload"]["goal_status"] == GOAL_STATUS_PARTIAL
    manifest_a = build_manifest(eng_a.paths.root)
    assert manifest_a is not None
    assert manifest_a["end_reason"]["goal_status"] == GOAL_STATUS_PARTIAL

    # 场景 B: 拦截一次后模型补登 loot 且看板全部 done -> 落盘 goal_status="achieved"
    eng_b = Engagement.create(
        tmp_path / "engs",
        "测试 http://192.0.2.20:8080 获取 flag",
        engagement_id="r35b-gate-achieved",
    )
    (eng_b.paths.loot / "flag.txt").write_text("TESTONLY-FLAG-B", encoding="utf-8")
    state_b = StateTool(eng_b)
    card_b = state_b.index.create_task_card("登记战利品", priority=10)
    state_b.index.update_task_card(card_b["id"], status="done", operator_override=True)
    audit_b = AuditLog(eng_b.paths.audit_jsonl)
    bash_b = BashTool(eng_b.paths.outputs)
    reg_b = ToolRegistry()
    reg_b.register_module(BASH_SCHEMAS, bash_b.dispatch)
    reg_b.register_module(STATE_SCHEMAS, state_b.dispatch)
    backend_b = _ScriptBackend(
        [
            [TextDelta("拿到 flag 准备收工。"), Usage(4, 2)],
            [
                ToolCall(
                    "tc-loot",
                    "state_add_loot",
                    {"path": "loot/flag.txt", "kind": "flag", "note": "TESTONLY"},
                ),
                Usage(4, 2),
            ],
            [TextDelta("已补登 loot 并闭环收尾。"), Usage(4, 2)],
        ]
    )
    loop_b = AgentLoop(
        backend=backend_b,
        bash=bash_b,
        scope=None,
        audit=audit_b,
        workdir=eng_b.paths.root,
        system_prompt="sys",
        registry=reg_b,
        engagement=eng_b,
        index=state_b.index,
        intent=parse_objective_intent("测试 http://192.0.2.20:8080 获取 flag"),
    )
    try:
        res_b = await loop_b.run("测试 http://192.0.2.20:8080 获取 flag")
    finally:
        await bash_b.aclose()
        state_b.close()
        eng_b.close()
        audit_b.close()

    assert res_b.status == "finished"
    assert res_b.goal_status == GOAL_STATUS_ACHIEVED
    manifest_b = build_manifest(eng_b.paths.root)
    assert manifest_b is not None
    assert manifest_b["end_reason"]["goal_status"] == GOAL_STATUS_ACHIEVED


def test_r35b_cli_intent_echo_confirmation_gate_and_board_seeding(
    tmp_path: Path, monkeypatch, capsys
):
    """R35-AC03/AC04:CLI 清晰输入零阻塞直跑并播种看板,高危/歧义交互确认可拒绝或放行。"""
    from foam.agent.backends.base import LLMBackend, TextDelta, Usage
    from foam.cli import _confirm_intent_gate
    from foam.cli import main as cli_main
    from foam.state.index import Index

    # 1. 确认门单元测试:清晰输入直接放行,歧义/高危交互拒绝返回 False、确认返回 True
    clear = parse_objective_intent("测试 http://192.0.2.10:3000 登录接口")
    assert _confirm_intent_gate(clear, interactive=True, input_fn=lambda _: "n") is True

    risky = parse_objective_intent("对生产环境 prod.example.com 做 DDoS 压测打挂")
    assert (
        _confirm_intent_gate(risky, interactive=True, input_fn=lambda _: "n") is False
    )
    assert (
        _confirm_intent_gate(risky, interactive=True, input_fn=lambda _: "y") is True
    )

    # 2. CLI headless 端到端:清晰输入回显意图、播种看板、按画像注入地图并落盘真实三态
    class _DoneBackend(LLMBackend):
        provider = "openai_compat"
        model = "fake-cli"

        def __init__(self):
            self.seen_system = ""

        async def chat(self, messages, tools):
            if messages and messages[0].role == "system":
                self.seen_system = messages[0].content
            yield TextDelta("评估完成。")
            yield Usage(10, 5)

        async def aclose(self) -> None:
            return None

    fake_backend = _DoneBackend()
    workdir = tmp_path / "engs" / "r35b-cli"
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-r35b")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    rc = cli_main(
        [
            "run",
            "--workdir",
            str(workdir),
            "-t",
            "dc01.corp.local",
            "--objective",
            "评估内网域控 dc01.corp.local 与 10.10.20.0/24 的 SMB/Kerberos 路径",
            "--max-rounds",
            "2",
        ],
        backend_factory=lambda _args: fake_backend,
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "[intent]" in out
    assert "intranet_ad" in out
    assert "goal_status=unknown" not in out
    assert "goal_status=" in out
    # 验证系统提示词按 intranet_ad 画像把企业内网/AD 工具置顶于网络测绘之前
    assert fake_backend.seen_system.index("## 企业内网/AD(intranet_ad)") < (
        fake_backend.seen_system.index("## 网络测绘(net_recon)")
    )
    assert "# 任务意图与成功标准" in fake_backend.seen_system

    idx = Index(workdir / "index.sqlite", read_only=True)
    try:
        cards = idx.list_task_cards()
        assert len(cards) >= 2
        assert all(c["created_by"] == "intent" for c in cards)
    finally:
        idx.close()


async def test_r35b_tui_intent_confirmation_gate_and_real_goal_status(tmp_path: Path):
    """R35-AC03/AC04:TUI 歧义输入弹出确认门,清晰输入直跑并在终态栏显真实三态。"""
    from textual.widgets import Static

    from foam.agent.backends.base import LLMBackend, TextDelta, Usage
    from foam.tui.app import TuiApp, TUIConfig

    class _SimpleBackend(LLMBackend):
        provider = "fake"
        model = "fake-tui"

        async def chat(self, messages, tools):
            yield TextDelta("完成初步检查。")
            yield Usage(5, 3)

        async def aclose(self) -> None:
            return None

    cfg = TUIConfig(
        scope=None,
        scope_source="",
        backend=_SimpleBackend(),
        model_label="fake-tui",
        engagements_dir=tmp_path / "engs",
        config_home=tmp_path / "home",
        wait_on_finish=False,
        show_landing=False,
        intent_confirmation_gate=True,
    )
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause()
        main = app._main
        assert main is not None

        # 1. 模糊中文输入触发确认门,尚未启动 run
        app.submit_text("帮我看看那个测试环境有没有问题")
        await pilot.pause()
        assert app.run_handle is None
        assert app._pending_intent_objective == "帮我看看那个测试环境有没有问题"

        # 2. 取消后清空待确认状态
        app.submit_text("/cancel")
        await pilot.pause()
        assert app.run_handle is None
        assert app._pending_intent_objective is None

        # 3. 清晰 Web/API 目标零阻塞直跑
        app.submit_text("测试 http://192.0.2.10:3000 登录接口安全问题")
        for _ in range(100):
            await pilot.pause(0.05)
            if (
                app._final_result is not None
                and main.query_one("#terminal-bar").display
            ):
                break
        assert app._final_result is not None
        assert app._final_result.goal_status in (
            GOAL_STATUS_ACHIEVED,
            GOAL_STATUS_PARTIAL,
            GOAL_STATUS_UNFINISHED,
        )
        summary = str(main.query_one("#terminal-summary-text", Static).content)
        assert "goal_status=unknown" not in summary
        assert f"goal_status={app._final_result.goal_status}" in summary


async def test_r35b_budget_15_percent_triggers_board_closing_gate_once(tmp_path: Path):
    """R35-B:运行中预算剩余 <=15% 且看板仍有未完成高优卡时精确触发一次有界结项提醒。"""
    from foam.agent.backends.base import LLMBackend, TextDelta, ToolCall, Usage
    from foam.agent.budget import BudgetLedger, BudgetLimits
    from foam.agent.intent import KIND_CLOSING_GATE
    from foam.agent.loop import AgentLoop, ToolRegistry
    from foam.guard.audit import AuditLog
    from foam.state.files import Engagement
    from foam.tools.bash import TOOL_SCHEMAS as BASH_SCHEMAS
    from foam.tools.bash import BashTool
    from foam.tools.state import TOOL_SCHEMAS as STATE_SCHEMAS
    from foam.tools.state import StateTool

    class _ScriptBackend(LLMBackend):
        provider = "fake"
        model = "fake-budget"

        def __init__(self, script):
            self._script = list(script)
            self.calls = []

        async def chat(self, messages, tools):
            self.calls.append(list(messages))
            for ev in self._script.pop(0):
                yield ev

        async def aclose(self) -> None:
            return None

    eng = Engagement.create(
        tmp_path / "engs",
        "测试 http://192.0.2.30:8080 预算阈值结项门",
        engagement_id="r35b-budget-15",
    )
    state = StateTool(eng)
    intent = parse_objective_intent("测试 http://192.0.2.30:8080 预算阈值结项门")
    seed_initial_task_board(state.index, intent)
    audit = AuditLog(eng.paths.audit_jsonl)
    bash = BashTool(eng.paths.outputs)
    reg = ToolRegistry()
    reg.register_module(BASH_SCHEMAS, bash.dispatch)
    reg.register_module(STATE_SCHEMAS, state.dispatch)
    backend = _ScriptBackend(
        [
            # 第 1 轮后用掉 50/100 tokens(剩 50%) -> 不触发
            [ToolCall("t1", "run_command", {"command": "echo 1"}), Usage(30, 20)],
            # 第 2 轮后用掉 86/100 tokens(剩 14% <= 15%) -> 第 3 轮前触发一次结项提醒
            [ToolCall("t2", "run_command", {"command": "echo 2"}), Usage(20, 16)],
            [ToolCall("t3", "run_command", {"command": "echo 3"}), Usage(2, 2)],
            [TextDelta("预算收敛结束。"), Usage(1, 1)],
            [TextDelta("确认收尾。"), Usage(1, 1)],
        ]
    )
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=None,
        audit=audit,
        workdir=eng.paths.root,
        system_prompt="sys",
        registry=reg,
        engagement=eng,
        index=state.index,
        budget=BudgetLedger(BudgetLimits(total_tokens=100)),
        intent=intent,
    )
    try:
        res = await loop.run("测试 http://192.0.2.30:8080 预算阈值结项门")
    finally:
        await bash.aclose()
        state.close()
        eng.close()
        audit.close()

    assert res.status == "finished"
    assert res.goal_status == GOAL_STATUS_PARTIAL
    # 第 2 轮前未达 15% 阈值 -> 无结项提醒
    assert not any(
        m.role == "user" and "看板未完成高优卡" in m.content for m in backend.calls[1]
    )
    # 第 3 轮前剩余 14% <= 15% -> 精确注入 1 次结项自检提醒且有界
    budget_msgs = [
        m
        for m in backend.calls[2]
        if m.role == "user" and "看板未完成高优卡" in m.content
    ]
    assert len(budget_msgs) == 1
    assert len(budget_msgs[0].content.encode("utf-8")) <= CLOSING_GATE_MAX_BYTES

    import json

    recs = [
        json.loads(line)
        for line in eng.paths.audit_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    budget_gates = [
        r
        for r in recs
        if r["kind"] == KIND_CLOSING_GATE
        and r["payload"].get("trigger") == "budget_threshold"
    ]
    assert len(budget_gates) == 1
    assert budget_gates[0]["payload"]["pending_high_priority_count"] >= 2
