"""WP-09 TUI 测试:迎宾屏 → 主界面(textual pilot)+ 契约 + ReasoningDelta 链路。

验收映射:

- 验收 1:pilot 单测——呼号门 → 主界面挂载;叙述流追加;jobs 面板更新;
  kill 二次确认状态机。
- 验收 2:fake 后端脚本化事件序列 → TUI 渲染契约(思考块/工具卡/阶段条/
  护栏拒绝/失败自展开/插话/暂停)。
- 验收 5:字标读 ``__app_name__``;tui/ 源码 grep 无硬编码品牌串。
- 验收 6:ReasoningDelta 链路——fake 后端 → loop 透传 → observer 钩子;
  审计只有 sha256/字符数,无任何明文(openai_compat 解析用 httpx
  MockTransport,合成 key 走 monkeypatch)。
- 更正当(2026-08-24)验收 1-3:idle 待命两段式(token 累计延续、待命无
  run_finished)、待命 kill 清理审计、TUI 待命提交路径(插话唤醒 +
  「已结束」提示去重)。``make_config`` 默认 ``wait_on_finish=False``
  保持既有 23 项断言语义;待命测试显式传 True。

scope 文本与命令全部为合成/无害(echo/ls 不存在目录/越界目标只到护栏)。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import sqlite3
import sys
from collections import deque
from pathlib import Path

import httpx
import pytest
from textual.css.query import NoMatches
from textual.widgets import Button, Input

import foam.tui
from foam import __app_name__, __version__
from foam.agent.backends import openai_compat
from foam.agent.backends.base import (
    ConnectionProbeResult,
    LLMBackend,
    Message,
    ReasoningDelta,
    TextDelta,
    ToolCall,
    Usage,
    event_to_dict,
)
from foam.agent.loop import (
    KIND_RUN_FINISHED,
    AgentLoop,
    LoopObserver,
    ToolRegistry,
    extract_phase,
)
from foam.agent.prompts import build_system_prompt
from foam.cli import main as cli_main
from foam.guard.audit import (
    KIND_EXEC_DENIED,
    KIND_KILL_SWITCH,
    KIND_MODEL_CHANGED,
    KIND_OPERATOR_INTERJECT,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_SCOPE_UPDATED,
    KIND_TARGET_DECLARED,
    AuditLog,
    verify,
)
from foam.guard.scope import parse_scope, scope_payload
from foam.replay import read_records, summarize_recent_rounds
from foam.state.files import (
    SCOPE_SECTION_BEGIN,
    SCOPE_SECTION_END,
    Engagement,
    acquire_engagement_lock,
)
from foam.tools.bash import TOOL_SCHEMAS, BashTool
from foam.tui import TuiApp, TUIConfig, default_loop_factory
from foam.tui.app import load_operator, save_operator
from foam.tui.banner import (
    GLYPH_ROWS,
    render_3d_wordmark,
    render_animated_wordmark,
    render_wordmark,
)
from foam.tui.widgets import (
    AnimatedWordmark,
    InputDock,
    KillConfirmBar,
    ModelPickerCard,
    NarrativeView,
    NoticeBlock,
    PhaseDivider,
    ScopeConfirmCard,
    SidebarPane,
    StatusBar,
    StreamBlock,
    ThinkingBlock,
    ToolCard,
    WelcomeBanner,
    _budget_text,
    _render_thinking_header,
    _thinking_preview_lines,
    format_bytes,
    format_duration_ms,
    format_tokens,
    summarize_result,
    tool_call_display,
)

SCOPE_TEXT = "127.0.0.0/8\nlocalhost\n"
FAKE_KEY = "sk-TESTONLY-00000000000000000000000000000000"  # 合成,非真实 key


# ---------------------------------------------------------------------------
# 基座:脚本化后端 + TUI 配置/驱动辅助
# ---------------------------------------------------------------------------


class ScriptedBackend(LLMBackend):
    """脚本化后端:逐轮弹出事件列表;条目可为 callable(messages)(可挂起)。"""

    provider = "fake-k3"

    def __init__(self, script=()):
        self._script = deque(script)
        self.calls: list[list[Message]] = []
        self.chat_count = 0
        self.aclose_calls = 0  # R03:统一关闭断言用

    async def aclose(self) -> None:
        self.aclose_calls += 1

    def chat(self, messages, tools=None):
        self.calls.append(list(messages))
        self.chat_count += 1
        return self._stream()

    async def _stream(self):
        entry = self._script.popleft() if self._script else [Usage(1, 1)]
        if callable(entry):
            entry = await entry(self.calls[-1])
        for event in entry:
            yield event


def make_config(tmp_path: Path, script, **overrides) -> TUIConfig:
    """TUI 配置:全部指向 tmp_path;script 可为 callable(ctx)→脚本(此时经
    loop_factory 在 engagement 创建后才构造后端,脚本可引用 engagement 路径)。"""
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    kwargs = {
        "scope": parse_scope(SCOPE_TEXT),
        "scope_source": str(scope_file),
        "backend": ScriptedBackend(),
        "model_label": "k3-fake",
        "engagements_dir": tmp_path / "engagements",
        "config_home": tmp_path / "home",
        # 更正当:TUI 真实默认是 True(连续对话);测试基座默认 False,
        # 让既有断言 finished 终态的用例语义不变,待命用例显式传 True。
        "wait_on_finish": False,
        # 动效迎宾首屏真实默认 True;测试基座默认 False 保持既有主屏测试路径,
        # 首屏专项用例显式不覆盖(测真实 TUIConfig 默认值 True)。
        "show_landing": False,
    }
    if callable(script):

        def factory(ctx):
            ctx.config.backend = ScriptedBackend(script(ctx))
            return default_loop_factory(ctx)

        kwargs["loop_factory"] = factory
    else:
        kwargs["backend"] = ScriptedBackend(script)
    kwargs.update(overrides)
    return TUIConfig(**kwargs)


# 陷阱 24:CI(尤其共享 vCPU 的 macOS runner)CPU 竞争下 Textual 消息泵
# 显著变慢,固定 8s 预算反复偶发超时。预算可经 FOAM_TEST_WAIT_TIMEOUT
# 显式覆盖;CI 环境(CI=true,GitHub Actions 默认设置)自动放宽到 30s。
_WAIT_TIMEOUT = float(
    os.environ.get("FOAM_TEST_WAIT_TIMEOUT", "30" if os.environ.get("CI") else "8")
)


async def wait_for(predicate):
    """轮询直到断言条件为真;pilot 测试里等待 loop/界面异步收敛。"""
    deadline = asyncio.get_event_loop().time() + _WAIT_TIMEOUT
    while asyncio.get_event_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("wait_for 超时:条件未达成")


def probe_card_part(card, selector: str) -> str | None:
    """读卡片子部件 content;子部件尚未挂载(渲染竞态)时返回 None 而不是
    抛 NoMatches——供等待谓词安全调用。"""
    try:
        return card.query_one(selector).content
    except NoMatches:
        return None


async def wait_card_part(card, selector: str) -> str:
    """等卡片子部件挂载完成并返回其 content(渲染竞态安全)。"""
    cell: dict[str, str] = {}

    def ready() -> bool:
        text = probe_card_part(card, selector)
        if text is None:
            return False
        cell["text"] = text
        return True

    await wait_for(ready)
    return cell["text"]


async def enter_main(app: TuiApp, pilot, callsign: str = "nightowl"):
    """进入主界面;require_welcome=True 时走呼号门,默认直接进入主屏。"""
    from foam.tui.app import WelcomeScreen

    await wait_for(
        lambda: isinstance(app.screen, WelcomeScreen) or app._main is not None
    )
    if isinstance(app.screen, WelcomeScreen):
        await pilot.press(*callsign)
        await pilot.press("enter")
    await wait_for(lambda: app._main is not None)
    if callsign and not isinstance(app.screen, WelcomeScreen):
        app.operator = callsign
    await pilot.pause(0.2)
    return app._main


async def start_run_and_wait(app: TuiApp, pilot, objective: str = "recon lab"):
    """主界面输入 objective 启动 run 并等到收尾(final 通知块出现)。"""
    main = app._main
    await pilot.press(*objective)
    await pilot.press("enter")
    await wait_for(lambda: app._final_result is not None)

    def final_notice():
        return any(
            isinstance(w, NoticeBlock) and w.kind == "final"
            for w in main.narrative.children
        )

    await wait_for(final_notice)
    await pilot.pause(0.1)
    return main


def audit_records(app: TuiApp) -> list[dict]:
    path = app.engagement.paths.audit_jsonl
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def narrative_blocks(main, kind: type) -> list:
    return [w for w in main.narrative.children if isinstance(w, kind)]


# ---------------------------------------------------------------------------
# 纯函数单测(快速)
# ---------------------------------------------------------------------------


def test_render_wordmark_uses_app_name_constant():
    """验收 5:字标来自 __app_name__ 点阵渲染,非硬编码图样。"""
    lines = render_wordmark(__app_name__)
    assert len(lines) == GLYPH_ROWS
    assert any("█" in line for line in lines)
    # 改一个字,图样必须跟着变(证明读的是常量而不是贴死的图)
    other = render_wordmark(__app_name__[:-1] + "Z")
    assert other != lines
    # 未收录字符 → 兜底块,不抛错
    fallback = render_wordmark("~")
    assert len(fallback) == GLYPH_ROWS and any("█" in row for row in fallback)


def test_no_hardcoded_brand_string_in_tui_sources():
    """验收 5:tui/ 全部源码/样式 grep 无品牌字串(只能经 __app_name__)。
    品牌纪律已退役(2026-08-27),本测试作为品牌防回归契约保留。"""
    tui_dir = Path(foam.tui.__file__).parent
    offenders = []
    for path in sorted(tui_dir.rglob("*")):
        if path.suffix in (".py", ".tcss"):
            content = path.read_text(encoding="utf-8")
            if __app_name__ in content:
                offenders.append(str(path.relative_to(tui_dir)))
    assert offenders == []


def test_extract_phase_last_match_wins():
    assert extract_phase("# 笔记\n- 最近阶段:侦察\n") == "侦察"
    # 最后一次出现为准(loop 每轮重写阶段字段)
    text = "- 最近阶段:侦察\n blah\n- 最近阶段:枚举\n"
    assert extract_phase(text) == "枚举"
    # 标题/加粗/全角冒号变体
    assert extract_phase("## 当前阶段:漏洞验证") == "漏洞验证"
    assert extract_phase("- **当前阶段**: 报告") == "报告"
    assert extract_phase("当前阶段:**利用**\n") == "利用"
    assert extract_phase("没有任何阶段字段\n") is None


def test_summarize_result_semantics():
    # 护栏拒绝:⊘ + denied + 自动展开
    marker, tone, summary, expand = summarize_result(
        "run_command",
        {"status": "denied_by_scope_guard", "violations": ["8.8.8.8"]},
    )
    assert (marker, tone, expand) == ("⊘", "denied", True)
    assert "8.8.8.8" in summary
    # error 字段:✗ + 自动展开
    assert summarize_result("run_command", {"error": "boom"})[3] is True
    # exit 0:✓ + 折叠
    marker, tone, _, expand = summarize_result(
        "run_command",
        {"status": "completed", "exit_code": 0, "duration_ms": 5, "total_bytes": 3},
    )
    assert (marker, tone, expand) == ("✓", "ok", False)
    # 非零退出:✗ + 自动展开(Q2)
    assert summarize_result(
        "run_command", {"status": "completed", "exit_code": 1}
    )[3] is True
    # 超时/被杀:自动展开
    assert summarize_result("run_command", {"status": "timeout"})[0] == "⏱"
    assert summarize_result("run_command", {"status": "killed"})[3] is True
    # 会话有待输入事件:⏳ + 自动展开(Q5 只读提醒)
    marker, _, _, expand = summarize_result(
        "session_read", {"events": [{"type": "password_prompt"}]}
    )
    assert (marker, expand) == ("⏳", True)
    assert summarize_result("session_read", {"events": []})[3] is False


def test_tool_call_display_one_line():
    assert tool_call_display("run_command", {"command": "nmap -sV 127.0.0.1"}) == (
        "nmap -sV 127.0.0.1"
    )
    # 多行命令只取首行并标记截断
    assert tool_call_display("run_command", {"command": "echo a\necho b"}).endswith(
        "…"
    )
    # 非 run_command:紧凑 JSON,上限截断
    shown = tool_call_display("read_output", {"path": "x" * 200})
    assert len(shown) <= 120 and shown.endswith("…")


def test_format_helpers_and_budget_bar():
    assert format_bytes(512) == "512B"
    assert format_bytes(2048) == "2.0KB"
    assert format_tokens(999) == "999"
    assert format_tokens(12345) == "12.3k"
    assert format_duration_ms(1500) == "1.5s"
    # 预算条:10 格 + 数值;三色阈值(文字数值始终在场,双通道)
    low = _budget_text(10, 100)
    high = _budget_text(80, 100)
    full = _budget_text(99, 100)
    assert low.plain.startswith("█") is False  # 10% → 1 格 ▓
    assert low.plain.count("▓") == 1 and "10/100" in low.plain
    assert high.plain.count("▓") == 8
    assert full.plain.count("▓") == 10
    assert "未开始" in _budget_text(None, 100).plain


# ---------------------------------------------------------------------------
# 验收 6:ReasoningDelta 链路(后端 → loop → observer;审计只有哈希)
# ---------------------------------------------------------------------------


def test_reasoning_delta_event_contract():
    """base.py 契约:序列化形状固定,进契约归一化比较不出错。"""
    event = ReasoningDelta(text="想一下")
    assert event_to_dict(event) == {"type": "reasoning_delta", "text": "想一下"}


async def test_openai_compat_parses_reasoning_content(monkeypatch):
    """openai_compat:流式 delta 的 reasoning_content → ReasoningDelta。"""
    monkeypatch.setenv(openai_compat.ENV_API_KEY, FAKE_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        chunks = [
            {"choices": [{"index": 0, "delta": {"reasoning_content": "先想"}}]},
            {"choices": [{"index": 0, "delta": {"reasoning_content": "再想"}}]},
            {"choices": [{"index": 0, "delta": {"content": "正文"}}]},
            {
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2},
            },
        ]
        lines = [f"data: {json.dumps(c)}\n\n" for c in chunks]
        body = "".join(lines) + "data: [DONE]\n\n"
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, content=body.encode()
        )

    backend = openai_compat.OpenAICompatBackend(
        base_url="http://fake.test/v1",
        model="fake-k3",
        transport=httpx.MockTransport(handler),
    )
    async with backend:
        events = [
            event
            async for event in backend.chat(
                [Message(role="user", content="hi")], tools=None
            )
        ]
    reasoning = [e for e in events if isinstance(e, ReasoningDelta)]
    text = [e for e in events if isinstance(e, TextDelta)]
    usage = [e for e in events if isinstance(e, Usage)]
    assert [e.text for e in reasoning] == ["先想", "再想"]
    assert [e.text for e in text] == ["正文"]
    assert usage and usage[-1].input_tokens == 3


class _RecordingObserver(LoopObserver):
    def __init__(self) -> None:
        self.reasoning: list[str] = []
        self.statuses: list[str] = []

    def on_reasoning_delta(self, text: str) -> None:
        self.reasoning.append(text)

    def on_status(self, status: str) -> None:
        self.statuses.append(status)


def _make_loop_env(tmp_path: Path, script, **loop_kw):
    scope = parse_scope(SCOPE_TEXT)
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "test.scope"))
    bash = BashTool(tmp_path / "outputs")
    registry = ToolRegistry()
    registry.register_module(TOOL_SCHEMAS, bash.dispatch)
    prompt = build_system_prompt(workdir=tmp_path)
    observer = _RecordingObserver()
    loop = AgentLoop(
        backend=ScriptedBackend(script),
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=tmp_path,
        system_prompt=prompt,
        registry=registry,
        observer=observer,
        **loop_kw,
    )
    return loop, audit, observer


async def test_loop_reasoning_passthrough_audit_hash_only(tmp_path):
    """验收 6 主用例:observer 收到明文增量;审计只有 sha256 + 字符数。"""
    secret_thought = "这一步的推理不走审计明文"
    script = [
        [ReasoningDelta(secret_thought), TextDelta("正文"), Usage(5, 3)],
    ]
    loop, audit, observer = _make_loop_env(tmp_path, script)
    result = await loop.run("obj")
    audit.close()
    assert result.status == "finished"
    assert observer.reasoning == [secret_thought]

    raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert secret_thought not in raw  # 审计链任何位置无明文
    records = (json.loads(x) for x in raw.splitlines())
    meta = [r for r in records if r["kind"] == "llm_exchange_meta"]
    assert len(meta) == 1
    payload = meta[0]["payload"]
    assert payload["reasoning_sha256"] == hashlib.sha256(
        secret_thought.encode("utf-8")
    ).hexdigest()
    assert payload["reasoning_chars"] == len(secret_thought)


async def test_loop_without_reasoning_has_no_reasoning_fields(tmp_path):
    """对照组:无思考的轮次不得出现 reasoning_* 字段(防误记)。"""
    loop, audit, _ = _make_loop_env(tmp_path, [[TextDelta("t"), Usage(1, 1)]])
    await loop.run("obj")
    audit.close()
    raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "reasoning_sha256" not in raw
    assert "reasoning_chars" not in raw


# ---------------------------------------------------------------------------
# 更正当(2026-08-24):loop 常驻待命(idle-wake 连续对话)
# ---------------------------------------------------------------------------


def _audit_kinds(path: Path) -> list[str]:
    return [
        json.loads(line)["kind"]
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


async def test_loop_idle_wake_two_segments(tmp_path):
    """更正当验收 1:终答 → idle 待命(无 run_finished)→ 插话唤醒续段;
    rounds/token 累计延续,objective 不变。"""
    script = [
        [TextDelta("第一段结论。"), Usage(3, 2)],  # 无工具调用 → idle 待命
        [
            TextDelta("继续挖。\n"),
            ToolCall(
                id="c1", name="run_command", arguments={"command": "echo two"}
            ),
            Usage(5, 4),
        ],
        [TextDelta("第二段结论。"), Usage(2, 1)],  # 再次终答 → 再待命
    ]
    loop, audit, observer = _make_loop_env(tmp_path, script, wait_on_finish=True)
    task = asyncio.create_task(loop.run("obj"))

    # 第一段终答 → idle 待命:run 未返回,审计无 run_finished(run 未结束)
    # (待命与构造初始态同字符串「idle」,等 on_status 迁移序列而非瞬时值)
    await wait_for(lambda: observer.statuses == ["running", "idle"])
    assert loop.status == "idle"
    assert not task.done()
    assert KIND_RUN_FINISHED not in _audit_kinds(tmp_path / "audit.jsonl")

    # 插话唤醒 → 第二段(工具轮 + 终答轮)→ 再待命
    loop.interject("keep going")
    await wait_for(lambda: loop._rounds >= 3 and loop.status == "idle")
    assert not task.done()
    assert observer.statuses == ["running", "idle", "running", "idle"]
    # rounds/token 累计延续不归零(3 轮 = 1 + 2)
    assert loop._rounds == 3
    assert loop._total_input == 3 + 5 + 2
    assert loop._total_output == 2 + 4 + 1
    # 插话作为新 user 消息进上下文;objective 仍是首条消息,不变更
    user_texts = [m.content for m in loop.messages if m.role == "user"]
    assert user_texts[0] == "obj"
    assert any("【操作员插话】keep going" in (c or "") for c in user_texts)
    assert loop._objective == "obj"
    # 待命期间始终无 run_finished;插话审计在第二段边界落下
    kinds = _audit_kinds(tmp_path / "audit.jsonl")
    assert KIND_RUN_FINISHED not in kinds
    assert KIND_OPERATOR_INTERJECT in kinds

    loop.kill("收工")
    result = await asyncio.wait_for(task, timeout=5)
    assert result.status == "killed"
    assert result.rounds == 3  # killed 结果同样带累计轮数
    audit.close()


async def test_loop_kill_from_idle_cleanup_audit(tmp_path):
    """更正当验收 2:idle 待命时 kill → killed + 既有清理面审计齐全。"""
    script = [[TextDelta("结论。"), Usage(1, 1)]]
    loop, audit, observer = _make_loop_env(tmp_path, script, wait_on_finish=True)
    task = asyncio.create_task(loop.run("obj"))
    await wait_for(lambda: observer.statuses == ["running", "idle"])
    assert KIND_RUN_FINISHED not in _audit_kinds(tmp_path / "audit.jsonl")

    loop.kill("操作员收工")
    result = await asyncio.wait_for(task, timeout=5)
    assert result.status == "killed"
    assert loop.status == "killed"
    audit.close()
    records = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    kinds = [r["kind"] for r in records]
    assert KIND_KILL_SWITCH in kinds
    kill_rec = records[kinds.index(KIND_KILL_SWITCH)]
    assert kill_rec["payload"]["reason"] == "操作员收工"
    # killed 的收尾审计是 WP-04 既有语义;且只出现在 kill 之后(待命期间无)
    assert kinds[-1] == KIND_RUN_FINISHED
    assert kinds.index(KIND_KILL_SWITCH) < kinds.index(KIND_RUN_FINISHED)
    final_rec = records[-1]
    assert final_rec["payload"]["status"] == "killed"
    assert observer.statuses == ["running", "idle", "killed"]


# ---------------------------------------------------------------------------
# 验收 1/2:pilot 测试
# ---------------------------------------------------------------------------


async def test_welcome_gate_rejects_empty_callsign(tmp_path):
    """验收 1:require_welcome=True 时空呼号拒收——报错停在迎宾屏、不建目录。"""
    app = TuiApp(make_config(tmp_path, [], require_welcome=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.3)
        from foam.tui.app import WelcomeScreen

        assert isinstance(app.screen, WelcomeScreen)
        await pilot.press("enter")  # 空呼号直接回车
        await pilot.pause(0.2)
        assert isinstance(app.screen, WelcomeScreen)  # 没换屏
        error = app.screen.query_one("#gate-error").content
        assert "呼号不能为空" in error
        assert app._main is None
        assert not (tmp_path / "engagements").exists() or not list(
            (tmp_path / "engagements").iterdir()
        )


async def test_full_flow_narrative_cards_and_sidebar(tmp_path):
    """验收 1+2:直入主界面 → objective 开跑 → 叙述流/卡片/侧栏/jobs。"""
    script = [
        [
            ReasoningDelta("先看目标可达性。"),
            TextDelta("开始侦察。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo recon 127.0.0.1"},
            ),
            Usage(10, 5),
        ],
        [ReasoningDelta("齐了。"), TextDelta("结论:目标存活。"), Usage(20, 8)],
    ]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        # 主界面直接挂载:四大件 + 内联欢迎条就位,loop 未启动(首条消息前不启动)
        assert main.query_one("#statusbar", StatusBar)
        assert main.query_one("#narrative", NarrativeView)
        assert main.query_one("#sidebar", SidebarPane)
        assert main.query_one("#inputdock", InputDock)
        assert main.query_one("#welcome-banner", WelcomeBanner)
        assert "fake-k3" in main.query_one("#banner-meta").content
        assert app.run_handle is None

        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"

        # 顶栏:engagement id + 呼号;状态 finished
        assert "呼号 nightowl" in main.query_one("#sb-center").content
        assert "已完成" in str(main.query_one("#sb-right").render())
        # 叙述流:内联欢迎条 → objective 回显 → 思考块① → 正文① → 工具卡
        # → 思考块② → 正文② → 结项证据通知 → final。
        kinds = [type(w).__name__ for w in main.narrative.children]
        assert kinds == [
            "WelcomeBanner",
            "NoticeBlock",
            "ThinkingBlock",
            "StreamBlock",
            "ToolCard",
            "ThinkingBlock",
            "StreamBlock",
            "NoticeBlock",  # R09:结项证据通知(manifest-<run_id>.json 已生成)
            "NoticeBlock",
        ]
        # R09:结项证据通知在 final 之前,含 manifest 文件名与锚定声明
        evidence_notice = narrative_blocks(main, NoticeBlock)[-2]
        assert evidence_notice.kind == "info"
        assert "结项证据已生成" in evidence_notice.content
        assert "manifest-" in evidence_notice.content
        assert "未外部锚定" in evidence_notice.content
        objective = narrative_blocks(main, NoticeBlock)[0]
        assert objective.kind == "objective"
        assert "❯" in objective.content and "recon lab" in objective.content
        thinkings = narrative_blocks(main, ThinkingBlock)
        assert [t.text for t in thinkings] == ["先看目标可达性。", "齐了。"]
        assert all(t.expanded is False and t.done is True for t in thinkings)
        card = narrative_blocks(main, ToolCard)[0]
        assert card.running is False and card.expanded is False
        assert "✓" in await wait_card_part(card, ".card-header")
        assert "exit 0" in card.summary
        streams = narrative_blocks(main, StreamBlock)
        assert streams[0].text == "开始侦察。\n"
        assert streams[1].text == "结论:目标存活。"
        # jobs 面板更新(验收 1):侧栏已有完成 job 记录
        await wait_for(lambda: len(main.sidebar.jobs) >= 1)
        assert "echo recon" in str(main.query_one("#side-jobs").render())
        # 呼号去向(D1):engagement.json operator 字段
        meta_json = json.loads(
            app.engagement.paths.metadata.read_text(encoding="utf-8")
        )
        assert meta_json["operator"] == "nightowl"
        # 审计:scope_loaded 在首位;reasoning 只有哈希
        records = audit_records(app)
        assert records[0]["kind"] == KIND_SCOPE_LOADED
        raw = app.engagement.paths.audit_jsonl.read_text(encoding="utf-8")
        assert "先看目标可达性" not in raw
        assert "reasoning_sha256" in raw


async def test_failed_command_card_auto_expands(tmp_path):
    """验收 2/Q2:非零退出 → 卡片自动展开,体含 stderr 与落盘行。"""
    script = [
        [
            TextDelta("试一下。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "ls /nonexistent-dir-xyz"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("失败已留痕。"), Usage(4, 2)],
    ]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        card = narrative_blocks(main, ToolCard)[0]
        assert card.expanded is True  # Q2 自动展开
        header = await wait_card_part(card, ".card-header")
        # R05:ls 不存在路径的退出码因平台而异(BSD/macOS=1,GNU/Linux=2),
        # Q2 契约是「非零退出上屏」,不断言具体码值。
        assert header.startswith("✗") and re.search(r"exit [1-9]\d*", header)
        body = await wait_card_part(card, ".card-body")
        assert "No such file or directory" in body
        assert "落盘" in body and "sha256:" in body


async def test_guard_denial_card_auto_expands_never_executes(tmp_path):
    """验收 2/Q2+红线:越界目标被护栏拒绝,卡片 ⊘ 自展开,命令永不执行。"""
    script = [
        [
            TextDelta("探测外网。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "ping -c1 8.8.8.8"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("被拦,改打内网。"), Usage(4, 2)],
    ]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        card = narrative_blocks(main, ToolCard)[0]
        assert card.expanded is True
        header = await wait_card_part(card, ".card-header")
        assert header.startswith("⊘") and "护栏拒绝" in header
        assert "8.8.8.8" in await wait_card_part(card, ".card-body")
        # 护栏拒绝的命令不产生 job(outputs 目录无该命令落盘日志)
        assert main.sidebar.jobs == [] or all(
            "8.8.8.8" not in str(j.get("command")) for j in main.sidebar.jobs
        )


async def test_phase_divider_driven_by_engagement_md(tmp_path):
    """验收 2/Q3:模型写 ENGAGEMENT.md 阶段字段 → 分隔条 + 侧栏阶段。"""

    def script(ctx):
        progress = ctx.engagement.paths.progress_md
        return [
            [
                TextDelta("记录阶段。\n"),
                ToolCall(
                    id="c1",
                    name="run_command",
                    arguments={
                        "command": f"printf -- '- 最近阶段:枚举\\n' >> '{progress}'"
                    },
                ),
                Usage(4, 2),
            ],
            [TextDelta("完毕。"), Usage(4, 2)],
        ]

    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        dividers = narrative_blocks(main, PhaseDivider)
        assert len(dividers) == 1 and dividers[0].phase == "枚举"
        assert "枚举" in str(main.query_one("#side-phase").render())


async def test_kill_double_confirm_state_machine(tmp_path):
    """验收 1:kill 二次确认——首次武装亮红条,Esc 解除;连按两次执行。"""
    gate = asyncio.Event()

    async def hang(messages):
        await asyncio.wait_for(gate.wait(), timeout=60)
        return [Usage(1, 1)]

    app = TuiApp(make_config(tmp_path, [hang]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        backend = app.config.backend
        await wait_for(lambda: backend.chat_count >= 1)  # 首轮在飞(挂起)
        killbar = main.query_one("#killbar", KillConfirmBar)

        # 无武装直接 Esc 不炸;第一次 Ctrl-X:武装 + 红条可见
        await pilot.press("escape")
        assert main.kill_armed is False
        await pilot.press("ctrl+x")
        await pilot.pause(0.1)
        assert main.kill_armed is True and killbar.display is True
        # Esc 解除
        await pilot.press("escape")
        await pilot.pause(0.1)
        assert main.kill_armed is False and killbar.display is False
        # 连按两次:执行 kill
        await pilot.press("ctrl+x")
        await pilot.pause(0.1)
        assert main.kill_armed is True
        await pilot.press("ctrl+x")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "killed"
        await wait_for(lambda: app.run_handle.loop.status == "killed")
        assert killbar.display is False  # 执行后收条
        kinds = [r["kind"] for r in audit_records(app)]
        assert KIND_KILL_SWITCH in kinds
        gate.set()  # 放行(实际已被 cancel;防御性)


async def test_pause_resume_toggle(tmp_path):
    """Q4:Ctrl-P 暂停(turn 边界生效)/再按继续;状态栏同步。"""
    gate = asyncio.Event()

    async def round_two(messages):
        await asyncio.wait_for(gate.wait(), timeout=30)
        # 带 tool_call:run 在第二轮后不结束,边界上 pause 才会被看到
        return [
            TextDelta("第二轮。\n"),
            ToolCall(id="c2", name="run_command", arguments={"command": "echo two"}),
            Usage(2, 1),
        ]

    script = [
        [
            TextDelta("第一轮。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo one"},
            ),
            Usage(2, 1),
        ],
        round_two,
        [TextDelta("收尾。"), Usage(2, 1)],
    ]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        backend = app.config.backend
        await wait_for(lambda: backend.chat_count >= 2)  # 第二轮在飞(挂起)
        # 暂停请求:第二轮跑完后的边界生效
        await pilot.press("ctrl+p")
        gate.set()
        await wait_for(lambda: app.run_handle.loop.status == "paused")
        await wait_for(
            lambda: "已暂停" in str(main.query_one("#sb-right").render())
        )
        # 再按继续 → 第三轮 → 跑完
        await pilot.press("ctrl+p")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"


async def test_slash_commands_and_completion_popup(tmp_path):
    """验收 1/Q4:斜杠补全弹层、过滤、接受高亮;/help /status /xyz 分派。"""
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        dock = main.query_one("#inputdock", InputDock)
        popup = dock.popup

        # 输入 "/" → 保留原有 16 项，新增 R39 /theme。
        await pilot.press("/")
        await wait_for(lambda: dock.popup_visible)
        assert len(popup.children) == 17
        assert sum(item.command == "/theme" for item in popup.children) == 1
        # 继续输入 "sta" → 过滤到 /status;Enter 接受高亮(不直接提交)
        await pilot.press("s", "t", "a")
        await wait_for(lambda: len(popup.children) == 1)
        await pilot.press("enter")
        await pilot.pause(0.15)
        assert dock.input_box.value == "/status"
        assert dock.popup_visible is False  # 完整命令后弹层收起
        # 再 Enter 提交 → /status 通知块(呼号/后端/状态)
        await pilot.press("enter")
        await wait_for(
            lambda: any(
                isinstance(w, NoticeBlock) and "呼号 nightowl" in w.content
                for w in main.narrative.children
            )
        )
        # /help → 帮助块;/xyz → 未知命令如实报错
        for text, expect in (("/help", "/pause"), ("/xyz", "未知命令 /xyz")):
            await pilot.press(*text)
            await pilot.press("enter")
            await wait_for(
                lambda e=expect: any(
                    isinstance(w, NoticeBlock) and e in w.content
                    for w in main.narrative.children
                )
            )
        # /jobs 与 /sessions 在无 run 时给如实提示
        await pilot.press(*"/jobs")
        await pilot.press("enter")
        await wait_for(
            lambda: any(
                isinstance(w, NoticeBlock) and "尚无 run" in w.content
                for w in main.narrative.children
            )
        )


async def test_interject_reaches_audit_with_operator(tmp_path):
    """Q4+D1:运行中插话 → ❯ 回显;审计 operator_interject 含呼号。"""
    submitted = asyncio.Event()
    seen: list[list[Message]] = []

    async def round_one(messages):
        await asyncio.wait_for(submitted.wait(), timeout=30)
        # 带 tool_call:run 继续,插话在随后的边界被排干、进第二轮 messages
        return [
            TextDelta("第一轮。\n"),
            ToolCall(id="c1", name="run_command", arguments={"command": "echo x"}),
            Usage(2, 1),
        ]

    async def round_two(messages):
        seen.append(list(messages))
        return [TextDelta("收到插话。"), Usage(2, 1)]

    app = TuiApp(make_config(tmp_path, [round_one, round_two]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        backend = app.config.backend
        await wait_for(lambda: backend.chat_count >= 1)  # 首轮挂起中
        # 普通文本 = 插话(非斜杠)
        await pilot.press(*"hold fire")
        await pilot.press("enter")
        await wait_for(
            lambda: any(
                isinstance(w, NoticeBlock)
                and w.kind == "interject"
                and "hold fire" in w.content
                for w in main.narrative.children
            )
        )
        submitted.set()
        await start_run_and_wait_no_input(app, main)
        # 插话进了第二轮的 messages(user 角色)
        flattened = [m.content for m in seen[0] if m.role == "user"]
        assert any("hold fire" in (c or "") for c in flattened)
        # 审计载荷:文本 + 呼号(D1)
        interjects = [
            r
            for r in audit_records(app)
            if r["kind"] == KIND_OPERATOR_INTERJECT
        ]
        assert len(interjects) == 1
        assert interjects[0]["payload"]["text"] == "hold fire"
        assert interjects[0]["payload"]["operator"] == "nightowl"


async def start_run_and_wait_no_input(app: TuiApp, main):
    await wait_for(lambda: app._final_result is not None)
    await wait_for(
        lambda: any(
            isinstance(w, NoticeBlock) and w.kind == "final"
            for w in main.narrative.children
        )
    )


async def test_tui_idle_submit_goes_to_interject(tmp_path):
    """更正当验收 3:idle 待命时输入文本 → loop 收到插话(呼号载荷)→
    审计 operator_interject + 叙述流插话卡,无「已结束」提示;真终态后
    「run 已结束」只发一次(观感去重)。"""
    script = [
        [TextDelta("初步结论。"), Usage(3, 2)],  # 段 1 终答 → idle 待命
        [
            TextDelta("继续挖。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo deeper"},
            ),
            Usage(5, 4),
        ],
        [TextDelta("补充结论。"), Usage(2, 1)],  # 段 2 终答 → 再待命
    ]
    app = TuiApp(make_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        # 段 1 跑完进待命(初始构造态也叫 idle,用 rounds 守卫区别)
        await wait_for(lambda: loop._rounds >= 1 and loop.status == "idle")

        # 待命状态面:顶栏「待命」+ placeholder 待命文案;run 未收尾
        await wait_for(
            lambda: "待命" in str(main.query_one("#sb-right").render())
        )
        assert main.input_dock.input_box.placeholder.startswith("待命")
        assert "Ctrl-X kill" in main.input_dock.input_box.placeholder
        assert app._final_result is None

        def ended_notices() -> list:
            return [
                w
                for w in main.narrative.children
                if isinstance(w, NoticeBlock) and "已结束" in w.content
            ]

        assert ended_notices() == []  # 待命不是终态,不得出现「已结束」

        # 输入普通文本(ASCII:pilot.press 不支持 CJK)→ 插话唤醒续段
        await pilot.press(*"keep digging")
        await pilot.press("enter")
        await wait_for(
            lambda: any(
                isinstance(w, NoticeBlock)
                and w.kind == "interject"
                and "keep digging" in w.content
                for w in main.narrative.children
            )
        )
        await wait_for(lambda: loop._rounds >= 3 and loop.status == "idle")
        # 段 2 真跑了工具(卡片在),token 累计 = 两段之和
        assert any(
            "echo deeper" in (probe_card_part(c, ".card-header") or "")
            for c in narrative_blocks(main, ToolCard)
        )
        assert loop._total_input == 3 + 5 + 2
        assert loop._total_output == 2 + 4 + 1
        # 审计:operator_interject 含呼号载荷;仍无 run_finished、无「已结束」
        interjects = [
            r
            for r in audit_records(app)
            if r["kind"] == KIND_OPERATOR_INTERJECT
        ]
        assert len(interjects) == 1
        assert interjects[0]["payload"]["text"] == "keep digging"
        assert interjects[0]["payload"]["operator"] == "nightowl"
        assert KIND_RUN_FINISHED not in [
            r["kind"] for r in audit_records(app)
        ]
        assert ended_notices() == []
        # objective 不变更:engagement.json 仍是首条消息
        meta_json = json.loads(
            app.engagement.paths.metadata.read_text(encoding="utf-8")
        )
        assert meta_json["objective"] == "recon lab"

        # 待命态 Ctrl-X 两次 → kill(真终态)
        await pilot.press("ctrl+x")
        await pilot.pause(0.1)
        await pilot.press("ctrl+x")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "killed"
        assert main.input_dock.input_box.placeholder.startswith("run 已结束")

        # 真终态后再输入:「run 已结束」提示只发一次,不重复刷屏
        await pilot.press(*"hello again")
        await pilot.press("enter")
        await wait_for(lambda: len(ended_notices()) == 1)
        await pilot.press(*"and again")
        await pilot.press("enter")
        await pilot.pause(0.3)
        assert len(ended_notices()) == 1


async def test_sidebar_autohide_below_110_cols_and_f2(tmp_path):
    """D3:<110 列侧栏自动隐藏,F2 唤出/收回;宽屏默认可见。"""
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(100, 24)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        sidebar = main.query_one("#sidebar", SidebarPane)
        assert sidebar.display is False  # 100 < 110 自动隐藏
        await pilot.press("f2")
        await pilot.pause(0.1)
        assert sidebar.display is True  # F2 唤出
        await pilot.press("f2")
        await pilot.pause(0.1)
        assert sidebar.display is False


async def test_sidebar_visible_on_wide_terminal(tmp_path):
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        assert main.query_one("#sidebar", SidebarPane).display is True
        # 手动收回后,on_resize 不得把它又顶出来(override 优先)
        await pilot.press("f2")
        await pilot.pause(0.1)
        sidebar = main.query_one("#sidebar", SidebarPane)
        assert sidebar.display is False
        await pilot.resize_terminal(150, 40)
        await pilot.pause(0.2)
        assert sidebar.display is False


async def test_operator_persisted_and_prefilled_next_launch(tmp_path):
    """D1:require_welcome=True 时呼号写 ~/.foam/config.json(0600),下次预填。"""
    home = tmp_path / "home"
    app = TuiApp(make_config(tmp_path, [], require_welcome=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot, callsign="nightowl")
    config_file = home / "config.json"
    assert json.loads(config_file.read_text(encoding="utf-8"))["operator"] == (
        "nightowl"
    )
    assert (config_file.stat().st_mode & 0o777) == 0o600
    assert load_operator(home) == "nightowl"

    # 第二次启动:呼号预填进输入框
    app2 = TuiApp(make_config(tmp_path, [], require_welcome=True))
    async with app2.run_test(headless=True, size=(140, 40)) as pilot2:
        await pilot2.pause(0.3)
        assert app2.screen.query_one("#callsign").value == "nightowl"


def test_save_operator_merges_existing_keys(tmp_path):
    """save_operator 保留配置里其他键(面向未来的本地配置)。"""
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.json").write_text(
        json.dumps({"other": 1, "operator": "old"}), encoding="utf-8"
    )
    save_operator(home, "new")
    data = json.loads((home / "config.json").read_text(encoding="utf-8"))
    assert data == {"other": 1, "operator": "new"}
    # 读取容错:坏 JSON/非字符串都按「无预填」
    (home / "config.json").write_text("not-json{{{", encoding="utf-8")
    assert load_operator(home) == ""


# ---------------------------------------------------------------------------
# WP-14c:scope 确认仪式(NL 流)与 /scope 热换
# ---------------------------------------------------------------------------

NL_OBJECTIVE = "recon 192.0.2.0/24 only"


def make_nl_config(tmp_path: Path, script, **overrides) -> TUIConfig:
    """NL 仪式流测试配置(默认显式开启 require_scope_ceremony=True)。"""
    params = {
        "scope": None,
        "scope_source": "",
        "require_scope_ceremony": True,
    }
    params.update(overrides)
    return make_config(tmp_path, script, **params)


def scope_card(main) -> ScopeConfirmCard | None:
    cards = list(main.narrative.query(ScopeConfirmCard))
    return cards[0] if cards else None


async def wait_scope_card(main) -> ScopeConfirmCard:
    """等确认卡挂载且当次编译落定(出结果或错误态)。"""

    def settled() -> bool:
        card = scope_card(main)
        return card is not None and card._ready and not card._compiling

    await wait_for(settled)
    card = scope_card(main)
    assert card is not None
    return card


def press_card(card: ScopeConfirmCard, button_id: str) -> None:
    card.query_one(f"#{button_id}", Button).press()


def only_engagement_root(tmp_path: Path) -> Path:
    roots = list((tmp_path / "engagements").iterdir())
    assert len(roots) == 1
    return roots[0]


def scope_section_text(root: Path) -> str:
    """ENGAGEMENT.md 动态段 markers 间内容(断言 markers 逐字成对)。"""
    text = (root / "ENGAGEMENT.md").read_text(encoding="utf-8")
    assert text.count(SCOPE_SECTION_BEGIN) == 1
    assert text.count(SCOPE_SECTION_END) == 1
    begin = text.index(SCOPE_SECTION_BEGIN) + len(SCOPE_SECTION_BEGIN)
    return text[begin : text.index(SCOPE_SECTION_END)]


def notices_containing(main, needle: str) -> list:
    return [
        w
        for w in main.narrative.children
        if isinstance(w, NoticeBlock) and needle in w.content
    ]


async def test_scope_ceremony_confirm_branch(tmp_path):
    """验收 4 确认分支:首条消息即建 engagement(meta["scope"] 为 None,D8);
    确认冻结后才调 start_run(两段结构 D9);动态段 = canonical;objective 为
    冻结时文本;链序 scope_confirmed → scope_loaded(D9 注记)。"""
    script = [
        # 编译调用(NL 流第一个 chat 调用)
        [
            TextDelta('{"rules": ["192.0.2.0/24", "lab.example.com"]}'),
            Usage(8, 3),
        ],
        [
            TextDelta("开跑。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo alive 192.0.2.10"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("收工。"), Usage(2, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*NL_OBJECTIVE)
        await pilot.press("enter")
        card = await wait_scope_card(main)

        # D8:首条消息到达即建 engagement(meta["scope"] 为 None),loop 未启动
        assert app.run_handle is None
        root = only_engagement_root(tmp_path)
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["scope"] is None
        # 确认卡:canonical 逐行 + 计数 + 短哈希 + 来源
        body = card.query_one("#scope-card-body").content
        assert "192.0.2.0/24" in body and "lab.example.com" in body
        status = card.query_one("#scope-card-status").content
        assert "共 2 条" in status and "sha256:" in status
        assert "自然语言" in status

        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"
        await wait_for(lambda: notices_containing(main, "scope 已确认冻结") != [])
        assert scope_card(main) is None  # 卡已关闭

        # 冻结一致性:scope.confirmed 字节 = canonical;动态段 = canonical
        canonical = "192.0.2.0/24\nlab.example.com\n"
        assert (root / "scope.confirmed").read_text(encoding="utf-8") == canonical
        section = scope_section_text(root)
        assert "192.0.2.0/24" in section and "lab.example.com" in section
        # objective 与 ENGAGEMENT.md 目标行为冻结时文本(D8)
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["objective"] == NL_OBJECTIVE
        md = (root / "ENGAGEMENT.md").read_text(encoding="utf-8")
        assert f"- 目标:{NL_OBJECTIVE}" in md
        # D10:TUI 侧权威引用已更新(meta path = scope.confirmed 绝对路径)
        assert app.config.scope is not None
        assert app.config.scope.rules == ("192.0.2.0/24", "lab.example.com")
        assert app.config.scope_source == meta["scope"]["path"]
        assert Path(meta["scope"]["path"]).is_absolute()
        assert meta["scope"]["path"].endswith("scope.confirmed")

        # 链序:llm_exchange_meta(编译)→ scope_confirmed → scope_loaded(D9 注记)
        records = read_records(root / "audit.jsonl")
        kinds = [r["kind"] for r in records]
        assert kinds[0] == "llm_exchange_meta"
        assert kinds.index(KIND_SCOPE_CONFIRMED) < kinds.index(KIND_SCOPE_LOADED)
        confirmed = records[kinds.index(KIND_SCOPE_CONFIRMED)]["payload"]
        assert confirmed["source"] == "nl"
        assert confirmed["path"] == meta["scope"]["path"]
        assert confirmed["canonical_sha256"] == hashlib.sha256(
            canonical.encode("utf-8")
        ).hexdigest()
        assert confirmed["cidrs"] == ["192.0.2.0/24"]
        assert confirmed["hosts"] == ["lab.example.com"]
        assert confirmed["wildcards"] == [] and confirmed["url_prefixes"] == []
        assert confirmed["compile_attempts"] == 1
        assert confirmed["nl_chars"] == len(NL_OBJECTIVE)
        assert confirmed["nl_sha256"] == hashlib.sha256(
            NL_OBJECTIVE.encode("utf-8")
        ).hexdigest()
        assert verify(root / "audit.jsonl")


async def test_scope_ceremony_correct_recompiles(tmp_path):
    """验收 4 修正分支:修正意见进 corrections 重编译,卡重渲染为新规则,
    compile_attempts 计每次调用;修正框清空;修正文本不进主输入坞。"""
    correction = "also allow 198.51.100.0/24"
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
        [
            TextDelta('{"rules": ["192.0.2.0/24", "198.51.100.0/24"]}'),
            Usage(6, 3),
        ],
        [TextDelta("完成。"), Usage(2, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon doc net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        assert "198.51.100.0/24" not in card.query_one("#scope-card-body").content

        card.query_one("#scope-correction", Input).value = correction
        press_card(card, "scope-correct")
        await wait_for(lambda: card._attempts == 2 and not card._compiling)
        # 修正意见进编译上下文(第二次编译调用的 user 消息)
        backend = app.config.backend
        assert backend.chat_count == 2
        second_compile = backend.calls[1]
        assert any(
            correction in (m.content or "")
            for m in second_compile
            if m.role == "user"
        )
        # 卡重渲染为新规则并清空修正框
        body = card.query_one("#scope-card-body").content
        assert "198.51.100.0/24" in body and "192.0.2.0/24" in body
        assert card.query_one("#scope-correction", Input).value == ""

        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        root = only_engagement_root(tmp_path)
        assert (root / "scope.confirmed").read_text(encoding="utf-8") == (
            "192.0.2.0/24\n198.51.100.0/24\n"
        )
        records = read_records(root / "audit.jsonl")
        kinds = [r["kind"] for r in records]
        confirmed_idx = kinds.index(KIND_SCOPE_CONFIRMED)
        assert records[confirmed_idx]["payload"]["compile_attempts"] == 2
        # 每次编译调用各落一条 llm_exchange_meta,且都先于 scope_confirmed(D7)
        assert kinds[:confirmed_idx].count("llm_exchange_meta") == 2
        assert verify(root / "audit.jsonl")


async def test_scope_ceremony_cancel_then_resend_reuses_engagement(tmp_path):
    """验收 4 取消分支:不启动 loop;重发(不同文本同 slug)走
    Engagement.open 复用——engagement.json 不重建(created_at 不变)、
    审计链续写、冻结以最新文本更新 objective。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 编译 1(取消)
        [TextDelta('{"rules": ["198.51.100.0/24"]}'), Usage(5, 2)],  # 编译 2(重发)
        [TextDelta("done"), Usage(1, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-cancel")
        await wait_for(lambda: notices_containing(main, "已取消") != [])
        assert app.run_handle is None  # 取消不启动 loop
        assert scope_card(main) is None
        root = only_engagement_root(tmp_path)
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["scope"] is None
        created_at = meta["created_at"]
        assert not (root / "scope.confirmed").exists()
        kinds = [r["kind"] for r in read_records(root / "audit.jsonl")]
        assert kinds == ["llm_exchange_meta"]  # 取消路径编译仍落审计(D7)

        # 重发:不同文本、同 slug("recon   lab" → recon-lab)触发 open 复用
        await pilot.press(*"recon   lab")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        assert only_engagement_root(tmp_path) == root  # 未新建目录
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["created_at"] == created_at  # engagement.json 不重建
        assert meta["objective"] == "recon   lab"  # 冻结时最新文本(D8)
        md = (root / "ENGAGEMENT.md").read_text(encoding="utf-8")
        assert "- 目标:recon   lab" in md
        assert (root / "scope.confirmed").read_text(encoding="utf-8") == (
            "198.51.100.0/24\n"
        )
        # 审计链 prev_hash 续写:两次仪式共用一条链,verify 通过
        kinds = [r["kind"] for r in read_records(root / "audit.jsonl")]
        assert kinds[:3] == [
            "llm_exchange_meta",
            "llm_exchange_meta",
            KIND_SCOPE_CONFIRMED,
        ]
        assert verify(root / "audit.jsonl")


async def test_scope_ceremony_singleton_guard(tmp_path):
    """验收 4 worker 单例守卫:仪式中再发普通文本/带参 /scope 各一例,
    提示且忽略,worker 不重复启动(编译调用数不变、仍一张卡)。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
        [TextDelta("done"), Usage(1, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        backend = app.config.backend
        assert backend.chat_count == 1

        await pilot.press(*"another message")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "scope 确认仪式进行中") != []
        )
        assert backend.chat_count == 1  # 未重复启动编译
        assert app.run_handle is None
        # 带参 /scope 同守卫
        await pilot.press(*"/scope change scope")
        await pilot.press("enter")
        await wait_for(
            lambda: len(notices_containing(main, "scope 确认仪式进行中")) == 2
        )
        assert backend.chat_count == 1
        assert len(main.narrative.query(ScopeConfirmCard)) == 1  # 仍一张卡

        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"


async def test_scope_ceremony_compile_failure_then_correct_recovers(tmp_path):
    """验收 4 失败路径(D7):编译失败进卡错误态(确认禁用、中文报错上卡),
    llm_exchange_meta 仍落链;修正后重编译成功可确认;全程 NL 原文不进审计。"""
    script = [
        [TextDelta("not json at all"), Usage(5, 2)],  # 编译失败(JSON 解析)
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 修正后成功
        [TextDelta("done"), Usage(1, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        # 错误态:报错上卡、确认禁用、修正/取消可用
        assert "JSON" in card.query_one("#scope-card-body").content
        assert card.query_one("#scope-confirm", Button).disabled is True
        assert card.query_one("#scope-correct", Button).disabled is False
        root = only_engagement_root(tmp_path)
        kinds = [r["kind"] for r in read_records(root / "audit.jsonl")]
        assert kinds == ["llm_exchange_meta"]  # 失败路径也落审计
        assert json.loads((root / "engagement.json").read_text())["scope"] is None

        # 修正重编译恢复 → 确认冻结
        card.query_one("#scope-correction", Input).value = "cidr only"
        press_card(card, "scope-correct")
        await wait_for(lambda: card._compilation is not None and not card._compiling)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        records = read_records(root / "audit.jsonl")
        kinds = [r["kind"] for r in records]
        assert kinds[:3] == [
            "llm_exchange_meta",
            "llm_exchange_meta",
            KIND_SCOPE_CONFIRMED,
        ]
        assert records[2]["payload"]["compile_attempts"] == 2
        # 审计口径:只有哈希与 token,编译应答全文不进链(D7)
        raw = (root / "audit.jsonl").read_text(encoding="utf-8")
        assert "not json at all" not in raw
        assert verify(root / "audit.jsonl")


async def test_scope_ceremony_empty_rules_q9(tmp_path):
    """Q9:空规则集合法——卡醒目文案「(空——任何网络目标都会被拒)」(文字 +
    CSS 类双通道);确认后冻结空 scope,护栏拒绝一切网络目标(fail-closed)。"""
    script = [
        [TextDelta('{"rules": []}'), Usage(3, 1)],
        [
            TextDelta("试一下。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo probe 10.11.0.5"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("全被拒。"), Usage(2, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"just look around")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        body = card.query_one("#scope-card-body")
        assert "空——任何网络目标都会被拒" in body.content
        assert body.has_class("scope-empty")  # CSS 第二通道
        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        root = only_engagement_root(tmp_path)
        assert (root / "scope.confirmed").read_text(encoding="utf-8") == ""
        confirmed = [
            r
            for r in read_records(root / "audit.jsonl")
            if r["kind"] == KIND_SCOPE_CONFIRMED
        ][0]["payload"]
        assert confirmed["cidrs"] == [] and confirmed["hosts"] == []
        assert confirmed["wildcards"] == [] and confirmed["url_prefixes"] == []
        # 空 scope 下 echo 10.11.0.5 被护栏拒绝(fail-closed)
        denied = narrative_blocks(main, ToolCard)[0]
        assert (await wait_card_part(denied, ".card-header")).startswith("⊘")


async def test_scope_hot_swap_allows_previously_denied(tmp_path):
    """验收 5 主用例(T1 面):/scope 确认后 replace_scope 生效——换前被护栏
    拒绝的命令换后放行;D13 payload 逐键断言;system prompt 对象同一性;
    D4 隔离;D10 裸 /scope 以 TUI 侧权威引用为准;简报可见 scope_updated。"""
    correction = "add 10.11.0.0/16 instead"
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 启动编译
        [
            TextDelta("探测。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo probe 10.11.0.5"},
            ),
            Usage(4, 2),
        ],  # 轮 1:换前被拒
        [TextDelta("被拦,待命。"), Usage(2, 1)],  # 轮 2:终答 → idle
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # /scope 编译 1
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],  # /scope 编译 2
        [
            TextDelta("重试。\n"),
            ToolCall(
                id="c2",
                name="run_command",
                arguments={"command": "echo probe 10.11.0.5"},
            ),
            Usage(4, 2),
        ],  # 轮 3:换后放行
        [TextDelta("通了。"), Usage(2, 1)],  # 轮 4:终答 → idle
    ]
    app = TuiApp(make_nl_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon doc net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop._rounds >= 2 and loop.status == "idle")
        cards = narrative_blocks(main, ToolCard)
        assert (await wait_card_part(cards[0], ".card-header")).startswith("⊘")
        prompt_before = loop._system_prompt
        bash_before = loop._bash

        # /scope 热换:编译 → 修正重编译 → 确认
        await pilot.press(*"/scope switch to 10.11.0.0/16")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        backend = app.config.backend
        # current 注入:/scope 编译携带现规则(替换语义)
        update_compile = backend.calls[3]
        assert any(
            "当前生效规则" in (m.content or "") and "192.0.2.0/24" in (m.content or "")
            for m in update_compile
            if m.role == "user"
        )
        card.query_one("#scope-correction", Input).value = correction
        press_card(card, "scope-correct")
        await wait_for(lambda: card._attempts == 2 and not card._compiling)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.config.scope is not None
            and app.config.scope.rules == ("10.11.0.0/16",)
        )

        # D2 原子换生效;system prompt 不重建(Q3,对象同一性);bash/会话不动
        assert loop._scope.rules == ("10.11.0.0/16",)
        assert loop._system_prompt is prompt_before
        assert loop._bash is bash_before
        assert loop.status == "idle"
        # D13 payload 逐键断言
        root = app.engagement.paths.root
        records = read_records(root / "audit.jsonl")
        updated = [r for r in records if r["kind"] == KIND_SCOPE_UPDATED]
        assert len(updated) == 1
        payload = updated[0]["payload"]
        new_canonical = "10.11.0.0/16\n"
        assert payload["old_sha256"] == hashlib.sha256(
            b"192.0.2.0/24\n"
        ).hexdigest()
        assert payload["new_sha256"] == hashlib.sha256(
            new_canonical.encode()
        ).hexdigest()
        assert payload["canonical_sha256"] == payload["new_sha256"]
        assert payload["path"].endswith("scope.confirmed")
        assert Path(payload["path"]).is_absolute()
        assert payload["cidrs"] == ["10.11.0.0/16"]
        assert payload["hosts"] == [] and payload["wildcards"] == []
        assert payload["url_prefixes"] == []
        assert payload["source"] == "nl"
        assert payload["compile_attempts"] == 2
        assert payload["nl_sha256"] == hashlib.sha256(
            b"switch to 10.11.0.0/16"
        ).hexdigest()
        # ENGAGEMENT.md 动态段重写 = 新 canonical;engagement.json meta 同步
        section = scope_section_text(root)
        assert "10.11.0.0/16" in section and "192.0.2.0" not in section
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["scope"]["sha256"] == payload["new_sha256"]
        assert meta["scope"]["path"] == payload["path"]
        assert app.config.scope_source == payload["path"]  # D10 同步
        # 换后放行:插话触发重试,命令执行成功
        await pilot.press(*"retry probe")
        await pilot.press("enter")
        await wait_for(lambda: loop._rounds >= 4 and loop.status == "idle")
        cards = narrative_blocks(main, ToolCard)
        assert len(cards) == 2
        assert "✓" in await wait_card_part(cards[1], ".card-header")
        assert "exit 0" in cards[1].summary

        # D10:裸 /scope 以 TUI 侧权威引用为准(展示新规则)
        await pilot.press(*"/scope")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "当前授权 scope") != [])
        shown = notices_containing(main, "当前授权 scope")[-1].content
        assert "10.11.0.0/16" in shown and "192.0.2.0" not in shown

        # 验收 15 消费侧:简报最近 N 轮可见本次 scope 变更
        summary_lines = summarize_recent_rounds(records, 5)
        assert any("scope_updated" in line for line in summary_lines)

        # 验收 12(D4 隔离):NL 修正原文与编译对话内容在主环消息序列零出现
        all_content = "\n".join(
            m.content or "" for m in loop.messages if isinstance(m.content, str)
        )
        assert correction not in all_content
        assert "你是 scope 规则编译器" not in all_content
        assert '{"rules"' not in all_content
        assert "switch to 10.11.0.0/16" not in all_content

        loop.kill("收工")
        await wait_for(lambda: app._final_result is not None)


async def test_scope_hot_swap_denies_previously_allowed(tmp_path):
    """验收 5 反向一例:换前放行的命令,换后(收窄 scope)被护栏拒绝。"""
    script = [
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],
        [
            TextDelta("探测。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo probe 10.11.0.5"},
            ),
            Usage(4, 2),
        ],  # 轮 1:换前放行
        [TextDelta("通。"), Usage(2, 1)],
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # /scope 收窄
        [
            TextDelta("再打。\n"),
            ToolCall(
                id="c2",
                name="run_command",
                arguments={"command": "echo probe 10.11.0.5"},
            ),
            Usage(4, 2),
        ],  # 轮 3:换后被拒
        [TextDelta("被拦。"), Usage(2, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon lab net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop

        def first_card_succeeded() -> bool:
            # 等 UI 消费轮 1 工具结果(卡片达 ✓ 终态)——不同步轮询 loop
            # 属性:loop 先置 idle,卡片 ✓ 由消息泵后处理,两者间有竞态窗口。
            cards = narrative_blocks(main, ToolCard)
            header = probe_card_part(cards[0], ".card-header") if cards else None
            return (
                bool(cards)
                and loop.status == "idle"
                and header is not None
                and "✓" in header
            )

        await wait_for(first_card_succeeded)

        await pilot.press(*"/scope narrow to doc net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: loop._scope.rules == ("192.0.2.0/24",))

        await pilot.press(*"go again")
        await pilot.press("enter")

        def second_card_denied() -> bool:
            # 同上:等第二张卡(被拒)达终态,而非同步读 loop._rounds。
            cards = narrative_blocks(main, ToolCard)
            header = (
                probe_card_part(cards[1], ".card-header") if len(cards) == 2 else None
            )
            return (
                len(cards) == 2
                and loop.status == "idle"
                and header is not None
                and header.startswith("⊘")
            )

        await wait_for(second_card_denied)
        cards = narrative_blocks(main, ToolCard)
        assert "10.11.0.5" in await wait_card_part(cards[1], ".card-body")
        loop.kill("收工")
        await wait_for(lambda: app._final_result is not None)


async def test_scope_predeclare_then_first_message_starts_run(tmp_path):
    """/scope 预声明(未启动 + scope None → predeclare):同一仪式冻结但不
    启动 loop;首条消息到达直接 start_run(无第二次仪式、无第二次编译)。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 预声明编译
        [TextDelta("跑完。"), Usage(1, 1)],  # loop 首轮(终答)
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope only 192.0.2.0/24")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        assert app.run_handle is None  # predeclare 不启动 loop
        assert app.config.scope is not None
        assert app.config.scope.rules == ("192.0.2.0/24",)

        await pilot.press(*"recon the lab")
        await pilot.press("enter")
        await wait_for(lambda: app._final_result is not None)
        backend = app.config.backend
        assert backend.chat_count == 2  # 1 次编译 + 1 轮 loop,无第二次仪式
        assert app._final_result.status == "finished"
        # run 的 engagement 链首位 scope_loaded 即冻结 scope(经 config 携带)
        records = read_records(app.engagement.paths.audit_jsonl)
        assert records[0]["kind"] == KIND_SCOPE_LOADED
        assert records[0]["payload"]["cidrs"] == ["192.0.2.0/24"]
        assert records[0]["payload"]["source"] == app.config.scope_source
        opening = next(
            r["payload"]["budget_opening"]
            for r in records
            if r["kind"] == "run_started"
        )
        assert opening["measured_total_tokens"] == 7
        assert opening["phase_request_counts"] == {"scope_compile": 1}
        assert app._final_result.budget["measured_total_tokens"] == 9
        # 评审 B 回归:NL 冻结来源不错标——run 链上无 source="file" 补写
        assert not any(r["kind"] == KIND_SCOPE_CONFIRMED for r in records)
        # 评审 H 回归:run 的 ENGAGEMENT.md 动态段已同步为冻结规则(非占位)
        run_root = app.engagement.paths.root
        section = scope_section_text(run_root)
        assert "192.0.2.0/24" in section and "尚未冻结" not in section
        # 预声明与 run 分属两个 engagement 目录(评审 C:前缀隔命名空间)
        roots = list((tmp_path / "engagements").iterdir())
        assert len(roots) == 2
        predeclare_root = next(r for r in roots if r != run_root)
        assert "scope-predeclare" in predeclare_root.name
        # 确认事实留在预声明 engagement 链上(source="nl",含 NL 出处键)
        pre_records = read_records(predeclare_root / "audit.jsonl")
        pre_confirmed = [
            r for r in pre_records if r["kind"] == KIND_SCOPE_CONFIRMED
        ]
        assert len(pre_confirmed) == 1
        assert pre_confirmed[0]["payload"]["source"] == "nl"
        assert pre_confirmed[0]["payload"]["nl_sha256"] == hashlib.sha256(
            b"only 192.0.2.0/24"
        ).hexdigest()


async def test_scope_command_rejected_states(tmp_path):
    """/scope 状态机拒绝面(D2/Q1):file 流未启动带参 → 拒并指引;run 终态
    带参 → 拒;file 流裸 /scope 只读展示一例;scope None 裸 /scope 引导。"""
    # file 流:未启动带参拒绝 + 裸命令展示 + 全程无卡
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope widen the net")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "已由 --scope 指定") != []
        )
        assert scope_card(main) is None
        await pilot.press(*"/scope")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "当前授权 scope") != [])
        shown = notices_containing(main, "当前授权 scope")[-1].content
        assert "127.0.0.0/8" in shown and "localhost" in shown
        assert "sha256:" in shown and app.config.scope_source in shown

    # 终态拒绝:file 流跑完后带参 /scope → 「run 已结束,scope 不可更改」
    app2 = TuiApp(make_config(tmp_path, [[TextDelta("done"), Usage(1, 1)]]))
    async with app2.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app2, pilot)
        await start_run_and_wait(app2, pilot)
        assert app2.run_handle is not None and app2.active_loop is None
        await pilot.press(*"/scope widen the net")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "run 已结束,scope 不可更改") != []
        )
        assert scope_card(main) is None
        assert not (app2.engagement.paths.root / "scope.confirmed").exists()

    # scope None( NL 流)裸 /scope → 引导
    app3 = TuiApp(make_nl_config(tmp_path, []))
    async with app3.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app3, pilot)
        await pilot.press(*"/scope")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "未启用参数级 scope 硬护栏") != []
        )


async def test_file_flow_zero_ceremony_and_scope_confirmed(tmp_path):
    """验收 6(TUI 半)+ Q8 有意变更:file 流全程无 ScopeConfirmCard(编译
    调用数 = 0);链上 scope_loaded 之后有 scope_confirmed(source="file"),
    payload 按 W14b-2(path=as-given 原串、canonical_sha256=文件字节 sha256
    = engagement.json meta sha256);其余行为逐字节回归。

    R28 起确认记录在 run task 创建前、仍持锁时落链,普通/eager 调度均保持
    scope_loaded 与 scope_confirmed 相邻。"""
    script = [[TextDelta("done"), Usage(1, 1)]]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        assert scope_card(main) is None  # 零仪式:无确认卡
        backend = app.config.backend
        assert backend.chat_count == 1  # 只有 loop 一轮,无任何编译调用

        records = audit_records(app)
        kinds = [r["kind"] for r in records]
        assert kinds[0] == KIND_SCOPE_LOADED
        assert kinds[1] == KIND_SCOPE_CONFIRMED  # Q8 补写(测试环境时序,见 docstring)
        payload = records[1]["payload"]
        assert payload["source"] == "file"
        assert payload["path"] == app.config.scope_source  # as-given 原串
        file_sha = hashlib.sha256(
            Path(app.config.scope_source).read_bytes()
        ).hexdigest()
        assert payload["canonical_sha256"] == file_sha
        meta = app.engagement.metadata()
        assert meta["scope"]["sha256"] == file_sha  # meta 仍指原文件(Q8 边界)
        assert meta["scope"]["path"] == app.config.scope_source
        assert payload["cidrs"] == ["127.0.0.0/8"]
        assert payload["hosts"] == ["localhost"]
        assert "nl_sha256" not in payload  # file 流无 NL 键
        assert verify(app.engagement.paths.audit_jsonl)


async def test_welcome_and_bare_scope_without_scope(tmp_path):
    """D9 迎宾无 scope 分支(require_welcome=True 回归测试)。"""
    app = TuiApp(make_nl_config(tmp_path, [], require_welcome=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.3)
        meta = app.screen.query_one("#wm-meta").content
        assert "待声明(主界面确认)" in meta
        assert "—" in meta
        assert app._scope_sha() == "—"
        await enter_main(app, pilot)


async def test_replace_scope_terminal_states_raise(tmp_path):
    """验收 5 对抗断言(loop 级):idle 可换(引用赋值即生效);finished /
    killed 终态直调 replace_scope → RuntimeError。"""
    # idle 可换 + killed 拒绝
    script = [[TextDelta("结论。"), Usage(1, 1)]]
    loop, audit, _ = _make_loop_env(tmp_path, script, wait_on_finish=True)
    task = asyncio.create_task(loop.run("obj"))
    await wait_for(lambda: loop._rounds >= 1 and loop.status == "idle")
    new_scope = parse_scope("10.0.0.0/8\n")
    await loop.replace_scope(new_scope)
    assert loop._scope is new_scope  # 一次引用赋值(D2)
    loop.kill("收工")
    result = await asyncio.wait_for(task, timeout=5)
    assert result.status == "killed"
    with pytest.raises(RuntimeError):
        await loop.replace_scope(parse_scope("192.0.2.0/24\n"))
    audit.close()

    # finished 拒绝
    loop2, audit2, _ = _make_loop_env(tmp_path, [[TextDelta("t"), Usage(1, 1)]])
    result2 = await loop2.run("obj")
    assert result2.status == "finished"
    with pytest.raises(RuntimeError):
        await loop2.replace_scope(parse_scope("10.0.0.0/8\n"))
    audit2.close()


async def test_scope_update_ceremony_aborts_when_run_ends_mid_ceremony(tmp_path):
    """评审 A 回归(T1 冻结写序面):update 仪式挂起等卡期间 run 终态化
    (kill → 审计句柄关闭)→ 确认分支不冻结:链上无 scope_updated、
    scope.confirmed 与 config.scope 不变、如实提示、卡关闭、守卫释放。
    (修复前:freeze_scope 尾步在已关句柄上 append 炸 ValueError,落半冻结态。)"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 启动编译
        [TextDelta("跑。"), Usage(2, 1)],  # 轮 1 终答 → idle
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],  # /scope 编译
    ]
    app = TuiApp(make_nl_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon doc net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")

        # update 仪式挂起等卡(编译已完成)
        await pilot.press(*"/scope widen to 10.11.0.0/16")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        assert app._ceremony is not None

        # 等卡期间 run 终态化:_run_to_end 收尾并关闭共享审计句柄
        loop.kill("打断")
        await wait_for(lambda: app._final_result is not None)
        root = app.engagement.paths.root
        confirmed_before = (root / "scope.confirmed").read_text(encoding="utf-8")

        # 确认 → D2 终态拒绝:不冻结、链上无 scope_updated、守卫释放
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "run 已结束,scope 不可更改") != []
        )
        await wait_for(lambda: app._ceremony is None)
        assert scope_card(main) is None  # 卡已关闭
        assert (root / "scope.confirmed").read_text(encoding="utf-8") == (
            confirmed_before
        )
        assert app.config.scope is not None
        assert app.config.scope.rules == ("192.0.2.0/24",)
        records = read_records(root / "audit.jsonl")
        assert not any(r["kind"] == KIND_SCOPE_UPDATED for r in records)
        assert verify(root / "audit.jsonl")


async def test_scope_predeclare_cjk_no_objective_conflict(tmp_path):
    """评审 C 回归:纯中文 scope 文本与纯中文首条消息的 slug 恒同(均为
    "engagement")——预声明目录加 scope-predeclare- 前缀隔开命名空间,
    start_run 幂等复开不再撞 objective 冲突,run 照常启动。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 预声明编译
        [TextDelta("跑完。"), Usage(1, 1)],  # loop 首轮(终答)
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        app.submit_text("/scope 只对实验网段做侦察")  # 纯中文(CJK 无法逐键 press)
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        assert app.run_handle is None

        app.submit_text("侦察实验网段并汇总存活主机")  # 与预声明同 slug("engagement")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"  # 无 objective 冲突卡死
        roots = list((tmp_path / "engagements").iterdir())
        assert len(roots) == 2
        assert any("scope-predeclare" in r.name for r in roots)
        # run engagement 动态段已同步;链首位 scope_loaded(评审 B/H 同覆盖)
        section = scope_section_text(app.engagement.paths.root)
        assert "192.0.2.0/24" in section and "尚未冻结" not in section
        records = read_records(app.engagement.paths.audit_jsonl)
        assert records[0]["kind"] == KIND_SCOPE_LOADED
        assert verify(app.engagement.paths.audit_jsonl)


async def test_ceremony_guard_released_at_freeze_not_after_card_removal(
    tmp_path, monkeypatch
):
    """陷阱 24 竞态回归(根修):predeclare 冻结落账后,完成通知「发送首条
    消息启动 run」可见时单例守卫必须已释放。旧实现在 finally 里
    ``await card.remove()`` 之后才清守卫——通知可见到卡移除完成的窗口内,
    紧随的首条消息提交会被 ``ceremony_running`` 守卫(D9)误吞,run 永不
    启动。本测试用受控闸门阻断卡移除,确定性撑开该窗口。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 预声明编译
        [TextDelta("跑完。"), Usage(1, 1)],  # loop 首轮(终答)
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    remove_entered = asyncio.Event()
    remove_gate = asyncio.Event()
    original_remove = ScopeConfirmCard.remove

    async def gated_remove(self):
        # 阻断 finally 的卡移除,把「通知已发、守卫未清」的窗口撑到确定
        remove_entered.set()
        await remove_gate.wait()
        return await original_remove(self)

    monkeypatch.setattr(ScopeConfirmCard, "remove", gated_remove)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        app.submit_text("/scope 只对实验网段做侦察")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        # 完成通知已可见,而卡移除被闸门阻断(finally 停在 remove 上)
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        await wait_for(lambda: remove_entered.is_set())
        # 冻结已落账:守卫必须已释放,否则紧随提交被 D9 守卫误吞
        assert not app.ceremony_running
        # 窗口内提交首条消息即启动 run(不依赖闸门释放)
        app.submit_text("侦察实验网段并汇总存活主机")
        await wait_for(lambda: app.run_handle is not None)
        remove_gate.set()
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"


async def test_scope_hot_swap_from_file_source_keeps_hash_lineage(tmp_path):
    """评审 D 回归(D13 谱系面):file 流(scope 文件含注释,文件字节哈希
    ≠ canonical 渲染哈希)运行中 /scope 热换——scope_updated.old_sha256
    == 链上前条 source="file" 记录的 canonical_sha256(文件字节哈希),
    谱系不因渲染口径差异而断。"""
    scope_text = "# 实验室授权段\n127.0.0.0/8\nlocalhost\n"  # 含注释行
    script = [
        [
            TextDelta("打。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo hi 127.0.0.1"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("完。"), Usage(2, 1)],  # 终答 → idle
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],  # /scope 编译
    ]
    config = make_config(tmp_path, script, wait_on_finish=True)
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(scope_text, encoding="utf-8")
    config.scope = parse_scope(scope_text)
    config.scope_source = str(scope_file)
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon loopback")
        await pilot.press("enter")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")

        await pilot.press(*"/scope switch to 10.11.0.0/16")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.config.scope is not None
            and app.config.scope.rules == ("10.11.0.0/16",)
        )

        records = read_records(app.engagement.paths.audit_jsonl)
        kinds = [r["kind"] for r in records]
        file_confirmed = records[kinds.index(KIND_SCOPE_CONFIRMED)]["payload"]
        updated = [r for r in records if r["kind"] == KIND_SCOPE_UPDATED]
        assert len(updated) == 1
        payload = updated[0]["payload"]
        file_sha = hashlib.sha256(scope_text.encode("utf-8")).hexdigest()
        assert file_confirmed["source"] == "file"
        assert file_confirmed["canonical_sha256"] == file_sha
        # old_sha256 接续链上前条哈希(文件字节口径),而非 canonical 渲染口径
        assert payload["old_sha256"] == file_sha
        assert payload["old_sha256"] == file_confirmed["canonical_sha256"]
        assert payload["new_sha256"] == hashlib.sha256(
            b"10.11.0.0/16\n"
        ).hexdigest()
        assert verify(app.engagement.paths.audit_jsonl)
        loop.kill("收工")
        await wait_for(lambda: app._final_result is not None)


async def test_scope_redeclare_then_same_objective_reconciles_across_sessions(
    tmp_path,
):
    """评审 R2-1 回归(T1 状态机面):跨 session 重新预声明(新 scope)后
    发同一 objective——_prepare_nl_run_engagement 先把既有 run 目录的
    meta.scope 对账为当前冻结 scope(链上 scope_updated 留痕),start_run
    幂等复开不再撞 create 的 scope 一致性检查(修复前该 objective 当天
    永久无法启动,报错对 NL 用户无可行动指引)。"""
    # session 1:预声明 192.0.2.0/24 → 同 objective 开跑并跑完
    script1 = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
        [TextDelta("跑完。"), Usage(1, 1)],
    ]
    app1 = TuiApp(make_nl_config(tmp_path, script1))
    async with app1.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app1, pilot)
        await pilot.press(*"/scope only 192.0.2.0/24")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        await pilot.press(*"recon the lab")
        await pilot.press("enter")
        await wait_for(lambda: app1._final_result is not None)
        assert app1._final_result.status == "finished"
    run_root = app1.engagement.paths.root

    # session 2(同日同 workdir):换 scope 重新预声明 → 发同一 objective
    script2 = [
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],
        [TextDelta("收工。"), Usage(1, 1)],
    ]
    app2 = TuiApp(make_nl_config(tmp_path, script2))
    async with app2.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app2, pilot)
        await pilot.press(*"/scope switch to 10.11.0.0/16")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        await pilot.press(*"recon the lab")
        await pilot.press("enter")
        await wait_for(lambda: app2._final_result is not None)
        # 修复前:engagement 创建失败(scope 冲突),run_handle 恒 None
        assert app2._final_result.status == "finished"

        # run 链:对账 scope_updated 承接旧/新 sha256,两侧 verify 均真
        records = read_records(run_root / "audit.jsonl")
        updated = [r for r in records if r["kind"] == KIND_SCOPE_UPDATED]
        assert len(updated) == 1
        payload = updated[0]["payload"]
        assert payload["old_sha256"] == hashlib.sha256(
            b"192.0.2.0/24\n"
        ).hexdigest()
        assert payload["new_sha256"] == hashlib.sha256(
            b"10.11.0.0/16\n"
        ).hexdigest()
        assert payload["source"] == "nl"
        assert payload["path"] == app2.config.scope_source
        assert payload["cidrs"] == ["10.11.0.0/16"]
        # 对账后第二段 scope_loaded 即新 scope;动态段已重写
        loaded = [r for r in records if r["kind"] == KIND_SCOPE_LOADED]
        assert len(loaded) == 2
        assert loaded[1]["payload"]["source"] == app2.config.scope_source
        section = scope_section_text(run_root)
        assert "10.11.0.0/16" in section and "192.0.2.0" not in section
        assert verify(run_root / "audit.jsonl")


async def test_scope_predeclare_first_round_context_has_rules(tmp_path):
    """评审 R2-3 回归(T1 冻结写序消费面):预声明后开跑,loop messages[1]
    (每轮自 ENGAGEMENT.md 动态段刷新)必须含已确认规则、无「尚未冻结」
    占位——_prepare_nl_run_engagement 在 start_run 前写段,生产 eager
    调度下首轮上下文亦不含占位(该时序契约钉死于此)。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
        [TextDelta("跑完。"), Usage(1, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope only 192.0.2.0/24")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        await pilot.press(*"recon the lab")
        await pilot.press("enter")
        await wait_for(lambda: app._final_result is not None)
        context_msg = app.run_handle.loop.messages[1].content
        assert "192.0.2.0/24" in context_msg
        assert "尚未冻结" not in context_msg


async def test_scope_update_compile_in_flight_when_run_ends(tmp_path):
    """评审 R2-2/6 回归(T1 冻结写序面):update 仪式编译在途期间 run
    终态化(kill)→ 编译返回时共享审计句柄已关,compile_scope 落账炸
    ValueError——按 D2 中文指引收口(非裸「scope 仪式异常」),卡关闭、
    守卫释放、链完整可验、config 不变。"""
    gate = asyncio.Event()

    async def hanging_compile(messages):
        await gate.wait()
        return [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)]

    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 启动编译
        [TextDelta("跑。"), Usage(2, 1)],  # 轮 1 终答 → idle
        hanging_compile,  # /scope 编译:挂起等闸门
    ]
    app = TuiApp(make_nl_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"recon doc net")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")

        await pilot.press(*"/scope widen to 10.11.0.0/16")
        await pilot.press("enter")
        backend = app.config.backend
        await wait_for(lambda: backend.chat_count == 3)  # 编译调用已在途

        loop.kill("打断")  # 编译在途期间 run 终态化
        await wait_for(lambda: app._final_result is not None)
        gate.set()  # 放开编译应答:落账 finally 撞上已关句柄
        await wait_for(
            lambda: notices_containing(main, "run 已结束,scope 不可更改") != []
        )
        await wait_for(lambda: app._ceremony is None)
        assert scope_card(main) is None
        # D2 中文指引收口,非裸内部异常
        assert notices_containing(main, "scope 仪式异常") == []
        assert app.config.scope is not None
        assert app.config.scope.rules == ("192.0.2.0/24",)
        root = app.engagement.paths.root
        records = read_records(root / "audit.jsonl")
        assert not any(r["kind"] == KIND_SCOPE_UPDATED for r in records)
        assert verify(root / "audit.jsonl")


async def test_file_scope_confirm_precedes_eager_run_while_locked(tmp_path):
    """R28:eager run 首次落链前 file 确认已写入,且 engagement 锁仍持有。"""
    from foam.state.files import EngagementLockedError

    config = make_config(tmp_path, [[TextDelta("done"), Usage(1, 1)]])
    observed = {}

    def observing_factory(ctx):
        handle = default_loop_factory(ctx)
        original_run = handle.loop.run

        async def observed_run(objective):
            records = read_records(ctx.engagement.paths.audit_jsonl)
            observed["confirmed"] = any(
                r["kind"] == KIND_SCOPE_CONFIRMED for r in records
            )
            try:
                lock = acquire_engagement_lock(ctx.engagement.paths.root)
            except EngagementLockedError:
                observed["locked"] = True
            else:
                observed["locked"] = False
                lock.release()
            return await original_run(objective)

        handle.loop.run = observed_run
        return handle

    config.loop_factory = observing_factory
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        running_loop = asyncio.get_running_loop()
        running_loop.set_task_factory(asyncio.eager_task_factory)
        try:
            app.submit_text("eager recon")
        finally:
            running_loop.set_task_factory(None)
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"
        assert observed == {"confirmed": True, "locked": True}
        records = audit_records(app)
        assert sum(r["kind"] == KIND_SCOPE_CONFIRMED for r in records) == 1
        assert verify(app.engagement.paths.audit_jsonl)


async def test_bare_scope_file_flow_shows_file_bytes_sha(tmp_path):
    """评审 R2-8 回归:file 流裸 /scope 的 sha256 短哈希取文件字节口径
    (与链上 scope_confirmed/engagement meta/迎宾屏一致),含注释的文件
    不再出现「同一标签两个值」。"""
    scope_text = "# 实验室授权段\n127.0.0.0/8\nlocalhost\n"
    config = make_config(tmp_path, [])
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(scope_text, encoding="utf-8")
    config.scope = parse_scope(scope_text)
    config.scope_source = str(scope_file)
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "当前授权 scope") != [])
        shown = notices_containing(main, "当前授权 scope")[-1].content
        file_sha = hashlib.sha256(scope_text.encode("utf-8")).hexdigest()[:12]
        canonical_sha = hashlib.sha256(
            b"127.0.0.0/8\nlocalhost\n"
        ).hexdigest()[:12]
        assert file_sha != canonical_sha  # 注释行使两口径分歧(测试前提)
        assert file_sha in shown
        assert canonical_sha not in shown


async def test_bare_scope_empty_rules_q9_display(tmp_path):
    """评审 R2-14 回归:裸 /scope 空规则展示(Q9)——「(空——任何网络
    目标都会被拒)」+ 共 0 条(fail-closed 语义明示)。"""
    config = make_config(tmp_path, [])
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text("", encoding="utf-8")
    config.scope = parse_scope("")
    config.scope_source = str(scope_file)
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "当前授权 scope") != [])
        shown = notices_containing(main, "当前授权 scope")[-1].content
        assert "(空——任何网络目标都会被拒)" in shown
        assert "共 0 条" in shown


async def test_scope_redeclare_after_predeclare(tmp_path):
    """评审 R2-13 回归(T1 状态机面):未启动 + 已 NL 冻结 → 带参 /scope
    再走预声明仪式重新声明(_scope_frozen_via_nl 析取分支),config 换为
    新规则,首条消息按新 scope 开跑;两次预声明分目录。"""
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],  # 预声明 1
        [TextDelta('{"rules": ["10.11.0.0/16"]}'), Usage(5, 2)],  # 预声明 2
        [TextDelta("跑完。"), Usage(1, 1)],  # loop 首轮
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await pilot.press(*"/scope only 192.0.2.0/24")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        assert app.config.scope is not None
        assert app.config.scope.rules == ("192.0.2.0/24",)

        # 未启动 + 已 NL 冻结:重新声明(predeclare 分支,非拒绝)
        await pilot.press(*"/scope switch to 10.11.0.0/16")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.config.scope is not None
            and app.config.scope.rules == ("10.11.0.0/16",)
        )
        assert app.run_handle is None

        await pilot.press(*"recon the lab")
        await pilot.press("enter")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"
        records = read_records(app.engagement.paths.audit_jsonl)
        assert records[0]["kind"] == KIND_SCOPE_LOADED
        assert records[0]["payload"]["cidrs"] == ["10.11.0.0/16"]
        roots = list((tmp_path / "engagements").iterdir())
        assert len(roots) == 3
        assert sum("scope-predeclare" in r.name for r in roots) == 2
        assert verify(app.engagement.paths.audit_jsonl)


def test_scope_ceremony_eager_finished_worker_releases_guard(
    tmp_path, monkeypatch
):
    """评审 G/R2-11 回归(T1 面):textual 生产 eager_task_factory 下,仪式
    协程可能在 run_worker 内同步完结——已完结 worker 不得回填 _ceremony
    (否则单例守卫永久锁死,而 pilot 环境不设 eager 工厂,全体测试假绿)。
    打桩 run_worker 直接覆盖守卫逻辑两分支。"""
    app = TuiApp(make_nl_config(tmp_path, []))
    app._main = object()  # 仅需通过 None 检查

    class _FinishedWorker:
        is_finished = True

    class _RunningWorker:
        is_finished = False

    def fake_finished(coro, **kwargs):
        coro.close()  # 免 never-awaited 运行时警告
        return _FinishedWorker()

    monkeypatch.setattr(app, "run_worker", fake_finished)
    app.start_scope_ceremony("recon lab", mode="startup")
    assert app._ceremony is None  # 同步完结:守卫不锁死

    def fake_running(coro, **kwargs):
        coro.close()
        return _RunningWorker()

    monkeypatch.setattr(app, "run_worker", fake_running)
    app.start_scope_ceremony("recon lab", mode="startup")
    assert app._ceremony is not None  # 活动中:正常持有守卫


# ---------------------------------------------------------------------------
# R02-C:file 流首轮上下文(E07 收口)/ eager 一致 / as-given 钉死
# ---------------------------------------------------------------------------


async def test_file_flow_first_round_context_has_rules(tmp_path):
    """R02-AC04(E07 收口):file 流首轮 loop messages[1](每轮自
    ENGAGEMENT.md 动态段刷新)必须含真实规则、无「尚未冻结」占位——
    _prepare_file_run_engagement 在 start_run 前同一同步块写段(与 NL 侧
    test_scope_predeclare_first_round_context_has_rules 镜像)。"""
    app = TuiApp(make_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        context_msg = app.run_handle.loop.messages[1].content
        assert "127.0.0.0/8" in context_msg and "localhost" in context_msg
        assert "尚未冻结" not in context_msg


async def test_file_flow_section_written_synchronously_before_task(tmp_path):
    """R02-AC05 结构面:submit_text 同步返回时(中间零 await)动态段已落盘
    含真实规则——段写发生在 start_run 的 create_task 之前同一同步块,故
    eager/普通调度下首轮上下文一致(该时序契约的结构依据钉死于此)。"""
    app = TuiApp(make_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        app.submit_text("recon lab")  # 同步调用,返回即断言,不等任何任务
        assert app.engagement is not None
        section = scope_section_text(app.engagement.paths.root)
        assert "127.0.0.0/8" in section and "localhost" in section
        assert "尚未冻结" not in section
        await wait_for(lambda: app._final_result is not None)


async def test_file_flow_first_round_context_eager_task_factory(tmp_path):
    """R02-AC05 eager 面:eager_task_factory 下 create_task 同步开跑
    (run 可能在 start_run 返回前跑完),首轮 messages[1] 与普通调度一致——
    真实规则在场、无占位。"""
    app = TuiApp(make_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        running_loop = asyncio.get_running_loop()
        running_loop.set_task_factory(asyncio.eager_task_factory)
        try:
            app.submit_text("eager recon")
        finally:
            running_loop.set_task_factory(None)
        await wait_for(lambda: app._final_result is not None)
        context_msg = app.run_handle.loop.messages[1].content
        assert "127.0.0.0/8" in context_msg and "localhost" in context_msg
        assert "尚未冻结" not in context_msg


async def test_file_scope_changed_during_welcome_refuses_start(tmp_path):
    """R02-C 边界(单次读盘绑定):main() 加载后、首条消息前外部文件被改
    (迎宾等待期)——meta/动态段绑定的是加载时字节,start_run 幂等复开按
    当前文件对账不符,拒绝启动(fail-closed,不静默把新字节绑给旧规则;
    operator 重启 TUI 即重新加载)。"""
    config = make_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]])
    scope_path = Path(config.scope_source)
    config.scope_bytes = scope_path.read_bytes()  # 模拟 main() 的加载期绑定
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        scope_path.write_text("10.0.0.0/8\n", encoding="utf-8")  # 等待期被改
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "engagement 创建失败") != [])
        assert app.run_handle is None  # 未启动
        assert app.config.scope is not None
        assert app.config.scope.rules == ("127.0.0.0/8", "localhost")  # 内存不动
        acquired = acquire_engagement_lock(only_engagement_root(tmp_path))
        acquired.release()  # R28:预备已持锁后的 create 对账失败也须放锁


async def test_file_scope_modified_after_start_run_unaffected_and_resume_refuses(
    tmp_path, capsys
):
    """R02-C as-given 钉死(现行 Q8/D13 裁定,冻结副本方案未实施):启动后
    改外部原文件——运行中 engagement 不受影响(护栏/meta 绑定启动时字节);
    resume 对 sha256 漂移拒绝,须 --scope 显式重新确认。"""
    config = make_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]])
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        root = app.engagement.paths.root

    Path(config.scope_source).write_text("10.0.0.0/8\n", encoding="utf-8")
    # 运行不受影响:内存 scope 与 meta 仍绑定启动时字节
    assert app.config.scope is not None
    assert app.config.scope.rules == ("127.0.0.0/8", "localhost")
    loop = app.run_handle.loop
    assert loop._scope.rules == ("127.0.0.0/8", "localhost")
    meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"]["sha256"] == hashlib.sha256(SCOPE_TEXT.encode()).hexdigest()
    # 动态段仍是启动时规则(信息面与执行面一致)
    section = scope_section_text(root)
    assert "127.0.0.0/8" in section and "10.0.0.0/8" not in section
    # resume 漂移拒绝,要求 --scope 重新确认(cli_main 内部 asyncio.run,
    # 须离开本测试的事件循环,放线程里跑)
    rc = await asyncio.to_thread(
        cli_main,
        ["resume", "--execution-mode", "legacy", str(root)],
        backend_factory=lambda _a: ScriptedBackend([[TextDelta("x"), Usage(1, 1)]]),
    )
    assert rc == 2
    assert "sha256 不符" in capsys.readouterr().err


def _make_relative_file_config(tmp_path: Path, script) -> TUIConfig:
    """模拟 main() 以相对 --scope 的装配:scope_source as-given 相对串,
    scope_bytes 绑定加载期字节(单次读盘)。"""
    config = make_config(tmp_path, script)
    config.scope = parse_scope(SCOPE_TEXT)
    config.scope_source = "rel.scope"
    config.scope_bytes = (tmp_path / "rel.scope").read_bytes()
    return config


async def test_file_flow_relative_scope_records_absolute_meta(tmp_path, monkeypatch):
    """R02 收口(对抗评审 Gap B):TUI file 流相对 --scope ——
    engagement.json meta 落 resolve 后绝对路径(CLI resume 不依赖 cwd);
    审计 payload path、scope_loaded.source、动态段来源与
    config.scope_source 全部保持 as-given 原串(W14b-2 口径不变,
    meta/audit 双渠道分离,config.scope_source 不被回写)。"""
    monkeypatch.chdir(tmp_path)
    Path("rel.scope").write_text(SCOPE_TEXT, encoding="utf-8")
    app = TuiApp(
        _make_relative_file_config(tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]])
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        root = app.engagement.paths.root

        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["scope"]["path"] == str((tmp_path / "rel.scope").resolve())
        assert Path(meta["scope"]["path"]).is_absolute()
        assert meta["scope"]["sha256"] == hashlib.sha256(
            SCOPE_TEXT.encode()
        ).hexdigest()
        # 审计与展示渠道保持 as-given
        assert app.config.scope_source == "rel.scope"
        records = audit_records(app)
        confirmed = [r for r in records if r["kind"] == KIND_SCOPE_CONFIRMED]
        assert confirmed[0]["payload"]["path"] == "rel.scope"
        loaded = [r for r in records if r["kind"] == KIND_SCOPE_LOADED]
        assert loaded[0]["payload"]["source"] == "rel.scope"
        assert "- 来源:rel.scope" in scope_section_text(root)
        assert verify(root / "audit.jsonl")


def test_tui_created_engagement_resumes_from_different_cwd(
    tmp_path, monkeypatch, capsys
):
    """R02-AC03 补强:TUI 以相对 --scope 创建的 engagement,CLI 从其他
    cwd resume → rc 0(meta 绝对路径;修复前 meta 相对串,换 cwd 报
    「scope 文件不存在」rc 2)。

    同步外壳:CLI `_drive` 的 SIGINT handler 只能在主线程装配,故 TUI
    部分收进 asyncio.run,resume 直接在主线程同步驱动。
    """
    monkeypatch.chdir(tmp_path)
    Path("rel.scope").write_text(SCOPE_TEXT, encoding="utf-8")

    async def _tui_run() -> Path:
        app = TuiApp(
            _make_relative_file_config(
                tmp_path, [[TextDelta("跑完。"), Usage(1, 1)]]
            )
        )
        async with app.run_test(headless=True, size=(140, 40)) as pilot:
            await pilot.pause(0.2)
            await enter_main(app, pilot)
            await start_run_and_wait(app, pilot)
            assert app._final_result.status == "finished"
            return app.engagement.paths.root

    root = asyncio.run(_tui_run())
    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    rc = cli_main(
        ["resume", "--execution-mode", "legacy", str(root)],
        backend_factory=lambda _a: ScriptedBackend([[TextDelta("x"), Usage(1, 1)]]),
    )
    assert rc == 0, capsys.readouterr().err
    loaded = read_records(root / "audit.jsonl")
    scope_loaded = [r for r in loaded if r["kind"] == KIND_SCOPE_LOADED]
    assert scope_loaded[-1]["payload"]["source"] == str(
        (tmp_path / "rel.scope").resolve()
    )
    assert verify(root / "audit.jsonl")


# ---------------------------------------------------------------------------
# R03-C:TUI 退出路径与跨入口生命周期(本文件首个 quit 路径覆盖)
# ---------------------------------------------------------------------------


async def _hang_round_forever(_messages):
    """挂起的 LLM 轮(quit 时序用);kill/cancel 打断,永不自然返回。"""
    await asyncio.Event().wait()
    return []  # pragma: no cover


async def test_quit_mid_run_kills_and_reaps(tmp_path):
    """R03-AC01:run 进行中退出 TUI——kill switch 清理、后台 job 收割、
    kill_switch 先于 run_finished(钉死顺序)、退出码 130、链完整。"""
    script = [
        [
            ToolCall(
                id="c-bg",
                name="run_command",
                arguments={"command": "sleep 31337", "background": True},
            ),
            Usage(1, 1),
        ],
        _hang_round_forever,
    ]
    app = TuiApp(make_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        await wait_for(lambda: app.run_handle is not None)
        bash = app.run_handle.bash
        await wait_for(lambda: len(bash._jobs) == 1)
        [job] = bash._jobs.values()
        pid = job.proc.pid

        await app.action_quit()

        assert app._final_result is not None
        assert app._final_result.status == "killed"
        assert job.done.is_set() and job.status == "killed"
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)  # 进程真死,不随退出存活
        records = audit_records(app)
        kinds = [r["kind"] for r in records]
        assert kinds[-1] == "run_finished"
        assert records[-1]["payload"]["status"] == "killed"
        assert records[-1]["payload"]["cleanup"]["cleanup_status"] == "ok"
        assert "kill_switch" in kinds
        assert kinds.index("kill_switch") < kinds.index("run_finished")
        assert verify(app.engagement.paths.audit_jsonl)
        assert app._exit_code() == 130


async def test_quit_after_finished_no_double_close(tmp_path):
    """R03-AC04/D4:finished 后退出——engagement 已置 closed、StateTool 索引
    连接已随 run 收口(此前永不关闭)、close_run 幂等(后端只关一次)。"""
    app = TuiApp(make_config(tmp_path, [[TextDelta("done"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"

        meta = json.loads(
            (app.engagement.paths.root / "engagement.json").read_text(
                encoding="utf-8"
            )
        )
        assert meta["status"] == "closed"  # D4:TUI finished → mark_closed
        state = app.run_handle.state
        assert state is not None
        with pytest.raises(sqlite3.ProgrammingError):
            state.index.counts()  # 索引连接已关(R03;此前 TUI 永不关闭)
        backend = app.config.backend
        assert backend.aclose_calls == 1  # run 收尾已关
        await app.action_quit()
        assert backend.aclose_calls == 1  # 幂等:退出路径不重复关闭
        assert verify(app.engagement.paths.audit_jsonl)
        assert app._exit_code() == 0


async def test_idle_standby_keeps_background_job_alive(tmp_path):
    """R03 结构边界:idle-wake 待命 ≠ 退出——待命期间不收割任何东西,
    只有真实 run 终态(kill)才收口(现有待命钉死 :441-520 不得回归)。"""
    script = [
        [
            ToolCall(
                id="c-bg",
                name="run_command",
                arguments={"command": "sleep 31337", "background": True},
            ),
            Usage(1, 1),
        ],
        [TextDelta("第一段结论。"), Usage(2, 1)],  # 终答 → idle 待命
    ]
    app = TuiApp(make_config(tmp_path, script, wait_on_finish=True))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await enter_main(app, pilot)
        await pilot.press(*"recon lab")
        await pilot.press("enter")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")
        bash = app.run_handle.bash
        [job] = bash._jobs.values()
        pid = job.proc.pid

        os.kill(pid, 0)  # 待命期间进程存活:不退出的 run 不收割
        assert job.status == "running"
        assert app._runtime is not None and not app._runtime.closed

        loop.kill("收工")  # 真实终态才收割
        await wait_for(lambda: app._final_result is not None)
        assert job.done.is_set() and job.status == "killed"
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


async def test_tui_cleanup_failure_surfaces_cleanup_pending(tmp_path, monkeypatch):
    """R03-AC06/D2:TUI 清理失败在叙述流可见 cleanup_pending,不粉饰「全部完成」。"""

    async def fake_aclose(self):
        return {
            "cleanup_status": "partial",
            "remaining_resources": [
                {"kind": "bash_job", "job_id": "jTESTONLY", "pid": 999999}
            ],
            "errors": ["合成收割失败 TESTONLY"],
        }

    monkeypatch.setattr(BashTool, "aclose", fake_aclose)
    app = TuiApp(make_config(tmp_path, [[TextDelta("done"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        hits = notices_containing(main, "cleanup_pending")
        assert hits, "cleanup_pending 未上屏(D2)"


async def test_close_run_leaves_unowned_processes_alive(tmp_path):
    """R03 排除项:不属于本 run 的进程(进程组外)不被收割——close_run
    只收本 run 登记的进程组。"""
    outsider = await asyncio.create_subprocess_exec(
        "sleep", "31337", start_new_session=True  # 独立进程组,非任何 job 后代
    )
    try:
        script = [
            [
                ToolCall(
                    id="c-bg",
                    name="run_command",
                    arguments={"command": "sleep 31338", "background": True},
                ),
                Usage(1, 1),
            ],
            [TextDelta("done"), Usage(1, 1)],
        ]
        app = TuiApp(make_config(tmp_path, script))
        async with app.run_test(headless=True, size=(140, 40)) as pilot:
            await pilot.pause(0.2)
            await enter_main(app, pilot)
            await start_run_and_wait(app, pilot)
            assert app._final_result.status == "finished"
            await app.action_quit()
        [job] = app.run_handle.bash._jobs.values()
        with pytest.raises(ProcessLookupError):
            os.kill(job.proc.pid, 0)  # 本 run 的已收割
        os.kill(outsider.pid, 0)  # 组外的存活(排除项:不杀不属于本 run 的进程)
    finally:
        outsider.kill()
        await outsider.wait()


def test_tool_call_display_session_send_mask_and_surrogate():
    """R07(AC04 + 评审收口):session_send 卡头屏蔽 text(只露字节数);
    孤立代理(合法 JSON \\ud800 经 json.loads 产出)经 replace 容错,不炸。"""
    shown = tool_call_display(
        "session_send", {"session_id": "s-abc1234567", "text": "TESTONLY-pw-xyz"}
    )
    assert "TESTONLY-pw-xyz" not in shown
    assert "***（15字节）" in shown
    assert "s-abc1234567" in shown
    # 孤立代理:模型可控输入,渲染不得抛 UnicodeEncodeError
    shown2 = tool_call_display(
        "session_send", {"session_id": "s-x", "text": "a\ud800b"}
    )
    assert "***（" in shown2


async def test_tui_protected_start_failure_never_falls_back(tmp_path, monkeypatch):
    from foam.guard.network import ExecutionUnsupportedError, NetworkBoundary

    def fail_create(_scope, **_kwargs):
        raise ExecutionUnsupportedError("TESTONLY TUI protected unsupported")

    monkeypatch.setattr(NetworkBoundary, "create", fail_create)
    app = TuiApp(make_config(tmp_path, [], execution_mode="protected"))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon protected")
        await wait_for(
            lambda: notices_containing(main, "protected 执行边界创建失败") != []
        )
        assert app.run_handle is None
        assert app.config.backend.chat_count == 0
        error = notices_containing(main, "protected 执行边界创建失败")[-1].content
        assert "TESTONLY TUI protected unsupported" in error
        assert "未回退 legacy" in error
        assert "/opt/foam" in error
        assert "处置:" in error


@pytest.mark.parametrize("mode", ["legacy", "protected"])
async def test_tui_displays_execution_capabilities_and_cleans_boundary(
    tmp_path, monkeypatch, mode
):
    from foam.guard.network import NetworkBoundary

    created = []

    class Boundary:
        boundary_id = "b-tui"
        epoch = 1

        def __init__(self):
            self.closed = False

        def aclose(self):
            self.closed = True
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    boundary = Boundary()

    def create(scope, **kwargs):
        created.append((scope, kwargs))
        if mode == "legacy":
            raise AssertionError("legacy 不得创建 boundary")
        return boundary

    monkeypatch.setattr(NetworkBoundary, "create", create)
    scope_bytes = b"127.0.0.0/8\n"
    config = make_config(
        tmp_path,
        [[TextDelta("done"), Usage(1, 1)]],
        execution_mode=mode,
        scope=parse_scope(scope_bytes.decode()),
        scope_bytes=scope_bytes,
    )
    Path(config.scope_source).write_bytes(scope_bytes)
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        if mode == "legacy":
            # Strix 对齐:legacy 不在对话流刷「仅 Bash 参数级护栏」噪音通知
            assert notices_containing(main, "执行模式:legacy") == []
            assert not boundary.closed
        else:
            notice = notices_containing(main, f"执行模式:{mode}")[-1].content
            assert "b-tui" in notice and "epoch=1" in notice
            assert created[0][1]["digest"] == hashlib.sha256(scope_bytes).hexdigest()
            assert boundary.closed


async def test_tui_protected_prompt_contains_execution_boundaries(
    tmp_path, monkeypatch
):
    from foam.guard.network import NetworkBoundary

    class Boundary:
        boundary_id = "b-tui-prompt"
        epoch = 1

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(NetworkBoundary, "create", lambda *_args, **_kwargs: Boundary())
    config = make_config(
        tmp_path,
        [[TextDelta("done"), Usage(1, 1)]],
        execution_mode="protected",
        scope=parse_scope("127.0.0.0/8\n"),
        scope_bytes=b"127.0.0.0/8\n",
    )
    Path(config.scope_source).write_bytes(config.scope_bytes)
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        assert app._final_result.status == "finished"
        prompt = config.backend.calls[0][0].content
        assert "execution_mode=protected" in prompt
        assert "raw socket/AF_PACKET" in prompt
        assert "入站监听" in prompt
        assert "scope 仅支持 CIDR" in prompt


async def test_tui_protected_narrowing_failure_stops_run_without_success(
    tmp_path, monkeypatch
):
    from foam.guard.network import BoundaryError, NetworkBoundary

    class Boundary:
        boundary_id = "b-narrow-fail"
        epoch = 1

        def __init__(self):
            self.closed = False

        def retire_generation(self):
            return None

        def apply_scope(self, _scope, **_kwargs):
            raise BoundaryError("TESTONLY nft apply failed")

        def aclose(self):
            self.closed = True
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    boundary = Boundary()
    monkeypatch.setattr(
        NetworkBoundary, "create", lambda _scope, **_kwargs: boundary
    )
    script = [
        [TextDelta("ready"), Usage(1, 1)],
        [TextDelta('{"rules": []}'), Usage(1, 1)],
    ]
    app = TuiApp(
        make_config(
            tmp_path, script, execution_mode="protected", wait_on_finish=True
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon before narrowing")
        await wait_for(
            lambda: app.run_handle is not None
            and app.run_handle.loop.status == "idle"
        )
        loop = app.run_handle.loop
        old_rules = app.config.scope.rules
        app.submit_text("/scope deny all")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "error"
        assert "scope 热收窄失败" in app._final_result.error
        await wait_for(
            lambda: notices_containing(main, "scope 热收窄失败") != []
        )
        assert app.config.scope.rules == old_rules
        assert not [
            notice
            for notice in notices_containing(main, "下一条命令即生效")
            if notice.kind == "success"
        ]
        rejected = await loop._bash.run_command("printf TESTONLY-NOT-EXECUTED")
        assert rejected["status"] == "closed"
        assert boundary.closed


@pytest.mark.skipif(
    sys.platform == "linux" and os.geteuid() == 0,
    reason="真实 unsupported 验收只在 macOS 或非 root Linux 运行",
)
async def test_tui_actual_platform_is_unsupported_without_fallback(tmp_path):
    config = make_config(
        tmp_path,
        [],
        execution_mode="protected",
        scope=parse_scope("127.0.0.0/8\n"),
    )
    Path(config.scope_source).write_text("127.0.0.0/8\n", encoding="utf-8")
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY unsupported")
        await wait_for(
            lambda: notices_containing(main, "protected 执行边界创建失败") != []
        )
        error = notices_containing(main, "protected 执行边界创建失败")[-1].content
        assert "仅支持 Linux 且 euid=root" in error
        assert "未回退 legacy" in error
        assert app.run_handle is None
        assert app.config.backend.chat_count == 0


async def test_r12_tui_budget_expansion_is_explicit(tmp_path):
    app = TuiApp(
        make_config(
            tmp_path,
            [
                [TextDelta("第一段。"), Usage(1, 1)],
                [TextDelta("扩容后的第二段。"), Usage(1, 1)],
            ],
            wait_on_finish=True,
            max_rounds=1,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY budget")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle" and loop._rounds == 1)
        assert loop._budget.limits.rounds == 1

        main.execute_command("/budget rounds 3")
        assert loop._budget.limits.rounds == 3
        changes = [
            r["payload"]
            for r in audit_records(app)
            if r["kind"] == "budget_limit_changed"
        ]
        assert len(changes) == 1
        assert changes[0]["old_limit"] == 1
        assert changes[0]["new_limit"] == 3
        assert changes[0]["operator"] == "nightowl"
        await wait_for(
            lambda: notices_containing(main, "预算 rounds") != []
        )

        app.submit_text("continue")
        await wait_for(lambda: loop.status == "idle" and loop._rounds == 2)
        assert loop._budget.snapshot()["rounds"] == 2
        loop.kill("TESTONLY cleanup")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "killed"


async def test_r12_tui_budget_stop_is_not_success(tmp_path):
    app = TuiApp(
        make_config(
            tmp_path,
            [
                [
                    ToolCall(
                        "tc-stopped", "run_command", {"command": "echo SHOULD_NOT_RUN"}
                    ),
                    Usage(1, 1),
                ]
            ],
            wait_on_finish=False,
            max_rounds=1,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY stop at budget")
        await wait_for(
            lambda: notices_containing(main, "预算停止(目标未完成)") != []
        )
        result = app._final_result
        assert result is not None and result.status == "stopped"
        assert result.stop_reason == "rounds"
        assert app.active_loop is None
        assert app._exit_code() == 1
        assert app.engagement.metadata()["status"] == "active"
        final = notices_containing(main, "预算停止(目标未完成)")[-1].content
        assert "tokens 2/不限" in final
        assert "预算停止" in str(main.query_one("#sb-right").render())
        records = audit_records(app)
        assert records[-1]["kind"] == "run_finished"
        assert records[-1]["payload"]["goal_status"] == "unfinished"
        assert not any(r["kind"] == "exec_request" for r in records)


# ---------------------------------------------------------------------------
# R28:TUI 与 CLI 共用单写者锁
# ---------------------------------------------------------------------------


_CLI_RESUME_SCRIPT = """
import sys
from foam.agent.backends.base import LLMBackend, TextDelta, Usage
from foam.cli import main

class Backend(LLMBackend):
    provider = "fake"
    async def aclose(self):
        pass
    def chat(self, messages, tools=None):
        async def stream():
            yield TextDelta("resumed")
            yield Usage(1, 1)
        return stream()

raise SystemExit(main(
    ["resume", "--execution-mode", "legacy", sys.argv[1]],
    backend_factory=lambda _args: Backend(),
))
"""


async def spawn_cli_resume(root: Path):
    """在独立进程运行真实 CLI resume;fake 后端不访问网络。"""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
    return await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _CLI_RESUME_SCRIPT,
        str(root),
        cwd=root.parent,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )


async def test_tui_run_rejects_cli_resume_without_audit_write(tmp_path):
    """R28-AC01:TUI idle 仍是写者;同目录 CLI resume 必须拒绝且链字节不变。"""
    app = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("ready"), Usage(1, 1)]],
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        app.submit_text("recon lab")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")
        root = app.engagement.paths.root
        await wait_for(lambda: len(read_records(root / "audit.jsonl")) == 4)
        before = (root / "audit.jsonl").read_bytes()

        proc = await spawn_cli_resume(root)
        _stdout, stderr = await proc.communicate()

        assert proc.returncode == 2
        assert "另一个运行中的写者" in stderr.decode()
        assert (root / "audit.jsonl").read_bytes() == before
        loop.kill("TESTONLY cleanup")
        await wait_for(lambda: app._final_result is not None)


async def test_cli_writer_rejects_tui_before_audit_or_boundary(tmp_path):
    """R28-AC02:CLI 持锁时 TUI 在装配边界前拒绝,且不追加审计。"""
    from foam.state.files import EngagementLockedError

    config = make_config(tmp_path, [], execution_mode="protected")
    root = Engagement.create(
        config.engagements_dir,
        "recon lab",
        scope_path=config.scope_source,
    ).paths.root
    before = (root / "audit.jsonl").read_bytes()
    lock = acquire_engagement_lock(root)
    factory_calls = []

    def forbidden_factory(_ctx):
        factory_calls.append(True)
        raise AssertionError("锁拒绝后不得装配 loop/boundary")

    config.loop_factory = forbidden_factory
    app = TuiApp(config)
    try:
        async with app.run_test(headless=True, size=(140, 40)) as pilot:
            main = await enter_main(app, pilot)
            app.submit_text("recon lab")
            await wait_for(
                lambda: notices_containing(main, "另一个运行中的写者") != []
            )
            assert app.run_handle is None
            assert factory_calls == []
            assert (root / "audit.jsonl").read_bytes() == before
            with pytest.raises(EngagementLockedError):
                acquire_engagement_lock(root)
    finally:
        lock.release()


async def test_second_tui_same_engagement_is_refused(tmp_path):
    """R28-AC03:第一个 TUI 的 idle 写者仍排斥第二个 TUI。"""
    app1 = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("ready"), Usage(1, 1)]],
            wait_on_finish=True,
        )
    )
    async with app1.run_test(headless=True, size=(140, 40)) as pilot1:
        await enter_main(app1, pilot1)
        app1.submit_text("recon lab")
        await wait_for(lambda: app1.run_handle is not None)
        loop1 = app1.run_handle.loop
        await wait_for(lambda: loop1.status == "idle")
        root = app1.engagement.paths.root
        await wait_for(lambda: len(read_records(root / "audit.jsonl")) == 4)
        before = (root / "audit.jsonl").read_bytes()

        app2 = TuiApp(make_config(tmp_path, []))
        async with app2.run_test(headless=True, size=(140, 40)) as pilot2:
            main2 = await enter_main(app2, pilot2)
            app2.submit_text("recon lab")
            await wait_for(
                lambda: notices_containing(main2, "另一个运行中的写者") != []
            )
            assert app2.run_handle is None
            assert (root / "audit.jsonl").read_bytes() == before

        loop1.kill("TESTONLY cleanup")
        await wait_for(lambda: app1._final_result is not None)


async def test_nl_ceremony_lock_cancel_and_reacquire(tmp_path):
    """R28-AC04:确认卡等待期已持锁;取消释放,重发可再次获取。"""
    from foam.state.files import EngagementLockedError

    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
        [TextDelta('{"rules": ["198.51.100.0/24"]}'), Usage(5, 2)],
        [TextDelta("done"), Usage(1, 1)],
    ]
    app = TuiApp(make_nl_config(tmp_path, script))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon lab")
        card = await wait_scope_card(main)
        root = only_engagement_root(tmp_path)
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(root)

        press_card(card, "scope-cancel")
        await wait_for(lambda: notices_containing(main, "已取消") != [])
        released = acquire_engagement_lock(root)
        released.release()

        app.submit_text("recon   lab")
        card = await wait_scope_card(main)
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(root)
        press_card(card, "scope-confirm")
        await wait_for(lambda: app._final_result is not None)
        assert app._final_result.status == "finished"


_TUI_HOLD_SCRIPT = """
import asyncio
import sys
from pathlib import Path
from foam.agent.backends.base import LLMBackend, TextDelta, Usage
from foam.guard.scope import parse_scope
from foam.tui import TuiApp, TUIConfig

class Backend(LLMBackend):
    provider = "fake"
    def __init__(self):
        self.aclose_calls = 0
    async def aclose(self):
        self.aclose_calls += 1
    def chat(self, messages, tools=None):
        async def stream():
            yield TextDelta("ready")
            yield Usage(1, 1)
        return stream()

async def hold():
    base = Path(sys.argv[1])
    scope_path = base / "lab.scope"
    scope_path.write_text("127.0.0.0/8\\nlocalhost\\n", encoding="utf-8")
    app = TuiApp(TUIConfig(
        scope=parse_scope(scope_path.read_text(encoding="utf-8")),
        scope_source=str(scope_path),
        backend=Backend(),
        engagements_dir=base / "engagements",
        config_home=base / "home",
        wait_on_finish=True,
    ))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await app.confirm_operator("nightowl")
        await pilot.pause(0.2)
        app.submit_text("recon lab")
        for _ in range(200):
            if app.run_handle is not None and app.run_handle.loop.status == "idle":
                break
            await asyncio.sleep(0.05)
        else:
            raise RuntimeError("TUI run did not become idle")
        print(app.engagement.paths.root, file=sys.__stdout__, flush=True)
        await asyncio.Event().wait()

asyncio.run(hold())
"""


async def test_tui_sigkill_releases_lock_for_real_cli_resume(tmp_path):
    """R28-AC05:真实 TUI 进程 SIGKILL 后内核释放锁,独立 CLI 可对账恢复。"""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _TUI_HOLD_SCRIPT,
        str(tmp_path),
        cwd=tmp_path,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        try:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=15)
        except TimeoutError as exc:
            proc.kill()
            _stdout, stderr = await proc.communicate()
            raise AssertionError(f"TUI 子进程未进入 idle: {stderr.decode()}") from exc
        assert line, "TUI 子进程未进入 idle"
        root = Path(line.decode().strip())
        proc.kill()
        await asyncio.wait_for(proc.wait(), timeout=5)

        resumed = await spawn_cli_resume(root)
        _stdout, stderr = await asyncio.wait_for(resumed.communicate(), timeout=15)
        assert resumed.returncode == 0, stderr.decode()
        assert verify(root / "audit.jsonl")
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def test_tui_normal_and_factory_error_release_lock(tmp_path):
    """R28-AC06:正常收尾与装配错误后,另一写者均可取锁。"""
    app = TuiApp(make_config(tmp_path, [[TextDelta("done"), Usage(1, 1)]]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        root = app.engagement.paths.root
        assert app._runtime.close_result["cleanup_status"] == "ok"
        acquired = acquire_engagement_lock(root)
        acquired.release()

    other = tmp_path / "factory-error"
    other.mkdir()
    config = make_config(other, [])

    def fail_factory(_ctx):
        raise RuntimeError("TESTONLY factory failure")

    config.loop_factory = fail_factory
    failed = TuiApp(config)
    async with failed.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(failed, pilot)
        failed.submit_text("recon lab")
        await wait_for(lambda: notices_containing(main, "loop 装配失败") != [])
        root = failed._engagement_lock.path.parent if failed._engagement_lock else None
        assert root is None
        root = only_engagement_root(other)
        acquired = acquire_engagement_lock(root)
        acquired.release()


async def test_tui_partial_cleanup_still_releases_lock(tmp_path, monkeypatch):
    """R28-AC06:bash 收割异常使 close_run=partial,也不能跳过锁释放。"""
    app = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("ready"), Usage(1, 1)]],
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        app.submit_text("recon lab")
        await wait_for(lambda: app.run_handle is not None)
        handle = app.run_handle
        await wait_for(lambda: handle.loop.status == "idle")

        async def fail_close():
            raise OSError("TESTONLY close failure")

        monkeypatch.setattr(handle.bash, "aclose", fail_close)
        handle.loop.kill("TESTONLY cleanup")
        await wait_for(
            lambda: (
                app._final_result is not None
                and app._runtime is not None
                and app._runtime.close_result is not None
            )
        )
        report = app._runtime.close_result
        assert report["cleanup_status"] == "partial"
        assert any("bash 收割异常" in error for error in report["errors"])
        acquired = acquire_engagement_lock(app.engagement.paths.root)
        acquired.release()


async def test_tui_early_assembly_error_releases_lock(tmp_path, monkeypatch):
    """R28-AC06:set_operator 在 loop_factory 前失败,未启动 run 也须放锁。"""
    def fail_set_operator(_self, _operator):
        raise OSError("TESTONLY set_operator failure")

    monkeypatch.setattr(Engagement, "set_operator", fail_set_operator)
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon lab")
        assert notices_containing(main, "loop 装配失败") != []
        assert app.run_handle is None
        acquired = acquire_engagement_lock(only_engagement_root(tmp_path))
        acquired.release()


@pytest.mark.parametrize("resource", ["audit", "engagement"])
async def test_tui_factory_error_releases_lock_when_close_fails(
    tmp_path, monkeypatch, resource
):
    """R28-AC06:factory 失败后的句柄关闭异常不得跳过锁释放。"""
    other = tmp_path / resource
    other.mkdir()
    config = make_config(other, [])

    def fail_factory(_ctx):
        raise RuntimeError("TESTONLY factory failure")

    def fail_close(_self):
        raise OSError(f"TESTONLY {resource} close failure")

    config.loop_factory = fail_factory
    monkeypatch.setattr(
        AuditLog if resource == "audit" else Engagement, "close", fail_close
    )
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon lab")
        assert notices_containing(main, "loop 装配失败") != []
        acquired = acquire_engagement_lock(only_engagement_root(other))
        acquired.release()


async def test_tui_second_root_rejected_before_create_or_open(tmp_path):
    """R28:持有仪式 A 锁时,start_run(B) 不得先创建/打开 B 目录。"""
    from foam.state.files import EngagementLockedError

    app = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)]],
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.start_scope_ceremony("scope A", mode="predeclare")
        card = await wait_scope_card(main)
        root_a = only_engagement_root(tmp_path)
        with pytest.raises(RuntimeError, match="另一个 engagement"):
            app.start_run("objective B")
        assert only_engagement_root(tmp_path) == root_a
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(root_a)
        press_card(card, "scope-cancel")
        await wait_for(lambda: notices_containing(main, "已取消") != [])
        acquired = acquire_engagement_lock(root_a)
        acquired.release()


async def test_nl_ceremony_audit_close_error_still_releases_lock(
    tmp_path, monkeypatch
):
    """R28-AC04/06:取消仪式的 audit.close 异常不得扣留 engagement 锁。"""
    app = TuiApp(
        make_nl_config(
            tmp_path,
            [[TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)]],
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon lab")
        await wait_scope_card(main)
        root = only_engagement_root(tmp_path)

        def fail_close(_self):
            raise OSError("TESTONLY ceremony audit close failure")

        monkeypatch.setattr(AuditLog, "close", fail_close)
        press_card(scope_card(main), "scope-cancel")
        await wait_for(lambda: notices_containing(main, "已取消") != [])
        acquired = acquire_engagement_lock(root)
        acquired.release()


async def test_nl_predeclare_releases_then_formal_run_owns_lock(tmp_path):
    """R28-AC04:predeclare 确认后放锁;正式 run 在不同 root 持锁至收尾。"""
    from foam.state.files import EngagementLockedError

    app = TuiApp(
        make_nl_config(
            tmp_path,
            [
                [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(5, 2)],
                [TextDelta("ready"), Usage(1, 1)],
            ],
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("/scope only 192.0.2.0/24")
        card = await wait_scope_card(main)
        predeclare_root = only_engagement_root(tmp_path)
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(predeclare_root)

        press_card(card, "scope-confirm")
        await wait_for(
            lambda: notices_containing(main, "发送首条消息启动 run") != []
        )
        acquired = acquire_engagement_lock(predeclare_root)
        acquired.release()

        app.submit_text("recon the lab")
        await wait_for(lambda: app.run_handle is not None)
        loop = app.run_handle.loop
        await wait_for(lambda: loop.status == "idle")
        run_root = app.engagement.paths.root
        assert run_root != predeclare_root
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(run_root)
        acquired = acquire_engagement_lock(predeclare_root)
        acquired.release()

        loop.kill("TESTONLY cleanup")
        await wait_for(
            lambda: (
                app._final_result is not None
                and app._runtime is not None
                and app._runtime.close_result is not None
            )
        )
        for root in (predeclare_root, run_root):
            acquired = acquire_engagement_lock(root)
            acquired.release()


async def test_tui_run_error_releases_lock(tmp_path):
    """R28-AC06:真实 AgentLoop 返回 error 后,另一写者可立即取锁。"""
    async def fail_round(_messages):
        raise RuntimeError("TESTONLY run failure")

    app = TuiApp(make_config(tmp_path, [fail_round]))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await enter_main(app, pilot)
        app.submit_text("recon lab")
        await wait_for(
            lambda: (
                app._final_result is not None
                and app._runtime is not None
                and app._runtime.close_result is not None
            )
        )
        assert app._final_result.status == "error"
        acquired = acquire_engagement_lock(app.engagement.paths.root)
        acquired.release()


@pytest.mark.parametrize("failure_point", ["scope_confirm", "ui"])
async def test_tui_post_runtime_assembly_error_closes_boundary_and_lock(
    tmp_path, monkeypatch, failure_point
):
    """R28-AC06:factory 成功后的确认/UI 异常也经统一关闭面收口。"""
    class Boundary:
        boundary_id = "TESTONLY"
        epoch = 1

        def __init__(self):
            self.close_calls = 0

        def aclose(self):
            self.close_calls += 1
            return {"cleanup_status": "ok", "remaining_resources": [], "errors": []}

    config = make_config(tmp_path, [])
    boundary = Boundary()

    def factory(ctx):
        handle = default_loop_factory(ctx)
        handle.boundary = boundary
        return handle

    config.loop_factory = factory
    if failure_point == "scope_confirm":
        original_append = AuditLog.append

        def fail_confirm(self, kind, payload):
            if kind == KIND_SCOPE_CONFIRMED:
                raise OSError("TESTONLY scope confirmation failure")
            return original_append(self, kind, payload)

        monkeypatch.setattr(AuditLog, "append", fail_confirm)
    else:
        def fail_ui(_self, _engagement_id, _operator):
            raise OSError("TESTONLY UI assembly failure")

        monkeypatch.setattr(StatusBar, "set_engagement", fail_ui)

    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("recon lab")
        await wait_for(lambda: notices_containing(main, "loop 装配失败") != [])
        await wait_for(lambda: boundary.close_calls == 1)
        await wait_for(lambda: config.backend.aclose_calls == 1)
        await wait_for(lambda: app._run_task is not None and app._run_task.done())
        assert app._runtime is not None
        assert app._runtime.close_result["cleanup_status"] == "ok"
        assert app._engagement_lock is None
        assert app.run_handle is None
        acquired = acquire_engagement_lock(only_engagement_root(tmp_path))
        acquired.release()


_TUI_HEARTBEAT_SCRIPT = """
import asyncio
import sys
from pathlib import Path
from foam.agent.backends.base import LLMBackend, TextDelta, Usage
from foam.guard.scope import parse_scope
from foam.tui import TuiApp, TUIConfig

class Backend(LLMBackend):
    provider = "fake"
    async def aclose(self):
        pass
    def chat(self, messages, tools=None):
        async def stream():
            yield TextDelta("ready")
            yield Usage(1, 1)
        return stream()

async def wait_final(app):
    while app._final_result is None:
        await asyncio.sleep(0.05)

async def hold():
    base = Path(sys.argv[1])
    scope_path = base / "lab.scope"
    scope_path.write_text("127.0.0.0/8\\nlocalhost\\n", encoding="utf-8")
    app = TuiApp(TUIConfig(
        scope=parse_scope(scope_path.read_text(encoding="utf-8")),
        scope_source=str(scope_path),
        backend=Backend(),
        engagements_dir=base / "engagements",
        config_home=base / "home",
        wait_on_finish=sys.argv[2] == "idle",
    ))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await app.confirm_operator("nightowl")
        app.submit_text("recon lab")
        for _ in range(200):
            if app._final_result is not None or (
                app.run_handle is not None and app.run_handle.loop.status == "idle"
            ):
                break
            await asyncio.sleep(0.05)
        else:
            raise RuntimeError("TUI run not ready")
        print(app.engagement.paths.root, file=sys.__stdout__, flush=True)
        while not (base / "finish").exists():
            await asyncio.sleep(0.1)
        if app.active_loop is not None:
            app.active_loop.kill("TESTONLY cleanup")
            await wait_final(app)

asyncio.run(hold())
"""


async def test_tui_heartbeat_alive_and_closed(tmp_path):
    """R13-C：真实 TUI idle 为 alive；正常 finished 后 closed/gone。"""
    from tests.test_diagnostics import run_cli

    for mode, expected_state in (("idle", "active"), ("finished", "closed")):
        base = tmp_path / mode
        base.mkdir()
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            _TUI_HEARTBEAT_SCRIPT,
            str(base),
            mode,
            cwd=base,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=15)
            assert line, "TUI 子进程未就绪"
            root = Path(line.decode().strip())
            result = run_cli(
                ["status", str(root), "--json"], cwd=base, home=base / "home"
            )
            assert result.returncode == 0, result.stderr
            data = json.loads(result.stdout)
            assert data["run_state"] == expected_state
            expected_liveness = "alive" if mode == "idle" else "gone"
            assert data["liveness"] == expected_liveness
            (base / "finish").touch()
            await asyncio.wait_for(proc.wait(), timeout=15)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()


# ---------------------------------------------------------------------------
# R14-C:后台终态与静默可见性
# ---------------------------------------------------------------------------


async def test_tui_background_exit_notice_shows_reason_duration_and_actions(tmp_path):
    from foam.tools.bash import JobExitEvent
    from foam.tui.bridge import JobExitMsg

    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        for reason, timeout_reason in (
            ("completed", None),
            ("timeout", "wall_clock_deadline"),
            ("killed", None),
        ):
            event = JobExitEvent(
                event_id=f"job_exit:{reason}",
                run_id="run-c",
                job_id=reason,
                command="sleep 30",
                reason=reason,
                exit_code=0 if reason == "completed" else -9,
                duration_ms=1234,
                ended_at="2026-11-13T00:00:00+00:00",
                output_path=f"outputs/{reason}.log",
                sha256=None,
                stdout_path=None,
                stdout_sha256=None,
                stderr_path=None,
                stderr_sha256=None,
                total_bytes=0,
                total_lines=0,
                background=True,
                timeout_seconds=0.3 if reason == "timeout" else None,
                timeout_reason=timeout_reason,
                quiet_seconds=1.2,
            )
            main.on_job_exit_msg(JobExitMsg(event))
        await pilot.pause(0.1)
        content = "\n".join(
            block.content for block in narrative_blocks(main, NoticeBlock)
        )
        for expected in (
            "已完成",
            "超时",
            "被终止",
            "1234",
            "wall_clock_deadline",
            "read_output",
        ):
            assert expected in content


async def test_tui_running_job_sidebar_shows_quiet_not_idle_timeout(tmp_path):
    app = TuiApp(make_config(tmp_path, []))
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        main.sidebar.set_jobs(
            [
                {
                    "job_id": "quiet01",
                    "command": "sleep 30",
                    "status": "running",
                    "elapsed_seconds": 12.0,
                    "quiet_seconds": 7.5,
                    "timeout_seconds": None,
                    "timeout_remaining_seconds": None,
                }
            ]
        )
        rendered = str(main.query_one("#side-jobs").render())
        assert "12.0s" in rendered
        assert "7.5s" in rendered
        assert "非 idle timeout" in rendered


def test_timeout_summary_shows_wall_deadline():
    _marker, _tone, summary, expand = summarize_result(
        "run_command",
        {
            "status": "timeout",
            "duration_ms": 300,
            "timeout_seconds": 0.3,
            "timeout_reason": "wall_clock_deadline",
        },
    )
    assert expand is True
    assert "wall_clock_deadline" in summary
    assert "0.3s" in summary


# ---------------------------------------------------------------------------
# 2026-11-24 UX 整改:Textual 折叠高度修复 + Strix 默认无迎宾/无 scope 仪式
# ---------------------------------------------------------------------------


async def test_tui_collapsed_thinking_and_toolcard_compact_height(tmp_path):
    """Textual 8.x 布局回归:折叠态 ThinkingBlock/ToolCard 不撑满全屏高度。"""
    script = [
        [
            ReasoningDelta("分析服务暴露面..."),
            TextDelta("执行探测。\n"),
            ToolCall(
                id="c1",
                name="run_command",
                arguments={"command": "echo hi 127.0.0.1"},
            ),
            Usage(5, 2),
        ],
        [TextDelta("完毕。"), Usage(2, 1)],
    ]
    app = TuiApp(
        make_config(
            tmp_path,
            script,
            scope=None,
            scope_source="",
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        thinking = narrative_blocks(main, ThinkingBlock)[0]
        card = narrative_blocks(main, ToolCard)[0]
        banner = main.query_one("#welcome-banner", WelcomeBanner)
        assert thinking.expanded is False
        assert card.expanded is False
        assert thinking.size.height <= 2
        assert card.size.height <= 2
        assert banner.size.height <= 6


async def test_tui_default_strix_target_mode_no_welcome_and_slash_target(tmp_path):
    """默认直入主界面 + Target+Instruction 自由对话 + /target 命令更新。"""
    from foam.tui.app import MainScreen

    script = [
        [TextDelta("你好!请告诉我这次要测试的目标。"), Usage(5, 3)],
        [TextDelta("目标已收悉。"), Usage(3, 1)],
    ]
    app = TuiApp(
        make_config(
            tmp_path,
            script,
            scope=None,
            scope_source="",
            targets=("10.0.0.1",),
            instruction="只测 HTTP",
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await wait_for(lambda: app._main is not None)
        assert isinstance(app.screen, MainScreen)
        main = app._main
        assert "10.0.0.1" in main.query_one("#banner-meta").content
        assert "10.0.0.1" in str(main.query_one("#side-targets").render())

        await pilot.press(*"你好")
        await pilot.press("enter")
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )
        assert scope_card(main) is None
        assert notices_containing(main, "执行模式:legacy") == []
        echo = narrative_blocks(main, NoticeBlock)[0]
        assert echo.content == "❯ 你好"

        records = audit_records(app)
        assert any(
            r["kind"] == KIND_TARGET_DECLARED
            and r["payload"]["targets"] == ["10.0.0.1"]
            and r["payload"]["guard_mode"] == "target_only"
            for r in records
        )

        # 运行期 /target 查看与更新目标并写回侧栏、工作笔记与审计
        await pilot.press(*"/target")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "当前目标(targets)") != [])

        await pilot.press(*"/target 10.0.0.9 example.com")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "目标已更新") != [])
        assert "10.0.0.9" in str(main.query_one("#side-targets").render())
        assert "10.0.0.9" in str(main.query_one("#banner-meta").content)
        meta = json.loads(
            (app.engagement.paths.metadata).read_text(encoding="utf-8")
        )
        assert meta["targets"] == ["10.0.0.9", "example.com"]
        assert any(
            r["kind"] == KIND_TARGET_DECLARED
            and r["payload"]["targets"] == ["10.0.0.9", "example.com"]
            for r in audit_records(app)
        )

        # 结束 run 后 /target 更新被安全拒绝,裸 /target 仍可读
        app.active_loop.kill("done")
        await wait_for(lambda: app._final_result is not None)
        await pilot.press(*"/target 1.2.3.4")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "run 已结束,目标不可更改") != []
        )


async def test_tui_target_mode_can_opt_in_scope_later(tmp_path):
    """Target-only TUI 可通过 /scope <描述> 按需启用硬护栏并拦截后续越界命令。"""
    script = [
        [ToolCall("c1", "run_command", {"command": "echo 8.8.8.8"}), Usage(3, 1)],
        [TextDelta("第一轮结论。"), Usage(3, 1)],
        # /scope 编译调用
        [TextDelta('{"rules": ["127.0.0.0/8"]}'), Usage(4, 2)],
        # 热启用 scope 后再次尝试越界目标 -> 被护栏拒
        [ToolCall("c2", "run_command", {"command": "echo 8.8.8.8"}), Usage(3, 1)],
        [TextDelta("越界结论。"), Usage(2, 1)],
    ]
    app = TuiApp(
        make_config(
            tmp_path,
            script,
            scope=None,
            scope_source="",
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"探测一下")
        await pilot.press("enter")
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )
        assert app.config.scope is None

        # 运行中执行 /scope 启用硬护栏
        await pilot.press(*"/scope only 127.0.0.0/8")
        await pilot.press("enter")
        card = await wait_scope_card(main)
        press_card(card, "scope-confirm")
        await wait_for(lambda: notices_containing(main, "scope 已确认冻结") != [])
        assert app.config.scope is not None
        assert app.config.scope.rules == ("127.0.0.0/8",)
        assert "scope: 1 条规则" in str(main.query_one("#banner-meta").content)

        # 下一条插话尝试访问 8.8.8.8 -> 触发 scope 拒绝审计
        await pilot.press(*"继续测试 8.8.8.8")
        await pilot.press("enter")
        await wait_for(
            lambda: any(r["kind"] == KIND_EXEC_DENIED for r in audit_records(app))
        )


def test_thinking_helpers_spinner_preview_and_markup_safety():
    """纯函数单测:动态思考头(无静态🧠)、尾部3行实时预览、Rich markup 免疫。"""
    preview = _thinking_preview_lines("第一行\n\n第二行\n第三行\n第四行")
    assert "第一行" not in preview
    assert preview.splitlines() == ["  第二行", "  第三行", "↳ 第四行"]
    long_line = "A" * 120
    clipped = _thinking_preview_lines(long_line, max_chars=20)
    assert clipped.startswith("↳ …") and len(clipped) == 22

    h0 = str(
        _render_thinking_header(
            done=False,
            expanded=False,
            elapsed=0.4,
            chars=12,
            tick=0,
            text="分析中",
        )
    )
    h1 = str(
        _render_thinking_header(
            done=False,
            expanded=False,
            elapsed=0.6,
            chars=24,
            tick=1,
            text="分析中",
        )
    )
    assert "🧠" not in h0 and "🧠" not in h1
    assert "思考中" in h0 and h0[0] != h1[0]

    done_collapsed = str(
        _render_thinking_header(
            done=True,
            expanded=False,
            elapsed=1.2,
            chars=30,
            tick=5,
            text="核对 [red]literal[/red] 目标端口",
        )
    )
    assert "🧠" not in done_collapsed
    assert done_collapsed.startswith("▸ ")
    assert "[red]literal[/red]" in done_collapsed

    done_expanded = str(
        _render_thinking_header(
            done=True,
            expanded=True,
            elapsed=1.2,
            chars=30,
            tick=5,
            text="核对端口",
        )
    )
    assert done_expanded.startswith("▾ ") and "[Enter 收起]" in done_expanded


async def test_thinking_block_live_animation_preview_and_collapse(tmp_path):
    """流式思考期:active 类 + 旋转计时推进 + 尾部预览可见;收尾后折叠为单行。"""
    gate = asyncio.Event()

    class _StreamingThinkingBackend(LLMBackend):
        provider = "fake-think"

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            async def _stream():
                yield ReasoningDelta("步骤 1:探测主机连通性\n")
                yield ReasoningDelta("步骤 2:分析 [cyan]banner[/cyan] 特征")
                await gate.wait()
                yield TextDelta("分析完毕。")
                yield Usage(4, 2)

            return _stream()

    app = TuiApp(
        make_config(
            tmp_path,
            [],
            scope=None,
            scope_source="",
            backend=_StreamingThinkingBackend(),
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"hello")
        await pilot.press("enter")

        await wait_for(lambda: len(narrative_blocks(main, ThinkingBlock)) == 1)
        thinking = narrative_blocks(main, ThinkingBlock)[0]
        await wait_for(
            lambda: thinking._tick >= 2
            and thinking.query_one(".thinking-preview").display is True
        )
        assert thinking.done is False
        assert thinking.has_class("active")
        assert "🧠" not in str(thinking.query_one(".thinking-header").content)
        preview_content = str(thinking.query_one(".thinking-preview").content)
        assert "↳ 步骤 2:分析 [cyan]banner[/cyan] 特征" in preview_content

        gate.set()
        await wait_for(lambda: app._final_result is not None and thinking.done)
        await pilot.pause(0.1)
        assert thinking.has_class("done")
        assert not thinking.has_class("active")
        assert thinking.query_one(".thinking-preview").display is False
        assert thinking.size.height <= 2
        header_done = str(thinking.query_one(".thinking-header").content)
        assert header_done.startswith("▸ ") and "🧠" not in header_done

        thinking.action_toggle()
        await pilot.pause(0.05)
        assert thinking.expanded is True
        assert thinking.query_one(".thinking-body").display is True
        assert str(thinking.query_one(".thinking-header").content).startswith("▾ ")


class _SwitchableBackend(LLMBackend):
    provider = "openai_compat"

    def __init__(self, model_name: str = "k3-init", remote: list[str] = ()) -> None:
        self._model = model_name
        self._base_url = "https://example.com/v1"
        self._remote = list(remote)
        self.aclose_calls = 0

    @property
    def model(self) -> str:
        return self._model

    def set_model(self, model: str) -> None:
        cleaned = model.strip()
        if not cleaned:
            raise ValueError("模型名不能为空")
        self._model = cleaned

    async def list_models(self) -> list[str]:
        return list(self._remote)

    async def aclose(self) -> None:
        self.aclose_calls += 1

    def chat(self, messages, tools=None):
        async def _stream():
            yield TextDelta(f"reply from {self._model}")
            yield Usage(2, 1)

        return _stream()


async def test_tui_slash_model_direct_switch_status_and_audit(tmp_path):
    """直接 `/model <id>` 切换后端模型、更新顶栏与审计,终态后拒绝变更。"""
    backend = _SwitchableBackend("k3-init")
    app = TuiApp(
        make_config(
            tmp_path,
            [],
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-init",
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"你好")
        await pilot.press("enter")
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )

        await pilot.press(*"/model gpt-4o-mini")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "模型已切换为") != [])
        assert backend.model == "gpt-4o-mini"
        assert app.config.model_label == "gpt-4o-mini"
        assert "gpt-4o-mini" in str(main.query_one("#sb-left").content)
        assert "gpt-4o-mini" in str(main.query_one("#banner-meta").content)
        assert "gpt-4o-mini" in str(main.query_one("#side-model").render())
        assert any(
            r["kind"] == KIND_MODEL_CHANGED
            and r["payload"]["old_model"] == "k3-init"
            and r["payload"]["new_model"] == "gpt-4o-mini"
            for r in audit_records(app)
        )

        # 终态 run 后 /model 修改被安全拒绝,裸 /model 仅只读展示
        app.active_loop.kill("done")
        await wait_for(lambda: app._final_result is not None)
        await pilot.press(*"/model blocked-model")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "run 已结束,模型不可切换") != []
        )
        assert backend.model == "gpt-4o-mini"

        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "run 已结束,不可切换") != [])


async def test_tui_model_picker_interactive_discovery_custom_and_esc(tmp_path):
    """裸 `/model` 弹出交互选择器:本地/profile/端点发现、自定义输入与 Esc 取消。"""
    from foam.tui.app import save_operator

    home = tmp_path / "home"
    save_operator(home, "nightowl")
    (home / "config.json").write_text(
        json.dumps(
            {
                "operator": "nightowl",
                "profiles": {
                    "k3fast": {
                        "backend": "openai_compat",
                        "model": "k3-turbo",
                        "base_url": "https://example.com/v1",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    backend = _SwitchableBackend("k3-init", remote=["remote-x1"])
    app = TuiApp(
        make_config(
            tmp_path,
            [],
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-init",
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 1)
        card = main.narrative.query_one(ModelPickerCard)
        await wait_for(
            lambda: "端点发现 1 个模型"
            in str(card.query_one("#model-card-status").content)
        )
        assert card.size.height <= 20
        labels = [
            str(item.query_one("Label").content)
            for item in card.query("#model-list > *")
        ]
        assert any("@k3fast" in lbl for lbl in labels)
        assert any("remote-x1" in lbl for lbl in labels)

        # Esc 关闭卡片并归还焦点,不改当前模型
        await pilot.press("escape")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 0)
        assert backend.model == "k3-init"

        # 再次打开并用自定义输入框切换模型
        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 1)
        card2 = main.narrative.query_one(ModelPickerCard)
        custom = card2.query_one("#model-custom-input", Input)
        custom.focus()
        await pilot.press(*"custom-model-9")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 0)
        await wait_for(lambda: notices_containing(main, "模型已切换为") != [])
        assert backend.model == "custom-model-9"
        assert "custom-model-9" in str(main.query_one("#sb-left").content)
        assert "custom-model-9" in str(main.query_one("#banner-meta").content)
        assert "custom-model-9" in str(main.query_one("#side-model").render())

        # 再次打开 /model,先前的 k3-init 保留在「最近使用」可切回
        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 1)
        card3 = main.narrative.query_one(ModelPickerCard)
        await wait_for(lambda: len(list(card3.query("#model-list > *"))) >= 2)
        labels3 = [
            str(item.query_one("Label").content)
            for item in card3.query("#model-list > *")
        ]
        assert any("k3-init" in lbl and "[最近使用]" in lbl for lbl in labels3)


async def test_tui_slash_model_switch_profile_same_and_cross_provider(
    tmp_path, monkeypatch
):
    """支持 `/model @profile` 同后端与跨后端切换,缺 key 时保持现状不崩溃。"""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.json").write_text(
        json.dumps(
            {
                "profiles": {
                    "same_p": {
                        "backend": "openai_compat",
                        "model": "k3-256k",
                        "base_url": "https://example.com/v1",
                    },
                    "claude_p": {
                        "backend": "claude",
                        "model": "claude-sonnet-5",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    backend = _SwitchableBackend("k3-init")
    app = TuiApp(
        make_config(
            tmp_path,
            [],
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-init",
            wait_on_finish=True,
        )
    )
    monkeypatch.delenv("FOAM_ANTHROPIC_API_KEY", raising=False)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"你好")
        await pilot.press("enter")
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )

        # 同后端同 URL profile 直接切模型
        await pilot.press(*"/model @same_p")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "@same_p") != [])
        assert backend.model == "k3-256k"

        # 跨后端 profile 缺 key 时干净报错,不改当前后端
        await pilot.press(*"/model @claude_p")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "切换 profile @claude_p 失败") != []
        )
        assert app.config.backend is backend

        # 补上合成 key 后成功热切换主环后端与顶栏
        monkeypatch.setenv("FOAM_ANTHROPIC_API_KEY", "sk-ant-TESTONLY-000")
        await pilot.press(*"/model @claude_p")
        await pilot.press("enter")
        await wait_for(
            lambda: notices_containing(main, "已切换至 profile @claude_p") != []
        )
        assert app.config.backend.provider == "claude"
        assert app.config.backend.model == "claude-sonnet-5"
        assert app.active_loop._backend is app.config.backend
        assert "claude · claude-sonnet-5" in str(main.query_one("#sb-left").content)
        assert "claude · claude-sonnet-5" in str(main.query_one("#banner-meta").content)
        assert "claude-sonnet-5" in str(main.query_one("#side-model").render())
        assert backend in app._retired_backends


async def test_tui_statusbar_left_center_no_collision_on_narrow_terminal(tmp_path):
    """窄终端(80 列)顶栏左/中/右三区保持清晰间距,避免文字粘连。"""
    backend = _SwitchableBackend("k3.1-pro")
    app = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("ok"), Usage(2, 1)]],
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3.1-pro",
        )
    )
    async with app.run_test(headless=True, size=(80, 30)) as pilot:
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot, objective="hi")
        left = main.query_one("#sb-left")
        center = main.query_one("#sb-center")
        right = main.query_one("#sb-right")
        assert left.region.right < center.region.x
        assert center.region.right < right.region.x


def test_render_3d_and_animated_wordmark_wave_and_bubbles():
    """动态 3D 字标:源自 __app_name__、立体框线投影、微气泡叠加、帧间演进且适宽。"""
    grid = render_3d_wordmark(__app_name__)
    assert len(grid) == GLYPH_ROWS + 1
    assert render_3d_wordmark(__app_name__[:-1] + "Z") != grid

    f0 = render_animated_wordmark(__app_name__, 0)
    f6 = render_animated_wordmark(__app_name__, 6)
    p0 = f0.plain
    p6 = f6.plain
    assert "█" in p0
    assert any(ch in p0 for ch in ("═", "║", "╝"))
    assert any(ch in p0 + p6 for ch in ("·", "°", "∘", "◦"))
    assert f0 != f6 or f0.spans != f6.spans
    assert max(len(line) for line in p0.splitlines()) <= 64

    long_rendered = render_animated_wordmark("LONG-BRAND", 2)
    assert max(len(line) for line in long_rendered.plain.splitlines()) <= 78


class _LandingProbeBackend(_SwitchableBackend):
    def __init__(
        self,
        model_name: str = "k3-init",
        remote: list[str] = ("remote-a", "remote-b"),
        probe_result: ConnectionProbeResult | None = None,
    ) -> None:
        super().__init__(model_name, remote=remote)
        self._probe_result = probe_result or ConnectionProbeResult(
            "verified", "", tuple(remote)
        )
        self.probe_calls = 0

    async def probe_connection(self) -> ConnectionProbeResult:
        self.probe_calls += 1
        return self._probe_result


async def test_tui_default_landing_screen_animated_logo_and_probe(tmp_path):
    """默认 TUIConfig 先展示动效迎宾首屏、推进动画帧并异步完成连通性探测。"""
    from foam.tui.app import LandingScreen

    backend = _LandingProbeBackend("k3-256k", remote=["k3.1-pro", "remote-z"])
    cfg = TUIConfig(
        scope=None,
        scope_source="",
        backend=backend,
        model_label="k3-256k",
        operator="doma",
        engagements_dir=tmp_path / "engagements",
        config_home=tmp_path / "home",
    )
    assert cfg.show_landing is True
    app = TuiApp(cfg)
    async with app.run_test(headless=True, size=(120, 38)):
        await wait_for(lambda: isinstance(app.screen, LandingScreen))
        screen = app.screen
        assert app._main is None
        logo = screen.query_one("#landing-logo", AnimatedWordmark)
        initial_frame = logo.frame
        await wait_for(lambda: logo.frame >= initial_frame + 2)
        await wait_for(lambda: backend.probe_calls == 1)
        await wait_for(
            lambda: "Model connection verified"
            in str(screen.query_one("#landing-probe").content)
        )
        assert app._cached_remote_models == ("k3.1-pro", "remote-z")
        assert "AI-native Kali harness" in str(
            screen.query_one("#landing-tagline").content
        )
        assert f"v{__version__}" in str(screen.query_one("#landing-version").content)
        assert "k3-256k" in str(screen.query_one("#landing-model").render())


async def test_tui_landing_submit_launches_main_and_runs_prompt(tmp_path):
    """迎宾屏输入任务回车无缝进入主屏、停播字标定时器并立即执行首条目标。"""
    from foam.tui.app import LandingScreen, MainScreen

    backend = _LandingProbeBackend("k3-256k", remote=["k3.1-pro"])
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-256k",
            operator="doma",
            targets=("10.0.0.1",),
            engagements_dir=tmp_path / "engagements",
            config_home=tmp_path / "home",
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        await wait_for(lambda: isinstance(app.screen, LandingScreen))
        logo = app.screen.query_one("#landing-logo", AnimatedWordmark)
        assert "10.0.0.1" in str(app.screen.query_one("#landing-targets").content)

        await pilot.press(*"你好")
        await pilot.press("enter")
        await wait_for(
            lambda: isinstance(app.screen, MainScreen) and app._main is not None
        )
        assert logo._timer is None
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )
        echo = narrative_blocks(app._main, NoticeBlock)[0]
        assert echo.content == "❯ 你好"
        assert any(
            r["kind"] == KIND_TARGET_DECLARED
            and r["payload"]["targets"] == ["10.0.0.1"]
            for r in audit_records(app)
        )


async def test_tui_landing_slash_model_and_picker_propagate_to_main(tmp_path):
    """迎宾屏 `/model <id>` 与选择器切换并同步至主屏顶栏/欢迎条/侧栏。"""
    from foam.tui.app import LandingScreen, MainScreen

    backend = _LandingProbeBackend("k3-init", remote=["remote-picked"])
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-init",
            operator="doma",
            engagements_dir=tmp_path / "engagements",
            config_home=tmp_path / "home",
            wait_on_finish=True,
        )
    )
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        await wait_for(lambda: isinstance(app.screen, LandingScreen))
        screen = app.screen

        await pilot.press(*"/model custom-9")
        await pilot.press("enter")
        await wait_for(
            lambda: "custom-9" in str(screen.query_one("#landing-model").render())
        )
        assert isinstance(app.screen, LandingScreen)
        assert backend.model == "custom-9"

        # 裸 /model 在迎宾屏打开选择卡并通过自定义输入切换到 picker-model
        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: len(screen.query(ModelPickerCard)) == 1)
        card = screen.query_one(ModelPickerCard)
        custom = card.query_one("#model-custom-input", Input)
        custom.focus()
        await pilot.press(*"picker-model")
        await pilot.press("enter")
        await wait_for(lambda: len(screen.query(ModelPickerCard)) == 0)
        await wait_for(
            lambda: "picker-model" in str(screen.query_one("#landing-model").render())
        )

        # 回车启动主屏,三处模型显示均已是切换后的 picker-model
        inp = screen.query_one("#landing-input")
        inp.focus()
        await pilot.press(*"go")
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app.screen, MainScreen))
        main = app._main
        await wait_for(lambda: main is not None and main.mounted_event.is_set())
        assert "picker-model" in str(main.query_one("#sb-left").content)
        assert "picker-model" in str(main.query_one("#banner-meta").content)
        assert "picker-model" in str(main.query_one("#side-model").render())


async def test_tui_landing_empty_enter_ctrl_c_and_narrow_80x30_layout(tmp_path):
    """迎宾屏空回车、Ctrl-C 退出与 80x30 窄屏紧凑布局。"""
    from foam.tui.app import LandingScreen, MainScreen

    # 场景 1:80x30 窄终端不裁切 + 带 instruction 时空回车自动开跑
    app1 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_LandingProbeBackend("k3-256k"),
            model_label="k3-256k",
            operator="doma",
            instruction="inspect localhost",
            engagements_dir=tmp_path / "e1",
            config_home=tmp_path / "h1",
            wait_on_finish=True,
        )
    )
    async with app1.run_test(headless=True, size=(80, 30)) as pilot:
        await wait_for(lambda: isinstance(app1.screen, LandingScreen))
        screen = app1.screen
        await pilot.pause(0.15)
        for sel in ("#landing-logo", "#landing-card", "#landing-footer"):
            region = screen.query_one(sel).region
            assert region.x >= 0 and region.right <= 80, (sel, region)
            assert region.y >= 0 and region.bottom <= 30, (sel, region)
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app1.screen, MainScreen))
        await wait_for(
            lambda: app1.active_loop is not None and app1.active_loop.status == "idle"
        )
        echo = narrative_blocks(app1._main, NoticeBlock)[0]
        assert echo.content == "❯ inspect localhost"

    # 场景 2:无 instruction 空回车进空主屏(不自启动 loop)
    app2 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_LandingProbeBackend("k3-256k"),
            model_label="k3-256k",
            operator="doma",
            engagements_dir=tmp_path / "e2",
            config_home=tmp_path / "h2",
            wait_on_finish=True,
        )
    )
    async with app2.run_test(headless=True, size=(120, 38)) as pilot:
        await wait_for(lambda: isinstance(app2.screen, LandingScreen))
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app2.screen, MainScreen))
        await pilot.pause(0.1)
        assert app2.run_handle is None

    # 场景 3:Ctrl-C 干净退出,返回码为 0
    app3 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_LandingProbeBackend("k3-256k"),
            model_label="k3-256k",
            operator="doma",
            engagements_dir=tmp_path / "e3",
            config_home=tmp_path / "h3",
            wait_on_finish=True,
        )
    )
    async with app3.run_test(headless=True, size=(120, 38)) as pilot:
        await wait_for(lambda: isinstance(app3.screen, LandingScreen))
        await pilot.press("ctrl+c")
    assert app3._exit_code() == 0


async def test_tui_two_chinese_sessions_same_day_do_not_collide(tmp_path):
    """同日连续两条不同中文目标(如「你好」与「检查一下本机的网络环境」)不再撞目录报错。"""
    from datetime import UTC, datetime

    eng_dir = tmp_path / "engagements"
    legacy_id = f"{datetime.now(UTC).strftime('%Y%m%d')}-engagement"
    Engagement.create(eng_dir, "你好", engagement_id=legacy_id).close()

    for idx, prompt_text in enumerate(("你好", "检查一下本机的网络环境")):
        app = TuiApp(
            make_config(
                tmp_path,
                [[TextDelta(f"ok-{idx}"), Usage(2, 1)]],
                scope=None,
                scope_source="",
                engagements_dir=eng_dir,
            )
        )
        async with app.run_test(headless=True, size=(140, 40)) as pilot:
            main = await enter_main(app, pilot)
            await pilot.press(*prompt_text)
            await pilot.press("enter")
            await wait_for(lambda cur=app: cur._final_result is not None)
            assert app._final_result.status == "finished"
            assert notices_containing(main, "engagement 创建失败") == []
            assert app.engagement.metadata()["objective"] == prompt_text

    dirs = sorted(p.name for p in eng_dir.iterdir() if p.is_dir())
    assert len(dirs) == 3
    assert legacy_id in dirs


async def test_r31_tui_session_open_denied_card_and_target_only_allows(tmp_path):
    """R31-AC01/AC03/AC05:TUI 下 scope_guard 拒绝越界 session_open 并复用
    ⊘ 护栏拒绝 自动展开卡片(单写 session_op,零转录文件);target_only 下零拦截。"""
    # 1) scope_guard 模式:越界 session_open 被拒绝且卡片自动展开
    denied_script = [
        [
            TextDelta("尝试连接圈外主机。\n"),
            ToolCall(
                id="s-deny",
                name="session_open",
                arguments={"command": "echo ssh root@198.51.100.9"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("被护栏拦截,停止连接。"), Usage(4, 2)],
    ]
    guarded_dir = tmp_path / "guarded"
    guarded_dir.mkdir(parents=True, exist_ok=True)
    app = TuiApp(
        make_config(
            guarded_dir,
            denied_script,
            engagements_dir=guarded_dir / "engagements",
            config_home=guarded_dir / "home",
        )
    )
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main = await enter_main(app, pilot)
        await start_run_and_wait(app, pilot)
        card = narrative_blocks(main, ToolCard)[0]
        assert card.expanded is True
        header = await wait_card_part(card, ".card-header")
        assert header.startswith("⊘") and "护栏拒绝" in header
        assert "198.51.100.9" in header
        body = await wait_card_part(card, ".card-body")
        assert "198.51.100.9" in body
        sessions_dir = app.engagement.paths.outputs / "sessions"
        assert not sessions_dir.exists() or list(sessions_dir.iterdir()) == []
        records = audit_records(app)
        assert not any(
            r["kind"] in ("exec_request", "exec_denied") for r in records
        )
        ops = [r["payload"] for r in records if r["kind"] == "session_op"]
        assert len(ops) == 1
        assert ops[0]["op"] == "session_open"
        assert ops[0]["outcome"] == "denied"
        assert ops[0]["session_id"] is None
        assert ops[0]["violations"] == ["198.51.100.9"]
        assert ops[0]["error"] == "denied_by_scope_guard"

    # 2) target_only 模式(scope=None):session_open 零拦截、零护栏拒绝提示
    target_dir = tmp_path / "target_only"
    target_dir.mkdir(parents=True, exist_ok=True)
    allowed_script = [
        [
            ToolCall(
                id="s-ok",
                name="session_open",
                arguments={"command": "echo 198.51.100.9 ; cat"},
            ),
            Usage(4, 2),
        ],
        [TextDelta("会话正常开启。"), Usage(4, 2)],
    ]
    app2 = TuiApp(
        make_config(
            target_dir,
            allowed_script,
            scope=None,
            scope_source="",
            engagements_dir=target_dir / "engagements",
            config_home=target_dir / "home",
        )
    )
    async with app2.run_test(headless=True, size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        main2 = await enter_main(app2, pilot)
        await start_run_and_wait(app2, pilot)
        card2 = narrative_blocks(main2, ToolCard)[0]
        assert card2.expanded is False
        header2 = await wait_card_part(card2, ".card-header")
        assert header2.startswith("✓") and "已开" in header2
        assert "护栏拒绝" not in header2


async def test_r30a_tui_protected_callback_ports_confirm_card_displays_and_audits(
    tmp_path, monkeypatch
):
    from foam.guard.audit import KIND_CALLBACK_PORTS_AUTHORIZED
    from foam.guard.network import NetworkBoundary

    seen_ports: list[tuple[int, ...]] = []

    class Boundary:
        boundary_id = "fb0123456789ab"
        epoch = 1

        def __init__(self, ports):
            self.callback_ports = tuple(ports)

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "callback_ports": list(self.callback_ports),
                "callback_protocol": "tcp",
            }

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(_scope, *, callback_ports=(), **_kwargs):
        seen_ports.append(tuple(callback_ports))
        return Boundary(callback_ports)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    script = [
        [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(1, 1)],
        [TextDelta("ready"), Usage(1, 1)],
    ]
    config = make_config(
        tmp_path,
        script,
        scope=None,
        scope_source="",
        execution_mode="protected",
        callback_ports=(4444, 8000),
        wait_on_finish=True,
    )
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        assert "回连:TCP 4444,8000" in app.banner_meta
        app.submit_text("仅允许 192.0.2.0/24")
        card = await wait_scope_card(main)
        await wait_for(lambda: not card.query_one("#scope-confirm").disabled)
        ctx_text = str(card.query_one("#scope-card-context").render())
        assert "4444" in ctx_text and "8000" in ctx_text
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.run_handle is not None
            and app.run_handle.loop.status == "idle"
        )
        assert seen_ports == [(4444, 8000)]
        assert "TCP 4444, 8000" in config.backend.calls[1][0].content
        app.submit_text("/scope")
        await pilot.pause(0.1)
        assert any("4444,8000" in n.content for n in notices_containing(main, "回连"))
        app.submit_text("/status")
        await pilot.pause(0.1)
        assert any(
            "4444,8000" in n.content for n in notices_containing(main, "受控回连")
        )
        records = audit_records(app)
        cb_records = [
            r["payload"]
            for r in records
            if r["kind"] == KIND_CALLBACK_PORTS_AUTHORIZED
        ]
        assert len(cb_records) == 1
        assert cb_records[0]["ports"] == [4444, 8000]
        assert cb_records[0]["bound_cidrs"] == ["192.0.2.0/24"]
        assert cb_records[0]["source"] == "tui_confirm"


def test_r30a_tui_main_rejects_legacy_callback_port_and_passes_protected(
    tmp_path, monkeypatch, capsys
):
    from foam.cli import build_parser
    from foam.tui import app as tui_app

    captured = []
    monkeypatch.setattr(tui_app, "run_tui", lambda cfg: captured.append(cfg) or 0)
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://api.example.com/v1")

    parser = build_parser()
    legacy_args = parser.parse_args(["tui", "--allow-callback-port", "4444"])
    rc_legacy = tui_app.main(legacy_args)
    assert rc_legacy == 2
    assert "protected" in capsys.readouterr().err
    assert captured == []

    prot_args = parser.parse_args(
        [
            "tui",
            "--protected",
            "-t",
            "192.0.2.0/24",
            "--allow-callback-port",
            "8000,4444",
        ]
    )
    rc_prot = tui_app.main(prot_args)
    assert rc_prot == 0
    assert len(captured) == 1
    assert captured[0].callback_ports == (4444, 8000)


# ---------------------------------------------------------------------------
# R30-B: protected 冻结期精确主机名/URL host → 固定 IP 绑定与 TUI 确认流
# ---------------------------------------------------------------------------


async def test_r30b_tui_protected_nl_ceremony_resolves_warns_and_blocks_wildcard(
    tmp_path, monkeypatch
):
    import ipaddress

    from foam.guard import host_binding
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED
    from foam.guard.network import NetworkBoundary, NetworkPolicy

    created_policies: list[NetworkPolicy] = []

    class Boundary:
        boundary_id = "fb0123456789ab"
        epoch = 1

        def __init__(self, policy: NetworkPolicy):
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "bound_hosts": [b.as_helper_dict() for b in self.host_bindings],
            }

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(scope, **kw):
        pol = NetworkPolicy.from_scope(scope, **kw)
        created_policies.append(pol)
        return Boundary(pol)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    monkeypatch.setattr(
        host_binding,
        "resolve_hostname_bounded",
        lambda host, **_kw: (ipaddress.IPv4Address("198.51.100.15"),),
    )

    # First NL compile returns wildcard -> confirm disabled; then exact host
    script = [
        [TextDelta('{"rules": ["*.example.com"]}'), Usage(1, 1)],
        [TextDelta('{"rules": ["app.example.com"]}'), Usage(1, 1)],
        [TextDelta("ready"), Usage(1, 1)],
    ]
    config = make_config(
        tmp_path,
        script,
        scope=None,
        scope_source="",
        execution_mode="protected",
        wait_on_finish=True,
    )
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("测试 *.example.com")
        card = await wait_scope_card(main)
        await wait_for(
            lambda: "通配" in str(card.query_one("#scope-card-body").render())
        )
        assert card.query_one("#scope-confirm").disabled

        # Correct to exact hostname
        card.query_one("#scope-correction").value = "仅测试 app.example.com"
        press_card(card, "scope-correct")
        await wait_for(lambda: not card.query_one("#scope-confirm").disabled)
        hosts_text = str(card.query_one("#scope-card-hosts").render())
        assert "app.example.com" in hosts_text
        assert "198.51.100.15/32" in hosts_text
        assert "共享主机" in hosts_text

        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.run_handle is not None
            and app.run_handle.loop.status == "idle"
        )
        assert len(created_policies) == 1
        assert [str(c) for c in created_policies[0].cidrs] == ["198.51.100.15/32"]
        assert "app.example.com" in config.backend.calls[2][0].content

        app.submit_text("/scope")
        await pilot.pause(0.1)
        assert any(
            "198.51.100.15" in n.content for n in notices_containing(main, "主机绑定")
        )
        app.submit_text("/status")
        await pilot.pause(0.1)
        assert any(
            "198.51.100.15" in n.content for n in notices_containing(main, "主机绑定")
        )
        recs = audit_records(app)
        hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
        assert len(hb) == 1
        assert hb[0]["source"] == "tui_confirm"
        assert hb[0]["shared_host_risk_acknowledged"] is True


async def test_r30b_tui_protected_file_requires_host_confirm_and_hot_swap_updates(
    tmp_path, monkeypatch
):
    import ipaddress

    from foam.guard import host_binding
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED
    from foam.guard.network import NetworkBoundary, NetworkPolicy
    from foam.guard.scope import parse_scope

    applied: list[list[str]] = []

    class Boundary:
        boundary_id = "fb223344556677"
        epoch = 1

        def __init__(self, policy: NetworkPolicy):
            self._policy = policy
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "bound_hosts": [b.as_helper_dict() for b in self.host_bindings],
            }

        def retire_generation(self):
            return None

        def apply_scope(self, scope, **kw):
            pol = NetworkPolicy.from_scope(scope, **kw)
            self.epoch += 1
            self._policy = pol
            self.host_bindings = pol.host_bindings
            self.effective_cidrs = pol.cidrs
            applied.append([str(c) for c in pol.cidrs])

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(
        NetworkBoundary,
        "create",
        lambda scope, **kw: Boundary(NetworkPolicy.from_scope(scope, **kw)),
    )
    ip_map = {
        "app.example.com": (ipaddress.IPv4Address("198.51.100.10"),),
        "api.example.com": (ipaddress.IPv4Address("198.51.100.20"),),
    }
    monkeypatch.setattr(
        host_binding,
        "resolve_hostname_bounded",
        lambda host, **_kw: ip_map[host],
    )

    scope_file = tmp_path / "host.scope"
    scope_file.write_text("app.example.com\n", encoding="utf-8")
    script = [
        [TextDelta("initial ok"), Usage(1, 1)],
        [TextDelta('{"rules": ["api.example.com"]}'), Usage(1, 1)],
    ]
    config = make_config(
        tmp_path,
        script,
        scope=parse_scope("app.example.com\n"),
        scope_source=str(scope_file),
        scope_bytes=scope_file.read_bytes(),
        execution_mode="protected",
        pending_host_confirm=True,
        wait_on_finish=True,
    )
    app = TuiApp(config)
    async with app.run_test(headless=True, size=(140, 40)) as pilot:
        main = await enter_main(app, pilot)
        # File flow with unconfirmed hostname MUST open confirm card, NOT auto-start
        app.submit_text("recon app.example.com")
        card = await wait_scope_card(main)
        await wait_for(lambda: not card.query_one("#scope-confirm").disabled)
        assert app.run_handle is None
        hosts_text = str(card.query_one("#scope-card-hosts").render())
        assert "198.51.100.10/32" in hosts_text
        assert "共享主机" in hosts_text
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app.run_handle is not None
            and app.run_handle.loop.status == "idle"
        )

        # Hot-swap via /scope resolves new host & updates boundary
        app.submit_text("/scope 改为仅限 api.example.com")
        card2 = await wait_scope_card(main)
        await wait_for(lambda: not card2.query_one("#scope-confirm").disabled)
        hosts_text2 = str(card2.query_one("#scope-card-hosts").render())
        assert "api.example.com" in hosts_text2 and "198.51.100.20/32" in hosts_text2
        press_card(card2, "scope-confirm")
        await wait_for(lambda: len(applied) == 1)
        assert applied == [["198.51.100.20/32"]]
        recs = audit_records(app)
        hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
        assert [e["action"] for e in hb] == ["confirmed", "updated"]


def test_r30b_tui_main_rejects_legacy_pin_host_and_wildcard_in_protected(
    tmp_path, monkeypatch, capsys
):
    from foam.cli import build_parser
    from foam.tui import app as tui_app

    captured = []
    monkeypatch.setattr(tui_app, "run_tui", lambda cfg: captured.append(cfg) or 0)
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://api.example.com/v1")

    parser = build_parser()
    # 1) legacy rejects --pin-host
    rc_leg = tui_app.main(
        parser.parse_args(["tui", "--pin-host", "app.example.com=198.51.100.10"])
    )
    assert rc_leg == 2
    assert "protected" in capsys.readouterr().err

    # 2) protected rejects wildcard scope file before launching TUI
    wild = tmp_path / "wild.scope"
    wild.write_text("*.example.com\n", encoding="utf-8")
    rc_wild = tui_app.main(
        parser.parse_args(["tui", "--protected", "--scope", str(wild)])
    )
    assert rc_wild == 2
    assert "通配" in capsys.readouterr().err

    # 3) protected -t exact hostname without --pin-host sets pending_host_confirm=True
    rc_host = tui_app.main(
        parser.parse_args(["tui", "--protected", "-t", "app.example.com"])
    )
    assert rc_host == 0
    assert captured[-1].pending_host_confirm is True
    assert captured[-1].host_bindings == ()

    # 4) protected -t exact hostname WITH --pin-host pre-confirms bindings
    rc_pin = tui_app.main(
        parser.parse_args(
            [
                "tui",
                "--protected",
                "-t",
                "app.example.com",
                "--pin-host",
                "app.example.com=198.51.100.10",
            ]
        )
    )
    assert rc_pin == 0
    assert captured[-1].pending_host_confirm is False
    assert captured[-1].host_bindings[0].hostname == "app.example.com"


async def test_r30b_tui_tasks_protected_resume_reconfirms_drift_and_cancel_unlocks(
    tmp_path, monkeypatch
):
    import ipaddress

    from foam.guard import host_binding
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED, AuditLog
    from foam.guard.network import NetworkBoundary, NetworkPolicy
    from foam.state.files import Engagement, acquire_engagement_lock

    created_cidrs: list[list[str]] = []

    class Boundary:
        boundary_id = "fb334455667788"
        epoch = 1

        def __init__(self, policy: NetworkPolicy):
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(scope, **kw):
        pol = NetworkPolicy.from_scope(scope, **kw)
        created_cidrs.append([str(c) for c in pol.cidrs])
        return Boundary(pol)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    monkeypatch.setattr(
        host_binding,
        "resolve_hostname_bounded",
        lambda host, **_kw: (ipaddress.IPv4Address("198.51.100.20"),),
    )

    eng_parent = tmp_path / "engs"
    scope_file = tmp_path / "resume.scope"
    scope_file.write_text("app.example.com\n", encoding="utf-8")
    eng = Engagement.create(
        base_dir=eng_parent,
        objective="TESTONLY TUI protected resume drift",
        scope_path=str(scope_file),
        engagement_id="eng-r30b-resume",
    )
    with AuditLog(eng.paths.audit_jsonl) as log:
        log.append(
            KIND_HOST_BINDINGS_CONFIRMED,
            {
                "action": "confirmed",
                "execution_mode": "protected",
                "boundary_id": "fb000011112222",
                "epoch": 1,
                "scope_digest": "00" * 32,
                "source": "tui_confirm",
                "operator": "nightowl",
                "shared_host_risk_acknowledged": True,
                "bindings": [
                    {
                        "hostname": "app.example.com",
                        "ips": ["198.51.100.10"],
                        "cidrs": ["198.51.100.10/32"],
                        "binding_source": "dns_confirmed",
                        "resolved_at": "2026-12-21T01:00:00+00:00",
                    }
                ],
                "url_ip_hosts": [],
            },
        )
    eng.close()

    # 1) Cancel on drift confirm card -> does NOT launch run and releases lock
    app_cancel = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("should not run"), Usage(1, 1)]],
            scope=None,
            scope_source="",
            execution_mode="protected",
            engagements_dir=eng_parent,
            wait_on_finish=True,
        )
    )
    async with app_cancel.run_test(headless=True, size=(140, 40)):
        err = await app_cancel.resume_task_from_tasks(eng.paths.root)
        assert err is None
        main = app_cancel._main
        card = await wait_scope_card(main)
        await wait_for(lambda: not card.query_one("#scope-confirm").disabled)
        hosts_text = str(card.query_one("#scope-card-hosts").render())
        assert "漂移" in hosts_text
        assert "198.51.100.10" in hosts_text and "198.51.100.20" in hosts_text
        assert "共享主机" in hosts_text
        press_card(card, "scope-cancel")
        await wait_for(lambda: notices_containing(main, "已取消") != [])
        assert app_cancel.run_handle is None
        assert created_cidrs == []
        lock_probe = acquire_engagement_lock(eng.paths.root)
        lock_probe.release()

    # 2) Confirm on drift confirm card -> launches run with new IP 198.51.100.20/32
    app_ok = TuiApp(
        make_config(
            tmp_path,
            [[TextDelta("resumed ok"), Usage(1, 1)]],
            scope=None,
            scope_source="",
            execution_mode="protected",
            engagements_dir=eng_parent,
            wait_on_finish=True,
        )
    )
    async with app_ok.run_test(headless=True, size=(140, 40)):
        err = await app_ok.resume_task_from_tasks(eng.paths.root)
        assert err is None
        main = app_ok._main
        card = await wait_scope_card(main)
        await wait_for(lambda: not card.query_one("#scope-confirm").disabled)
        press_card(card, "scope-confirm")
        await wait_for(
            lambda: app_ok.run_handle is not None
            and app_ok.run_handle.loop.status == "idle"
        )
        assert created_cidrs == [["198.51.100.20/32"]]
        recs = audit_records(app_ok)
        hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
        assert len(hb) == 2
        assert hb[-1]["bindings"][0]["ips"] == ["198.51.100.20"]
