"""R21-B: 多后端支持矩阵 opt-in live smoke 与离线契约校验。

默认 pytest 绝不访问真实外网或消耗真实 API 额度：
- ``test_smoke_runner_offline_contract`` 始终离线运行（MockTransport），验证
  smoke 运行器本身记录 Foam 版本、UTC 日期、事件归一化、零密钥回显，且绝不把
  离线模拟标记为 ``live_passed``；
- ``test_live_smoke_openai_compat`` / ``test_live_smoke_claude`` 仅在显式设置
  ``FOAM_BACKEND_LIVE=1`` 且对应环境变量凭据齐备时才触发真实后端冒烟；
  无凭据时明确 skip 并保持支持矩阵中的「未验证」状态，绝不伪造 live 通过。

运行示例（需先设置对应后端环境变量，密钥绝不写入仓库或命令历史）：
    FOAM_BACKEND_LIVE=1 .venv/bin/python -m pytest -q tests/test_backends_live.py -v
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import pytest

from foam import __version__
from foam.agent.backends.base import (
    LLMBackend,
    Message,
    ReasoningDelta,
    TextDelta,
    ToolCall,
    ToolSpec,
    Usage,
)
from foam.agent.backends.claude import DEFAULT_BASE_URL as CLAUDE_DEFAULT_BASE_URL
from foam.agent.backends.claude import ENV_API_KEY as CLAUDE_ENV_KEY
from foam.agent.backends.claude import ClaudeBackend
from foam.agent.backends.openai_compat import ENV_API_KEY as OPENAI_ENV_KEY
from foam.agent.backends.openai_compat import OpenAICompatBackend
from foam.cli import DEFAULT_CLAUDE_MODEL, DEFAULT_OPENAI_MODEL, ENV_BASE_URL, ENV_MODEL

_LIVE_FLAG = "FOAM_BACKEND_LIVE"
_SMOKE_MESSAGES = [
    Message.system("你是自动化连通性冒烟测试助手，请严格按指令执行无害回显。"),
    Message.user(
        "请调用 echo_smoke 工具，参数 text 设为 'ok'，并简短回复 smoke-ok。"
    ),
]
_SMOKE_TOOLS = [
    ToolSpec(
        name="echo_smoke",
        description="无害连通性冒烟回显工具（不会执行任何系统命令）",
        parameters={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    )
]


@dataclass(frozen=True)
class BackendSmokeRecord:
    """单次后端冒烟结果（携带 Foam 版本与 UTC 日期，绝不含密钥）。"""

    provider: str
    model: str
    foam_version: str
    date_utc: str
    mode: str  # "offline_mock" | "live"
    status: str  # "offline_passed" | "live_passed"
    probe_status: str
    saw_text: bool
    saw_reasoning: bool
    saw_tool_call: bool
    usage_status: str


async def run_backend_smoke(
    backend: LLMBackend,
    *,
    mode: str = "live",
    secret_to_check: str = "",
) -> BackendSmokeRecord:
    """对指定后端执行一次轻量探针 + 单轮无害流式调用并返回结构化证据。"""
    if mode not in ("offline_mock", "live"):
        raise ValueError(f"非法 smoke mode: {mode!r}")
    probe = await backend.probe_connection()
    if secret_to_check:
        assert secret_to_check not in probe.detail
    events = []
    async for event in backend.chat(_SMOKE_MESSAGES, _SMOKE_TOOLS):
        events.append(event)
    usages = [ev for ev in events if isinstance(ev, Usage)]
    assert len(usages) == 1
    tool_calls = [ev for ev in events if isinstance(ev, ToolCall)]
    for call in tool_calls:
        assert isinstance(call.arguments, dict)
    texts = [ev.text for ev in events if isinstance(ev, TextDelta)]
    reasonings = [ev.text for ev in events if isinstance(ev, ReasoningDelta)]
    if secret_to_check:
        assert secret_to_check not in "".join(texts)
        assert secret_to_check not in "".join(reasonings)
    assert texts or tool_calls, "冒烟响应既无文本也无工具调用"
    return BackendSmokeRecord(
        provider=backend.provider,
        model=backend.model or "(unknown)",
        foam_version=__version__,
        date_utc=datetime.now(UTC).strftime("%Y-%m-%d"),
        mode=mode,
        status="live_passed" if mode == "live" else "offline_passed",
        probe_status=probe.status,
        saw_text=bool(texts),
        saw_reasoning=bool(reasonings),
        saw_tool_call=bool(tool_calls),
        usage_status=usages[0].measurement_status,
    )


def _mock_sse(payloads: list) -> httpx.Response:
    body = "".join(
        f"data: {p if isinstance(p, str) else json.dumps(p, ensure_ascii=False)}\n\n"
        for p in payloads
    )
    return httpx.Response(
        200, headers={"content-type": "text/event-stream"}, content=body.encode("utf-8")
    )


@pytest.mark.parametrize("kind", ["openai_compat", "claude"])
async def test_smoke_runner_offline_contract(monkeypatch, kind: str) -> None:
    """离线契约：验证冒烟运行器携带版本/日期且绝不把离线模拟冒充为 live_passed。"""
    fake_oai = "sk-TESTONLY-smoke-oai"
    fake_claude = "sk-ant-TESTONLY-smoke-claude"
    monkeypatch.setenv(OPENAI_ENV_KEY, fake_oai)
    monkeypatch.setenv(CLAUDE_ENV_KEY, fake_claude)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "smoke-model"}]})
        if kind == "openai_compat":
            return _mock_sse(
                [
                    {
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"reasoning_content": "先检查参数"},
                                "finish_reason": None,
                            }
                        ]
                    },
                    {
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "content": "smoke-ok",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "tc-smoke",
                                            "type": "function",
                                            "function": {
                                                "name": "echo_smoke",
                                                "arguments": '{"text": "ok"}',
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ]
                    },
                    {
                        "choices": [],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 6},
                    },
                    "[DONE]",
                ]
            )
        return _mock_sse(
            [
                {
                    "type": "message_start",
                    "message": {"usage": {"input_tokens": 12, "output_tokens": 1}},
                },
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "thinking", "thinking": ""},
                },
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "thinking_delta", "thinking": "先检查参数"},
                },
                {"type": "content_block_stop", "index": 0},
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {"type": "text", "text": ""},
                },
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "text_delta", "text": "smoke-ok"},
                },
                {"type": "content_block_stop", "index": 1},
                {
                    "type": "content_block_start",
                    "index": 2,
                    "content_block": {
                        "type": "tool_use",
                        "id": "tc-smoke",
                        "name": "echo_smoke",
                        "input": {},
                    },
                },
                {
                    "type": "content_block_delta",
                    "index": 2,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": '{"text": "ok"}',
                    },
                },
                {"type": "content_block_stop", "index": 2},
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "tool_use"},
                    "usage": {"output_tokens": 6},
                },
                {"type": "message_stop"},
            ]
        )

    backend: LLMBackend
    if kind == "openai_compat":
        backend = OpenAICompatBackend(
            base_url="http://fake.test/v1",
            model="smoke-model",
            transport=httpx.MockTransport(handler),
        )
        secret = fake_oai
    else:
        backend = ClaudeBackend(
            model="smoke-model",
            base_url="http://fake.test",
            transport=httpx.MockTransport(handler),
        )
        secret = fake_claude
    async with backend:
        record = await run_backend_smoke(
            backend, mode="offline_mock", secret_to_check=secret
        )
    assert record.provider == kind
    assert record.model == "smoke-model"
    assert record.foam_version == __version__
    assert len(record.date_utc) == 10
    assert record.status == "offline_passed"
    assert record.status != "live_passed"
    assert record.probe_status == "verified"
    assert record.saw_text is True
    assert record.saw_reasoning is True
    assert record.saw_tool_call is True
    assert record.usage_status == "measured"


@pytest.mark.skipif(
    os.environ.get(_LIVE_FLAG) != "1",
    reason=(
        "R21 后端 live smoke 默认关闭（不把真实外网调用放进默认 CI）；"
        "显式启用需设置 FOAM_BACKEND_LIVE=1 与对应环境变量凭据"
    ),
)
async def test_live_smoke_openai_compat() -> None:
    """Opt-in live smoke: OpenAI 兼容端点（缺凭据明确标未验证并 skip）。"""
    api_key = os.environ.get(OPENAI_ENV_KEY, "").strip()
    base_url = os.environ.get(ENV_BASE_URL, "").strip()
    if not api_key or not base_url:
        pytest.skip(
            f"未配置 {OPENAI_ENV_KEY} 或 {ENV_BASE_URL}，"
            "openai_compat live 状态为未验证"
        )
    model = os.environ.get(ENV_MODEL, "").strip() or DEFAULT_OPENAI_MODEL
    async with OpenAICompatBackend(base_url=base_url, model=model) as backend:
        record = await run_backend_smoke(
            backend, mode="live", secret_to_check=api_key
        )
    assert record.status == "live_passed"
    assert record.foam_version == __version__


@pytest.mark.skipif(
    os.environ.get(_LIVE_FLAG) != "1",
    reason=(
        "R21 后端 live smoke 默认关闭（不把真实外网调用放进默认 CI）；"
        "显式启用需设置 FOAM_BACKEND_LIVE=1 与对应环境变量凭据"
    ),
)
async def test_live_smoke_claude() -> None:
    """Opt-in live smoke: Anthropic Claude 端点（缺凭据明确标未验证并 skip）。"""
    api_key = os.environ.get(CLAUDE_ENV_KEY, "").strip()
    if not api_key:
        pytest.skip(f"未配置 {CLAUDE_ENV_KEY}，claude live 状态为未验证")
    model = os.environ.get("FOAM_ANTHROPIC_MODEL", "").strip() or DEFAULT_CLAUDE_MODEL
    base_url = (
        os.environ.get("FOAM_ANTHROPIC_BASE_URL", "").strip()
        or CLAUDE_DEFAULT_BASE_URL
    )
    async with ClaudeBackend(model=model, base_url=base_url) as backend:
        record = await run_backend_smoke(
            backend, mode="live", secret_to_check=api_key
        )
    assert record.status == "live_passed"
    assert record.foam_version == __version__
