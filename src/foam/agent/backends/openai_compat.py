"""OpenAI 兼容端点万能适配(chat/completions SSE 流式)。

适配目标:Kimi K3(优先实测)、DeepSeek、GLM、OpenRouter 等一切实现了
OpenAI chat/completions 流式协议的端点。`base_url`/`model` 由调用方配置,
API key 只从环境变量读取(默认 `FOAM_LLM_API_KEY`)。

要点:
- `stream_options.include_usage` 默认开启以取回流末 usage;个别端点不认
  该字段时可构造时传 `include_usage=False` 关闭(Usage 事件仍会产出,
  缺失字段保留 None/unknown)。
- assistant 历史消息的 `content` 在携带 tool_calls 时按 OpenAI 惯例置
  null;`extra_body` 可附加 provider 特有参数(如 temperature)。
- 思考型模型(K3 等)流式 delta 里的 `reasoning_content` 解析为
  ReasoningDelta 事件(WP-09);端点不上报该字段时行为与此前完全一致。
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import Any

import httpx

from foam.agent.backends.base import (
    BackendEvent,
    ConnectionProbeResult,
    IncompleteResponseError,
    LLMBackend,
    MalformedToolCallError,
    Message,
    ModerationError,
    RateLimitError,
    ReasoningDelta,
    StreamError,
    TextDelta,
    ToolCall,
    ToolSpec,
    Usage,
    default_timeout,
    iter_sse_data,
    looks_like_moderation,
    map_http_error,
    map_transport_error,
    parse_retry_after,
    parse_tool_arguments,
    probe_models_endpoint,
    redact_secret,
    require_env_key,
)

ENV_API_KEY = "FOAM_LLM_API_KEY"


class _ToolCallBuilder:
    """把 OpenAI 流式 tool_calls 片段(index 定位)拼成完整帧。"""

    def __init__(self) -> None:
        self._id: str = ""
        self._name_parts: list[str] = []
        self._arg_parts: list[str] = []

    def feed(self, fragment: Mapping[str, Any], *, provider: str) -> str | None:
        new_id: str | None = None
        frag_id = fragment.get("id")
        if frag_id:
            frag_id_str = str(frag_id)
            if self._id:
                raise StreamError(
                    f"[{provider}] 工具调用流出现重复 id={frag_id_str!r}",
                    provider=provider,
                )
            self._id = frag_id_str
            new_id = frag_id_str
        function = fragment.get("function") or {}
        if function.get("name"):
            self._name_parts.append(str(function["name"]))
        if function.get("arguments"):
            self._arg_parts.append(str(function["arguments"]))
        return new_id

    def build(self, *, provider: str) -> ToolCall:
        call_id = self._id
        name = "".join(self._name_parts)
        raw = "".join(self._arg_parts)
        return ToolCall(
            id=call_id,
            name=name,
            arguments=parse_tool_arguments(
                raw, name=name, call_id=call_id, provider=provider
            ),
        )


class OpenAICompatBackend(LLMBackend):
    """OpenAI 兼容端点后端。"""

    provider = "openai_compat"

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        env_key: str = ENV_API_KEY,
        include_usage: bool = True,
        extra_body: Mapping[str, Any] | None = None,
        timeout: httpx.Timeout | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        # base_url 按 OpenAI 生态惯例包含版本路径,如
        # https://api.moonshot.cn/v1;此处只拼接端点相对路径。
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._include_usage = include_usage
        self._extra_body = dict(extra_body or {})
        self._api_key = require_env_key(env_key, provider=self.provider)
        self._client = httpx.AsyncClient(
            timeout=timeout or default_timeout(), transport=transport
        )

    @property
    def model(self) -> str:
        return self._model

    def set_model(self, model: str) -> None:
        cleaned = model.strip()
        if not cleaned:
            raise ValueError("模型名不能为空")
        self._model = cleaned

    async def probe_connection(self) -> ConnectionProbeResult:
        """轻量探测 OpenAI 兼容 `/models` 端点连通性并顺带读取可用模型 id。"""
        return await probe_models_endpoint(
            self._client,
            f"{self._base_url}/models",
            {"Authorization": f"Bearer {self._api_key}"},
        )

    async def list_models(self) -> list[str]:
        """探测 OpenAI 兼容 `/models` 接口可用模型 id;异常静默返回空列表。"""
        return list((await self.probe_connection()).models)

    async def aclose(self) -> None:
        await self._client.aclose()

    # ---- 请求构造 -----------------------------------------------------

    def _build_payload(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec] | None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [self._message_to_openai(m) for m in messages],
            "stream": True,
        }
        if self._include_usage:
            payload["stream_options"] = {"include_usage": True}
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]
        payload.update(self._extra_body)
        return payload

    @staticmethod
    def _message_to_openai(message: Message) -> dict[str, Any]:
        if message.role in ("system", "user"):
            return {"role": message.role, "content": message.content}
        if message.role == "assistant":
            data: dict[str, Any] = {
                "role": "assistant",
                # 携带 tool_calls 时 OpenAI 惯例 content 为 null
                "content": message.content or None,
            }
            if message.tool_calls:
                data["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.name,
                            "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                        },
                    }
                    for tc in message.tool_calls
                ]
            return data
        # role == "tool"
        return {
            "role": "tool",
            "tool_call_id": message.tool_call_id,
            "content": message.content,
        }

    # ---- 流式会话 -----------------------------------------------------

    async def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] | None = None,
    ) -> AsyncIterator[BackendEvent]:
        payload = self._build_payload(messages, tools)
        headers = {"Authorization": f"Bearer {self._api_key}"}
        url = f"{self._base_url}/chat/completions"
        try:
            async with self._client.stream(
                "POST", url, json=payload, headers=headers
            ) as response:
                if response.status_code != 200:
                    body = (await response.aread()).decode("utf-8", "replace")
                    raise map_http_error(
                        response.status_code,
                        redact_secret(body, self._api_key),
                        provider=self.provider,
                        retry_after=parse_retry_after(
                            response.headers.get("retry-after")
                        ),
                    )
                async for event in self._parse_stream(response):
                    yield event
        except httpx.TransportError as exc:
            raise map_transport_error(exc, provider=self.provider) from exc

    async def _parse_stream(
        self, response: httpx.Response
    ) -> AsyncIterator[BackendEvent]:
        builders: dict[int, _ToolCallBuilder] = {}
        order: list[int] = []
        seen_tool_ids: set[str] = set()
        usage = Usage()
        saw_terminal_marker = False
        saw_finish_reason = False
        token_limit_stop = False
        async for data in iter_sse_data(response):
            if data == "[DONE]":
                saw_terminal_marker = True
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError as exc:
                raise StreamError(
                    f"[{self.provider}] 无法解析的流式数据块:"
                    f" {redact_secret(data[:200], self._api_key)!r}",
                    provider=self.provider,
                ) from exc

            # 部分端点(如 OpenRouter)在 200 流内返回 error 对象
            stream_error = chunk.get("error")
            if stream_error:
                self._raise_stream_error(stream_error)

            for choice in chunk.get("choices") or []:
                delta = choice.get("delta") or {}
                reasoning = delta.get("reasoning_content")
                if reasoning:
                    # 思考型模型(K3 等)的思考增量;与正文分离(WP-09)
                    yield ReasoningDelta(text=str(reasoning))
                content = delta.get("content")
                if content:
                    yield TextDelta(text=str(content))
                tool_fragments = delta.get("tool_calls") or []
                if tool_fragments and saw_finish_reason:
                    raise StreamError(
                        f"[{self.provider}] finish_reason 之后收到重复 tool_calls 块",
                        provider=self.provider,
                    )
                for fragment in tool_fragments:
                    index = int(fragment.get("index", 0))
                    builder = builders.get(index)
                    if builder is None:
                        builder = builders[index] = _ToolCallBuilder()
                        order.append(index)
                    new_id = builder.feed(fragment, provider=self.provider)
                    if new_id is not None:
                        if new_id in seen_tool_ids:
                            raise StreamError(
                                f"[{self.provider}] 工具调用流出现重复 id={new_id!r}",
                                provider=self.provider,
                            )
                        seen_tool_ids.add(new_id)
                finish_reason = choice.get("finish_reason")
                if finish_reason:
                    saw_finish_reason = True
                if finish_reason == "length":
                    token_limit_stop = True
                elif finish_reason == "content_filter":
                    raise ModerationError(
                        f"[{self.provider}] provider 审核拦截:"
                        " finish_reason=content_filter",
                        provider=self.provider,
                    )

            chunk_usage = chunk.get("usage")
            if chunk_usage:
                prompt_tokens = chunk_usage.get("prompt_tokens")
                completion_tokens = chunk_usage.get("completion_tokens")
                usage = Usage(
                    input_tokens=(
                        int(prompt_tokens) if prompt_tokens is not None else None
                    ),
                    output_tokens=(
                        int(completion_tokens)
                        if completion_tokens is not None
                        else None
                    ),
                )

        if token_limit_stop:
            yield usage
            raise IncompleteResponseError(
                f"[{self.provider}] 响应因 finish_reason=length 而不完整",
                provider=self.provider,
            )
        if not saw_terminal_marker:
            yield usage
            raise StreamError(
                f"[{self.provider}] 流在 [DONE] 前结束，响应截断",
                provider=self.provider,
            )
        try:
            built_calls = [
                builders[index].build(provider=self.provider) for index in order
            ]
        except MalformedToolCallError:
            yield usage
            raise
        for call in built_calls:
            yield call
        yield usage

    def _raise_stream_error(self, error: Any) -> None:
        text = (
            error if isinstance(error, str) else json.dumps(error, ensure_ascii=False)
        )
        text = redact_secret(text, self._api_key)
        if looks_like_moderation(text):
            raise ModerationError(
                f"[{self.provider}] provider 审核拦截: {text[:500]}",
                provider=self.provider,
            )
        code = error.get("code") if isinstance(error, Mapping) else None
        if code == 429:
            raise RateLimitError(
                f"[{self.provider}] 限流: {text[:500]}", provider=self.provider
            )
        raise StreamError(
            f"[{self.provider}] 流内错误: {text[:500]}", provider=self.provider
        )
