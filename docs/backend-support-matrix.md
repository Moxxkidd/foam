# Foam LLM 后端支持矩阵（R21-B）

> 原则：严格区分 **离线通过**（`MockTransport` / 本地合成 SSE 契约测试）、**live 通过**（带日期、Foam 版本与真实端点冒烟记录）与 **未验证**（未提供对应环境变量凭据或未在当前版本实跑）。**离线协议通过不等于全提供方 live 支持，历史版本 live 记录不冒充当前版本新跑。**

最后更新：2026-12-29（Foam `0.4.0`，基线 `R21`；`main` 补测 DeepSeek `deepseek-flash` live smoke 通过）

## 1. 按 Provider / Model 的支持现状

| 后端 (`provider`) | 提供方 / 模型 | 离线协议与截断/部分流契约 | 思考流 (`ReasoningDelta`) | Live Smoke 状态（当前 `0.4.0`） | 历史实测 / 核验日期与版本 | 凭据环境变量与边界说明 |
|---|---|---|---|---|---|---|
| `openai_compat` | Kimi K3（`k3` / `k3-256k`，`https://api.kimi.com/coding/v1`） | **离线通过**（流式拼接、部分流零提前/零重复工具派发、`finish_reason=length` 判 `IncompleteResponseError`、缺 `[DONE]` 判 `StreamError`、缺 usage 判 `unknown`、401 回显 key 脱敏） | **离线通过**（`reasoning_content` → `ReasoningDelta`，审计只记 `sha256` + 字符数） | **未验证**（`0.4.0` 当前环境未提供 `FOAM_LLM_API_KEY`，未发起外网调用；历史版本 live 通过见右列） | 历史 live 通过：`2026-08-20`（`0.0.1` WP-03 探针 16 轮，0/8 审核拦截，JSON 合法率 100%）、`2026-08-25`（WP-11 Juice Shop 18 轮）、`2026-08-26`（WP-12 MS2 29 轮）、`2026-09-08`（`0.1.0` HTB Meow 15 轮）；离线最新：`2026-12-28`（`0.4.0`） | `FOAM_LLM_API_KEY` + `FOAM_LLM_BASE_URL`；历史实测归档见 [WP-03](dev-logs/WP-03.md) 与 [战绩表](track-record.md)，不冒充 `0.4.0` 新跑 |
| `claude` | Anthropic Claude（`claude-sonnet-5` 默认及 Extended Thinking 模型，`https://api.anthropic.com`） | **离线通过**（Messages SSE、`stop_reason=max_tokens` 判 `IncompleteResponseError`、缺 `message_stop` 判 `StreamError`、部分流/重复块零工具派发、缺 usage 判 `unknown`、401 回显 key 脱敏） | **离线通过**（`thinking_delta` → `ReasoningDelta`，忽略 `signature_delta`/`redacted_thinking`，与 OpenAI 逐字节同构，审计只记哈希） | **未验证**（未提供 `FOAM_ANTHROPIC_API_KEY`） | 离线最新：`2026-12-28`（`0.4.0`）；live：未验证 | `FOAM_ANTHROPIC_API_KEY`（可选 `FOAM_ANTHROPIC_BASE_URL` / `FOAM_ANTHROPIC_MODEL`） |
| `openai_compat` | DeepSeek（`deepseek-flash` / `DeepSeek-V4.1-Flash` 默认，另列 `deepseek-v4-pro`，`https://api.deepseek.com/v1`） | **离线通过**（复用 `OpenAICompatBackend` 协议契约） | **离线+live 通过**（`deepseek-flash` 实测返回 `reasoning_content` → `ReasoningDelta`） | **`deepseek-flash` live 通过**（`2026-12-29` `0.4.0` 真 Kali 实测：`/models` `verified`、单轮 `echo_smoke` 工具调用+思考流+实测 usage、两轮 tool-call 回传 `smoke-ok` 零报错、零密钥回显）；`deepseek-v4-pro` 未验证 | live 最新：`2026-12-29`（`0.4.0`，`deepseek-flash`，真 Kali）；离线最新：`2026-12-29`（`0.4.0`） | `FOAM_LLM_API_KEY` + `FOAM_LLM_BASE_URL=https://api.deepseek.com/v1`（`DEFAULT_OPENAI_MODEL="deepseek-flash"`） |
| `openai_compat` | GLM（`glm-*` OpenAI 兼容端点） | **离线通过**（复用 `OpenAICompatBackend` 协议契约） | 视上游端点是否返回 `reasoning_content` | **未验证**（未提供凭据） | 离线最新：`2026-12-28`（`0.4.0`）；live：未验证 | `FOAM_LLM_API_KEY` + `FOAM_LLM_BASE_URL` |
| `openai_compat` | OpenRouter（OpenAI 兼容网关） | **离线通过**（含 200 流内 `error` 对象与 `429`/审核关键词映射） | 视上游模型是否返回 `reasoning_content` | **未验证**（未提供凭据） | 离线最新：`2026-12-28`（`0.4.0`）；live：未验证 | `FOAM_LLM_API_KEY` + `FOAM_LLM_BASE_URL` |

## 2. R12 / R21 契约与重试复核索引

| 验收口径 | 对应条款 | 离线证据入口 |
|---|---|---|
| 部分流/半段参数/断线/重复 chunk/token 截断/缺 usage 零提前与零重复工具派发 | `R21-AC01` | `tests/test_backends.py::test_partial_stream_never_yields_tool_call`、`tests/test_loop.py::test_partial_stream_never_executes_tool` |
| Claude Extended Thinking 思考流归一化与审计只记哈希不落明文 | `R21-A` | `tests/test_backends.py::test_claude_thinking_delta_normalizes_and_matches_openai`、`tests/test_loop.py::test_claude_thinking_delta_audit_hash_only_end_to_end` |
| 预算与累计耗时覆盖重试、编译、恢复，且重试退避受墙钟上限约束 | `R21-AC02`（复用 R12） | `tests/test_loop.py::test_budget_includes_compile_retry_resume`、`test_total_budget_blocks_retry`、`test_retry_backoff_bounded_and_wall_time_accumulates`（详见 [R12](items/R12.md)） |
| 鉴权（401/403）、配置缺失、坏请求（400）、审核拒绝与 token 截断绝不循环重试；`Retry-After` 封顶且重试有界 | `R21-AC03` | `tests/test_backends.py::test_401_maps_to_auth_error`、`test_missing_key_raises_config_error`、`test_parse_retry_after_rejects_negative_and_non_finite`；`tests/test_loop.py::test_auth_and_config_errors_never_retry`、`test_non_retryable_moderation_not_retried`、`test_retry_backoff_bounded_and_wall_time_accumulates` |
| 截断响应（`finish_reason=length` / `stop_reason=max_tokens` 与缺 `[DONE]`/`message_stop`）不标成功 | `R21-AC04`（复用 R12） | `tests/test_backends.py::test_token_limit_stop_reason_is_incomplete_error`、`test_missing_terminal_marker_is_truncated_stream`；`tests/test_loop.py::test_token_limit_response_is_error_not_completed_summary`、`test_partial_stream_never_executes_tool` |

## 3. Opt-in Live Smoke 执行方式

默认 `pytest` 与 CI（`.github/workflows/ci.yml`）**绝不启用** `FOAM_BACKEND_LIVE=1`，不会发起真实外网请求或消耗真实 API 额度。

提供对应环境变量凭据后，可在本地显式运行 opt-in live smoke（密钥仅走环境变量，绝不落盘或写入命令历史）：

```bash
# OpenAI 兼容端点（示例：需预先 export FOAM_LLM_API_KEY 与 FOAM_LLM_BASE_URL，可选 FOAM_LLM_MODEL）
FOAM_BACKEND_LIVE=1 .venv/bin/python -m pytest -q tests/test_backends_live.py -k openai_compat -v

# Anthropic Claude 端点（需预先 export FOAM_ANTHROPIC_API_KEY，可选 FOAM_ANTHROPIC_MODEL / FOAM_ANTHROPIC_BASE_URL）
FOAM_BACKEND_LIVE=1 .venv/bin/python -m pytest -q tests/test_backends_live.py -k claude -v
```

无凭据的条目会由 `pytest.skip(...)` 明确报告「未验证」，并保留上表「未验证」状态，绝不静默跳过为通过或以离线模拟冒充。
