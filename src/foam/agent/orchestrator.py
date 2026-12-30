"""单进程异步子代理池、5 高频角色模板、按需 Skill 注入与风控协调器(R36-B)。

核心契约(严格遵循用户裁定与 AGENTS.md 硬红线):
- **单层扇出**:仅主代理注册 ``spawn_subagent`` / ``list_subagents`` /
  ``message_subagent`` / ``stop_subagent``;子代理工具表结构性硬禁派生工具,
  杜绝 2 层及以上递归派生;
- **不设并发硬上限、不对单个子代理切分独立配额**:全部主/子代理共享同一全局
  ``BudgetLedger``(总轮数/总 token/总墙钟)与同一 ``Scope`` / ``protected`` 边界;
- **按角色轻模型路由**:支持按 ``model_profile``(~/.foam/config.json 白名单) 或
  ``model`` 覆盖路由至轻量模型,缺省直接继承主代理模型与后端实例;
- **按需 Markdown Skill 注入**:仅在派生子代理时按需将对应领域卡片注入该子代理
  干净上下文(Fresh Context),绝不膨胀主代理 prompt;
- **严格分区所有权**:legacy 下每子代理独占 ``scratch/<agent_id>/``,protected 下
  全部主/子代理共享同一 ``ToolExecutor(boundary=boundary)`` 且绝不注入宿主机目录;
  子代理不可写 ``ENGAGEMENT.md``,共享 ``SessionTool`` 按创建者独占并支持
  ``session_handoff``,共享单一串行锁 ``AuditLog``(带 ``agent_id``);
- **风控与原子联动**:内置 provider 429 **全局指数退避协调器**(防并发重试雪崩)、
  单子代理分级干预(``interject``/``pause``/``resume``/``stop``),以及全局
  ``kill``、总预算耗尽与 ``protected`` scope 热换代对全部活跃子代理与进程组的
  原子联动收割。
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from foam.agent.backends.base import LLMBackend
from foam.agent.backends.claude import (
    DEFAULT_BASE_URL as CLAUDE_DEFAULT_BASE_URL,
)
from foam.agent.backends.claude import ClaudeBackend
from foam.agent.backends.openai_compat import OpenAICompatBackend
from foam.agent.budget import BudgetLedger
from foam.agent.loop import (
    DEFAULT_KEEP_RECENT_MESSAGES,
    DEFAULT_MAX_RETRIES,
    FIRST_EVENT_TIMEOUT_SECONDS,
    MAX_RETRY_DELAY_SECONDS,
    AgentLoop,
    RunResult,
    ToolRegistry,
)
from foam.agent.skills import (
    available_skill_names,
    list_skills,
    render_skills_for_prompt,
)
from foam.config import get_profile, load_config, validate_profile_name
from foam.guard.audit import KIND_SUBAGENT_LIFECYCLE, AuditLog
from foam.guard.scope import Scope
from foam.state.files import MAIN_AGENT_ID, Engagement, validate_agent_id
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

if TYPE_CHECKING:
    from foam.events import EventBus

logger = logging.getLogger(__name__)

_ROLE_SLUG_RE = re.compile(r"[^a-z0-9]+")

ORCHESTRATOR_TOOL_NAMES = frozenset(
    {
        "spawn_subagent",
        "list_subagents",
        "message_subagent",
        "stop_subagent",
    }
)


# ---------------------------------------------------------------------------
# 5 个高频预置角色模板(主代理可自由覆盖或自定义任意新角色)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RoleTemplate:
    """子代理角色模板定义(非固定 playbook,仅界定职责焦点与默认参考技能)。"""

    name: str
    title: str
    description: str
    focus_guidance: str
    default_skills: tuple[str, ...] = ()
    default_model_profile: str | None = None


ROLE_TEMPLATES: dict[str, RoleTemplate] = {
    "recon": RoleTemplate(
        name="recon",
        title="攻击面侦察与资产测绘",
        description="负责主机存活、端口服务指纹、子域/目录/API 端点测绘与任务拆解。",
        focus_guidance=(
            "聚焦快速、准确地测绘目标攻击面与服务指纹。优先使用高壁垒扫描工具与轻量"
            "协议探测,把发现的主机/端口实时登记进 state_add_host/state_add_port,"
            "并在共同看板(board_create)拆出待深挖线索卡供其他子代理并行推进。"
        ),
        default_skills=(),
    ),
    "web_auditor": RoleTemplate(
        name="web_auditor",
        title="现代 Web / API 逻辑与注入审计",
        description="负责 Web/API 鉴权越权(BOLA/IDOR/JWT/CORS)、注入与业务逻辑核查。",
        focus_guidance=(
            "聚焦现代 Web 与 HTTP API 攻击面:核对认证/会话/对象级越权、参数注入与"
            "配置缺陷。每次判断以真实请求响应差分与完整落盘证据为准,不把 SPA 伪 200 "
            "或泛错误页误判为漏洞;候选漏洞经 state_add_vuln(unverified) 登记并"
            "更新看板。"
        ),
        default_skills=("web-api-auth", "sqli-blind-waf"),
    ),
    "intranet_ad": RoleTemplate(
        name="intranet_ad",
        title="企业内网与 AD/SMB/Kerberos 枚举",
        description="负责内网主机、SMB 共享、Kerberos/LDAP/AD 实体关系与凭据复用核查。",
        focus_guidance=(
            "聚焦企业内网协议与域环境枚举:优先低噪音盘点 SMB 共享、签名策略、SPN/"
            "AS-REP 与有效凭据作用面,避免触发账户锁定;把发现的主机、端口与凭据及时"
            "写入索引并挂载到共同看板任务卡。"
        ),
        default_skills=("ad-kerberos-smb",),
    ),
    "exploit_pty": RoleTemplate(
        name="exploit_pty",
        title="交互式利用与权限提升",
        description="负责持久 PTY 交互利用、立足点稳固、Linux 提权与会话显式移交。",
        focus_guidance=(
            "聚焦基于已证实线索的交互式利用与权限提升。交互式终端统一经 session_open/"
            "session_send/session_read 操作;拿到高价值交互通道后及时调用 "
            "session_handoff(session_id, 'main', note=...) 移交主代理,严禁擅改 "
            "ENGAGEMENT.md。"
        ),
        default_skills=("linux-privesc",),
    ),
    "verifier": RoleTemplate(
        name="verifier",
        title="证据复核与确定性 PoC 构造",
        description="负责复查候选发现的界内证据、设计正例+等价负对照差分与 PoC 规格。",
        focus_guidance=(
            "聚焦严谨复核现有候选漏洞/凭据的可复现性与证据完整性,补充最小可复现的"
            "正例 + 等价无害负对照(poc_spec_json)及修复建议。严格遵守反自证门:"
            "绝不得尝试把发现直接标为 verified。"
        ),
        default_skills=("poc-repro",),
    ),
}


def get_role_template(role: str) -> RoleTemplate | None:
    """按名称查预置角色模板(大小写不敏感);未命中返回 None(允许自定义角色)。"""
    key = str(role or "").strip().lower()
    return ROLE_TEMPLATES.get(key)


# ---------------------------------------------------------------------------
# Provider 429 / 限流全局指数退避协调器(防高并发子代理重试雪崩)
# ---------------------------------------------------------------------------


@dataclass
class _ProviderBackoffState:
    blocked_until: float = 0.0
    consecutive_hits: int = 0
    last_wave_until: float = 0.0
    last_delay: float = 0.0
    total_hits: int = 0


class RateLimitCoordinator:
    """跨主代理与全部并发子代理共享的 429 全局指数退避协调器。

    - 任一代理遇到 HTTP 429(``RateLimitError``)时调用 :meth:`report_rate_limit`,
      为该 provider 设置共享退避窗口 ``blocked_until``;
    - 同波次内并发到达的多个 429 合并为一次退避波次(不把 8 并发瞬时撞墙错误放大成
      2^8 级暴涨);若退避结束后再次撞 429 则指数翻倍(封顶 ``max_delay``);
    - 所有代理在发起下一次模型请求前调用 :meth:`wait_if_backed_off`,自动对齐到
      全局退避窗口结束后再发请求,避免并发重试雪崩;
    - 任一请求在退避窗口后成功调用 :meth:`report_success` 即清零连续计数。
    """

    def __init__(
        self,
        *,
        base_delay: float = 1.0,
        max_delay: float = MAX_RETRY_DELAY_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Any] = asyncio.sleep,
        event_bus: EventBus | None = None,
        audit: Any | None = None,
        run_id: str = "",
    ) -> None:
        if base_delay <= 0 or max_delay <= 0:
            raise ValueError("base_delay 与 max_delay 必须为正数")
        self._base_delay = float(base_delay)
        self._max_delay = float(max_delay)
        self._monotonic = monotonic
        self._sleep = sleep
        self._event_bus = event_bus
        self._audit = audit
        self._run_id = run_id
        self._states: dict[str, _ProviderBackoffState] = {}

    def attach(
        self,
        *,
        event_bus: EventBus | None = None,
        audit: Any | None = None,
        run_id: str = "",
    ) -> None:
        """补齐未绑定的观测句柄(兼容调用方先构造协调器再注入编排器的用法)。"""
        if self._event_bus is None and event_bus is not None:
            self._event_bus = event_bus
        if self._audit is None and audit is not None:
            self._audit = audit
        if not self._run_id and run_id:
            self._run_id = run_id

    def _state(self, provider: str) -> _ProviderBackoffState:
        key = str(provider or "default").strip().lower() or "default"
        st = self._states.get(key)
        if st is None:
            st = _ProviderBackoffState()
            self._states[key] = st
        return st

    def report_rate_limit(
        self,
        provider: str,
        *,
        retry_after: float | None = None,
        agent_id: str = MAIN_AGENT_ID,
    ) -> float:
        """登记一次 429 限流并计算/推进全局退避窗口,返回本次有效等待秒数。"""
        now = self._monotonic()
        st = self._state(provider)
        st.total_hits += 1

        in_existing_wave = now < st.last_wave_until
        if not in_existing_wave:
            st.consecutive_hits += 1

        if (
            isinstance(retry_after, (int, float))
            and not isinstance(retry_after, bool)
            and math.isfinite(retry_after)
            and retry_after > 0
        ):
            delay = min(float(retry_after), self._max_delay)
        else:
            exp_step = max(0, st.consecutive_hits - 1)
            delay = min(self._base_delay * (2**exp_step), self._max_delay)

        candidate_until = now + delay
        if candidate_until > st.blocked_until:
            st.blocked_until = candidate_until
        if not in_existing_wave:
            st.last_wave_until = st.blocked_until
        else:
            st.last_wave_until = max(st.last_wave_until, st.blocked_until)
        st.last_delay = max(0.0, st.blocked_until - now)

        payload = {
            "provider": provider,
            "trigger_agent_id": agent_id,
            "delay_seconds": round(st.last_delay, 4),
            "consecutive_hits": st.consecutive_hits,
            "total_hits": st.total_hits,
            "deduplicated_wave": in_existing_wave,
        }
        if self._event_bus is not None:
            try:
                self._event_bus.emit_agent_lifecycle(
                    "global_rate_limit_backoff",
                    payload,
                    agent_id=agent_id,
                )
            except Exception as exc:
                logger.warning("发布 global_rate_limit_backoff 事件失败:%s", exc)
        if self._audit is not None:
            try:
                self._audit.append(
                    KIND_SUBAGENT_LIFECYCLE,
                    {
                        "action": "global_rate_limit_backoff",
                        "run_id": self._run_id,
                        **payload,
                    },
                    agent_id=agent_id,
                )
            except TypeError:
                self._audit.append(
                    KIND_SUBAGENT_LIFECYCLE,
                    {
                        "action": "global_rate_limit_backoff",
                        "run_id": self._run_id,
                        **payload,
                    },
                )
            except Exception as exc:
                logger.warning("写入 global_rate_limit_backoff 审计失败:%s", exc)
        return st.last_delay

    async def wait_if_backed_off(
        self, provider: str, *, agent_id: str = MAIN_AGENT_ID
    ) -> float:
        """若该 provider 处于全局退避窗口内,等待至窗口解除;返回实际等待秒数。"""
        waited = 0.0
        while True:
            st = self._state(provider)
            remaining = st.blocked_until - self._monotonic()
            if remaining <= 0:
                return waited
            await self._sleep(remaining)
            waited += remaining

    def report_success(self, provider: str) -> None:
        """请求成功时(若已离开旧退避窗口)重置该 provider 的连续限流计数。"""
        st = self._state(provider)
        if self._monotonic() >= st.blocked_until:
            st.consecutive_hits = 0
            st.last_delay = 0.0

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """返回各 provider 当前退避快照(供 list_subagents 与诊断观测)。"""
        now = self._monotonic()
        out: dict[str, dict[str, Any]] = {}
        for provider, st in sorted(self._states.items()):
            remaining = max(0.0, st.blocked_until - now)
            out[provider] = {
                "active": remaining > 0,
                "remaining_seconds": round(remaining, 3),
                "consecutive_hits": st.consecutive_hits,
                "total_hits": st.total_hits,
            }
        return out


# ---------------------------------------------------------------------------
# 主代理独占编排工具 Schema(子代理工具表硬禁注册)
# ---------------------------------------------------------------------------


def build_orchestrator_tool_schemas() -> list[dict[str, Any]]:
    """构造主代理独占的 4 个子代理编排工具 schema(实时列出内置角色与技能名)。"""
    role_summary = ", ".join(ROLE_TEMPLATES.keys())
    skill_summary = ", ".join(available_skill_names())
    return [
        {
            "name": "spawn_subagent",
            "description": (
                "异步派生一个单层子代理在后台并行执行定向子任务(无并发硬上限、"
                "不切分独立子配额,共享全局总预算与同一 Scope/protected 边界)。"
                f"预置高频角色模板:{role_summary}(也可传任意自定义角色名并用 "
                "role_instructions 覆盖)。内置按需 Markdown Skill:"
                f"{skill_summary}(仅注入该子代理干净上下文,不膨胀主代理 prompt)。"
                "子代理严禁递归派生孙代理,且无权修改 ENGAGEMENT.md。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "task": {
                        "type": "string",
                        "description": "交办给该子代理的清晰任务目标与上下文线索。",
                    },
                    "role": {
                        "type": "string",
                        "default": "recon",
                        "description": (
                            f"子代理角色名(预置:{role_summary};支持任意自定义角色)。"
                        ),
                    },
                    "role_instructions": {
                        "type": ["string", "null"],
                        "description": "可选自定义角色指引(覆盖或补充预置角色职责)。",
                    },
                    "skills": {
                        "type": ["array", "null"],
                        "items": {"type": "string"},
                        "description": (
                            f"按需注入的内置 Markdown Skill 名称列表({skill_summary});"
                            "省略则按预置角色默认注入,传空数组 [] 表示不注入。"
                        ),
                    },
                    "task_card_id": {
                        "type": ["string", "null"],
                        "description": (
                            "可选关联的共同看板任务卡 ID(若该卡为就绪 todo,"
                            "派生时自动以子代理身份原子认领)。"
                        ),
                    },
                    "model_profile": {
                        "type": ["string", "null"],
                        "description": (
                            "可选轻量模型 profile 名(~/.foam/config.json 白名单);"
                            "缺省继承主代理模型。"
                        ),
                    },
                    "model": {
                        "type": ["string", "null"],
                        "description": (
                            "可选同后端模型名覆盖(如 deepseek-flash);缺省继承主模型。"
                        ),
                    },
                    "agent_id": {
                        "type": ["string", "null"],
                        "description": "可选自定义子代理 ID(省略自动生成)。",
                    },
                },
                "required": ["task"],
                "additionalProperties": False,
            },
        },
        {
            "name": "list_subagents",
            "description": (
                "查看全部已派生子代理的实时状态、角色、模型、已注入技能、轮数、"
                "token 消耗与完成摘要;可选 wait_seconds>0 短暂等待任一活跃子代理"
                "状态推进。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": ["string", "null"],
                        "enum": [
                            "running",
                            "paused",
                            "finished",
                            "stopped",
                            "killed",
                            "error",
                            None,
                        ],
                        "description": "可选按状态过滤。",
                    },
                    "wait_seconds": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 30,
                        "default": 0,
                        "description": (
                            "可选等待上限秒数(默认 0 立即返回;>0 时在有活跃子代理"
                            "完成或超时时返回)。"
                        ),
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "message_subagent",
            "description": (
                "对单个指定子代理实施分级干预:插话补充线索(interject)、"
                "暂停(pause)或恢复(resume),不影响其他正常运行的子代理。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "目标子代理 agent_id。",
                    },
                    "action": {
                        "type": "string",
                        "enum": ["interject", "pause", "resume"],
                        "default": "interject",
                        "description": "干预动作:interject / pause / resume。",
                    },
                    "message": {
                        "type": ["string", "null"],
                        "description": "action=interject 时注入该子代理的指示文本。",
                    },
                },
                "required": ["agent_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "stop_subagent",
            "description": (
                "单独停止指定子代理并收割其子进程组与未移交的独占 PTY 会话,"
                "不影响其他正常运行中的子代理及已移交主代理的会话。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "要停止的目标子代理 agent_id。",
                    },
                    "reason": {
                        "type": "string",
                        "default": "",
                        "description": "停止理由(写入审计与事件流)。",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["kill", "finish"],
                        "default": "kill",
                        "description": "kill=立即取消并收割;finish=优雅收口。",
                    },
                },
                "required": ["agent_id"],
                "additionalProperties": False,
            },
        },
    ]


ORCHESTRATOR_TOOL_SCHEMAS: list[dict[str, Any]] = build_orchestrator_tool_schemas()


# ---------------------------------------------------------------------------
# 子代理运行条目与干净上下文构建
# ---------------------------------------------------------------------------


@dataclass
class _SubagentEntry:
    agent_id: str
    role: str
    task_text: str
    skills: tuple[str, ...]
    model_profile: str | None
    model: str
    provider: str
    backend: LLMBackend
    owns_backend: bool
    bash: BashTool
    executor: ToolExecutor
    loop: AgentLoop
    scratch_dir: Path | None
    task_card_id: str | None
    started_mono: float
    task: asyncio.Task[RunResult] | None = None
    result: RunResult | None = None
    ended_mono: float | None = None
    error: str | None = None
    done_event: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def is_active(self) -> bool:
        return self.task is not None and not self.task.done()

    def current_status(self) -> str:
        if self.result is not None:
            return self.result.status
        return self.loop.status

    def to_summary_dict(self, now_mono: float) -> dict[str, Any]:
        end = self.ended_mono if self.ended_mono is not None else now_mono
        summary_text = self.result.summary if self.result is not None else ""
        preview = (
            summary_text[:300] + "…" if len(summary_text) > 300 else summary_text
        )
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "status": self.current_status(),
            "pause_requested": self.loop.pause_requested,
            "active": self.is_active,
            "model": self.model,
            "provider": self.provider,
            "model_profile": self.model_profile,
            "skills": list(self.skills),
            "task_card_id": self.task_card_id,
            "scratch_dir": str(self.scratch_dir) if self.scratch_dir else None,
            "rounds": (
                self.result.rounds
                if self.result is not None
                else self.loop._rounds
            ),
            "input_tokens": (
                self.result.input_tokens
                if self.result is not None
                else self.loop._total_input
            ),
            "output_tokens": (
                self.result.output_tokens
                if self.result is not None
                else self.loop._total_output
            ),
            "elapsed_seconds": round(max(0.0, end - self.started_mono), 2),
            "summary_preview": preview,
            "error": (
                self.result.error if self.result is not None else self.error
            ),
        }


def build_subagent_system_prompt(
    *,
    agent_id: str,
    role: str,
    workdir: Path,
    execution_mode: str,
    guard_enabled: bool,
    scratch_dir: Path | None,
    role_template: RoleTemplate | None,
    role_instructions: str | None = None,
    skills_text: str = "",
    tool_map_text: str = "",
) -> str:
    """构造子代理的干净上下文(Fresh Context) system prompt。

    - 绝不注入主代理长对话或冗余全量历史;
    - 仅在派生该子代理时按需注入对应领域 Markdown Skill 卡片;
    - 明确告知分区所有权边界:独立 scratch、禁写 ENGAGEMENT.md、PTY 独占与移交、
      硬反自证门、禁止递归派生。
    """
    role_title = role_template.title if role_template else role
    focus_parts: list[str] = []
    if role_template is not None:
        focus_parts.append(role_template.focus_guidance)
    if role_instructions and role_instructions.strip():
        focus_parts.append(role_instructions.strip())
    focus_block = "\n".join(focus_parts) or (
        "聚焦主代理交办的定向子任务,用真实工具证据验证假设并回写共同看板与状态索引。"
    )

    if execution_mode == "protected":
        scratch_guidance = (
            "1) 临时工作区:处于 execution_mode=protected 隔离边界内($HOME/$TMPDIR),"
            "共享统一受控网络边界,严禁尝试逃逸或注入宿主机路径;"
        )
    else:
        eff_scratch = scratch_dir or (workdir / "scratch" / agent_id)
        scratch_guidance = (
            f"1) 独占临时工作区:{eff_scratch}(命令默认工作目录与 $FOAM_SCRATCH_DIR)"
            "——全部临时脚本、payload、字典与中间文件只写这里;"
        )

    auth_line = (
        "本任务受代码级 scope 护栏 fail-closed 强约束,与主代理共享同一授权范围;"
        "护栏拒绝的目标绝不绕过。"
        if guard_enabled
        else "请严格聚焦主代理交办的授权目标,不触碰无关第三方资产。"
    )

    sections = [
        (
            f"# 子代理身份\n\n"
            f"- agent_id: `{agent_id}`\n"
            f"- 角色: `{role}`（{role_title}）\n"
            f"- 协作层级: 单层异步子代理（结构性禁止派生孙代理）\n\n"
            f"你由主代理派生,在独立干净上下文中完成定向子任务。只有发出 tool_call "
            f"的动作才会真实发生。{auth_line}"
        ),
        f"# 职责焦点\n\n{focus_block}",
        (
            "# 分区所有权与协作纪律(不可协商)\n\n"
            f"- engagement 目录:{workdir}\n"
            f"  {scratch_guidance}\n"
            "  2) outputs/ 仅由 harness 自动落盘工具输出,禁止手写未登记文件;\n"
            "  3) loot/ 仅放最终战利品文件,写入后须立即调用 state_add_loot 登记。\n"
            "- **ENGAGEMENT.md 仅主代理可写**:你严禁修改、追加或删除 ENGAGEMENT.md,"
            "所有进展与发现统一通过 `board_claim`/`board_update`/`board_create` "
            "共同看板与 `state_add_host`/`state_add_port`/`state_add_vuln`/"
            "`state_add_cred`/`state_add_note`/`state_add_loot` 同步。\n"
            "- **PTY 会话独占与移交**:你经 `session_open` 打开的 PTY 会话默认由你独占;"
            "若获取高价值交互 shell 需主代理接管,必须显式调用 "
            "`session_handoff(session_id, \"main\", note=...)`。\n"
            "- **硬反自证门**:`state_add_vuln`/`state_add_cred` 仅允许标为 "
            "`unverified`/`unknown`,绝不可自称 `verified`。\n"
            "- **共享总预算**:你与主代理及同级子代理共享同一全局总预算,动作请克制精准,"
            "完成后及时更新看板卡片并给出简明证据摘要结束本子任务。"
        ),
    ]
    if skills_text.strip():
        sections.append(skills_text.strip())
    if tool_map_text.strip():
        sections.append(f"# 可用工具地图参考\n\n{tool_map_text.strip()}")
    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# 子模型路由器(按 profile / model 解析,缺省继承主模型)
# ---------------------------------------------------------------------------


BackendFactoryFn = Callable[[str | None, str | None, LLMBackend], LLMBackend]


def default_subagent_backend_factory(
    profile_name: str | None,
    model_name: str | None,
    main_backend: LLMBackend,
    *,
    config_home: Path | None = None,
) -> LLMBackend:
    """按 profile 或 model 解析子代理后端;未指定时直接返回主代理后端实例。"""
    clean_profile = (profile_name or "").strip() or None
    clean_model = (model_name or "").strip() or None
    if clean_profile is None and clean_model is None:
        return main_backend

    if clean_profile is not None:
        err = validate_profile_name(clean_profile)
        if err is not None:
            raise ValueError(f"model_profile 非法: {err}")
        cfg = load_config(config_home or Path.home())
        profile = get_profile(cfg, clean_profile)
        if profile is None:
            raise ValueError(
                f"未找到 profile {clean_profile!r}(请先在 ~/.foam/config.json 保存)"
            )
        backend_kind = profile.get("backend")
        target_model = (
            clean_model
            or profile.get("model")
            or getattr(main_backend, "model", "")
        )
        if not target_model:
            raise ValueError(f"profile {clean_profile!r} 缺少 model")
        base_url = profile.get("base_url")
        if backend_kind == "claude":
            return ClaudeBackend(
                model=target_model,
                base_url=base_url or CLAUDE_DEFAULT_BASE_URL,
            )
        if backend_kind == "openai_compat":
            if not base_url:
                raise ValueError(
                    f"profile {clean_profile!r} 缺少 base_url(openai_compat 必填)"
                )
            return OpenAICompatBackend(
                base_url=base_url,
                model=target_model,
            )
        raise ValueError(
            f"profile {clean_profile!r} 的 backend 类型不支持: {backend_kind!r}"
        )

    # 仅指定 model_name: 若与主后端模型相同直接复用;否则按同 provider/base_url 克隆
    if clean_model is None:
        return main_backend
    if getattr(main_backend, "model", "") == clean_model:
        return main_backend
    if isinstance(main_backend, OpenAICompatBackend):
        return OpenAICompatBackend(
            base_url=main_backend._base_url,
            model=clean_model,
        )
    if isinstance(main_backend, ClaudeBackend):
        return ClaudeBackend(
            model=clean_model,
            base_url=main_backend._base_url,
        )
    raise ValueError(
        f"当前主后端 {type(main_backend).__name__} 不支持按 model={clean_model!r} "
        "克隆子实例;请提供自定义 backend_factory 或使用已保存 model_profile"
    )


# ---------------------------------------------------------------------------
# SubagentOrchestrator:单进程异步单层扇出子代理池
# ---------------------------------------------------------------------------


class SubagentOrchestrator:
    """单进程异步子代理池(无并发上限、不切子配额、共享全局总预算与边界)。"""

    def __init__(
        self,
        *,
        main_backend: LLMBackend,
        engagement: Engagement,
        audit: AuditLog,
        budget: BudgetLedger,
        executor: ToolExecutor,
        index: Index,
        state: StateTool,
        board: BoardTool,
        session: SessionTool | None = None,
        scope: Scope | None = None,
        event_bus: EventBus | None = None,
        rate_limiter: RateLimitCoordinator | None = None,
        backend_factory: BackendFactoryFn | None = None,
        role_model_profiles: Mapping[str, str] | None = None,
        tool_map_text: str = "",
        config_home: Path | None = None,
        parent_run_id: str = "",
        first_event_timeout: float = FIRST_EVENT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        keep_recent_messages: int = DEFAULT_KEEP_RECENT_MESSAGES,
    ) -> None:
        self._main_backend = main_backend
        self._engagement = engagement
        self._audit = audit
        self._budget = budget
        self._executor = executor
        self._index = index
        self._state = state
        self._board = board
        self._session = session
        self._scope = scope
        self._event_bus = event_bus
        self._parent_run_id = parent_run_id
        self._rate_limiter = rate_limiter or RateLimitCoordinator(
            event_bus=event_bus,
            audit=audit,
            run_id=parent_run_id,
        )
        self._rate_limiter.attach(
            event_bus=event_bus,
            audit=audit,
            run_id=parent_run_id,
        )
        self._backend_factory = backend_factory
        self._role_model_profiles = {
            str(k).strip().lower(): str(v).strip()
            for k, v in (role_model_profiles or {}).items()
            if str(k).strip() and str(v).strip()
        }
        self._tool_map_text = tool_map_text
        self._config_home = config_home
        self._first_event_timeout = first_event_timeout
        self._max_retries = max_retries
        self._keep_recent_messages = keep_recent_messages

        self._entries: dict[str, _SubagentEntry] = {}
        self._seq_counter = 0
        self._closed = False
        self._closing_reason = ""
        self._global_paused = False
        self._main_loop: AgentLoop | None = None
        self._any_done_event = asyncio.Event()
        self._kill_all_task: asyncio.Task[dict[str, Any]] | None = None
        self._kill_all_result: dict[str, Any] | None = None

    # ---------- 属性与主环绑定 ----------

    @property
    def rate_limiter(self) -> RateLimitCoordinator:
        return self._rate_limiter

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def subagents(self) -> dict[str, _SubagentEntry]:
        return dict(self._entries)

    def bind_main_loop(self, main_loop: AgentLoop) -> None:
        """绑定主代理 AgentLoop(同步 run_id 与全局预算/停机联动)。"""
        self._main_loop = main_loop
        if not self._parent_run_id:
            self._parent_run_id = main_loop._run_id
            self._rate_limiter._run_id = main_loop._run_id

    def set_main_backend(self, backend: LLMBackend) -> None:
        self._main_backend = backend

    def update_scope(self, scope: Scope | None) -> None:
        """legacy 模式下原子更新池与全部活跃子代理的 scope 引用。"""
        self._scope = scope
        for entry in self._entries.values():
            if entry.is_active:
                entry.loop._scope = scope

    # ---------- 主代理工具唯一派发入口 ----------

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handlers = {
            "spawn_subagent": self.spawn_subagent,
            "list_subagents": self.list_subagents,
            "message_subagent": self.message_subagent,
            "stop_subagent": self.stop_subagent,
        }
        handler = handlers[name]  # 未知工具名属编程错误,直接 KeyError
        if not isinstance(arguments, dict):
            return {"error": "工具参数必须为 JSON 对象"}
        try:
            return await handler(**arguments)
        except (ValueError, KeyError, TypeError) as exc:
            return {"error": str(exc)}

    # ---------- 内部构造辅助 ----------

    def _allocate_agent_id(self, role: str, requested: str | None) -> str:
        if requested is not None and str(requested).strip():
            clean = validate_agent_id(str(requested).strip())
            if clean == MAIN_AGENT_ID:
                raise ValueError("子代理 agent_id 不得使用保留名 'main'")
            if clean in self._entries:
                raise ValueError(f"子代理 agent_id {clean!r} 已存在")
            return clean
        slug = _ROLE_SLUG_RE.sub("-", str(role or "worker").strip().lower()).strip("-")
        slug = (slug or "worker")[:24]
        while True:
            self._seq_counter += 1
            candidate = f"sub-{slug}-{self._seq_counter}"
            if candidate not in self._entries:
                return validate_agent_id(candidate)

    def _resolve_backend(
        self, role: str, model_profile: str | None, model: str | None
    ) -> tuple[LLMBackend, bool, str | None]:
        eff_profile = (model_profile or "").strip() or None
        if eff_profile is None and model is None:
            eff_profile = self._role_model_profiles.get(role.strip().lower())
        main_backend = (
            self._main_loop.backend
            if self._main_loop is not None
            else self._main_backend
        )
        if self._backend_factory is not None:
            chosen = self._backend_factory(eff_profile, model, main_backend)
        else:
            chosen = default_subagent_backend_factory(
                eff_profile,
                model,
                main_backend,
                config_home=self._config_home,
            )
        return chosen, (chosen is not main_backend), eff_profile

    def _build_subagent_registry(
        self,
        *,
        agent_id: str,
        bash: BashTool,
        scratch_dir: Path | None,
    ) -> ToolRegistry:
        registry = ToolRegistry()
        registry.register_module(BASH_TOOL_SCHEMAS, bash.dispatch)
        if self._session is not None:
            sess_view = self._session.for_agent(agent_id, scratch_dir=scratch_dir)
            registry.register_module(SESSION_TOOL_SCHEMAS, sess_view.dispatch)
        registry.register_module(STATE_TOOL_SCHEMAS, self._state.dispatch)
        board_view = self._board.for_agent(agent_id)
        registry.register_module(BOARD_TOOL_SCHEMAS, board_view.dispatch)
        # R37-A: 主环启用 HTTP 证据代理时向子代理开放只读 http_history_query
        http_proxy = getattr(self._main_loop, "_http_proxy", None)
        if http_proxy is not None:
            from foam.tools.http_proxy import HTTP_PROXY_TOOL_SCHEMAS

            registry.register_module(HTTP_PROXY_TOOL_SCHEMAS, http_proxy.dispatch)
        # 结构性红线断言:子代理工具表永久不含任何派生/编排工具(硬禁递归派生)
        forbidden = set(registry.names()) & ORCHESTRATOR_TOOL_NAMES
        if forbidden:  # pragma: no cover - 结构不变量防线
            raise RuntimeError(f"安全不变量破坏:子代理不得注册 {sorted(forbidden)}")
        return registry

    def _emit_lifecycle(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        agent_id: str,
    ) -> None:
        if self._event_bus is not None:
            try:
                self._event_bus.emit_agent_lifecycle(
                    kind, payload, agent_id=agent_id
                )
            except Exception as exc:
                logger.warning("发布子代理生命周期事件失败:%s", exc)

    # ---------- 4 个主代理工具实现 ----------

    async def spawn_subagent(
        self,
        task: str,
        *,
        role: str = "recon",
        role_instructions: str | None = None,
        skills: Sequence[str] | None = None,
        task_card_id: str | None = None,
        model_profile: str | None = None,
        model: str | None = None,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        """异步派生单个子代理(不设并发硬上限、不切分独立配额)。"""
        if self._closed:
            return {
                "spawned": False,
                "error": "子代理池已关闭(run 已收尾/终止),拒绝派生新子代理",
            }
        clean_task = str(task or "").strip()
        if not clean_task:
            return {"spawned": False, "error": "task 不能为空"}
        clean_role = str(role or "recon").strip() or "recon"

        # 共享全局总预算耗尽时拒绝新派生
        budget_stop = self._budget.exhaustion()
        if budget_stop is not None:
            return {
                "spawned": False,
                "error": (
                    f"全局总预算已耗尽({budget_stop['reason']}),拒绝派生新子代理"
                ),
                "stop_reason": budget_stop["reason"],
            }

        role_template = get_role_template(clean_role)
        if skills is None:
            resolved_skills = (
                role_template.default_skills if role_template is not None else ()
            )
        else:
            resolved_skills = tuple(
                str(s).strip().lower() for s in skills if str(s).strip()
            )
        # 按需加载并校验技能名(非法或未知技能名 fail-fast 返回 error dict)
        skills_text = render_skills_for_prompt(resolved_skills)

        allocated_id = self._allocate_agent_id(clean_role, agent_id)
        backend, owns_backend, eff_profile = self._resolve_backend(
            clean_role, model_profile, model
        )

        # 分区执行器:protected 共用主执行器与同一 NetworkBoundary;
        # legacy 为每子代理创建独立 scratch/<agent_id>/
        execution_mode = (
            "protected" if self._executor.boundary is not None else "legacy"
        )
        scratch_dir: Path | None = None
        if execution_mode == "protected":
            sub_executor = self._executor
        else:
            scratch_dir = self._engagement.ensure_scratch_dir(allocated_id)
            proxy_url = getattr(self._executor, "proxy_url", None)
            if proxy_url is not None:
                sub_executor = ToolExecutor(
                    scratch_dir=scratch_dir, proxy_url=proxy_url
                )
            else:
                sub_executor = ToolExecutor(scratch_dir=scratch_dir)

        sub_bash = BashTool(self._engagement.paths.outputs, executor=sub_executor)
        sub_registry = self._build_subagent_registry(
            agent_id=allocated_id,
            bash=sub_bash,
            scratch_dir=scratch_dir,
        )

        # 可选关联看板任务卡:若处于就绪 todo,派生时即以子代理身份原子认领
        claimed_card: dict[str, Any] | None = None
        clean_card_id = (
            str(task_card_id).strip()
            if isinstance(task_card_id, str) and task_card_id.strip()
            else None
        )
        if clean_card_id is not None:
            claim_res = self._board.for_agent(allocated_id).board_claim(
                task_id=clean_card_id
            )
            if claim_res.get("claimed"):
                claimed_card = claim_res.get("card")

        system_prompt = build_subagent_system_prompt(
            agent_id=allocated_id,
            role=clean_role,
            workdir=self._engagement.paths.root,
            execution_mode=execution_mode,
            guard_enabled=self._scope is not None,
            scratch_dir=scratch_dir,
            role_template=role_template,
            role_instructions=role_instructions,
            skills_text=skills_text,
            tool_map_text=self._tool_map_text,
        )

        user_prompt = clean_task
        if claimed_card is not None:
            user_prompt = (
                f"{clean_task}\n\n"
                f"[已为你自动认领共同看板任务卡]\n"
                f"- task_id: {claimed_card['id']}\n"
                f"- title: {claimed_card['title']}\n"
                f"- asset_ref: {claimed_card.get('asset_ref') or '(未指定)'}\n"
                f"- priority: {claimed_card['priority']}\n"
                "完成后请调用 board_update(task_id, status='done'|'failed'|"
                "'blocked', ...) 写回结论与证据引用。"
            )
        elif clean_card_id is not None:
            user_prompt = (
                f"{clean_task}\n\n"
                f"[关联看板任务卡] task_id={clean_card_id}"
                "(请先用 board_list/board_claim 核对当前认领与依赖状态)。"
            )

        run_id = (
            self._main_loop._run_id
            if self._main_loop is not None
            else self._parent_run_id
        )
        sub_loop = AgentLoop(
            backend=backend,
            bash=sub_bash,
            scope=self._scope,
            audit=self._audit,
            workdir=self._engagement.paths.root,
            system_prompt=system_prompt,
            registry=sub_registry,
            event_bus=self._event_bus,
            agent_id=allocated_id,
            session=self._session,
            engagement=self._engagement,
            index=self._index,
            budget=self._budget,
            first_event_timeout=self._first_event_timeout,
            max_retries=self._max_retries,
            keep_recent_messages=self._keep_recent_messages,
            is_subagent=True,
            parent_run_id=run_id,
            role=clean_role,
            rate_limiter=self._rate_limiter,
            on_budget_exhausted=self._handle_subagent_budget_exhausted,
        )
        if self._global_paused:
            sub_loop.pause()

        entry = _SubagentEntry(
            agent_id=allocated_id,
            role=clean_role,
            task_text=clean_task,
            skills=resolved_skills,
            model_profile=eff_profile,
            model=getattr(backend, "model", "") or "",
            provider=getattr(backend, "provider", "unknown"),
            backend=backend,
            owns_backend=owns_backend,
            bash=sub_bash,
            executor=sub_executor,
            loop=sub_loop,
            scratch_dir=scratch_dir,
            task_card_id=clean_card_id,
            started_mono=time.monotonic(),
        )
        self._entries[allocated_id] = entry

        self._emit_lifecycle(
            "subagent_spawned",
            {
                "agent_id": allocated_id,
                "role": clean_role,
                "model": entry.model,
                "provider": entry.provider,
                "model_profile": eff_profile,
                "skills": list(resolved_skills),
                "task_card_id": clean_card_id,
                "execution_mode": execution_mode,
            },
            agent_id=allocated_id,
        )
        entry.task = asyncio.create_task(
            self._run_subagent(entry, user_prompt),
            name=f"foam-subagent-{allocated_id}",
        )

        return {
            "spawned": True,
            "agent_id": allocated_id,
            "role": clean_role,
            "status": "paused" if self._global_paused else "running",
            "model": entry.model,
            "provider": entry.provider,
            "model_profile": eff_profile,
            "skills": list(resolved_skills),
            "task_card_id": clean_card_id,
            "claimed_task_card": claimed_card is not None,
            "scratch_dir": str(scratch_dir) if scratch_dir else None,
            "available_skills": [m.name for m in list_skills()],
        }

    async def _run_subagent(
        self, entry: _SubagentEntry, user_prompt: str
    ) -> RunResult:
        try:
            result = await entry.loop.run(user_prompt)
            entry.result = result
            return result
        except asyncio.CancelledError:
            entry.result = entry.loop._terminal_result or RunResult(
                status="killed",
                summary="",
                rounds=entry.loop._rounds,
                input_tokens=entry.loop._total_input,
                output_tokens=entry.loop._total_output,
                error=self._closing_reason or "子代理被取消",
            )
            return entry.result
        except Exception as exc:
            entry.error = f"子代理异常: {exc!r}"
            entry.result = RunResult(
                status="error",
                summary="",
                rounds=entry.loop._rounds,
                input_tokens=entry.loop._total_input,
                output_tokens=entry.loop._total_output,
                error=entry.error,
            )
            return entry.result
        finally:
            entry.ended_mono = time.monotonic()
            # 清理子代理独占后端(不关闭共享主后端)
            if entry.owns_backend:
                try:
                    await entry.backend.aclose()
                except Exception as exc:
                    logger.warning(
                        "关闭子代理 %s 独立后端异常:%s", entry.agent_id, exc
                    )
            final_status = entry.current_status()
            self._emit_lifecycle(
                f"subagent_{final_status}",
                {
                    "agent_id": entry.agent_id,
                    "role": entry.role,
                    "status": final_status,
                    "rounds": entry.result.rounds if entry.result else 0,
                    "input_tokens": entry.result.input_tokens if entry.result else 0,
                    "output_tokens": entry.result.output_tokens if entry.result else 0,
                    "error": entry.result.error if entry.result else entry.error,
                },
                agent_id=entry.agent_id,
            )
            entry.done_event.set()
            self._any_done_event.set()

    def _handle_subagent_budget_exhausted(self, stop: dict[str, Any]) -> None:
        """任一子代理耗尽全局总预算时,原子级联取消其余活跃子代理并通知主代理。"""
        reason = f"全局预算耗尽({stop.get('reason', 'budget')})"
        self.request_kill_all(reason)
        main = self._main_loop
        if (
            main is not None
            and not main._closing_entered
            and not main._terminal_written
        ):
            main._wall_time_stop = stop
            main._dispatch_stopped = True
            main._wake.set()
            task = main._run_task
            if (
                task is not None
                and not task.done()
                and task is not asyncio.current_task()
            ):
                task.cancel()

    async def list_subagents(
        self,
        *,
        status: str | None = None,
        wait_seconds: float = 0.0,
    ) -> dict[str, Any]:
        """列出全部子代理摘要;wait_seconds > 0 时等待任一活跃子代理结束或超时。"""
        wait_sec = float(wait_seconds or 0.0)
        if wait_sec > 0 and any(e.is_active for e in self._entries.values()):
            self._any_done_event.clear()
            if any(e.is_active for e in self._entries.values()):
                try:
                    await asyncio.wait_for(
                        self._any_done_event.wait(), timeout=min(wait_sec, 30.0)
                    )
                except TimeoutError:
                    pass
        now = time.monotonic()
        items = [e.to_summary_dict(now) for e in self._entries.values()]
        if status is not None:
            norm_status = str(status).strip().lower()
            items = [item for item in items if item["status"] == norm_status]
        active_count = sum(1 for e in self._entries.values() if e.is_active)
        return {
            "subagents": items,
            "count": len(items),
            "total_count": len(self._entries),
            "active_count": active_count,
            "backoff": self._rate_limiter.snapshot(),
        }

    async def message_subagent(
        self,
        agent_id: str,
        *,
        action: str = "interject",
        message: str | None = None,
    ) -> dict[str, Any]:
        """单子代理分级干预:interject / pause / resume(零影响其他子代理)。"""
        entry = self._entries.get(str(agent_id or "").strip())
        if entry is None:
            return {"ok": False, "error": f"未知子代理 agent_id: {agent_id!r}"}
        act = str(action or "interject").strip().lower()
        if act == "interject":
            text = str(message or "").strip()
            if not text:
                return {"ok": False, "error": "interject 需要非空 message"}
            if not entry.is_active:
                return {
                    "ok": False,
                    "error": (
                        f"子代理 {entry.agent_id} 已结束"
                        f"(status={entry.current_status()}),无法插话"
                    ),
                }
            self.interject_subagent(entry.agent_id, text)
            return {
                "ok": True,
                "agent_id": entry.agent_id,
                "action": "interject",
                "status": entry.current_status(),
            }
        if act == "pause":
            self.pause_subagent(entry.agent_id)
            return {
                "ok": True,
                "agent_id": entry.agent_id,
                "action": "pause",
                "pause_requested": entry.loop.pause_requested,
                "status": entry.current_status(),
            }
        if act == "resume":
            self.resume_subagent(entry.agent_id)
            return {
                "ok": True,
                "agent_id": entry.agent_id,
                "action": "resume",
                "pause_requested": entry.loop.pause_requested,
                "status": entry.current_status(),
            }
        return {"ok": False, "error": f"未知干预动作: {action!r}"}

    async def stop_subagent(
        self,
        agent_id: str,
        *,
        reason: str = "",
        mode: str = "kill",
    ) -> dict[str, Any]:
        """单子代理定向停止并收割其子进程组与未移交 PTY 会话(不影响其他子代理)。"""
        entry = self._entries.get(str(agent_id or "").strip())
        if entry is None:
            return {"stopped": False, "error": f"未知子代理 agent_id: {agent_id!r}"}
        clean_reason = str(reason or "").strip() or "stop_subagent"
        clean_mode = str(mode or "kill").strip().lower()
        if clean_mode not in ("kill", "finish"):
            return {"stopped": False, "error": f"未知停止模式: {mode!r}"}

        if entry.is_active:
            if clean_mode == "finish":
                entry.loop.finish(reason=clean_reason)
            else:
                entry.loop.kill(reason=clean_reason)
            if entry.task is not None:
                try:
                    await asyncio.wait_for(asyncio.shield(entry.task), timeout=10.0)
                except TimeoutError:
                    entry.loop.kill(reason=f"{clean_reason}(优雅收口超时强杀)")
                    await asyncio.gather(entry.task, return_exceptions=True)

        # 兜底确保该子代理自有 bash 与未移交 PTY 会话已收割完毕(幂等)
        bash_report = await entry.bash.aclose()
        sess_report = (
            await self._session.close_agent_sessions(entry.agent_id)
            if self._session is not None
            else {"cleanup_status": "ok", "remaining_resources": [], "errors": []}
        )
        drain_report = await entry.loop.drain_job_exits()
        self._emit_lifecycle(
            "subagent_stopped",
            {
                "agent_id": entry.agent_id,
                "mode": clean_mode,
                "reason": clean_reason,
                "status": entry.current_status(),
            },
            agent_id=entry.agent_id,
        )
        return {
            "stopped": True,
            "agent_id": entry.agent_id,
            "mode": clean_mode,
            "status": entry.current_status(),
            "cleanup": {
                "bash": bash_report,
                "session": sess_report,
                "job_exit_drain": drain_report,
            },
        }

    # ---------- 编程/操作员控制面(单子代理与全局联动) ----------

    def interject_subagent(self, agent_id: str, text: str) -> None:
        entry = self._entries[agent_id]
        entry.loop.interject(text)
        self._emit_lifecycle(
            "subagent_interjected",
            {"agent_id": agent_id, "text_chars": len(text)},
            agent_id=agent_id,
        )

    def pause_subagent(self, agent_id: str) -> None:
        entry = self._entries[agent_id]
        entry.loop.pause()
        self._emit_lifecycle(
            "subagent_pause_requested",
            {"agent_id": agent_id, "requested": True},
            agent_id=agent_id,
        )

    def resume_subagent(self, agent_id: str) -> None:
        entry = self._entries[agent_id]
        entry.loop.resume()
        self._emit_lifecycle(
            "subagent_resumed",
            {"agent_id": agent_id, "requested": False},
            agent_id=agent_id,
        )

    def pause_all(self) -> None:
        """全局暂停:暂停全部活跃子代理(新派生子代理亦默认暂停直至恢复)。"""
        self._global_paused = True
        for entry in self._entries.values():
            if entry.is_active:
                entry.loop.pause()

    def resume_all(self) -> None:
        """全局恢复:恢复全部暂停中的子代理。"""
        self._global_paused = False
        for entry in self._entries.values():
            if entry.is_active:
                entry.loop.resume()

    async def wait_subagent(
        self, agent_id: str, *, timeout_seconds: float | None = None
    ) -> RunResult:
        entry = self._entries[agent_id]
        if entry.task is not None:
            if timeout_seconds is None:
                await asyncio.shield(entry.task)
            else:
                await asyncio.wait_for(
                    asyncio.shield(entry.task), timeout=timeout_seconds
                )
        if entry.result is None:
            raise RuntimeError(f"子代理 {agent_id} 尚未产出终态结果")
        return entry.result

    async def wait_all(
        self, *, timeout_seconds: float | None = None
    ) -> dict[str, RunResult]:
        tasks = [e.task for e in self._entries.values() if e.task is not None]
        if tasks:
            gather = asyncio.gather(*tasks, return_exceptions=True)
            if timeout_seconds is None:
                await gather
            else:
                await asyncio.wait_for(gather, timeout=timeout_seconds)
        return {
            aid: entry.result
            for aid, entry in self._entries.items()
            if entry.result is not None
        }

    # ---------- protected Scope 热换代原子联动 ----------

    async def retire_generation(self) -> dict[str, Any]:
        """protected scope 换代前原子冻结全部子代理派发、收割旧代际进程并排空事件。"""
        remaining: list[dict[str, Any]] = []
        errors: list[str] = []
        for entry in self._entries.values():
            entry.loop._dispatch_gate.clear()
            try:
                report = await entry.bash.retire()
                if report:
                    remaining.extend(report.get("remaining_resources", []))
                    errors.extend(report.get("errors", []))
            except Exception as exc:
                errors.append(f"子代理 {entry.agent_id} bash retire 异常: {exc!r}")
            try:
                drain = await entry.loop.drain_job_exits()
                errors.extend(drain.get("errors", []))
            except Exception as exc:
                errors.append(f"子代理 {entry.agent_id} drain 异常: {exc!r}")
        return {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
        }

    def resume_generation(self, new_scope: Scope) -> None:
        """protected scope 换代成功后原子同步新 scope 并放行子代理派发闸。"""
        self._scope = new_scope
        for entry in self._entries.values():
            entry.loop._scope = new_scope
            if self._index is not None:
                entry.bash.on_job_exit = entry.loop._schedule_job_exit
            entry.loop._dispatch_gate.set()

    # ---------- 全局 Kill / 收尾原子收割(零孤儿进程) ----------

    def request_kill_all(self, reason: str = "") -> None:
        """同步发起全局取消信号(可从 main.kill() 或预算触发器立即调用)。"""
        self._closed = True
        if reason and not self._closing_reason:
            self._closing_reason = reason
        for entry in self._entries.values():
            entry.loop._dispatch_gate.set()
            if entry.is_active:
                entry.loop.kill(reason=reason or "global_kill")

    async def kill_all(self, reason: str = "") -> dict[str, Any]:
        """幂等、取消安全地原子取消并收割全部活跃子代理、子进程组与独立后端。"""
        if self._kill_all_result is not None:
            return self._kill_all_result
        self.request_kill_all(reason)
        if self._kill_all_task is None:
            self._kill_all_task = asyncio.ensure_future(self._kill_all_impl(reason))
        while not self._kill_all_task.done():
            try:
                await asyncio.shield(self._kill_all_task)
            except asyncio.CancelledError:
                continue
        return self._kill_all_task.result()

    async def aclose(self) -> dict[str, Any]:
        """RunRuntime.close_run 统一关闭入口(与 kill_all 等价且幂等)。"""
        return await self.kill_all(reason="close_run")

    async def _kill_all_impl(self, reason: str) -> dict[str, Any]:
        self._closed = True
        remaining: list[dict[str, Any]] = []
        errors: list[str] = []

        # 1. 触发全部活跃子代理立即 kill 取消
        active_tasks: list[asyncio.Task[RunResult]] = []
        for entry in self._entries.values():
            entry.loop._dispatch_gate.set()
            if entry.is_active:
                entry.loop.kill(reason=reason or "global_kill")
                if entry.task is not None:
                    active_tasks.append(entry.task)

        # 2. 有界等待全部子代理任务收口(不让异常或超时阻塞后续进程组强杀)
        if active_tasks:
            _done, pending = await asyncio.wait(active_tasks, timeout=8.0)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        # 3. 逐一强制兜底收割每子代理的 BashTool(进程组 SIGKILL)与后台事件排空
        sub_reports: dict[str, Any] = {}
        for aid, entry in self._entries.items():
            try:
                bash_report = await entry.bash.aclose()
            except Exception as exc:
                bash_report = {"cleanup_status": "partial", "errors": [repr(exc)]}
                errors.append(f"子代理 {aid} bash 收割异常: {exc!r}")
            if bash_report:
                remaining.extend(bash_report.get("remaining_resources", []))
                errors.extend(bash_report.get("errors", []))

            if self._session is not None:
                try:
                    sess_report = await self._session.close_agent_sessions(aid)
                    remaining.extend(sess_report.get("remaining_resources", []))
                    errors.extend(sess_report.get("errors", []))
                except Exception as exc:
                    errors.append(f"子代理 {aid} session 收割异常: {exc!r}")

            try:
                drain = await entry.loop.drain_job_exits()
                errors.extend(drain.get("errors", []))
            except Exception as exc:
                errors.append(f"子代理 {aid} job_exit 排空异常: {exc!r}")

            if entry.owns_backend:
                try:
                    await entry.backend.aclose()
                except Exception as exc:
                    errors.append(f"子代理 {aid} 独立后端关闭异常: {exc!r}")

            sub_reports[aid] = {
                "status": entry.current_status(),
                "bash_cleanup": (
                    bash_report.get("cleanup_status", "ok")
                    if isinstance(bash_report, dict)
                    else "ok"
                ),
            }

        result: dict[str, Any] = {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
            "subagents": sub_reports,
        }
        self._kill_all_result = result
        return result
