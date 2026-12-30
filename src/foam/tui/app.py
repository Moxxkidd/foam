"""TUI 应用与启动约定(WP-09):迎宾屏(纯呼号门)→ 主界面。

启动约定(WP-10 的 ``foam tui`` 子命令占位即按此接线)::

    # cli.py _cmd_tui:from foam.tui.app import main as tui_main
    raise SystemExit(main(args))   # args 携带 --scope/--backend/--model 等

- 呼号门(Q1):scope/backend 都来自 CLI 参数,迎宾屏只收操作员呼号;
  objective = 主界面输入框首条消息,loop 此前不启动、engagement 目录此前不建。
- 呼号去向(D1):engagement.json ``operator`` 字段 + loop 的 operator_interject
  审计载荷;另存 ``~/.foam/config.json``,下次启动预填。
- 生命周期:首条消息时建 Engagement(WP-06)→ AuditLog(scope_loaded)→
  loop_factory 装配 → asyncio 任务跑 loop;退出时若 run 在活动先 kill
  (走 loop 的正常清理:杀 job/写 kill_switch 审计),再收 backend/会话。
- 连续对话(WP-09 更正当 2026-08-24):``TUIConfig.wait_on_finish`` 默认
  True——模型终答后 loop 转 idle 待命(不收尾、不写 run_finished),
  输入框普通文本经 ``loop.interject`` 唤醒续段;顶栏显「待命」,
  placeholder 随之切换。真终态(stopped/killed/error)的「run 已结束」提示
  只发一次,placeholder 更新在一处。
- WP-14c scope 确认仪式(定案 Q5/D8/D9):``config.scope is None`` 时首条
  消息承载 objective+NL scope → 仪式 worker 两段结构(编译 → 确认卡 →
  冻结,完成后才调既有 ``start_run``);engagement 在首条消息到达即建。
  ``/scope`` 裸命令只读展示,带参经同一仪式热换。R11-B 起 legacy 仍只换
  护栏引用;protected 等待 ``loop.replace_scope`` 完成旧代际收割与规则
  换代后才更新 TUI 引用并显示成功。file 流零仪式照旧,链上
  ``scope_loaded`` 后补 ``scope_confirmed(source="file")``。
- R11-B 执行模式:CLI 必须显式选择 protected/legacy;protected 为
  Bash/PTY 装配共享 boundary,失败不回退;legacy 明示能力限制。
- R02-C(2026-10-06,file 流开跑前预备,E07 收口):
  ``_prepare_file_run_engagement`` 与 NL 侧预备对称——``start_run`` 前
  同一同步块建/开 engagement 并写动态段,首轮上下文即含真实规则;
  ``main()`` 单次读盘把 scope 字节绑进 ``TUIConfig.scope_bytes``,迎宾
  等待期外部文件被改也不二次读盘(改则 start_run 幂等复开对账不符、
  fail-closed 拒绝启动)。
- R03-C(2026-10-06,统一运行时资源关闭,E04 收口):``_run_to_end`` /
  ``action_quit`` / ``_cleanup_resources`` 收敛到 ``foam.runtime.close_run``
  (幂等;真实 run 终态才收口,idle-wake 待命结构性地不收割);finished 置
  mark_closed(D4,与 CLI 对齐),stopped 保持 active 且不冒充目标成功;
  StateTool 的 Index 连接随 run 收口(此前永不关闭);cleanup_pending 上
  叙述流(D2);审计句柄仍在 run 收尾关闭,仪式重开补偿(WP-14c 第二轮
  对抗审查)保留为文档化例外。
- R09(2026-10-12,终态证据):``_run_to_end`` 在 close_run 之后生成
  证据 manifest/结项页(``evidence/manifest-<run_id>.json`` 与
  ``summary-<run_id>.md``,foam.evidence);idle 待命期 run 未终态不产生
  manifest;生成失败只上屏通知,不反转 run 结果。
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import logging
import os
import sqlite3
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.message import Message
from textual.screen import Screen
from textual.widgets import Input, Static
from textual.worker import Worker

from foam import __app_name__, __version__
from foam.agent.backends.base import ConfigError, LLMBackend
from foam.agent.budget import BudgetLedger, BudgetLimits, format_budget
from foam.agent.intent import (
    parse_objective_intent,
    seed_initial_task_board,
)
from foam.agent.loop import (
    DEFAULT_MAX_CONTEXT_TOKENS,
    FIRST_EVENT_TIMEOUT_SECONDS,
    AgentLoop,
    LoopObserver,
    RunResult,
    ToolRegistry,
    estimate_tokens,
)
from foam.agent.orchestrator import (
    ORCHESTRATOR_TOOL_SCHEMAS,
    SubagentOrchestrator,
)
from foam.agent.prompts import (
    build_system_prompt,
    render_scope_section,
)
from foam.agent.scope_compiler import (
    ScopeCompilation,
    ScopeCompileError,
    compile_scope,
    freeze_scope,
    scope_event_payload,
)
from foam.agent.toolmap import render_tool_map, scan_tools
from foam.config import (
    THEME_CHOICES,
    get_profile,
    list_profiles,
    load_config_dir,
    sanitize_url,
    save_config_dir,
    theme_preference,
)
from foam.events import EventBus
from foam.evidence import write_manifest
from foam.guard.audit import (
    KIND_CALLBACK_PORTS_AUTHORIZED,
    KIND_FINDING_VERIFIED,
    KIND_HOST_BINDINGS_CONFIRMED,
    KIND_MODEL_CHANGED,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_SCOPE_UPDATED,
    KIND_TARGET_DECLARED,
    AuditLog,
)
from foam.guard.host_binding import (
    HostBinding,
    extract_scope_hosts,
    format_host_bindings_inline,
    format_host_confirmation_block,
    resolve_scope_host_bindings,
)
from foam.guard.network import (
    CALLBACK_PROTOCOL,
    BoundaryError,
    ExecutionUnsupportedError,
    NetworkBoundary,
    protected_remediation,
)
from foam.guard.scope import Scope, render_canonical_rules, scope_payload
from foam.runtime import (
    RunRuntime,
    cleanup_warning_text,
    close_run,
    merge_cleanup_reports,
)
from foam.state.files import (
    DEFAULT_ENGAGEMENTS_DIR,
    Engagement,
    EngagementLock,
    EngagementLockedError,
    _default_engagement_id,
    _resolve_auto_engagement_id,
    acquire_engagement_lock,
)
from foam.state.heartbeat import HeartbeatWriter
from foam.tasks import (
    DEFAULT_RECENT_ROUNDS,
    ResumePlan,
    ResumePreflightError,
    ResumeRequest,
    prepare_resume,
    validate_tui_workdir_args,
)
from foam.tools.bash import TOOL_SCHEMAS, BashTool
from foam.tools.board import TOOL_SCHEMAS as BOARD_TOOL_SCHEMAS
from foam.tools.board import BoardTool
from foam.tools.browser import (
    BROWSER_TOOL_SCHEMAS,
    BrowserTool,
    is_playwright_available,
)
from foam.tools.execution import ToolExecutor
from foam.tools.http_proxy import HTTP_PROXY_TOOL_SCHEMAS, HttpEvidenceProxy
from foam.tools.output import format_io_error
from foam.tools.session import TOOL_SCHEMAS as SESSION_TOOL_SCHEMAS
from foam.tools.session import SessionTool
from foam.tools.state import TOOL_SCHEMAS as STATE_TOOL_SCHEMAS
from foam.tools.state import StateTool
from foam.tui.appearance import detect_appearance, terminal_appearance
from foam.tui.banner import render_gradient_wordmark
from foam.tui.bridge import (
    ActivityMsg,
    CompressedMsg,
    CorrectionMsg,
    GuardMsg,
    JobExitMsg,
    NarrativeMsg,
    PauseRequestedMsg,
    PhaseMsg,
    RetryMsg,
    StatusMsg,
    ThinkingMsg,
    ToolCallMsg,
    ToolResultMsg,
    TuiObserver,
    tool_call_display,
)
from foam.tui.status_model import (
    ConfirmationOverlay,
    RunStatusProjection,
    TerminalSummaryView,
    build_scope_guard_context,
    build_terminal_summary,
    format_failure_recovery_notice,
    format_status_report,
)
from foam.tui.theme import DARK, LIGHT, palette
from foam.tui.widgets import (
    AnimatedWordmark,
    InputDock,
    KillConfirmBar,
    LandingPromptInput,
    ModelPickerAction,
    ModelPickerCard,
    NarrativeView,
    PromptTextArea,
    ScopeCardAction,
    ScopeConfirmCard,
    ScrollJumpRequested,
    ScrollStatusBar,
    SidebarPane,
    StatusBar,
    TerminalAction,
    TerminalSummaryBar,
    WelcomeBanner,
    summarize_result,
)

logger = logging.getLogger(__name__)

#: 侧栏自动隐藏阈值(D3:终端宽度 <110 列时默认隐藏,F2 唤出)。
SIDEBAR_MIN_WIDTH = 110
#: kill 二次确认的武装时长(超时自动解除,防误触也防卡死)。
KILL_CONFIRM_SECONDS = 5.0
#: 侧栏/预算轮询间隔(秒)。
PANEL_REFRESH_SECONDS = 2.0
#: R20-B 高频常规状态刷新最小合并不抖动窗口(秒;安全/错误事件不进此窗)。
STATUS_REFRESH_MIN_INTERVAL = 0.05
#: R20-B 侧栏异步面板刷新最小合并间隔(秒)。
PANEL_REFRESH_MIN_INTERVAL = 0.25

#: 输入框 placeholder 三态(WP-09 更正当:文案只在这一处定义,状态驱动切换)。
#: run 活动(插话/命令)。
_PLACEHOLDER_RUNNING = "插话进队列,或 / 命令"
#: idle 待命(连续对话:输入即插话唤醒续段)。
_PLACEHOLDER_IDLE = "待命;输入继续,/status 回顾,Ctrl-X kill"
#: 真终态(stopped/killed/error;wait_on_finish 下 finished 不经过此处)。
_PLACEHOLDER_ENDED = "run 已结束;/status 回顾,/exit 或 Ctrl-D/Ctrl-Q 退出"

#: 主环纠正原因的中文标签(叙述流警告块用)。
_CORRECTION_LABELS = {
    "malformed_tool_call": "工具参数非法 JSON:已回灌纠正(连续 3 次将终止 run)",
}

_HELP_TEXT = """斜杠命令(输入 / 有补全):
  /help     本帮助
  /theme    查看当前主题与来源，/theme auto|light|dark 切换并保存
  /tasks    任务列表(新建/恢复/只读查看)
  /findings 只读成果与发现工作台([目标IP];支持过滤/分页/证据与复现查看)
  /verify-finding  操作员核验发现/凭证(<vuln|cred>:<ID> [说明];仅活动持锁会话可用)
  /pause    暂停 agent(当前 turn 跑完后停住)
  /resume   继续运行
  /finish   正常结束当前任务([--grace 秒] [原因];停新派发并出结项摘要)
  /kill     kill switch(二次确认;紧急杀活动 job、写审计)
  /jobs     列出后台 job
  /sessions 列出 PTY 会话(只读;干预请插话,由 agent 经 session_send 操作)
  /status   run 状态、呼号审计用途与索引摘要
  /budget   裸命令=查看总预算;/budget <维度> <N> 显式变更(0=累计不限)
            维度:context / tokens / rounds / wall-time(秒)
  /model    裸命令=打开模型/profile 选择器;/model <id> 或 @<profile> 直接切换
  /target   裸命令=查看目标与指示;/target <t1> [t2...] 设置/更新目标
  /scope    裸命令=查看授权 scope;/scope <描述> 可选启用参数级护栏
  /exit     退出 TUI(若任务仍在跑将触发 kill 并清理)
输入与导航快捷键:
  Enter            显式发送;聚焦卡片/思考块时展开/折叠
  Ctrl+J           插入换行(Shift+Enter/Alt+Enter 同效)
  粘贴(Paste)      多行/斜杠文本仅入草稿缓冲区,绝不自动发送
  Esc              依次取消 kill 武装/收起补全/关弹窗/取消草稿/焦点归位
  Ctrl+R / Ctrl+Z  恢复刚取消的草稿 / 撤销编辑
  ↑/↓ / Alt+↑↓     浏览会话内输入历史(仅内存保存,不写入共享配置)
  Tab / Shift+Tab  在输入框、弹窗与按钮间切换焦点
  Ctrl-X / Ctrl-C  紧急 kill(二次确认,Esc 取消;安全快捷键优先于输入框)
  Ctrl-P           暂停/继续切换
  Ctrl-D / Ctrl-Q  退出 TUI(若任务仍在跑将触发 kill)
  F2               侧栏显隐(终端 <110 列时自动隐藏)
  F4               切换叙述流自动跟随(上翻不强拉到底)
呼号说明: 默认自动解析操作员呼号,仅用于任务元数据与审计链归属(非阻塞门)。
普通文本 = 对话/任务或插话(不重置预算)。"""


# ---------------------------------------------------------------------------
# 启动配置与装配契约
# ---------------------------------------------------------------------------


@dataclass
class TUIConfig:
    """TUI 启动配置:全部由调用方(CLI 子命令)显式装配。

    - ``scope``/``scope_source``:授权范围与来源路径(迎宾屏展示 + 审计)。
      WP-14c 起 ``scope`` 可为 None(定案 D9/D10):None = NL 确认仪式流,
      冻结后赋值、``scope_source`` 置 scope.confirmed 绝对路径;``/scope``
      确认后同步更新(TUI 侧权威引用,AgentLoop 无公开读取面)。file 流照旧
      非 None 零仪式;加载失败应在 CLI 层直接报掉。
    - ``backend``:已构造的后端实例(API key 只走环境变量,本层不接触)。
    - ``model_label``:展示用模型名(迎宾屏/顶栏);空串显示 provider 默认。
    - ``config_home``:本地配置目录(呼号预填),默认 ``~/.foam/``。
    - ``loop_factory``:loop 装配钩子,None 用 :func:`default_loop_factory`
      (与 headless 一致的 exec 层装配);WP-10 挂会话/状态工具时传入自定义
      factory,无需改动本包任何文件。
    - ``wait_on_finish``:传给 loop 的待命开关(WP-09 更正当);TUI 是连续
      对话场景,默认 True——终答转 idle 待命,插话续段;headless 默认
      False 不受影响。
    - ``scope_bytes``(R02-C,单次读盘绑定):main() 加载 scope 时读出的
      原始字节;file 流开跑前预备的 meta/动态段 sha256 一律取它,不二次
      读盘(迎宾等待期外部文件被改不影响已绑定的授权物)。None(旧式
      程序化装配)时退回按 ``scope_source`` 读文件一次,行为与既往一致。
    """

    scope: Scope | None
    scope_source: str
    backend: LLMBackend
    model_label: str = ""
    execution_mode: str = "legacy"
    engagements_dir: str | Path = DEFAULT_ENGAGEMENTS_DIR
    workdir: str | Path | None = None
    initial_screen: str = "landing"
    max_context_tokens: int = DEFAULT_MAX_CONTEXT_TOKENS
    first_event_timeout: float = FIRST_EVENT_TIMEOUT_SECONDS
    max_rounds: int = 0
    max_total_tokens: int = 0
    max_wall_time: float = 0.0
    wait_on_finish: bool = True
    loop_factory: LoopFactory | None = None
    config_home: str | Path | None = None
    scope_bytes: bytes | None = None
    targets: Sequence[str] = ()
    instruction: str = ""
    operator: str = ""
    show_landing: bool = True
    require_welcome: bool = False
    require_scope_ceremony: bool = False
    scope_text: str | None = None
    callback_ports: tuple[int, ...] = ()
    host_bindings: tuple[HostBinding, ...] = ()
    allow_url_ip_hosts: bool = False
    host_bindings_source: str = ""
    pinned_hosts: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    pending_host_confirm: bool = False
    theme: str | None = None
    intent_confirmation_gate: bool = False
    http_proxy: bool = False

    @property
    def home_path(self) -> Path:
        return Path(self.config_home) if self.config_home else Path.home() / ".foam"


@dataclass
class RunContext:
    """首条消息时 TUI 备好的运行环境,交给 loop_factory 装配 AgentLoop。"""

    objective: str
    operator: str
    engagement: Engagement
    audit: AuditLog
    observer: LoopObserver
    config: TUIConfig
    budget: BudgetLedger


@dataclass
class RunHandle:
    """loop_factory 的返回:loop 本体 + 侧栏数据源(可选)与资源句柄。"""

    loop: AgentLoop
    bash: BashTool | None = None
    sessions: Any | None = None  # WP-05 SessionTool;None = 会话层未接线
    orchestrator: Any | None = None  # R36-B:SubagentOrchestrator
    event_bus: Any | None = None  # R34-B/R36:EventBus
    engagement: Engagement | None = None
    state: Any | None = None  # R03:StateTool;统一关闭要关其 Index 连接
    http_proxy: Any | None = None  # R37-A:可选 HTTP 证据代理
    browser: Any | None = None  # R37-B:可选 Playwright 无头浏览器
    boundary: Any | None = None
    heartbeat: Any | None = None  # R13-C:默认 factory 的心跳写入端


LoopFactory = Callable[[RunContext], RunHandle]


def default_loop_factory(ctx: RunContext) -> RunHandle:
    """默认装配:与 headless ``run`` 同构的全工具面(exec/会话/状态 + 工具地图)。

    会话层在此接线(定案 Q5:侧栏只读展示,干预走插话由 agent 操作);
    自定义 factory 可照此 shape 调 ``ToolRegistry.register_module`` 增减工具。
    """
    config = ctx.config
    engagement = ctx.engagement
    boundary = None
    scratch_dir: Path | None = None
    if config.execution_mode == "protected":
        if config.scope is None:
            raise BoundaryError("protected 启动前必须冻结 scope")
        data = config.scope_bytes
        if data is None:
            data = render_canonical_rules(config.scope.rules).encode("utf-8")
        create_kwargs: dict[str, Any] = {
            "digest": hashlib.sha256(data).hexdigest()
        }
        if config.callback_ports:
            create_kwargs["callback_ports"] = config.callback_ports
        if config.host_bindings:
            create_kwargs["host_bindings"] = config.host_bindings
        if config.allow_url_ip_hosts:
            create_kwargs["allow_url_ip_hosts"] = True
        boundary = NetworkBoundary.create(config.scope, **create_kwargs)
        executor = ToolExecutor(boundary=boundary)
    else:
        scratch_dir = engagement.ensure_scratch_dir()
        executor = ToolExecutor(scratch_dir=scratch_dir)
    event_bus: EventBus | None = None
    try:
        bash = BashTool(engagement.paths.outputs, executor=executor)
        session = SessionTool(engagement.paths.outputs / "sessions", executor=executor)
        state = StateTool(engagement)
        event_bus = EventBus(run_id="", events_path=engagement.paths.events_jsonl)
        board = BoardTool(
            state.index, agent_id="main", event_bus=event_bus, audit=ctx.audit
        )
        http_proxy: HttpEvidenceProxy | None = None
        if config.http_proxy:
            if config.execution_mode == "protected":
                raise BoundaryError(
                    "protected 模式禁止启用宿主机 --http-proxy"
                    "(严禁借宿主机代理逃逸隔离 netns)"
                )
            http_proxy = HttpEvidenceProxy(
                engagement.paths.root,
                index=state.index,
                scope=config.scope,
                audit=ctx.audit,
                event_bus=event_bus,
            )
        browser: BrowserTool | None = None
        if config.execution_mode != "protected" and is_playwright_available():
            browser = BrowserTool(
                engagement.paths.root,
                index=state.index,
                scope=config.scope,
                audit=ctx.audit,
                event_bus=event_bus,
                proxy_provider=(lambda: http_proxy.proxy_url) if http_proxy else None,
            )
        registry = ToolRegistry()
        registry.register_module(TOOL_SCHEMAS, bash.dispatch)
        registry.register_module(SESSION_TOOL_SCHEMAS, session.dispatch)
        registry.register_module(STATE_TOOL_SCHEMAS, state.dispatch)
        registry.register_module(BOARD_TOOL_SCHEMAS, board.dispatch)
        if http_proxy is not None:
            registry.register_module(HTTP_PROXY_TOOL_SCHEMAS, http_proxy.dispatch)
        if browser is not None:
            registry.register_module(BROWSER_TOOL_SCHEMAS, browser.dispatch)
        intent = parse_objective_intent(
            ctx.objective,
            targets=config.targets,
            instruction=config.instruction,
            guard_enabled=config.scope is not None,
            execution_mode=config.execution_mode,
        )
        seed_initial_task_board(state.index, intent)
        tool_map_text = render_tool_map(scan_tools(), profile=intent.profile)
        prompt = build_system_prompt(
            workdir=engagement.paths.root,
            tool_map_text=tool_map_text,
            execution_mode=config.execution_mode,
            guard_enabled=config.scope is not None,
            targets=config.targets,
            instruction=config.instruction,
            callback_ports=config.callback_ports,
            host_bindings=config.host_bindings,
            scratch_dir=scratch_dir,
            intent_section=intent.render_prompt_section(),
        )
        orchestrator = SubagentOrchestrator(
            main_backend=config.backend,
            engagement=engagement,
            audit=ctx.audit,
            budget=ctx.budget,
            executor=executor,
            index=state.index,
            state=state,
            board=board,
            session=session,
            scope=config.scope,
            event_bus=event_bus,
            tool_map_text=tool_map_text,
            first_event_timeout=config.first_event_timeout,
        )
        registry.register_module(ORCHESTRATOR_TOOL_SCHEMAS, orchestrator.dispatch)
        heartbeat = HeartbeatWriter(
            engagement.paths.root, run_id="", entry="tui"
        )
        loop = AgentLoop(
            backend=config.backend,
            bash=bash,
            scope=config.scope,
            audit=ctx.audit,
            workdir=engagement.paths.root,
            system_prompt=prompt,
            registry=registry,
            observer=heartbeat.observer(ctx.observer),
            event_bus=event_bus,
            session=session,
            engagement=engagement,
            index=state.index,
            operator=ctx.operator,
            max_context_tokens=config.max_context_tokens,
            first_event_timeout=config.first_event_timeout,
            max_rounds=config.max_rounds,
            wait_on_finish=config.wait_on_finish,
            budget=ctx.budget,
            intent=intent,
            http_proxy=http_proxy,
            browser=browser,
            rate_limiter=orchestrator.rate_limiter,
            orchestrator=orchestrator,
        )
        event_bus.run_id = loop._run_id
        if http_proxy is not None:
            http_proxy.set_scope_provider(lambda: loop._scope)
        if browser is not None:
            browser.set_scope_provider(lambda: loop._scope)
        heartbeat.run_id = loop._run_id
        heartbeat.start()
        return RunHandle(
            loop=loop,
            bash=bash,
            sessions=session,
            orchestrator=orchestrator,
            event_bus=event_bus,
            engagement=engagement,
            state=state,
            http_proxy=http_proxy,
            browser=browser,
            boundary=boundary,
            heartbeat=heartbeat,
        )
    except Exception:
        if event_bus is not None:
            event_bus.close()
        executor.close()
        if boundary is not None:
            boundary.aclose()
        raise


# ---------------------------------------------------------------------------
# 呼号本地配置(D1:~/.foam/config.json,下次启动预填)
# ---------------------------------------------------------------------------

def load_operator(home: Path) -> str:
    """读本地配置里的呼号;任何读取/解析问题都按「无预填」处理。"""
    value = load_config_dir(home).get("operator")
    return value.strip() if isinstance(value, str) else ""


def save_operator(home: Path, operator: str) -> None:
    """合并写入呼号(保留配置里未来可能存在的其他键);文件 0600。"""
    save_config_dir(home, {"operator": operator})


# ---------------------------------------------------------------------------
# 内部消息
# ---------------------------------------------------------------------------


class RunFinishedMsg(Message):
    """run 任务收尾(loop 正常返回;``fatal`` 为自定义 loop 兜底的异常 repr)。"""

    def __init__(
        self,
        result: RunResult | None,
        fatal: str | None,
        cleanup_report: dict[str, Any] | None = None,
        manifest_info: dict[str, Any] | None = None,
    ) -> None:
        super().__init__()
        self.result = result
        self.fatal = fatal
        self.cleanup_report = cleanup_report
        self.manifest_info = manifest_info


# ---------------------------------------------------------------------------
# 迎宾屏(Q1 纯呼号门)
# ---------------------------------------------------------------------------


@dataclass
class WelcomeInfo:
    """迎宾屏展示数据(品牌名只经 __app_name__ 进来,验收 5)。

    ``scope_declared=False``(WP-14c NL 仪式流)时 compose 渲染单行
    「scope 待声明(主界面确认)」,规则计数与 sha 给占位「—」;
    file 流(True)渲染逐字节不变。
    """

    version: str
    backend_label: str
    scope_path: str
    scope_rules: int
    scope_sha: str
    prefill: str
    scope_declared: bool = True


class WelcomeScreen(Screen):
    """全屏迎宾:字标 + 版本 + 后端/scope 状态 + 呼号输入门。"""

    def __init__(self, info: WelcomeInfo) -> None:
        super().__init__()
        self.info = info

    def compose(self) -> ComposeResult:
        with Vertical(id="gate"):
            yield Static(id="wm-logo")
            yield Static(f"v{self.info.version}", id="wm-version")
            if self.info.scope_declared:
                meta_text = (
                    f"后端  {self.info.backend_label}\n"
                    f"scope {self.info.scope_path} · {self.info.scope_rules} 条规则"
                    f" · sha256:{self.info.scope_sha}"
                )
            else:
                # WP-14c NL 仪式流(D9):scope 待声明,计数与 sha 占位「—」
                meta_text = (
                    f"后端  {self.info.backend_label}\n"
                    "scope 待声明(主界面确认) · 规则 — · sha256:—"
                )
            yield Static(meta_text, id="wm-meta", markup=False)
            yield Static(
                "仅服务明确授权目标 · 呼号仅用于任务元数据与审计链归属\n"
                "每条命令过 scope 护栏 · 全程哈希链审计",
                id="wm-redline",
            )
            yield Input(
                value=self.info.prefill,
                placeholder="操作员呼号(如 nightowl)",
                id="callsign",
            )
            yield Static("", id="gate-error")
            yield Static("Enter 进入 · Ctrl-D / Ctrl-Q 退出", id="wm-hint")

    def on_mount(self) -> None:
        self.watch(self.app, "theme", self._refresh_wordmark)
        self.query_one("#callsign", Input).focus()

    def _refresh_wordmark(self) -> None:
        colors = palette()
        self.query_one("#wm-logo", Static).update(
            render_gradient_wordmark(__app_name__, colors.primary, colors.secondary)
        )

    def show_error(self, text: str) -> None:
        error = self.query_one("#gate-error", Static)
        error.update(text)
        error.display = True

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        # 换屏走 worker:若在本处理器内直接 await switch_screen,拆除本屏需等
        # 本屏消息泵跑完当前消息,而当前消息又在等换屏——自死锁(实测)。
        self.app.run_worker(self.app.confirm_operator(event.value))  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# 动效迎宾首屏(Strix 对齐:动态 3D 字标 + 提示词卡片 + 模型连通性预检)
# ---------------------------------------------------------------------------


class LandingScreen(Screen):
    """默认启动迎宾首屏:海沫波纹 3D 字标 + 居中目标卡片 + 异步连通性探测。"""

    BINDINGS = [
        Binding("ctrl+c", "quit_landing", "Quit", show=False, priority=True),
        Binding("ctrl+d", "quit_landing", "Quit", show=False, priority=True),
        Binding("ctrl+q", "quit_landing", "Quit", show=False, priority=True),
        Binding("ctrl+t", "open_tasks", "Tasks", show=False, priority=True),
        Binding("escape", "cancel_overlay", "Cancel", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._probe_state = "checking"
        self._probe_detail = ""
        self._probe_count = 0
        self._status_override: tuple[str, str] | None = None

    @property
    def tui(self) -> TuiApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        with Vertical(id="landing-shell"):
            yield AnimatedWordmark(id="landing-logo")
            yield Static(
                "AI-native Kali harness for authorized pentesting",
                id="landing-tagline",
                markup=False,
            )
            with Vertical(id="landing-card"):
                with Horizontal(id="landing-input-row"):
                    yield Static("❯", id="landing-prompt-glyph", markup=False)
                    yield LandingPromptInput()
                draft_hint = Static("", id="landing-draft-hint", markup=False)
                draft_hint.display = False
                yield draft_hint
                yield Static("", id="landing-targets", markup=False)
                with Horizontal(id="landing-model-row"):
                    yield Static("", id="landing-model")
            slot = Vertical(id="landing-picker-slot")
            slot.display = False
            yield slot
            yield Static("", id="landing-probe")
            with Horizontal(id="landing-footer"):
                yield Static("", id="landing-keys")
                yield Static(f"v{__version__}", id="landing-version", markup=False)

    def on_mount(self) -> None:
        targets = [
            str(t).strip() for t in self.tui.config.targets if str(t).strip()
        ]
        target_widget = self.query_one("#landing-targets", Static)
        if targets:
            target_widget.update(f"targets: {', '.join(targets)}")
            target_widget.display = True
        else:
            target_widget.display = False

        self.watch(self.app, "theme", self._render_landing_colors)
        self.query_one("#landing-input", LandingPromptInput).focus()
        self.run_worker(self._run_probe(), exclusive=True)

    def _render_landing_colors(self) -> None:
        colors = palette()
        muted = colors.variables["foreground-muted"]
        keys = Text()
        keys.append("Enter", style=f"bold {colors.foreground}")
        keys.append(" 启动 ", style=muted)
        keys.append("Ctrl+J", style=f"bold {colors.foreground}")
        keys.append(" 换行 ", style=muted)
        keys.append("/tasks", style=f"bold {colors.foreground}")
        keys.append(" · ", style=muted)
        keys.append("/model", style=f"bold {colors.foreground}")
        keys.append(" · ", style=muted)
        keys.append("Ctrl+C/D", style=f"bold {colors.foreground}")
        keys.append(" 退出", style=muted)
        self.query_one("#landing-keys", Static).update(keys)

        self._render_model_badge()
        self._render_probe_status()

    def _render_model_badge(self) -> None:
        colors = palette()
        muted = colors.variables["foreground-muted"]
        model_id = self.tui._current_model_id() or "(default)"
        provider = self.tui.config.backend.provider
        symbol, dot_style = {
            "verified": ("✓ ", colors.accent),
            "error": ("⚠ ", colors.warning),
            "unsupported": ("○ ", muted),
        }.get(self._probe_state, ("◌ ", colors.accent))
        text = Text.assemble(
            (symbol, dot_style),
            (model_id, f"bold {colors.foreground}"),
            (" · ", muted),
            (provider, muted),
        )
        try:
            self.query_one("#landing-model", Static).update(text)
        except NoMatches:
            pass

    def _render_probe_status(self) -> None:
        colors = palette()
        muted = colors.variables["foreground-muted"]
        if self._status_override is not None:
            kind, msg = self._status_override
            style = {
                "success": colors.accent,
                "error": colors.error,
                "warn": colors.warning,
            }.get(kind, muted)
            content = Text(msg, style=style)
        elif self._probe_state == "checking":
            content = Text("◌ Verifying model connection...", style=muted)
        elif self._probe_state == "verified":
            suffix = (
                f" ({self._probe_count} models)" if self._probe_count > 0 else ""
            )
            content = Text.assemble(
                ("Verifying model connection...\n", muted),
                (f"✓ Model connection verified{suffix}", colors.accent),
            )
        elif self._probe_state == "unsupported":
            content = Text.assemble(
                ("Verifying model connection...\n", muted),
                ("○ Model endpoint ready (model listing unavailable)", muted),
            )
        else:
            detail = f": {self._probe_detail}" if self._probe_detail else ""
            content = Text.assemble(
                ("Verifying model connection...\n", muted),
                (f"⚠ Model connection check failed{detail}", colors.warning),
            )
        try:
            self.query_one("#landing-probe", Static).update(content)
        except NoMatches:
            pass

    async def _run_probe(self) -> None:
        self._probe_state = "checking"
        self._probe_detail = ""
        self._probe_count = 0
        self._status_override = None
        self._render_model_badge()
        self._render_probe_status()
        result = await self.tui.config.backend.probe_connection()
        if not self.is_mounted:
            return
        self._probe_state = result.status
        self._probe_detail = result.detail
        self._probe_count = len(result.models)
        if result.models:
            self.tui._cached_remote_models = result.models
        self._render_model_badge()
        self._render_probe_status()

    def refresh_model(self, *, recheck_probe: bool = False) -> None:
        self._render_model_badge()
        if recheck_probe:
            self.run_worker(self._run_probe(), exclusive=True)

    def show_status(self, kind: str, text: str) -> None:
        self._status_override = (kind, text)
        self._render_probe_status()

    def mount_model_card(self, card: ModelPickerCard) -> None:
        try:
            slot = self.query_one("#landing-picker-slot", Vertical)
        except NoMatches:
            return
        slot.display = True
        slot.mount(card)

    def clear_model_card_slot(self) -> None:
        try:
            slot = self.query_one("#landing-picker-slot", Vertical)
        except NoMatches:
            return
        slot.display = False

    def _set_landing_draft_hint(self, text: str) -> None:
        try:
            hint = self.query_one("#landing-draft-hint", Static)
        except NoMatches:
            return
        hint.update(text)
        hint.display = bool(text)

    def on_prompt_text_area_paste_notice(
        self, msg: PromptTextArea.PasteNotice
    ) -> None:
        msg.stop()
        self._set_landing_draft_hint(
            f"已粘贴 {msg.lines} 行 / {msg.chars} 字(未发送)· "
            "Enter 启动 / Ctrl+J 换行 / Esc 取消"
        )

    def on_prompt_text_area_draft_state_changed(
        self, msg: PromptTextArea.DraftStateChanged
    ) -> None:
        msg.stop()
        if msg.kind == "cancelled":
            self._set_landing_draft_hint("已取消草稿(按 Ctrl+R 或 Ctrl+Z 恢复)")
        elif msg.kind == "restored":
            self._set_landing_draft_hint("已恢复取消的草稿(未发送)· Enter 启动")

    def on_prompt_text_area_submitted(
        self, msg: PromptTextArea.Submitted
    ) -> None:
        msg.stop()
        raw = msg.text.strip()
        self._set_landing_draft_hint("")
        if "\n" not in raw:
            if raw and raw.split(maxsplit=1)[0].lower() == "/theme":
                self.tui.handle_theme_command(raw)
                return
            if raw == "/exit":
                self.action_quit_landing()
                return
            if raw in ("/tasks", "/recent") or raw.startswith("/tasks "):
                self.action_open_tasks()
                return
            if raw == "/model" or raw.startswith("/model "):
                arg = raw[len("/model") :].strip()
                if not arg:
                    self.tui.open_model_picker()
                elif arg.startswith("@"):
                    pname = arg[1:].strip()
                    if not pname:
                        self.show_status(
                            "error", "用法:/model <模型ID> 或 /model @<profile名>"
                        )
                        return
                    self.tui.switch_profile(pname)
                else:
                    self.tui.switch_model(arg)
                return
        # 换屏走 worker,避免在消息处理器内直接 switch_screen 死锁。
        self.app.run_worker(self.tui.launch_from_landing(raw))

    def on_model_picker_action(self, msg: ModelPickerAction) -> None:
        msg.stop()
        self.tui.handle_model_picker_action(msg)

    def action_cancel_overlay(self) -> None:
        if self.tui._model_card is not None:
            self.tui.close_model_card()
            return
        try:
            l_box = self.query_one("#landing-input", LandingPromptInput)
        except NoMatches:
            return
        if l_box.cancel_draft() is None:
            l_box.focus()

    def action_open_tasks(self) -> None:
        self.app.run_worker(self.tui.open_tasks())

    def action_quit_landing(self) -> None:
        self.app.run_worker(self.tui.action_quit())


# ---------------------------------------------------------------------------
# 主界面
# ---------------------------------------------------------------------------


class MainScreen(Screen):
    """主界面:顶栏 + 叙述流 + 侧栏 + 输入坞 + kill 确认条。"""

    # Ctrl-X/Ctrl-C/Ctrl-P 必须 priority:输入框聚焦时 textual 的 Input 把
    # ctrl+x/ctrl+c 绑给 cut/copy、App 把 ctrl+p 绑给命令面板——kill/暂停是
    # 安全控制面(定案 Q4),无论焦点在哪都要压过编辑类快捷键(编辑功能让位,
    # 选择文本仍可用鼠标复制)。
    BINDINGS = [
        Binding("ctrl+x", "kill_confirm", "Kill", show=False, priority=True),
        Binding("ctrl+c", "kill_confirm", "Kill", show=False, priority=True),
        Binding("ctrl+p", "pause_toggle", "Pause/Resume", show=False, priority=True),
        Binding("f2", "toggle_sidebar", "侧栏", show=False),
        Binding("f4", "toggle_auto_scroll", "自动滚动", show=False),
        Binding("escape", "dismiss", "取消", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.mounted_event = asyncio.Event()
        self.status_projection = RunStatusProjection()
        self._kill_armed = False
        self._kill_timer = None
        self._sidebar_override: bool | None = None  # None=按宽度自动(D3)
        self._end_hint_shown = False  # 「run 已结束」提示只发一次(更正当)
        self._status_sync_draws = 0
        self._status_sync_coalesced = 0
        self._status_last_sync_mono = 0.0
        self._status_sync_timer = None
        self._status_sync_pending = False
        self._panel_last_refresh_mono = 0.0
        self._panel_refresh_timer = None
        self._panel_refresh_pending = False

    # ---------- 布局 ----------

    def compose(self) -> ComposeResult:
        yield StatusBar(self.tui.status_line)
        with Horizontal(id="main"):
            yield NarrativeView()
            yield SidebarPane()
        yield ScrollStatusBar()
        yield TerminalSummaryBar()
        yield KillConfirmBar()
        yield InputDock()

    def on_mount(self) -> None:
        self.set_interval(PANEL_REFRESH_SECONDS, self.refresh_panels)
        self._apply_sidebar_visibility()
        app = self.tui
        config = app.config
        banner = WelcomeBanner(
            title=f"{__app_name__} v{__version__}",
            meta=app.banner_meta,
            hint="/help 命令 · /model 切换模型 · /target 设定目标 · /scope 可选护栏",
        )
        self.narrative.mount(banner)
        self.refresh_header()
        self.status_projection.mark_standby()
        self._sync_status_views(urgent=True)
        self.input_dock.input_box.focus()
        if config.scope_text and config.scope is None and not app.ceremony_running:
            app.start_scope_ceremony(config.scope_text, mode="predeclare")
        self.mounted_event.set()

    def on_unmount(self) -> None:
        if self._status_sync_timer is not None:
            self._status_sync_timer.stop()
            self._status_sync_timer = None
        if self._panel_refresh_timer is not None:
            self._panel_refresh_timer.stop()
            self._panel_refresh_timer = None

    def refresh_header(self) -> None:
        """同步顶栏、欢迎条与侧栏上的模型/目标/scope 展示(单一事实源)。"""
        app = self.tui
        self.statusbar.set_left(app.status_line)
        self.sidebar.set_model(app.backend_label)
        self.sidebar.set_targets(
            list(app.config.targets), str(app.config.instruction or "")
        )
        try:
            self.query_one("#welcome-banner", WelcomeBanner).set_meta(app.banner_meta)
        except NoMatches:
            pass

    # ---------- 部件速取 ----------

    @property
    def tui(self) -> TuiApp:
        return self.app  # type: ignore[return-value]

    @property
    def narrative(self) -> NarrativeView:
        return self.query_one("#narrative", NarrativeView)

    @property
    def sidebar(self) -> SidebarPane:
        return self.query_one("#sidebar", SidebarPane)

    @property
    def statusbar(self) -> StatusBar:
        return self.query_one("#statusbar", StatusBar)

    @property
    def input_dock(self) -> InputDock:
        return self.query_one("#inputdock", InputDock)

    @property
    def killbar(self) -> KillConfirmBar:
        return self.query_one("#killbar", KillConfirmBar)

    @property
    def terminal_bar(self) -> TerminalSummaryBar:
        return self.query_one("#terminal-bar", TerminalSummaryBar)

    def show_terminal_summary(self, view: TerminalSummaryView) -> None:
        if not self.is_mounted:
            return
        try:
            self.terminal_bar.show_summary(view)
        except NoMatches:
            pass

    def on_terminal_action(self, msg: TerminalAction) -> None:
        if msg.action == "result":
            self.run_worker(self.tui.open_current_result())
        elif msg.action == "tasks":
            self.run_worker(self.tui.open_tasks())

    def on_narrative_view_scroll_state_changed(
        self, msg: NarrativeView.ScrollStateChanged
    ) -> None:
        if not self.is_mounted or self._closing:
            return
        try:
            self.query_one("#scroll-bar", ScrollStatusBar).update_scroll_state(
                auto_scroll=msg.auto_scroll,
                paused_by_scroll=msg.paused_by_scroll,
                unread=msg.unread,
            )
        except NoMatches:
            pass

    def on_scroll_jump_requested(self, _msg: ScrollJumpRequested) -> None:
        if not self.is_mounted or self._closing:
            return
        self.narrative.jump_to_bottom()
        self.input_dock.input_box.focus()

    def action_toggle_auto_scroll(self) -> None:
        if not self.is_mounted or self._closing:
            return
        self.narrative.toggle_auto_scroll()

    # ---------- loop 事件渲染(契约:bridge 消息 → 部件) ----------

    def _apply_status_views_now(self) -> None:
        self._status_last_sync_mono = time.monotonic()
        self._status_sync_draws += 1
        snap = self.status_projection.snapshot()
        try:
            self.statusbar.set_projection(snap)
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            logger.warning("状态栏局部更新失败(保留上次值): %s", exc)
        try:
            self.sidebar.set_activity(snap)
        except (NoMatches, RuntimeError, ValueError, OSError) as exc:
            logger.warning("侧栏活动区块更新失败(保留上次值): %s", exc)

    def _flush_status_views(self) -> None:
        self._status_sync_timer = None
        self._status_sync_pending = False
        if not self.is_mounted or self._closing:
            return
        self._apply_status_views_now()

    def _sync_status_views(self, *, urgent: bool = False) -> None:
        if not self.is_mounted or self._closing:
            return
        if urgent:
            if self._status_sync_timer is not None:
                self._status_sync_timer.stop()
                self._status_sync_timer = None
            self._status_sync_pending = False
            self._apply_status_views_now()
            return
        now = time.monotonic()
        elapsed = now - self._status_last_sync_mono
        if elapsed >= STATUS_REFRESH_MIN_INTERVAL and not self._status_sync_pending:
            self._apply_status_views_now()
            return
        self._status_sync_coalesced += 1
        if not self._status_sync_pending:
            self._status_sync_pending = True
            delay = max(0.005, STATUS_REFRESH_MIN_INTERVAL - elapsed)
            self._status_sync_timer = self.set_timer(delay, self._flush_status_views)

    def _flush_panel_refresh(self) -> None:
        self._panel_refresh_timer = None
        self._panel_refresh_pending = False
        if not self.is_mounted or self._closing:
            return
        self._panel_last_refresh_mono = time.monotonic()
        self.run_worker(self.refresh_panels())

    def _schedule_panel_refresh(self, *, urgent: bool = False) -> None:
        if not self.is_mounted or self._closing:
            return
        if urgent:
            if self._panel_refresh_timer is not None:
                self._panel_refresh_timer.stop()
                self._panel_refresh_timer = None
            self._panel_refresh_pending = False
            self._panel_last_refresh_mono = time.monotonic()
            self.run_worker(self.refresh_panels())
            return
        now = time.monotonic()
        elapsed = now - self._panel_last_refresh_mono
        if elapsed >= PANEL_REFRESH_MIN_INTERVAL and not self._panel_refresh_pending:
            self._panel_last_refresh_mono = now
            self.run_worker(self.refresh_panels())
            return
        if not self._panel_refresh_pending:
            self._panel_refresh_pending = True
            delay = max(0.02, PANEL_REFRESH_MIN_INTERVAL - elapsed)
            self._panel_refresh_timer = self.set_timer(delay, self._flush_panel_refresh)

    def on_status_msg(self, msg: StatusMsg) -> None:
        self.status_projection.apply_status(msg.status)
        self._sync_status_views(urgent=True)
        # WP-09 更正当:placeholder 随 loop 状态切换(待命↔活动);终态文案
        # 由 on_run_finished_msg 一次落定,这里不碰。
        if msg.status == "idle":
            self.input_dock.input_box.placeholder = _PLACEHOLDER_IDLE
        elif msg.status == "running":
            self.input_dock.input_box.placeholder = _PLACEHOLDER_RUNNING

    def on_pause_requested_msg(self, msg: PauseRequestedMsg) -> None:
        self.status_projection.apply_pause_requested(msg.requested, msg.reason)
        self._sync_status_views(urgent=True)

    def on_activity_msg(self, msg: ActivityMsg) -> None:
        self.status_projection.apply_activity(msg.kind, msg.detail)
        self._sync_status_views(urgent=False)

    def on_narrative_msg(self, msg: NarrativeMsg) -> None:
        # R16-AC05: 模型正文只追加叙述流,绝不触碰 status_projection
        self.narrative.feed_text(msg.text)

    def on_thinking_msg(self, msg: ThinkingMsg) -> None:
        # R16-AC05: 模型思考只进折叠思考块,绝不触碰 status_projection
        self.narrative.feed_thinking(msg.text)

    def on_tool_call_msg(self, msg: ToolCallMsg) -> None:
        self.narrative.open_card(msg.name, msg.arguments)
        self.status_projection.apply_tool_call(
            msg.name,
            msg.arguments,
            summary=tool_call_display(msg.name, msg.arguments),
        )
        self._sync_status_views(urgent=False)

    def on_guard_msg(self, msg: GuardMsg) -> None:
        if not msg.allowed:
            # 护栏拒绝(Q2 自动展开);结果随后到,卡片自带拒绝原因
            self.narrative.mark_pending_denied()
            self.status_projection.apply_guard_denied(msg.violations, msg.reason)
            self._sync_status_views(urgent=True)

    def on_tool_result_msg(self, msg: ToolResultMsg) -> None:
        card = self.narrative.close_card(msg.name, msg.result)
        if card is None:
            self.narrative.add_notice(
                "error", f"收到无对应卡片的工具结果:{msg.name}(契约外序列)"
            )
        _marker, _tone, summary, _expand = summarize_result(msg.name, msg.result)
        self.status_projection.apply_tool_result(
            msg.name, msg.result, summary=summary
        )
        is_urgent = bool(
            msg.result.get("error")
            or msg.result.get("storage_error")
            or msg.result.get("status")
            in ("timeout", "killed", "denied_by_scope_guard")
            or (
                msg.name == "run_command"
                and msg.result.get("exit_code") not in (0, None)
            )
        )
        self._sync_status_views(urgent=is_urgent)
        self._schedule_panel_refresh(urgent=is_urgent)

    def on_job_exit_msg(self, msg: JobExitMsg) -> None:
        event = msg.event
        label = {
            "completed": "已完成",
            "timeout": "超时",
            "killed": "被终止",
        }.get(event.reason, event.reason)
        parts = [f"后台 job {event.job_id}:{label}"]
        if event.duration_ms is not None:
            parts.append(f"耗时 {event.duration_ms}ms")
        if event.quiet_seconds is not None:
            parts.append(f"静默 {event.quiet_seconds}s")
        if event.timeout_seconds is not None:
            parts.append(f"配置 deadline {event.timeout_seconds}s")
        if event.timeout_reason is not None:
            parts.append(f"原因 {event.timeout_reason}")
        parts.append("可 read_output 读取完整产物")
        self.narrative.add_notice(
            "info" if event.reason == "completed" else "warning", " ".join(parts)
        )
        self._schedule_panel_refresh(urgent=(event.reason != "completed"))

    def on_correction_msg(self, msg: CorrectionMsg) -> None:
        label = _CORRECTION_LABELS.get(msg.reason, msg.reason)
        self.narrative.add_notice("correction", label)

    def on_retry_msg(self, msg: RetryMsg) -> None:
        self.narrative.add_notice(
            "retry", f"后端第 {msg.attempt} 次重试:{msg.error[:160]}"
        )
        self.status_projection.apply_retry(msg.attempt, msg.error)
        self._sync_status_views(urgent=True)

    def on_compressed_msg(self, msg: CompressedMsg) -> None:
        info = msg.info
        self.narrative.add_notice(
            "compressed",
            "context 压缩:估算 "
            f"{info['estimated_tokens_before']}→{info['estimated_tokens_after']}"
            f" tokens(预算 {info['budget']};压 tool 结果 "
            f"{info['tool_results_compressed']} 条、对话 "
            f"{info['conversation_compressed']} 条)",
        )
        self._schedule_panel_refresh(urgent=False)

    def on_phase_msg(self, msg: PhaseMsg) -> None:
        self.narrative.add_phase(msg.phase)
        self.sidebar.set_phase(msg.phase)
        self.status_projection.apply_phase(msg.phase, source="ENGAGEMENT.md")
        self._sync_status_views(urgent=True)

    def on_run_finished_msg(self, msg: RunFinishedMsg) -> None:
        if not self.is_mounted or self._closing:
            return
        app = self.tui
        engagement_dir = str(app.engagement.paths.root) if app.engagement else ""
        manifest_info = (
            msg.manifest_info
            if msg.manifest_info is not None
            else app._last_manifest_info
        )
        if msg.result is not None:
            result = msg.result
            self.status_projection.apply_run_finished(
                status=result.status,
                stop_reason=result.stop_reason or "",
                error=result.error or "",
                fatal=msg.fatal or "",
                goal_status=result.goal_status,
            )
            self._sync_status_views(urgent=True)
            label = {
                "finished": "已完成",
                "stopped": "预算停止(目标未完成)",
                "killed": "已 kill",
                "error": "出错",
            }.get(result.status, result.status)
            usage = (
                format_budget(result.budget)
                if result.budget is not None
                else f"tokens 输入 {result.input_tokens} / 输出 {result.output_tokens}"
            )
            self.narrative.add_notice(
                "final", f"run {label} · {result.rounds} 轮 · {usage}"
            )
            if result.error:
                self.narrative.add_notice("error", f"run 结束原因:{result.error}")
            if result.status != "finished":
                recovery = format_failure_recovery_notice(
                    status=result.status,
                    stop_reason=result.stop_reason or "",
                    error=result.error or "",
                    fatal=msg.fatal or "",
                    goal_status=result.goal_status,
                    engagement_dir=engagement_dir,
                    index_counts=app._last_index_counts,
                    manifest_info=manifest_info,
                )
                self.narrative.add_notice(
                    "error" if result.status == "error" else "info",
                    recovery,
                )
            summary_view = build_terminal_summary(
                completion_status=result.status,
                stop_reason=result.stop_reason or "",
                error=result.error or "",
                fatal=msg.fatal or "",
                goal_status=result.goal_status,
                cleanup_report=msg.cleanup_report or result.cleanup,
                manifest_info=manifest_info,
                engagement_dir=engagement_dir,
            )
        else:
            self.status_projection.apply_run_finished(
                status="error",
                fatal=msg.fatal or "",
            )
            self._sync_status_views(urgent=True)
            self.narrative.add_notice("error", f"run 异常终止:{msg.fatal}")
            recovery = format_failure_recovery_notice(
                status="error",
                fatal=msg.fatal or "",
                engagement_dir=engagement_dir,
                index_counts=app._last_index_counts,
                manifest_info=manifest_info,
            )
            self.narrative.add_notice("error", recovery)
            summary_view = build_terminal_summary(
                completion_status="error",
                fatal=msg.fatal or "",
                cleanup_report=msg.cleanup_report,
                manifest_info=manifest_info,
                engagement_dir=engagement_dir,
            )
        self.show_terminal_summary(summary_view)
        self.input_dock.input_box.placeholder = _PLACEHOLDER_ENDED
        self._schedule_panel_refresh(urgent=True)

    # ---------- 操作员输入(Q4 双通道) ----------

    def on_input_dock_submitted(self, msg: InputDock.Submitted) -> None:
        self.tui.submit_text(msg.text)

    def execute_command(self, raw: str) -> None:
        """斜杠命令分派(未知命令如实报错,不静默)。"""
        command = raw.split(maxsplit=1)[0].lower()
        loop = self.tui.active_loop
        if command == "/help":
            self.narrative.add_notice("help", _HELP_TEXT)
        elif command == "/confirm":
            self.tui.confirm_pending_intent()
        elif command == "/cancel":
            self.tui.cancel_pending_intent()
        elif command == "/theme":
            self.tui.handle_theme_command(raw)
        elif command in ("/tasks", "/recent"):
            self.run_worker(self.tui.open_tasks())
        elif command == "/findings":
            parts = raw.split(maxsplit=1)
            host_filter = parts[1].strip() if len(parts) > 1 else ""
            self.run_worker(
                self.tui.open_current_result(initial_host_filter=host_filter)
            )
        elif command == "/verify-finding":
            parts = raw.split(maxsplit=1)
            argument = parts[1].strip() if len(parts) > 1 else ""
            self._handle_verify_finding_command(argument)
        elif command == "/pause":
            if loop is None:
                self.narrative.add_notice("info", "当前无活动 run")
            elif loop.status == "paused":
                self.narrative.add_notice(
                    "info", "当前已处于暂停状态(输入 /resume 或 Ctrl-P 恢复)"
                )
            elif loop.pause_requested:
                self.narrative.add_notice(
                    "info",
                    "已处于暂停申请中(等待当前 turn 边界生效,不会停止工具网络)",
                )
            else:
                loop.pause()
                self.narrative.add_notice(
                    "info",
                    "已请求暂停(当前 turn 与在途工具继续跑完后停在边界,"
                    "不会停止工具网络)",
                )
        elif command == "/resume":
            if loop is None:
                self.narrative.add_notice("info", "当前无活动 run")
            elif loop.pause_requested and loop.status != "paused":
                loop.resume()
                self.narrative.add_notice("info", "已取消暂停申请,继续运行")
            else:
                loop.resume()
                self.narrative.add_notice("info", "已请求继续")
        elif command == "/finish":
            parts = raw.split(maxsplit=1)
            argument = parts[1].strip() if len(parts) > 1 else ""
            self._handle_finish_command(argument)
        elif command == "/kill":
            self.action_kill_confirm()
        elif command == "/jobs":
            self.run_worker(self._show_jobs())
        elif command == "/sessions":
            self.run_worker(self._show_sessions())
        elif command == "/status":
            self._show_status()
        elif command == "/budget":
            parts = raw.split()
            if len(parts) == 1:
                handle = self.tui.run_handle
                used = None
                if handle is not None:
                    used = estimate_tokens(handle.loop.messages)
                snapshot = self.tui._budget.snapshot(context_tokens=used)
                self.narrative.add_notice("info", "预算 " + format_budget(snapshot))
            elif loop is None:
                self.narrative.add_notice(
                    "info", "当前无活动 run;预算停止后请用 CLI resume 显式扩容"
                )
            elif len(parts) != 3:
                self.narrative.add_notice(
                    "error",
                    "用法:/budget context|tokens|rounds|wall-time N(累计维度 0=不限)",
                )
            else:
                dimension = parts[1].lower().replace("-", "_")
                try:
                    value = (
                        float(parts[2]) if dimension == "wall_time" else int(parts[2])
                    )
                    change = loop.expand_budget(dimension, value)
                except ValueError as exc:
                    self.narrative.add_notice("error", f"预算参数无效:{exc}")
                    return
                if change is None:
                    self.narrative.add_notice("info", "预算上限未变化")
                else:

                    def shown(limit: int | float | None) -> str:
                        return "不限" if limit is None else str(limit)

                    self.narrative.add_notice(
                        "success",
                        f"预算 {change['dimension']} 上限:"
                        f"{shown(change['old_limit'])} → {shown(change['new_limit'])}"
                        "(已写 operator 审计)",
                    )
        elif command == "/model":
            parts = raw.split(maxsplit=1)
            argument = parts[1].strip() if len(parts) > 1 else ""
            self._handle_model_command(argument)
        elif command == "/target":
            parts = raw.split(maxsplit=1)
            argument = parts[1].strip() if len(parts) > 1 else ""
            self._handle_target_command(argument)
        elif command == "/scope":
            parts = raw.split(maxsplit=1)
            argument = parts[1].strip() if len(parts) > 1 else ""
            if argument:
                self._request_scope_change(argument)
            else:
                self._show_scope()
        elif command == "/exit":
            self.app.run_worker(self.tui.action_quit())
        else:
            self.narrative.add_notice(
                "error", f"未知命令 {command};/help 查看可用命令"
            )

    def _handle_finish_command(self, argument: str) -> None:
        """/finish [--grace 秒] [原因]:正常结束当前 run,保留 Ctrl-X 紧急终止。"""
        loop = self.tui.active_loop
        if loop is None:
            self.narrative.add_notice(
                "info", "当前无活动 run;可查看终态摘要或 /tasks 打开任务列表"
            )
            return
        if loop.finish_requested:
            self.narrative.add_notice(
                "info", "正在正常收尾中(紧急强杀请按 Ctrl-X 两次)"
            )
            return
        grace = 5.0
        reason_parts: list[str] = []
        tokens = argument.split()
        idx = 0
        try:
            while idx < len(tokens):
                tok = tokens[idx]
                if tok == "--grace":
                    if idx + 1 >= len(tokens):
                        raise ValueError("--grace 需要提供非负秒数")
                    grace = float(tokens[idx + 1])
                    idx += 2
                    continue
                if tok.startswith("--grace="):
                    grace = float(tok.split("=", 1)[1])
                    idx += 1
                    continue
                reason_parts.append(tok)
                idx += 1
            if grace < 0 or grace != grace or grace == float("inf"):
                raise ValueError("--grace 必须为有限非负秒数")
            was_waiting = loop.status in ("idle", "paused")
            accepted = loop.finish(" ".join(reason_parts), grace_seconds=grace)
        except ValueError as exc:
            self.narrative.add_notice("error", f"/finish 参数无效:{exc}")
            return
        if not accepted:
            self.narrative.add_notice("info", "当前 run 已进入终态或正在收尾")
            return
        if was_waiting:
            self.narrative.add_notice(
                "info", "已请求正常结束:当前处于待命/暂停边界,立即收尾…"
            )
        else:
            self.narrative.add_notice(
                "info",
                f"已请求正常结束:停止新工具与模型派发,在途动作宽限 {grace:g}s"
                " 后自动收割(紧急强杀请按 Ctrl-X 两次)",
            )

    def _handle_verify_finding_command(self, argument: str) -> None:
        """/verify-finding <vuln|cred>:<ID> [说明]:持锁活动会话的受控 operator 核验。"""
        app = self.tui
        if app.runtime_closed or (
            app.run_handle is not None and app.active_loop is None
        ):
            self.narrative.add_notice(
                "info",
                "当前任务已结束(只读终态);不可再修改 verification_status",
            )
            return
        if app.engagement is None or app._audit is None or app.active_loop is None:
            self.narrative.add_notice(
                "info",
                "当前尚无活动任务或未持单写者锁;"
                "仅可在运行中持锁会话执行 /verify-finding",
            )
            return
        parts = argument.strip().split(maxsplit=1)
        if not parts or ":" not in parts[0]:
            self.narrative.add_notice(
                "error", "用法:/verify-finding <vuln|cred>:<ID> [核验说明]"
            )
            return
        raw_kind, raw_id = parts[0].split(":", 1)
        kind = {
            "vuln": "vuln",
            "vulns": "vuln",
            "cred": "cred",
            "creds": "cred",
        }.get(raw_kind.strip().lower(), "")
        try:
            db_id = int(raw_id.strip())
        except ValueError:
            db_id = 0
        if not kind or db_id <= 0:
            self.narrative.add_notice(
                "error", "用法:/verify-finding <vuln|cred>:<正整数ID> [核验说明]"
            )
            return
        note = parts[1].strip() if len(parts) > 1 else ""
        try:
            res = app.engagement.index.verify_finding(kind, db_id, status="verified")
            app._audit.append(
                KIND_FINDING_VERIFIED,
                {
                    "record_id": res["record_id"],
                    "kind": res["kind"],
                    "db_id": res["db_id"],
                    "host": res["host"],
                    "summary": res["summary"],
                    "old_status": res["old_status"],
                    "new_status": res["new_status"],
                    "source": "operator",
                    "operator": app.operator,
                    "note": note,
                },
            )
        except (KeyError, ValueError, OSError, sqlite3.Error) as exc:
            self.narrative.add_notice("error", f"人工核验失败:{exc}")
            return
        self.run_worker(self.refresh_panels())
        note_suffix = f" ({note})" if note else ""
        self.narrative.add_notice(
            "success",
            f"已核验 {res['record_id']} ({res['host']} {res['summary']}): "
            f"{res['old_status']} → {res['new_status']} · 操作员 {app.operator}"
            f"{note_suffix}(已写审计链)",
        )

    def _handle_model_command(self, argument: str) -> None:
        """/model 处理:裸命令打开交互选择器,带参切换模型 ID 或 @profile。"""
        app = self.tui
        if argument:
            if argument.startswith("@"):
                pname = argument[1:].strip()
                if not pname:
                    self.narrative.add_notice(
                        "error", "用法:/model <模型ID> 或 /model @<profile名>"
                    )
                    return
                app.switch_profile(pname)
            else:
                app.switch_model(argument)
            return
        if app.run_handle is not None and app.active_loop is None:
            self.narrative.add_notice(
                "info", f"当前模型: {app.backend_label}(run 已结束,不可切换)"
            )
            return
        app.open_model_picker()

    def on_model_picker_action(self, msg: ModelPickerAction) -> None:
        """模型选择器动作 → 交给 TuiApp 处理。"""
        self.tui.handle_model_picker_action(msg)

    def _handle_target_command(self, argument: str) -> None:
        """查看或设置/更新目标(-t)与附加指示。"""
        app = self.tui
        if not argument:
            targets = list(app.config.targets)
            inst = str(app.config.instruction or "").strip()
            guard_label = (
                f"已启用 ({len(app.config.scope.rules)} 条规则)"
                if app.config.scope is not None
                else "未启用(Target + Instruction 模式)"
            )
            lines = [
                "当前目标(targets): "
                + (", ".join(targets) if targets else "(未设定固定目标)"),
                f"参数级 scope 护栏: {guard_label}",
            ]
            if inst:
                lines.append(f"附加指示(instruction): {inst}")
            lines.append("设置/更新用法: /target <目标1> [目标2 ...]")
            self.narrative.add_notice("info", "\n".join(lines))
            return
        if app.run_handle is not None and app.active_loop is None:
            self.narrative.add_notice("info", "run 已结束,目标不可更改")
            return
        new_targets: list[str] = []
        for token in argument.replace(",", " ").split():
            cleaned = token.strip()
            if cleaned and cleaned not in new_targets:
                new_targets.append(cleaned)
        if not new_targets:
            self.narrative.add_notice("error", "用法: /target <目标1> [目标2 ...]")
            return
        app.config.targets = new_targets
        self.sidebar.set_targets(new_targets, str(app.config.instruction or ""))
        if app.engagement is not None:
            try:
                app.engagement.update_targets(new_targets)
            except (OSError, ValueError) as exc:
                self.narrative.add_notice("error", f"目标写入工作笔记失败:{exc}")
            if app._audit is not None and not app.runtime_closed:
                app._audit.append(
                    KIND_TARGET_DECLARED,
                    {
                        "targets": new_targets,
                        "instruction": str(app.config.instruction or "").strip(),
                        "guard_mode": "scope_guard"
                        if app.config.scope is not None
                        else "target_only",
                    },
                )
        loop = app.active_loop
        if loop is not None:
            loop.interject(f"[目标更新] 当前关注目标已更新为: {', '.join(new_targets)}")
        self.refresh_header()
        self.narrative.add_notice(
            "success", f"目标已更新: {', '.join(new_targets)}"
        )

    # ---------- /scope(WP-14c:裸=只读展示 D3/D10;带参=同一仪式热换 Q5) ----------

    def _show_scope(self) -> None:
        """裸 /scope:canonical 逐行 + 计数 + 来源 + canonical sha256 短哈希
        12 位(只读;数据源为 TUI 侧权威引用 ``TUIConfig.scope``,不回读 loop)。"""
        app = self.tui
        scope = app.config.scope
        if scope is None:
            self.narrative.add_notice(
                "info",
                "未启用参数级 scope 硬护栏(当前按 Target + Instruction 模式运行);"
                "如需启用请输入 /scope <自然语言描述>",
            )
            return
        canonical = render_canonical_rules(scope.rules)
        # 哈希口径与链上记录/迎宾屏/engagement meta 对齐(第二轮对抗审查
        # 修复):NL 冻结物即 canonical 字节(两口径恒等);file 流取文件字节
        # sha256(W14b-2 同口径),免同一「canonical sha256」标签两个值。
        try:
            digest = hashlib.sha256(
                Path(app.config.scope_source).read_bytes()
            ).hexdigest()
        except OSError:
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        sha = digest[:12]
        lines = [
            f"当前授权 scope · 来源:{app.config.scope_source} · "
            f"canonical sha256:{sha}"
        ]
        if scope.rules:
            lines.extend(f"  {rule}" for rule in scope.rules)
        else:
            lines.append("  (空——任何网络目标都会被拒)")
        if app.config.execution_mode == "protected" and app.config.callback_ports:
            ports_csv = ",".join(str(p) for p in app.config.callback_ports)
            lines.append(
                f"受控回连端口:TCP {ports_csv}(仅允许当前 scope CIDR 源地址入站)"
            )
        if app.config.execution_mode == "protected" and app.config.host_bindings:
            lines.append(
                "主机绑定:"
                f"{format_host_bindings_inline(app.config.host_bindings, max_items=8)}"
                "(已固化至 netns /etc/hosts,DNS 漂移不自动扩权)"
            )
        lines.append(f"共 {len(scope.rules)} 条;修改经 /scope <描述> 确认仪式")
        self.narrative.add_notice("info", "\n".join(lines))

    def _request_scope_change(self, argument: str) -> None:
        """带参 /scope 状态机(Q5 三路共用同一仪式实现;D2 终态拒绝)。"""
        app = self.tui
        if app.ceremony_running:
            self.narrative.add_notice(
                "info", "scope 确认仪式进行中,请先完成确认卡"
            )
            return
        if app.run_handle is not None and app.active_loop is None:
            self.narrative.add_notice("info", "run 已结束,scope 不可更改(D2)")
            return
        if app.active_loop is not None:
            app.start_scope_ceremony(argument, mode="update")
            return
        if app.config.scope is None or app.scope_frozen_via_nl:
            # 未启动 + 未声明 → 预声明;未启动 + 已 NL 冻结 → 同一仪式重新声明
            app.start_scope_ceremony(argument, mode="predeclare")
            return
        self.narrative.add_notice(
            "info",
            "scope 已由 --scope 指定;改用 NL 声明请不带 --scope 重启",
        )

    def on_scope_card_action(self, msg: ScopeCardAction) -> None:
        """确认卡动作 → 回填仪式 worker 的 future(编译循环继续)。"""
        self.tui.resolve_scope_card_action(msg)

    async def _show_jobs(self) -> None:
        bash = self.tui.run_handle.bash if self.tui.run_handle else None
        if bash is None:
            self.narrative.add_notice("info", "尚无 run(exec 层未接线)")
            return
        try:
            data = await bash.list_jobs()
        except (OSError, RuntimeError) as exc:
            self.narrative.add_notice("error", f"list_jobs 失败:{exc!r}")
            return
        jobs = data.get("jobs", [])
        if not jobs:
            self.narrative.add_notice("info", "(无 job)")
            return
        lines = [f"jobs({data.get('count', len(jobs))}):"]
        for job in jobs:
            lines.append(
                f"  {job.get('job_id')}  [{job.get('status')}]"
                f"  {job.get('elapsed_seconds')}s  {job.get('command')}"
            )
        self.narrative.add_notice("info", "\n".join(lines))

    async def _show_sessions(self) -> None:
        handle = self.tui.run_handle
        sessions = handle.sessions if handle else None
        if sessions is None:
            self.narrative.add_notice(
                "info", "会话层未接线(WP-10 接线后可用);当前无 PTY 会话"
            )
            return
        try:
            data = await sessions.session_list()
        except (OSError, RuntimeError) as exc:
            self.narrative.add_notice("error", f"session_list 失败:{exc!r}")
            return
        entries = data.get("sessions", [])
        if not entries:
            self.narrative.add_notice("info", "(无会话)")
            return
        lines = [f"sessions({data.get('count', len(entries))}):"]
        for entry in entries:
            waiting = "  ⏳待输入" if entry.get("pending_events") else ""
            lines.append(
                f"  {entry.get('session_id')}  [{entry.get('status')}]"
                f"  {entry.get('command')}{waiting}"
            )
        self.narrative.add_notice("info", "\n".join(lines))

    def _show_status(self) -> None:
        app = self.tui
        handle = app.run_handle
        used = None
        engagement_root: str | None = None
        counts = app._last_index_counts
        verification = app._last_verification_summary
        if handle is not None:
            loop = handle.loop
            used = estimate_tokens(loop.messages)
            engagement = handle.engagement or app.engagement
            if engagement is not None:
                engagement_root = str(engagement.paths.root)
                if not app.runtime_closed:
                    # R03:收口后不再触碰索引(Engagement.index 懒加载会重开连接)
                    counts = app._capture_index_snapshot(engagement)
                    verification = app._last_verification_summary
        elif app.engagement is not None:
            engagement_root = str(app.engagement.paths.root)
        guard_mode = "scope_guard" if app.config.scope is not None else "target_only"
        budget_text = format_budget(app._budget.snapshot(context_tokens=used))
        report = format_status_report(
            operator=app.operator,
            backend_label=app.backend_label,
            snap=self.status_projection.snapshot(),
            guard_mode=guard_mode,
            execution_mode=app.config.execution_mode,
            budget_text=budget_text,
            context_used=used,
            context_limit=app._budget.limits.context_tokens,
            engagement_root=engagement_root,
            index_counts=counts,
            verification_summary=verification,
            has_run=handle is not None,
            callback_ports=app.config.callback_ports,
            host_bindings=app.config.host_bindings,
        )
        self.narrative.add_notice("info", report)

    # ---------- 侧栏显隐(D3) ----------

    def on_resize(self, event) -> None:
        if self._sidebar_override is None:
            self._apply_sidebar_visibility()

    def _apply_sidebar_visibility(self) -> None:
        if self._sidebar_override is None:
            visible = self.app.size.width >= SIDEBAR_MIN_WIDTH
        else:
            visible = self._sidebar_override
        self.sidebar.display = visible

    def action_toggle_sidebar(self) -> None:
        self._sidebar_override = not self.sidebar.display
        self._apply_sidebar_visibility()

    # ---------- kill 二次确认状态机(验收 1) ----------

    @property
    def kill_armed(self) -> bool:
        return self._kill_armed

    def action_kill_confirm(self) -> None:
        """Ctrl-X/Ctrl-C 或 /kill:第一次武装(亮红条),第二次执行,Esc 取消。"""
        loop = self.tui.active_loop
        if loop is None:
            self.narrative.add_notice("info", "当前无活动 run(kill 无对象)")
            return
        if not self._kill_armed:
            self._kill_armed = True
            self.killbar.display = True
            self._kill_timer = self.set_timer(
                KILL_CONFIRM_SECONDS, self._disarm_kill
            )
            return
        self._disarm_kill()
        loop.kill("操作员 Ctrl-X(TUI)")
        self.narrative.add_notice(
            "correction", "已触发 kill switch:中断当前 turn、杀活动 job、写审计…"
        )

    def _disarm_kill(self) -> None:
        self._kill_armed = False
        self.killbar.display = False
        if self._kill_timer is not None:
            self._kill_timer.stop()
            self._kill_timer = None

    def action_dismiss(self) -> None:
        """Esc 统一优先级:kill 武装 → 补全弹层 → 模型卡 → scope 确认卡 →
        取消草稿 → 焦点归位。
        """
        if self._kill_armed:
            self._disarm_kill()
            return
        if self.input_dock.popup_visible:
            self.input_dock.hide_popup()
            return
        if self.tui._model_card is not None:
            self.tui.close_model_card()
            return
        for card in self.narrative.query(ScopeConfirmCard):
            card.action_cancel()
            return
        box = self.input_dock.input_box
        if self.focused is box and self.input_dock.cancel_draft():
            return
        if self.focused is not box:
            box.focus()

    def action_pause_toggle(self) -> None:
        """Ctrl-P:暂停/取消申请/继续切换(以 loop 当前状态为准)。"""
        loop = self.tui.active_loop
        if loop is None:
            self.narrative.add_notice("info", "当前无活动 run")
            return
        if loop.status == "paused":
            loop.resume()
            self.narrative.add_notice("info", "已请求继续")
        elif loop.pause_requested:
            loop.resume()
            self.narrative.add_notice("info", "已取消暂停申请,继续运行")
        else:
            loop.pause()
            self.narrative.add_notice(
                "info",
                "已请求暂停(当前 turn 与在途工具继续跑完后停在边界,不会停止工具网络)",
            )

    # ---------- 侧栏轮询(D2/D3) ----------

    async def refresh_panels(self) -> None:
        """轮询侧栏数据源;任何数据源故障都不得炸 UI(保留上次好值)。"""
        app = self.tui
        handle = app.run_handle
        if handle is None:
            return
        if handle.bash is not None:
            try:
                data = await handle.bash.list_jobs()
                self.sidebar.set_jobs(data.get("jobs", []))
            except (OSError, RuntimeError):
                pass  # 保留上次好值;数据源抖动不打扰叙述流
        if handle.sessions is not None:
            try:
                data = await handle.sessions.session_list()
                entries = data.get("sessions", [])
                self.sidebar.set_sessions(entries)
                self.status_projection.apply_sessions_snapshot(entries)
                self._sync_status_views(urgent=False)
            except (OSError, RuntimeError):
                pass
        engagement = handle.engagement or app.engagement
        if engagement is not None and not app.runtime_closed:
            # R03:收口后不再触碰索引(Engagement.index 懒加载会重开连接)
            counts = app._capture_index_snapshot(engagement)
            if counts is not None:
                self.sidebar.set_counts(counts)
        try:
            used = estimate_tokens(handle.loop.messages)
            self.sidebar.set_budget(used, app._budget.limits.context_tokens)
        except (TypeError, ValueError):
            pass


# ---------------------------------------------------------------------------
# 应用
# ---------------------------------------------------------------------------


class TuiApp(App[None]):
    """TUI 应用:迎宾屏(呼号门)→ 主界面;单 run 会话。

    启动约定见模块 docstring;``run_tui`` 为 WP-10 的入口函数。
    """

    CSS_PATH = "styles.tcss"
    #: 命令面板用不上(控制面是斜杠命令),且其默认键 Ctrl-P 已让位给暂停。
    ENABLE_COMMAND_PALETTE = False
    #: 除继承 App 默认 Ctrl-Q 外,增加 Ctrl-D(priority=True)规避 VS Code Ctrl-Q 冲突。
    BINDINGS = [
        Binding("ctrl+d", "quit", "Quit", show=False, priority=True),
    ]

    def __init__(self, config: TUIConfig) -> None:
        super().__init__()
        self.config = config
        self.register_theme(DARK)
        self.register_theme(LIGHT)
        mode, source = theme_preference(config.theme, config.home_path)
        self._theme_mode = mode
        self._theme_source = source
        initial = terminal_appearance() if mode == "auto" else mode
        self.theme = LIGHT.name if initial == "light" else DARK.name
        self._budget = BudgetLedger(
            BudgetLimits(
                context_tokens=config.max_context_tokens,
                total_tokens=config.max_total_tokens or None,
                rounds=config.max_rounds or None,
                wall_time_seconds=config.max_wall_time or None,
            )
        )
        self.operator = ""
        self.engagement: Engagement | None = None
        self.run_handle: RunHandle | None = None
        self._audit: AuditLog | None = None
        self._engagement_lock = None
        # R03/R28:正式 run 的锁由 close_run 最后释放;预备/仪式未启动时直接释放。
        self._runtime: RunRuntime | None = None
        self._run_task: asyncio.Task[None] | None = None
        self._final_result: RunResult | None = None
        self._fatal: str | None = None
        self._main: MainScreen | None = None
        # WP-14c scope 仪式单例守卫(D9,与 start_run 单 run 守卫同构):
        # worker 引用 + 卡动作回填 future(None = 当前无仪式/无待答卡)。
        self._ceremony: Worker[None] | None = None
        self._ceremony_action: asyncio.Future[ScopeCardAction] | None = None
        # scope 来源谱系(D10 配套):NL 仪式冻结过 → 未启动时可再 /scope 重声明
        # (file 流未启动带参 /scope 一律拒并指引,见 _request_scope_change)。
        self._scope_frozen_via_nl = False
        self._pending_intent_objective: str | None = None
        self._model_card: ModelPickerCard | None = None
        self._retired_backends: list[LLMBackend] = []
        self._cached_remote_models: tuple[str, ...] | None = None
        self._launching = False
        self._last_index_counts: dict[str, int] | None = None
        self._last_verification_summary: dict[str, dict[str, int]] | None = None
        self._last_manifest_info: dict[str, Any] | None = None
        self._observer: TuiObserver | None = None
        self._recent_models: list[str] = []
        initial_model = self._current_model_id()
        if initial_model:
            self._recent_models.append(initial_model)

    # ---------- 展示数据 ----------

    @property
    def backend_label(self) -> str:
        provider = self.config.backend.provider
        model = self.config.model_label or getattr(self.config.backend, "model", "")
        return f"{provider} · {model}" if model else provider

    @property
    def status_line(self) -> str:
        return f"{__app_name__} v{__version__} · {self.backend_label}"

    @property
    def banner_meta(self) -> str:
        """欢迎条状态行(单一事实源:模型/模式/目标/scope 变更后同步刷新)。"""
        config = self.config
        if config.scope is not None:
            meta_items = [
                self.backend_label,
                f"scope: {len(config.scope.rules)} 条规则",
            ]
        elif config.targets:
            meta_items = [
                self.backend_label,
                f"目标: {', '.join(config.targets)}",
            ]
        else:
            meta_items = [self.backend_label, "自由交互模式"]
        if config.execution_mode == "protected":
            meta_items.append("protected")
            if config.callback_ports:
                ports_csv = ",".join(str(p) for p in config.callback_ports)
                meta_items.append(f"回连:TCP {ports_csv}")
            if config.host_bindings:
                inline = format_host_bindings_inline(
                    config.host_bindings, max_items=2
                )
                meta_items.append(f"主机:{inline}")
        if str(config.instruction or "").strip():
            meta_items.append("已附加指令")
        return " · ".join(meta_items)

    @property
    def active_loop(self) -> AgentLoop | None:
        """处于活动态(running/paused/idle 未收尾)的 loop;终态返回 None。"""
        handle = self.run_handle
        if handle is None:
            return None
        if handle.loop.status in (
            "finished",
            "stopped",
            "killed",
            "error",
            "cancelled",
        ):
            return None
        return handle.loop

    @property
    def runtime_closed(self) -> bool:
        """run 资源是否已统一收口(R03);收口后索引等句柄不再访问(防重开)。"""
        return self._runtime is not None and self._runtime.closed

    @property
    def ceremony_running(self) -> bool:
        """scope 确认仪式是否在进行中(D9 单例守卫的读取面)。"""
        return self._ceremony is not None

    @property
    def scope_frozen_via_nl(self) -> bool:
        """本会话的 scope 是否经 NL 仪式冻结(/scope 状态机分支依据)。"""
        return self._scope_frozen_via_nl

    def _capture_index_snapshot(
        self, engagement: Engagement
    ) -> dict[str, int] | None:
        """同步采集并缓存当前索引计数与事实/线索分层(仅在收口前调用)。"""
        try:
            counts = engagement.index.counts()
            verification: dict[str, dict[str, int]] = {}
            for kind in ("vulns", "creds"):
                tally = {"verified": 0, "unverified": 0, "unknown": 0}
                offset = 0
                while True:
                    page = engagement.index.query(kind, limit=500, offset=offset)
                    rows = page.get("rows") or []
                    for row in rows:
                        status = str(row.get("verification_status") or "unknown")
                        tally[status if status in tally else "unknown"] += 1
                    if not page.get("truncated") or not rows:
                        break
                    offset += len(rows)
                verification[kind] = tally
        except (OSError, RuntimeError, ValueError):
            return self._last_index_counts
        self._last_index_counts = counts
        self._last_verification_summary = verification
        return counts

    # ---------- 屏幕流 ----------

    @property
    def theme_status(self) -> str:
        return f"主题 {self.theme}（{self._theme_mode}，来源 {self._theme_source}）"

    def handle_theme_command(self, raw: str) -> None:
        parts = raw.split(maxsplit=1)
        if len(parts) == 1:
            self._notify_ui("info", self.theme_status)
            return
        choice = parts[1].lower()
        if choice not in THEME_CHOICES:
            self._notify_ui("error", "用法 /theme [auto|light|dark]")
            return
        # 晚到的系统探测结果不能覆盖更新的手动选择。
        self.run_worker(
            self._apply_theme(choice, "/theme", save=True),
            group="theme", exclusive=True,
        )

    async def _apply_theme(self, mode: str, source: str, *, save: bool = False) -> None:
        effective = mode
        if mode == "auto":
            effective, signal = await detect_appearance(headless=self.is_headless)
            source = f"{source} → {signal}"
        self._theme_mode, self._theme_source = mode, source
        self.theme = LIGHT.name if effective == "light" else DARK.name
        if save:
            try:
                save_config_dir(self.config.home_path, {"theme": mode})
            except OSError:
                kind, detail = "error", "偏好写入失败，仅本次生效"
            else:
                kind, detail = "success", "已保存"
            # 系统回复可能正好赶上换屏。仅提示等待主屏，选色和保存已完成。
            if self._main is not None:
                await self._main.mounted_event.wait()
            self._notify_ui(kind, f"{self.theme_status}，{detail}")

    async def on_mount(self) -> None:
        from foam.tui.screens.tasks import TasksScreen

        if self._theme_mode == "auto":
            self.run_worker(
                self._apply_theme("auto", self._theme_source),
                group="theme", exclusive=True,
            )
        if not self.config.require_welcome:
            resolved = str(self.config.operator or "").strip()
            if not resolved:
                resolved = load_operator(self.config.home_path).strip()
            if not resolved:
                try:
                    resolved = getpass.getuser().strip()
                except Exception:
                    resolved = ""
            self.operator = resolved or "operator"
            if self.config.initial_screen == "tasks":
                await self.push_screen(TasksScreen(self.task_discovery_roots()))
                return
            if self.config.show_landing:
                await self.push_screen(LandingScreen())
                return
            self._main = MainScreen()
            await self.push_screen(self._main)
            return
        declared = self.config.scope is not None
        info = WelcomeInfo(
            version=__version__,
            backend_label=self.backend_label,
            # NL 仪式流(D9):scope 待声明,占位值不进 compose(渲染分支钉死)
            scope_path=self.config.scope_source if declared else "",
            scope_rules=len(self.config.scope.rules) if declared else 0,
            scope_sha=self._scope_sha(),
            prefill=load_operator(self.config.home_path),
            scope_declared=declared,
        )
        await self.push_screen(WelcomeScreen(info))

    async def launch_from_landing(self, raw_text: str) -> None:
        """迎宾首屏提交目标/任务后切换至主界面并立即启动本轮请求。"""
        if self._launching or self._main is not None:
            return
        self._launching = True
        self.close_model_card()
        self._main = MainScreen()
        await self.switch_screen(self._main)
        await self._main.mounted_event.wait()
        payload = raw_text.strip() or str(self.config.instruction or "").strip()
        if payload:
            self.submit_text(payload)

    def _scope_sha(self) -> str:
        if self.config.scope is None:
            return "—"  # NL 仪式流(D9):冻结前无文件可哈希
        # R02-C:优先取加载期绑定的字节(与 engagement meta/动态段同一份),
        # 不在迎宾后二次读盘;旧式配置(无 scope_bytes)退回读文件
        data = self.config.scope_bytes
        if data is None:
            try:
                data = Path(self.config.scope_source).read_bytes()
            except OSError:
                return "(不可读)"
        return hashlib.sha256(data).hexdigest()[:12]

    async def confirm_operator(self, name: str) -> None:
        """呼号门:非空校验 → 落本地配置 → 切主界面(loop 此时尚未启动)。"""
        name = name.strip()
        if not name:
            screen = self.screen
            if isinstance(screen, WelcomeScreen):
                screen.show_error("呼号不能为空——输入你的名字再回车")
            return
        self.operator = name
        try:
            save_operator(self.config.home_path, name)
        except OSError:
            pass  # 本地配置预填失败不阻断 engagement(审计侧仍有呼号)
        self._main = MainScreen()
        await self.switch_screen(self._main)

    def task_discovery_roots(self) -> list[Path]:
        """仅返回显式配置的目录根(绝不扫描整个家目录)。"""
        roots: list[Path] = []
        seen: set[str] = set()
        for candidate in (self.config.workdir, self.config.engagements_dir):
            if not candidate:
                continue
            path = Path(candidate)
            key = str(path)
            if key not in seen:
                seen.add(key)
                roots.append(path)
        return roots

    def _resolve_new_engagement_target(
        self,
        objective: str,
        *,
        engagement_id: str | None = None,
        force_parent: bool = False,
    ) -> tuple[Path, str, Path]:
        """解析新建任务的 ``(base_dir, engagement_id, root)``。"""
        if (
            self.config.workdir is not None
            and not force_parent
            and engagement_id is None
        ):
            root = Path(self.config.workdir)
            base_dir = root.parent if str(root.parent) else Path(".")
            return base_dir, root.name, root
        base_dir = Path(self.config.engagements_dir)
        resolved_id = engagement_id or _resolve_auto_engagement_id(base_dir, objective)
        return base_dir, resolved_id, base_dir / resolved_id

    async def open_tasks(self) -> None:
        """打开新建/最近任务/恢复/只读查看统一入口屏(不影响运行中对话)。"""
        from foam.tui.screens.tasks import TasksScreen

        if any(isinstance(screen, TasksScreen) for screen in self.screen_stack):
            return
        self.close_model_card()
        allow_writes = self.run_handle is None and not self.ceremony_running
        await self.push_screen(
            TasksScreen(
                self.task_discovery_roots(),
                allow_write_actions=allow_writes,
            )
        )

    async def open_current_result(
        self,
        *,
        initial_category: str = "vulns",
        initial_host_filter: str = "",
    ) -> None:
        """从主界面一键打开当前 engagement 的 R15/R17 统一只读成果与发现工作台。"""
        from foam.tui.screens.tasks import TaskResultScreen

        if self.engagement is None:
            if self._main is not None:
                self._main.narrative.add_notice(
                    "info", "当前尚无完整任务目录可查看,请用 /tasks 浏览历史任务"
                )
            return
        self.close_model_card()
        if isinstance(self.screen, TaskResultScreen):
            return
        await self.push_screen(
            TaskResultScreen(
                self.engagement.paths.root,
                back_label="返回主界面 [Esc]",
                initial_category=initial_category,
                initial_host_filter=initial_host_filter,
            )
        )

    async def close_tasks_screen(self) -> None:
        """退出任务列表屏返回上一屏(直接以任务屏启动时切迎宾屏或退出)。"""
        from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

        while len(self.screen_stack) > 1 and isinstance(
            self.screen, (TasksScreen, TaskResultScreen)
        ):
            if len(self.screen_stack) <= 2 and self._main is None:
                if self.config.show_landing:
                    await self.switch_screen(LandingScreen())
                    return
                self.exit()
                return
            await self.pop_screen()

    async def _enter_main_screen(self) -> MainScreen:
        """从任务屏或迎宾屏切换至主界面并等待挂载完成。"""
        from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

        while len(self.screen_stack) > 2 and isinstance(
            self.screen, (TasksScreen, TaskResultScreen)
        ):
            await self.pop_screen()
        if self._main is None:
            self._main = MainScreen()
            await self.switch_screen(self._main)
        elif self.screen is not self._main:
            while len(self.screen_stack) > 1 and self.screen is not self._main:
                if len(self.screen_stack) <= 2:
                    await self.switch_screen(self._main)
                    break
                await self.pop_screen()
        await self._main.mounted_event.wait()
        return self._main

    async def start_new_task_from_tasks(self) -> str | None:
        """从任务列表选择「新建任务」进入空白主屏(不恢复任何旧任务)。"""
        if self.run_handle is not None or self.ceremony_running:
            return "当前会话已有运行中的任务;请先结束或退出后再新建任务"
        main = await self._enter_main_screen()
        main.refresh_header()
        main.narrative.add_notice(
            "info", "已进入新建任务模式;输入目标即可开始(/scope 可选启用护栏)"
        )
        main.input_dock.input_box.focus()
        return None

    async def resume_task_from_tasks(self, root: Path) -> str | None:
        """从任务列表经共享 ``prepare_resume`` 恢复历史任务。"""
        if self.run_handle is not None or self.ceremony_running:
            return "当前会话已有运行中的任务;请先结束或退出后再恢复"
        try:
            plan = prepare_resume(
                ResumeRequest(
                    engagement_dir=root,
                    execution_mode=self.config.execution_mode,
                    recent_rounds=DEFAULT_RECENT_ROUNDS,
                )
            )
        except ResumePreflightError as exc:
            detail_lines = [exc.message, *(d.strip() for d in exc.details if d.strip())]
            return "\n".join(detail_lines)

        handed_off = False
        try:
            overrides: dict[str, Any] = {}
            if self.config.max_context_tokens != DEFAULT_MAX_CONTEXT_TOKENS:
                overrides["context"] = self.config.max_context_tokens
            if self.config.max_total_tokens > 0:
                overrides["total_tokens"] = self.config.max_total_tokens
            if self.config.max_rounds > 0:
                overrides["rounds"] = self.config.max_rounds
            if self.config.max_wall_time > 0:
                overrides["wall_time"] = self.config.max_wall_time
            self._budget = BudgetLedger.from_records(
                plan.records,
                overrides=overrides,
                operator=self.operator or "tui",
            )
            self.config.scope = plan.scope
            self.config.scope_source = plan.scope_source or ""
            self.config.scope_bytes = plan.scope_bytes
            self.config.scope_text = None
            self.config.targets = list(plan.targets)
            self.config.instruction = plan.instruction
            self.config.workdir = plan.engagement.paths.root
            self._scope_frozen_via_nl = plan.scope_frozen_via_nl
            self.config.host_bindings = ()
            self.config.allow_url_ip_hosts = False
            self.config.host_bindings_source = ""
            self.config.pending_host_confirm = False

            need_host_card = False
            if self.config.execution_mode == "protected" and plan.scope is not None:
                try:
                    req = extract_scope_hosts(plan.scope)
                except BoundaryError as exc:
                    plan.lock.release()
                    plan.engagement.close()
                    return f"{exc};不回退 legacy"
                extra = sorted(set(self.config.pinned_hosts) - set(req.exact_hosts))
                if extra:
                    plan.lock.release()
                    plan.engagement.close()
                    return (
                        f"--pin-host 包含不在当前 scope 内的主机名: {', '.join(extra)};"
                        "拒绝扩权且不回退 legacy"
                    )
                if req.needs_confirmation:
                    unpinned = [
                        h
                        for h in req.exact_hosts
                        if h not in self.config.pinned_hosts
                    ]
                    if not unpinned and not req.url_ip_hosts:
                        _, bindings = resolve_scope_host_bindings(
                            plan.scope, pinned_hosts=self.config.pinned_hosts
                        )
                        self.config.host_bindings = bindings
                        self.config.host_bindings_source = "cli_pin"
                    else:
                        need_host_card = True

            main = await self._enter_main_screen()
            main.refresh_header()
            handed_off = True
            if need_host_card:
                self.start_host_confirm_ceremony(plan.objective, resumed_plan=plan)
                return None
            if not self._start_resumed_run(plan):
                return None
            return None
        except Exception as exc:
            if not handed_off:
                plan.lock.release()
                plan.engagement.close()
            return f"TUI 恢复切屏失败:{exc}"

    def _open_engagement_locked(
        self,
        objective: str,
        *,
        engagement_id: str | None = None,
        scope_path: str | Path | None = None,
        scope_bytes: bytes | None = None,
        create: bool = False,
        force_parent: bool = False,
    ) -> Engagement:
        """打开/创建目录并在后续审计或修订写入前取得同一单写者锁。"""
        held = self._engagement_lock
        base_dir, resolved_id, root = self._resolve_new_engagement_target(
            objective, engagement_id=engagement_id, force_parent=force_parent
        )
        if held is not None and held.path.parent.resolve() != root.resolve():
            raise RuntimeError("TUI 当前持有另一个 engagement 的写者锁")
        guard_mode = (
            "scope_guard"
            if (scope_path is not None or self.config.scope is not None)
            else "target_only"
        )
        if create:
            engagement = Engagement.create(
                base_dir,
                objective,
                scope_path=scope_path,
                engagement_id=resolved_id,
                scope_bytes=scope_bytes,
                targets=self.config.targets,
                instruction=self.config.instruction,
                guard_mode=guard_mode,
            )
        elif (root / "engagement.json").exists():
            engagement = Engagement.open(root)
        else:
            engagement = Engagement.create(
                base_dir,
                objective,
                scope_path=scope_path,
                engagement_id=resolved_id,
                scope_bytes=scope_bytes,
                targets=self.config.targets,
                instruction=self.config.instruction,
                guard_mode=guard_mode,
            )
        if held is not None:
            return engagement
        try:
            self._engagement_lock = acquire_engagement_lock(root)
        except Exception:
            engagement.close()
            raise
        return engagement

    def _release_engagement_lock(self) -> None:
        lock = self._engagement_lock
        self._engagement_lock = None
        if lock is not None:
            lock.release()

    def _report_lock_failure(self, exc: EngagementLockedError) -> None:
        if self._main is not None:
            self._main.narrative.add_notice(
                "error",
                f"{exc};已拒绝启动。请更换 --workdir 或等待对方结束",
            )

    # ---------- 输入分派(Q4) ----------

    def confirm_pending_intent(self) -> None:
        """确认并启动因歧义或高危意图暂挂的首条目标。"""
        main = self._main
        if main is None:
            return
        pending = self._pending_intent_objective
        if not pending:
            main.narrative.add_notice("info", "当前无待确认的目标意图")
            return
        self._pending_intent_objective = None
        self._launch_first_objective(pending, intent_confirmed=True)

    def cancel_pending_intent(self) -> None:
        """取消暂挂的意图确认,不启动 run。"""
        main = self._main
        if main is None:
            return
        if not self._pending_intent_objective:
            main.narrative.add_notice("info", "当前无待确认的目标意图")
            return
        self._pending_intent_objective = None
        main.narrative.add_notice("info", "已取消本次目标启动,可重新输入更明确的目标")

    def _launch_first_objective(
        self, text: str, *, intent_confirmed: bool = False
    ) -> None:
        main = self._main
        if main is None:
            return
        intent = parse_objective_intent(
            text,
            targets=self.config.targets,
            instruction=self.config.instruction,
            guard_enabled=self.config.scope is not None,
            execution_mode=self.config.execution_mode,
        )
        if not intent_confirmed:
            main.narrative.add_notice("objective", text)
            if self.config.scope is None and not (
                self.config.execution_mode == "protected"
                or self.config.require_scope_ceremony
            ):
                gate_triggered = bool(intent.high_risk_flags) or (
                    self.config.intent_confirmation_gate and bool(intent.ambiguities)
                )
                if gate_triggered:
                    self._pending_intent_objective = text
                    main.narrative.add_notice(
                        "info",
                        intent.render_confirmation_prompt()
                        + "\n输入 /confirm 确认启动、/cancel 取消，"
                        "或直接输入补充后的明确目标。",
                    )
                    return
            if self.config.intent_confirmation_gate and not intent.is_greeting_only:
                main.narrative.add_notice("info", intent.render_echo())

        if self.config.scope is None:
            if (
                self.config.execution_mode == "protected"
                or self.config.require_scope_ceremony
            ):
                # protected 或显式仪式开关仍先冻结边界才启动 loop。
                self.start_scope_ceremony(text, mode="startup")
                return
            # 默认 Target+Instruction 模式直接开跑,不强弹 scope 仪式。
            self.start_run(text)
            return
        if (
            self.config.execution_mode == "protected"
            and self.config.pending_host_confirm
        ):
            self.start_host_confirm_ceremony(text)
            return
        if self._scope_frozen_via_nl:
            prepared = self._prepare_nl_run_engagement(text)
        else:
            prepared = self._prepare_file_run_engagement(text)
        if prepared is False:
            return
        self.start_run(text)

    def submit_text(self, text: str) -> None:
        """输入框提交:斜杠命令 / objective(首条)/ 插话。"""
        main = self._main
        if main is None:
            return
        text = text.strip()
        if not text:
            return
        if text.startswith("/") and "\n" not in text:
            main.execute_command(text)
            return
        if self.ceremony_running:
            # D9 worker 单例守卫(与 start_run 单 run 守卫同构):仪式中再发
            # 普通文本提示并忽略,不重复启动 worker。
            main.narrative.add_notice(
                "info", "scope 确认仪式进行中,请先完成确认卡"
            )
            return
        if self.run_handle is None:
            if self._pending_intent_objective is not None:
                low = text.lower()
                if low in ("y", "yes", "确认", "是"):
                    self.confirm_pending_intent()
                    return
                if low in ("n", "no", "取消", "否"):
                    self.cancel_pending_intent()
                    return
                # 输入新目标替换旧模糊输入并重新解析
                self._pending_intent_objective = None
            self._launch_first_objective(text)
            return
        loop = self.active_loop
        if loop is None:
            # 真终态后的文本:提示只发一次(更正当,截图级观感——重复刷屏),
            # 常态指引由 placeholder(_PLACEHOLDER_ENDED)承担。
            if not main._end_hint_shown:
                main._end_hint_shown = True
                main.narrative.add_notice("info", _PLACEHOLDER_ENDED)
            return
        loop.interject(text)
        main.narrative.add_notice("interject", text)

    def _append_file_scope_confirm(self) -> None:
        """Q8:file 流在 ``start_run`` 内、run task 创建前且仍持锁时补写
        ``scope_confirmed(source="file")``。payload 经 14a
        ``scope_event_payload`` 单源构造,语义对齐 14b W14b-2:``path`` =
        as-given 原串、``canonical_sha256`` = scope 文件字节 sha256(取刚写入的
        engagement.json meta,免二次读盘的 TOCTOU)。

        scope 由 NL 仪式冻结(``_scope_frozen_via_nl``)时不补:确认事实已在
        仪式 engagement 链上以 ``source="nl"`` 落账,此处补 ``source="file"``
        会错标来源(第一轮对抗审查修复)。
        """
        if self._scope_frozen_via_nl:
            return
        if self._audit is None or self.engagement is None:
            return
        scope = self.config.scope
        if scope is None:
            return  # 防御:file 流恒非 None
        file_sha256 = self.engagement.metadata()["scope"]["sha256"]
        payload = scope_event_payload(
            scope,
            source="file",
            path=self.config.scope_source,
            canonical_sha256=file_sha256,
        )
        self._audit.append(KIND_SCOPE_CONFIRMED, payload)

    def _prepare_nl_run_engagement(self, text: str) -> bool | None:
        """NL 冻结(predeclare/重新声明)后首条消息开跑前的 run engagement
        预备(第二轮对抗审查修复;两段结构 D9 的预声明变体;start_run 随后的
        幂等复开因本预备而同参通过):

        - 目录不存在:按当前冻结 scope 创建(meta.scope 随 create 一步写齐)
          + 动态段写入——loop 首轮读到的即是已确认规则(生产 eager 调度下
          create_task 同步开跑,事后再写段只剩「尚未冻结」占位);
        - 目录已存在(同 objective 此前跑过旧 scope):meta.scope 对账为当前
          冻结 scope——否则 start_run 的 create 幂等复开撞 scope 一致性
          检查,该 objective 当天永久无法启动(冲突物是内部路径,NL 用户
          无可行动指引);漂移在 run 链上留痕:旧值有 sha256 →
          ``scope_updated``(old/new 键,D13),旧值为空(曾取消的仪式目录)
          → ``scope_confirmed(source="nl")`` 指针记录;动态段同步重写。
          对账 = startup 仪式 freeze_scope ② 写 meta 的同义动作,确认事实
          与 NL 出处键在仪式 engagement 链上,本片不重复。

        create/open/对账失败时不重复报错:start_run 将以同参重试 create
        并给出自己的「engagement 创建失败」指引。
        """
        scope = self.config.scope
        main = self._main
        if scope is None or main is None:
            return
        _, resolved_id, root = self._resolve_new_engagement_target(text)
        existed = (root / "engagement.json").exists()
        engagement: Engagement
        sha256 = ""
        try:
            engagement = self._open_engagement_locked(
                text,
                engagement_id=None if self.config.workdir is not None else resolved_id,
                scope_path=self.config.scope_source,
            )
            if existed:
                old_scope_meta = engagement.metadata().get("scope") or {}
                new_scope_meta = engagement.update_scope_metadata(
                    self.config.scope_source
                )["scope"]
                sha256 = new_scope_meta["sha256"]
                if old_scope_meta != new_scope_meta:
                    audit = AuditLog(engagement.paths.audit_jsonl)
                    try:
                        audit.append(
                            KIND_SCOPE_UPDATED
                            if old_scope_meta.get("sha256")
                            else KIND_SCOPE_CONFIRMED,
                            scope_event_payload(
                                scope,
                                source="nl",
                                path=self.config.scope_source,
                                canonical_sha256=sha256,
                                old_sha256=old_scope_meta.get("sha256"),
                            ),
                        )
                    finally:
                        audit.close()
            else:
                sha256 = (engagement.metadata().get("scope") or {}).get(
                    "sha256", ""
                )
        except EngagementLockedError as exc:
            self._report_lock_failure(exc)
            return False
        except (OSError, ValueError):
            return  # start_run 同参重试 create 时给出自己的报错指引
        try:
            engagement.update_scope_section(
                render_scope_section(
                    scope.rules,
                    source=self.config.scope_source,
                    sha256=sha256,
                    frozen_at=datetime.now(UTC).isoformat(timespec="seconds"),
                )
            )
        except OSError as exc:
            main.narrative.add_notice("error", f"scope 动态段写入失败:{exc}")

    def _prepare_file_run_engagement(self, text: str) -> bool | None:
        """file 流开跑前 engagement 预备(R02-C,E07 收口;与 NL 侧
        ``_prepare_nl_run_engagement`` 对称;start_run 随后的幂等复开因本预备
        而同参通过):

        - ``start_run`` 前同一同步块建/开 engagement 并写动态段——生产
          eager_task_factory 下 create_task 同步开跑,首轮 messages[1]
          即读到真实规则而非「尚未冻结」占位(AC04/AC05);
        - meta 与动态段的 sha256 绑定 ``config.scope_bytes``(main() 加载期
          读出的同一份字节,单次读盘);无 scope_bytes 的旧式配置退回读
          文件一次(行为与既往一致);
        - meta 落盘口径(Gap B 收口):``meta_path`` = ``config.scope_source``
          的 resolve 后绝对路径(CLI resume 不依赖 cwd,AC03);审计
          payload、动态段来源与迎宾展示仍用 ``config.scope_source``
          as-given 原串(W14b-2)——两渠道在此分离,
          ``config.scope_source`` 不被回写(NL 仪式 :1417 的回写只在 NL
          流,file 流不到达);
        - 目录已存在(同 objective 此前跑过旧 scope):meta.scope 对账为当前
          加载 scope——否则 start_run 的幂等复开撞 scope 一致性检查;内容
          漂移(sha256 变化)在 run 链上留痕(``scope_updated``/
          ``scope_confirmed``,source="file",path=as-given 原串,
          Q8/W14b-2 口径;仅路径形态规范化的不记记录);并
          ``mark_active``(R02 状态迁移,start 置 active);
        - start_run 随后的幂等复开按 ``_scope_metadata`` 重读文件对账:
          迎宾等待期文件被改 → 对账不符、拒绝启动(fail-closed,operator
          重启 TUI 重新加载)——绝不静默把新字节绑给旧规则。

        create/open/对账失败时不重复报错:start_run 将以同参重试 create
        并给出自己的「engagement 创建失败」指引。
        """
        scope = self.config.scope
        main = self._main
        if scope is None or main is None:
            return
        data = self.config.scope_bytes
        if data is None:
            try:
                data = Path(self.config.scope_source).read_bytes()
            except OSError:
                return  # start_run 同参重试 create 时给出自己的报错指引
        sha256 = hashlib.sha256(data).hexdigest()
        # meta 落盘口径(Gap B 收口):resolve 后绝对路径;审计/展示渠道仍用
        # config.scope_source as-given——meta_path 只是局部变量,不回写 config
        meta_path = str(Path(self.config.scope_source).resolve())
        _, resolved_id, root = self._resolve_new_engagement_target(text)
        existed = (root / "engagement.json").exists()
        try:
            engagement = self._open_engagement_locked(
                text,
                engagement_id=None if self.config.workdir is not None else resolved_id,
                scope_path=meta_path,
                scope_bytes=data,
            )
            if existed:
                old_scope_meta = engagement.metadata().get("scope") or {}
                new_scope_meta = engagement.update_scope_metadata_bytes(
                    meta_path, data
                )["scope"]
                engagement.mark_active()
                if old_scope_meta.get("sha256") != new_scope_meta["sha256"]:
                    # 内容漂移才留痕(路径形态规范化不记 scope_updated)
                    audit = AuditLog(engagement.paths.audit_jsonl)
                    try:
                        audit.append(
                            KIND_SCOPE_UPDATED
                            if old_scope_meta.get("sha256")
                            else KIND_SCOPE_CONFIRMED,
                            scope_event_payload(
                                scope,
                                source="file",
                                path=self.config.scope_source,
                                canonical_sha256=sha256,
                                old_sha256=old_scope_meta.get("sha256"),
                            ),
                        )
                    finally:
                        audit.close()
        except EngagementLockedError as exc:
            self._report_lock_failure(exc)
            return False
        except (OSError, ValueError):
            return  # start_run 同参重试 create 时给出自己的报错指引
        try:
            engagement.update_scope_section(
                render_scope_section(
                    scope.rules,
                    source=self.config.scope_source,
                    sha256=sha256,
                    frozen_at=datetime.now(UTC).isoformat(timespec="seconds"),
                )
            )
        except OSError as exc:
            main.narrative.add_notice("error", f"scope 动态段写入失败:{exc}")

    # ---------- scope 确认仪式(WP-14c:Q5 三路共用同一实现) ----------

    def start_scope_ceremony(self, text: str, *, mode: str) -> None:
        """启动 scope 仪式 worker(单例守卫,D9)。

        ``mode``:``startup``=首条消息承载 objective+NL scope(冻结后才调
        ``start_run``);``predeclare``=run 前 /scope 先声明(不启动 loop);
        ``update``=运行中 /scope 热换(确认后 ``loop.replace_scope``,D2)。
        """
        if self._ceremony is not None or self._main is None:
            return  # 仪式单例:调用方负责提示,这里直接忽略
        worker = self.run_worker(self._scope_ceremony(text, mode=mode))
        if worker.is_finished:
            # textual 在 Python≥3.12 下设 eager_task_factory:协程可能在
            # run_worker 内同步跑完(如同步失败早退),其 finally 已清守卫
            # 字段;此时把已完成 worker 赋回 _ceremony 会让单例守卫永久
            # 锁死(第一轮对抗审查修复,勿回归)。
            self._ceremony = None
        else:
            self._ceremony = worker

    def start_host_confirm_ceremony(
        self, text: str, *, resumed_plan: ResumePlan | None = None
    ) -> None:
        """R30-B: protected 文件/目标/-t/恢复流的主机名固定 IP 确认卡 worker。"""
        if self._ceremony is not None or self._main is None:
            if resumed_plan is not None:
                resumed_plan.lock.release()
                resumed_plan.engagement.close()
            return
        worker = self.run_worker(
            self._host_confirm_ceremony(text, resumed_plan=resumed_plan)
        )
        if worker.is_finished:
            self._ceremony = None
        else:
            self._ceremony = worker

    async def _host_confirm_ceremony(
        self, text: str, *, resumed_plan: ResumePlan | None = None
    ) -> None:
        """protected 静态 scope（文件/-t/resume）的主机名有界解析与确认仪式。"""
        main = self._main
        if main is None:
            if resumed_plan is not None:
                resumed_plan.lock.release()
                resumed_plan.engagement.close()
            self._ceremony = None
            return
        scope = (
            resumed_plan.scope if resumed_plan is not None else self.config.scope
        )
        if scope is None:
            if resumed_plan is not None:
                resumed_plan.lock.release()
                resumed_plan.engagement.close()
            self._ceremony = None
            return
        scope_source = (
            (resumed_plan.scope_source or "")
            if resumed_plan is not None
            else self.config.scope_source
        )
        scope_bytes = (
            resumed_plan.scope_bytes
            if resumed_plan is not None
            else self.config.scope_bytes
        )
        data = (
            scope_bytes
            if scope_bytes is not None
            else render_canonical_rules(scope.rules).encode("utf-8")
        )
        sha12 = hashlib.sha256(data).hexdigest()[:12]
        card: ScopeConfirmCard | None = None
        card_mounted = False
        overlay_active = False
        guard_released = False
        plan_handed_off = False
        try:
            guard_banner, guard_posture = build_scope_guard_context(
                mode="startup",
                scope=None,
                execution_mode="protected",
                callback_ports=self.config.callback_ports,
            )
            card = ScopeConfirmCard(
                guard_context=guard_banner, confirm_only=True
            )
            main.narrative.mount_scope_card(card)
            card_mounted = True
            card.set_static_scope(
                scope.rules, source=scope_source or "<scope>", sha12=sha12
            )
            card.set_resolving_hosts()
            overlay_active = True
            main.status_projection.apply_confirmation(
                ConfirmationOverlay(
                    active=True,
                    kind="host_binding",
                    stage="resolving",
                    guard_posture=guard_posture,
                )
            )
            main._sync_status_views()

            bindings: tuple[HostBinding, ...] = ()
            allow_url_ip_hosts = False
            try:
                req, bindings = await asyncio.to_thread(
                    resolve_scope_host_bindings,
                    scope,
                    pinned_hosts=self.config.pinned_hosts,
                )
                allow_url_ip_hosts = bool(req.url_ip_hosts)
                block = format_host_confirmation_block(
                    req,
                    bindings,
                    scope_cidrs=scope.cidrs,
                    callback_ports=self.config.callback_ports,
                    prior_record=(
                        resumed_plan.prior_host_bindings
                        if resumed_plan is not None
                        else None
                    ),
                )
                card.update_host_bindings(block)
                main.status_projection.apply_confirmation(
                    ConfirmationOverlay(
                        active=True,
                        kind="host_binding",
                        stage="ready",
                        guard_posture=guard_posture,
                    )
                )
                main._sync_status_views()
            except BoundaryError as exc:
                card.update_host_error(f"{exc};未回退 legacy")
                main.status_projection.apply_confirmation(
                    ConfirmationOverlay(
                        active=True,
                        kind="host_binding",
                        stage="error",
                        guard_posture=guard_posture,
                    )
                )
                main._sync_status_views()

            action = await self._await_card_action()
            if action.action != "confirm":
                main.narrative.add_notice(
                    "info", "已取消 protected 固定 IP 确认;未启动运行"
                )
                return

            self.config.host_bindings = bindings
            self.config.allow_url_ip_hosts = allow_url_ip_hosts
            self.config.host_bindings_source = "tui_confirm"
            self.config.pending_host_confirm = False
            if card_mounted and card is not None:
                await card.remove()
                card_mounted = False
                try:
                    main.input_dock.input_box.focus()
                except NoMatches:
                    pass
            self._ceremony = None
            self._ceremony_action = None
            guard_released = True
            if overlay_active:
                overlay_active = False
                main.status_projection.apply_confirmation(None)
                main._sync_status_views()
            main.refresh_header()
            if resumed_plan is not None:
                plan_handed_off = True
                self._start_resumed_run(resumed_plan)
            else:
                if self._scope_frozen_via_nl:
                    prepared = self._prepare_nl_run_engagement(text)
                else:
                    prepared = self._prepare_file_run_engagement(text)
                if prepared is False:
                    return
                self.start_run(text)
        except Exception as exc:
            main.narrative.add_notice(
                "error", f"protected 固定 IP 确认仪式异常:{exc!r}"
            )
        finally:
            if resumed_plan is not None and not plan_handed_off:
                resumed_plan.lock.release()
                resumed_plan.engagement.close()
            if overlay_active:
                overlay_active = False
                main.status_projection.apply_confirmation(None)
                main._sync_status_views()
            if card_mounted and card is not None:
                await card.remove()
                try:
                    main.input_dock.input_box.focus()
                except NoMatches:
                    pass
            if not guard_released:
                self._ceremony_action = None
                self._ceremony = None

    def _ceremony_engagement(
        self, text: str, *, predeclare: bool = False
    ) -> Engagement | None:
        """D8 engagement 获取:以当前文本 derive id——``engagement.json`` 存在
        走 ``Engagement.open``(绕过 create 的 objective 冲突检查:取消后重发
        可换文本),不存在才 ``Engagement.create(objective=text, scope_path=None)``
        (meta["scope"] 记 None,使仪式期编译调用有审计链可落)。

        ``predeclare=True`` 时 derive id 加 ``scope-predeclare-`` 前缀(第一
        轮对抗审查修复):预声明 engagement 的 objective 是 scope 文本,若与
        首条消息派生同目录(纯中文输入 slug 恒为 "engagement",必然相碰),
        ``start_run`` 的 create 幂等复开会因 objective 冲突永远拒绝启动;
        前缀把预声明目录与 objective 派生目录隔开命名空间,而同文本→同
        目录的复用语义(D8 初衷)不变。
        """
        engagement_id = (
            _default_engagement_id(f"scope-predeclare-{text}")
            if predeclare
            else (
                None
                if self.config.workdir is not None
                else _default_engagement_id(text)
            )
        )
        try:
            return self._open_engagement_locked(
                text,
                engagement_id=engagement_id,
                scope_path=None,
                force_parent=predeclare,
            )
        except EngagementLockedError as exc:
            self._report_lock_failure(exc)
            return None
        except (OSError, ValueError) as exc:
            if self._main is not None:
                self._main.narrative.add_notice(
                    "error", f"engagement 创建失败:{exc}"
                )
            return None

    async def _scope_ceremony(self, text: str, *, mode: str) -> None:
        """仪式本体:engagement 获取(D8)→ 编译循环(确认卡)→ 冻结 → 两段
        结构(D9)。worker 自开 AuditLog 续链(update 除外:直接用运行中句柄);
        任何异常如实上屏收口,不炸 app(run_worker 默认 exit_on_error)。
        """
        main = self._main
        if main is None:  # start_scope_ceremony 已守卫;防御兜底
            self._ceremony = None
            return
        audit: AuditLog | None = None
        own_audit = False
        card: ScopeConfirmCard | None = None
        card_mounted = False
        overlay_active = False
        guard_released = False  # 冻结落账即提前释放守卫;finally 不再代清
        try:
            if mode == "update":
                engagement = self.engagement
                audit = self._audit
                if engagement is None or audit is None:
                    main.narrative.add_notice(
                        "error", "运行中 engagement/审计句柄缺失,无法热换 scope"
                    )
                    return
            else:
                engagement = self._ceremony_engagement(
                    text, predeclare=mode == "predeclare"
                )
                if engagement is None:
                    return  # 报错已上屏
                engagement.set_operator(self.operator)
                audit = AuditLog(engagement.paths.audit_jsonl)
                own_audit = True

            current_sha = None
            if mode == "update" and self.config.scope is not None:
                current_sha = (engagement.metadata().get("scope") or {}).get("sha256")
                if current_sha is None:
                    current_sha = hashlib.sha256(
                        render_canonical_rules(self.config.scope.rules).encode("utf-8")
                    ).hexdigest()
            guard_banner, guard_posture = build_scope_guard_context(
                mode=mode,
                scope=self.config.scope if mode == "update" else None,
                scope_sha256=current_sha,
                execution_mode=self.config.execution_mode,
                callback_ports=self.config.callback_ports,
            )
            card = ScopeConfirmCard(guard_context=guard_banner)
            main.narrative.mount_scope_card(card)
            card_mounted = True

            # 编译循环:每次调用(含修正、失败路径)由 14a 编译器经 audit 形参
            # 现场落 llm_exchange_meta(D7),本片不重复 append。
            corrections: list[str] = []
            attempts = 0
            compilation: ScopeCompilation | None = None
            resolved_bindings: tuple[HostBinding, ...] = ()
            allow_url_ip_hosts = False
            while True:
                card.set_compiling()
                resolved_bindings = ()
                allow_url_ip_hosts = False
                overlay_active = True
                main.status_projection.apply_confirmation(
                    ConfirmationOverlay(
                        active=True,
                        kind="scope",
                        stage="compiling",
                        guard_posture=guard_posture,
                    )
                )
                main._sync_status_views()
                try:
                    compilation = await compile_scope(
                        text,
                        self.config.backend,  # D5:复用同一后端实例
                        corrections=corrections,
                        current=(
                            list(self.config.scope.rules)
                            if mode == "update" and self.config.scope is not None
                            else None
                        ),
                        audit=audit,
                        budget=self._budget,
                        attempt=attempts,
                    )
                    attempts += 1
                    if self.config.execution_mode == "protected":
                        try:
                            req = extract_scope_hosts(compilation.scope)
                        except BoundaryError as exc:
                            card.update_error(str(exc), attempts)
                            main.status_projection.apply_confirmation(
                                ConfirmationOverlay(
                                    active=True,
                                    kind="scope",
                                    stage="error",
                                    guard_posture=guard_posture,
                                )
                            )
                            main._sync_status_views()
                        else:
                            card.update_compilation(
                                compilation,
                                attempts,
                                resolving_hosts=req.needs_confirmation,
                            )
                            if req.needs_confirmation:
                                main.status_projection.apply_confirmation(
                                    ConfirmationOverlay(
                                        active=True,
                                        kind="scope",
                                        stage="resolving",
                                        guard_posture=guard_posture,
                                    )
                                )
                                main._sync_status_views()
                                ceremony_pins = (
                                    {}
                                    if mode == "update"
                                    else {
                                        k: v
                                        for k, v in self.config.pinned_hosts.items()
                                        if k in req.exact_hosts
                                    }
                                )
                                try:
                                    req, resolved_bindings = await asyncio.to_thread(
                                        resolve_scope_host_bindings,
                                        compilation.scope,
                                        pinned_hosts=ceremony_pins,
                                    )
                                except BoundaryError as exc:
                                    card.update_error(str(exc), attempts)
                                    main.status_projection.apply_confirmation(
                                        ConfirmationOverlay(
                                            active=True,
                                            kind="scope",
                                            stage="error",
                                            guard_posture=guard_posture,
                                        )
                                    )
                                    main._sync_status_views()
                                else:
                                    allow_url_ip_hosts = bool(req.url_ip_hosts)
                                    prior_rec = (
                                        {
                                            "bindings": [
                                                b.as_audit_dict()
                                                for b in self.config.host_bindings
                                            ]
                                        }
                                        if (
                                            mode == "update"
                                            and self.config.host_bindings
                                        )
                                        else None
                                    )
                                    block = format_host_confirmation_block(
                                        req,
                                        resolved_bindings,
                                        scope_cidrs=compilation.scope.cidrs,
                                        callback_ports=self.config.callback_ports,
                                        prior_record=prior_rec,
                                    )
                                    card.update_host_bindings(block)
                                    main.status_projection.apply_confirmation(
                                        ConfirmationOverlay(
                                            active=True,
                                            kind="scope",
                                            stage="ready",
                                            guard_posture=guard_posture,
                                        )
                                    )
                                    main._sync_status_views()
                            else:
                                card.update_host_bindings("")
                                main.status_projection.apply_confirmation(
                                    ConfirmationOverlay(
                                        active=True,
                                        kind="scope",
                                        stage="ready",
                                        guard_posture=guard_posture,
                                    )
                                )
                                main._sync_status_views()
                    else:
                        card.update_compilation(compilation, attempts)
                        main.status_projection.apply_confirmation(
                            ConfirmationOverlay(
                                active=True,
                                kind="scope",
                                stage="ready",
                                guard_posture=guard_posture,
                            )
                        )
                        main._sync_status_views()
                except ScopeCompileError as exc:
                    attempts += 1
                    card.update_error(str(exc), attempts)
                    main.status_projection.apply_confirmation(
                        ConfirmationOverlay(
                            active=True,
                            kind="scope",
                            stage="error",
                            guard_posture=guard_posture,
                        )
                    )
                    main._sync_status_views()
                except ValueError:
                    # 第二轮对抗审查修复:update 仪式编译在途(含修正重编译)
                    # 期间 run 终态化——_run_to_end 已关闭共享审计句柄,
                    # compile_scope 的落账 finally 在已关句柄上炸 ValueError
                    # (该次 D7 记录随句柄关闭而缺,链本身完整可验);按 D2
                    # 收口而非裸抛内部异常。
                    if mode == "update" and self.active_loop is None:
                        main.narrative.add_notice(
                            "info",
                            "run 已结束,scope 不可更改(D2);仪式终止",
                        )
                        return
                    raise
                action = await self._await_card_action()
                if action.action == "cancel":
                    main.narrative.add_notice(
                        "info",
                        "已取消 scope 修改,现状不变"
                        if mode == "update"
                        else "已取消;重发首条消息可重新声明",
                    )
                    return
                if action.action == "correct":
                    corrections.append(action.correction)
                    continue
                break  # confirm:卡在无合法产物时不发 confirm,此处必有 compilation

            if compilation is None:
                # 卡侧已保证 confirm 只在有合法产物时发出;防御兜底不收冻结
                main.narrative.add_notice(
                    "error", "scope 仪式内部状态异常:无编译产物,未冻结"
                )
                return

            # 冻结(14a freeze_scope 唯一入口,D13 写序)→ 两段结构(D9)
            if mode == "update" and self.active_loop is None:
                # 第一轮对抗审查修复:仪式挂起等卡期间 run 可能已终态
                # (_run_to_end 收尾并关闭共享审计句柄)——此时 freeze_scope
                # 尾步 audit.append 会在已关句柄上炸 ValueError,落出半冻结
                # 态(链上无 scope_updated);D2 终态拒绝,不冻结。本检查与
                # freeze_scope 同步体之间无 await,单线程原子。
                main.narrative.add_notice(
                    "info", "run 已结束,scope 不可更改(D2);未冻结"
                )
                return
            old_sha256 = None
            if mode == "update" and self.config.scope is not None:
                # 谱系口径(第一轮对抗审查修复):与链上最近一条 scope 记录的
                # canonical_sha256 对齐——取 engagement.json meta 的 sha256
                # (NL 冻结物即 canonical 渲染字节,二者恒等;file 流则为
                # 文件字节哈希,与链上 source="file" 记录同口径),免注释与
                # 换行的渲染差异断谱系。
                old_sha256 = (engagement.metadata().get("scope") or {}).get(
                    "sha256"
                )
                if old_sha256 is None:  # 防御:meta 缺 scope 段退回渲染口径
                    old_sha256 = hashlib.sha256(
                        render_canonical_rules(
                            self.config.scope.rules
                        ).encode("utf-8")
                    ).hexdigest()
            frozen_sha = freeze_scope(
                engagement,
                audit,
                compilation,
                source="nl",
                nl_text=text,
                old_sha256=old_sha256,
                objective=text if mode != "update" else None,  # D8 最新文本
                compile_attempts=attempts,
            )
            if own_audit:
                # 先关 worker 自有链句柄,start_run 重开续链(seq 不断)
                audit.close()
                own_audit = False
                audit = None
            # D10:TUI 侧权威引用同步更新(path 取冻结刚落盘的 meta,单源)
            meta_scope = engagement.metadata()["scope"]
            if mode != "update":
                self.config.scope = compilation.scope
                self.config.scope_source = meta_scope["path"]
                self.config.scope_bytes = compilation.canonical_text.encode("utf-8")
                self._scope_frozen_via_nl = True
                if self.config.execution_mode == "protected":
                    self.config.host_bindings = resolved_bindings
                    self.config.allow_url_ip_hosts = allow_url_ip_hosts
                    self.config.host_bindings_source = (
                        "tui_confirm"
                        if (resolved_bindings or allow_url_ip_hosts)
                        else ""
                    )
                    self.config.pending_host_confirm = False
            # 仪式在冻结落账时即逻辑完成:先释放单例守卫,再发完成通知。
            # 否则通知可见到 finally 卡移除 await 完成的窗口内,紧随的
            # 提交会被 ceremony_running 守卫(D9)误吞——「发送首条消息启动
            # run」后首条消息永远不到达(陷阱 24 竞态根因,2026-10-14)。
            self._ceremony = None
            self._ceremony_action = None
            guard_released = True
            if overlay_active:
                overlay_active = False
                main.status_projection.apply_confirmation(None)
                main._sync_status_views()
            summary = (
                f"scope 已确认冻结:{len(compilation.rules)} 条规则 · "
                f"canonical sha256:{frozen_sha[:12]}"
            )
            if mode == "startup":
                main.refresh_header()
                main.narrative.add_notice("success", summary)
                # D9 两段结构:冻结完成后才调 start_run;幂等复开同参目录
                # (objective/scope meta 已由冻结写齐),仪式锁移交正式 run。
                self.start_run(text)
            elif mode == "update":
                loop = self.active_loop
                if loop is None:
                    raise RuntimeError("run 已结束,scope 不可更改(D2)")
                replace_kwargs: dict[str, Any] = {"digest": frozen_sha}
                if self.config.execution_mode == "protected":
                    if resolved_bindings or self.config.host_bindings:
                        replace_kwargs["host_bindings"] = resolved_bindings
                    if allow_url_ip_hosts:
                        replace_kwargs["allow_url_ip_hosts"] = True
                await loop.replace_scope(compilation.scope, **replace_kwargs)
                self.config.scope = compilation.scope
                self.config.scope_source = meta_scope["path"]
                self.config.scope_bytes = compilation.canonical_text.encode("utf-8")
                self._scope_frozen_via_nl = True
                if self.config.execution_mode == "protected":
                    self.config.host_bindings = resolved_bindings
                    self.config.allow_url_ip_hosts = allow_url_ip_hosts
                    self.config.host_bindings_source = (
                        "scope_update"
                        if (resolved_bindings or allow_url_ip_hosts)
                        else ""
                    )
                    self.config.pending_host_confirm = False
                main.refresh_header()
                main.narrative.add_notice(
                    "success", summary + "(下一条命令即生效)"
                )
            else:  # predeclare:不启动 loop
                main.refresh_header()
                main.narrative.add_notice(
                    "success", summary + ";发送首条消息启动 run"
                )
        except Exception as exc:  # 仪式异常:如实上屏收口,不炸 app
            main.narrative.add_notice("error", f"scope 仪式异常:{exc!r}")
        finally:
            if own_audit and audit is not None:
                try:
                    audit.close()
                except Exception as exc:
                    main.narrative.add_notice(
                        "error", f"scope 仪式审计关闭异常:{exc!r}"
                    )
            if mode != "update" and self.run_handle is None:
                self._release_engagement_lock()
            if overlay_active:
                overlay_active = False
                main.status_projection.apply_confirmation(None)
                main._sync_status_views()
            if card_mounted and card is not None:
                await card.remove()
                try:
                    main.input_dock.input_box.focus()
                except NoMatches:
                    pass
            if not guard_released:
                # 守卫已在冻结落账时提前释放:此处不得代清——卡移除 await
                # 期间可能已合法启动下一场仪式,代清会误拆新仪式的守卫。
                self._ceremony_action = None
                self._ceremony = None

    async def _await_card_action(self) -> ScopeCardAction:
        """挂起仪式 worker,等 operator 的确认卡动作(MainScreen 回填)。"""
        future: asyncio.Future[ScopeCardAction] = (
            asyncio.get_running_loop().create_future()
        )
        self._ceremony_action = future
        try:
            return await future
        finally:
            self._ceremony_action = None

    def resolve_scope_card_action(self, action: ScopeCardAction) -> None:
        """卡动作回填仪式 future(MainScreen.on_scope_card_action 转发至此)。"""
        future = self._ceremony_action
        if future is not None and not future.done():
            future.set_result(action)

    # ---------- run 生命周期(Q1:首条消息才启动) ----------

    def _assemble_and_launch_run(
        self,
        *,
        objective: str,
        engagement: Engagement,
        lock: EngagementLock | None,
        append_file_confirm: bool,
        resumed_plan: ResumePlan | None = None,
    ) -> bool:
        """新开与恢复共用的运行期装配与任务启动核心(不复制第三套装配逻辑)。"""
        main = self._main
        if main is None:
            if lock is not None:
                self._engagement_lock = lock
                self._release_engagement_lock()
            engagement.close()
            return False
        self._last_index_counts = None
        self._last_verification_summary = None
        self._last_manifest_info = None
        audit: AuditLog | None = None
        try:
            engagement.set_operator(self.operator)
            audit = AuditLog(engagement.paths.audit_jsonl)
            if self.config.scope is not None:
                audit.append(
                    KIND_SCOPE_LOADED,
                    scope_payload(self.config.scope, self.config.scope_source),
                )
            if (
                self.config.targets
                or str(self.config.instruction or "").strip()
                or self.config.scope is None
            ):
                audit.append(
                    KIND_TARGET_DECLARED,
                    {
                        "targets": [
                            t.strip() for t in self.config.targets if t and t.strip()
                        ],
                        "instruction": str(self.config.instruction or "").strip(),
                        "guard_mode": "scope_guard"
                        if self.config.scope is not None
                        else "target_only",
                    },
                )
            self._observer = TuiObserver(main)
            ctx = RunContext(
                objective=objective,
                operator=self.operator,
                engagement=engagement,
                audit=audit,
                observer=self._observer,
                config=self.config,
                budget=self._budget,
            )
            factory = self.config.loop_factory or default_loop_factory
            handle = factory(ctx)
        except Exception as exc:  # 装配失败:如实呈现并收口资源
            cleanup_errors: list[str] = []
            try:
                if audit is not None:
                    audit.close()
            except Exception as close_exc:
                cleanup_errors.append(f"audit 关闭异常:{close_exc!r}")
            try:
                engagement.close()
            except Exception as close_exc:
                cleanup_errors.append(f"engagement 关闭异常:{close_exc!r}")
            finally:
                if lock is not None:
                    self._engagement_lock = lock
                self._release_engagement_lock()
            cleanup_detail = ";".join(cleanup_errors) if cleanup_errors else ""
            if isinstance(exc, BoundaryError):
                remediation = (
                    f";处置:{protected_remediation(str(exc))}"
                    if isinstance(exc, ExecutionUnsupportedError)
                    else ""
                )
                main.narrative.add_notice(
                    "error",
                    f"protected 执行边界创建失败:{exc};未回退 legacy"
                    f"{remediation};{cleanup_detail}"
                    " · 可选操作: /tasks 查看任务,或修复边界后重试",
                )
            else:
                main.narrative.add_notice(
                    "error",
                    f"loop 装配失败:{exc!r};{cleanup_detail}"
                    " · 可选操作: /tasks 查看已有任务,修复参数后重发",
                )
            main.show_terminal_summary(
                build_terminal_summary(
                    completion_status="assembly_failed",
                    error=str(exc),
                    cleanup_report={
                        "cleanup_status": "partial" if cleanup_errors else "ok",
                        "remaining_resources": [],
                        "errors": cleanup_errors,
                    },
                    manifest_info={"status": "missing_terminal"},
                    engagement_dir="",
                    can_open_result=False,
                )
            )
            return False

        self.engagement = engagement
        self._engagement_lock = lock
        self._audit = audit
        self.run_handle = handle
        self._runtime = RunRuntime(
            bash=handle.bash,
            session=handle.sessions,
            orchestrator=handle.orchestrator,
            event_bus=handle.event_bus,
            browser=handle.browser,
            http_proxy=handle.http_proxy,
            state=handle.state,
            engagement=engagement,
            audit=audit,
            backend=self.config.backend,
            lock=lock,
            heartbeat=handle.heartbeat,
            loop=handle.loop,
            boundary=handle.boundary,
        )
        try:
            if append_file_confirm:
                self._append_file_scope_confirm()
            main.statusbar.set_engagement(engagement.paths.root.name, self.operator)
            main.input_dock.input_box.placeholder = _PLACEHOLDER_RUNNING
            if handle.boundary is not None:
                cb_ports = tuple(self.config.callback_ports)
                cb_suffix = ""
                scope_digest = (engagement.metadata().get("scope") or {}).get(
                    "sha256", ""
                )
                if not scope_digest and self.config.scope_bytes is not None:
                    scope_digest = hashlib.sha256(
                        self.config.scope_bytes
                    ).hexdigest()
                effective = getattr(handle.boundary, "effective_cidrs", None)
                bound_cidrs = [
                    str(net)
                    for net in (
                        effective
                        if effective is not None
                        else (
                            self.config.scope.cidrs
                            if self.config.scope is not None
                            else ()
                        )
                    )
                ]
                if cb_ports:
                    ports_csv = ",".join(str(p) for p in cb_ports)
                    cb_suffix = f" callback_ports={CALLBACK_PROTOCOL}:{ports_csv}"
                    audit.append(
                        KIND_CALLBACK_PORTS_AUTHORIZED,
                        {
                            "action": "authorized",
                            "execution_mode": "protected",
                            "boundary_id": handle.boundary.boundary_id,
                            "epoch": handle.boundary.epoch,
                            "protocol": CALLBACK_PROTOCOL,
                            "ports": list(cb_ports),
                            "bound_cidrs": bound_cidrs,
                            "scope_digest": scope_digest,
                            "source": (
                                "tui_confirm"
                                if self._scope_frozen_via_nl
                                else "cli_flag"
                            ),
                            "operator": self.operator or "operator",
                        },
                    )
                if self.config.host_bindings or self.config.allow_url_ip_hosts:
                    url_ip_hosts = (
                        [
                            str(ip)
                            for ip in extract_scope_hosts(
                                self.config.scope
                            ).url_ip_hosts
                        ]
                        if (
                            self.config.allow_url_ip_hosts
                            and self.config.scope is not None
                        )
                        else []
                    )
                    audit.append(
                        KIND_HOST_BINDINGS_CONFIRMED,
                        {
                            "action": "confirmed",
                            "execution_mode": "protected",
                            "boundary_id": handle.boundary.boundary_id,
                            "epoch": handle.boundary.epoch,
                            "scope_digest": scope_digest,
                            "source": (
                                self.config.host_bindings_source or "tui_confirm"
                            ),
                            "operator": self.operator or "operator",
                            "shared_host_risk_acknowledged": True,
                            "bindings": [
                                b.as_audit_dict()
                                for b in self.config.host_bindings
                            ],
                            "url_ip_hosts": url_ip_hosts,
                        },
                    )
                hosts_suffix = (
                    f" hosts={format_host_bindings_inline(self.config.host_bindings)}"
                    if self.config.host_bindings
                    else ""
                )
                main.narrative.add_notice(
                    "info",
                    f"执行模式:protected boundary={handle.boundary.boundary_id} "
                    f"epoch={handle.boundary.epoch}{cb_suffix}{hosts_suffix}",
                )
            if resumed_plan is not None:
                if resumed_plan.scope is not None:
                    sha12 = (resumed_plan.scope_digest or "")[:12]
                    main.narrative.add_notice(
                        "info",
                        f"已恢复冻结 scope(guard_mode=scope_guard · "
                        f"{len(resumed_plan.scope.rules)} 条规则 · "
                        f"sha256:{sha12} · 来源:{resumed_plan.scope_source})",
                    )
                else:
                    main.narrative.add_notice(
                        "info",
                        "已恢复目标模式(guard_mode=target_only · 未启用参数级硬护栏)",
                    )
                main.narrative.add_notice("info", resumed_plan.prior_sessions_note)
                main.narrative.add_notice(
                    "info",
                    f"恢复继续运行:历史 {resumed_plan.record_count} 条审计记录"
                    f"(简报取最近 {resumed_plan.recent_rounds} 轮)",
                )
                main.narrative.add_notice("objective", objective)
                handle.loop.interject(resumed_plan.briefing)
        except Exception as exc:
            self.run_handle = None
            self._run_task = asyncio.create_task(
                self._cleanup_resources(reason="装配失败")
            )
            main.narrative.add_notice("error", f"loop 装配失败:{exc!r}")
            main.show_terminal_summary(
                build_terminal_summary(
                    completion_status="assembly_failed",
                    fatal=repr(exc),
                    cleanup_report={
                        "cleanup_status": "unknown",
                        "remaining_resources": [],
                        "errors": [],
                    },
                    manifest_info={"status": "missing_terminal"},
                    engagement_dir="",
                    can_open_result=False,
                )
            )
            return False
        self._run_task = asyncio.create_task(self._run_to_end(handle, objective))
        return True

    def start_run(self, objective: str) -> None:
        """首条消息触发:建 engagement → 单写者锁 → 审计链 → 装配 loop。"""
        if self.run_handle is not None or self._main is None:
            return  # 单 run 会话:重复触发直接忽略
        main = self._main
        scope_path_arg = (
            self.config.scope_source
            if self.config.scope is not None and self.config.scope_source
            else None
        )
        try:
            engagement = self._open_engagement_locked(
                objective, scope_path=scope_path_arg, create=True
            )
        except EngagementLockedError as exc:
            self._report_lock_failure(exc)
            return
        except (OSError, ValueError) as exc:
            self._release_engagement_lock()
            main.narrative.add_notice("error", f"engagement 创建失败:{exc}")
            return
        self._assemble_and_launch_run(
            objective=objective,
            engagement=engagement,
            lock=self._engagement_lock,
            append_file_confirm=(
                not self._scope_frozen_via_nl and self.config.scope is not None
            ),
        )

    def _start_resumed_run(self, plan: ResumePlan) -> bool:
        """基于共享 preflight 产物启动恢复运行(经同一 RunRuntime 持有并释放锁)。"""
        if self.run_handle is not None or self._main is None:
            plan.lock.release()
            plan.engagement.close()
            return False
        return self._assemble_and_launch_run(
            objective=plan.objective,
            engagement=plan.engagement,
            lock=plan.lock,
            append_file_confirm=False,
            resumed_plan=plan,
        )

    async def _run_to_end(self, handle: RunHandle, objective: str) -> None:
        fatal: str | None = None
        try:
            if handle.http_proxy is not None:
                proxy_url = await handle.http_proxy.start()
                if handle.bash is not None:
                    handle.bash.executor.set_proxy_url(proxy_url)
            result = await handle.loop.run(objective)
        except asyncio.CancelledError:
            raise  # 退出路径:如实向上
        except Exception as exc:  # 兜底:AgentLoop 自身已尽收,防自定义 loop
            result = None
            fatal = repr(exc)
        self._final_result = result
        self._fatal = fatal
        if self.engagement is not None and not self.runtime_closed:
            # R03/R16-B:收口关闭 SQLite 前最后采样一次索引计数,供终态恢复面板展示
            self._capture_index_snapshot(self.engagement)
        # R03 真实 run 终态才收口(结构边界:idle-wake 待命不到这里,不收割):
        # D4 finished 置 closed(与 CLI 对齐;stopped/killed/error 保持 active)→
        # 统一 close_run(收割已在 loop 终态面完成,此处幂等空转 + 关索引/
        # 审计/后端)→ cleanup_pending 上屏(D2,不粉饰「全部完成」)。
        if (
            result is not None
            and result.status == "finished"
            and self.engagement is not None
        ):
            try:
                self.engagement.mark_closed()
            except (OSError, ValueError) as exc:
                fatal = fatal or f"mark_closed 失败: {exc!r}"
        close_report: dict[str, Any] | None = None
        if self._runtime is not None:
            close_report = await close_run(
                self._runtime, run_id="tui", reason="run 收尾"
            )
            self._audit = None
        merged_cleanup = merge_cleanup_reports(
            result.cleanup if result is not None else None, close_report
        )
        warning = cleanup_warning_text(merged_cleanup)
        if warning and self._main is not None:
            self._main.narrative.add_notice("error", warning)
        await self._close_retired_backends()
        # R09:终态证据 manifest(close_run 之后,纯读源;失败只上屏,
        # 不反转 run 结果;无 run_finished 不写、不补造)
        manifest_info: dict[str, Any] | None = None
        if self.engagement is not None:
            try:
                written = write_manifest(self.engagement.paths.root)
            except Exception as exc:  # 证据面故障不炸 app、不反转退出码
                written = None
                err_msg = (
                    format_io_error(
                        "结项证据清单写入",
                        exc,
                        path=self.engagement.paths.root / "evidence",
                    )
                    if isinstance(exc, OSError)
                    else f"证据清单生成失败:{exc!r}"
                )
                manifest_info = {"status": "error", "error": err_msg}
                self._last_manifest_info = manifest_info
                if self._main is not None:
                    self._main.narrative.add_notice(
                        "error",
                        f"{err_msg}(run 结果与已落盘文件不受影响)",
                    )
            else:
                if written is None:
                    manifest_info = {"status": "missing_terminal"}
                    self._last_manifest_info = manifest_info
                elif self._main is not None:
                    json_path, md_path, manifest = written
                    chain_ok = manifest["chain"]["verify"]
                    manifest_info = {
                        "status": "written",
                        "manifest_name": json_path.name,
                        "summary_name": md_path.name,
                        "chain_ok": bool(chain_ok),
                    }
                    self._last_manifest_info = manifest_info
                    self._main.narrative.add_notice(
                        "info",
                        f"结项证据已生成:{json_path.name}(结项页 {md_path.name})· "
                        f"审计链{'完整' if chain_ok else '**未通过**'} · "
                        "未外部锚定(本地哈希链仅供篡改检测)",
                    )
                else:
                    json_path, md_path, manifest = written
                    manifest_info = {
                        "status": "written",
                        "manifest_name": json_path.name,
                        "summary_name": md_path.name,
                        "chain_ok": bool(manifest["chain"]["verify"]),
                    }
                    self._last_manifest_info = manifest_info
        if self._observer is not None:
            self._observer.flush()
        if self._main is not None:
            self._main.post_message(
                RunFinishedMsg(
                    result,
                    fatal,
                    cleanup_report=merged_cleanup,
                    manifest_info=manifest_info,
                )
            )

    # ---------- 退出 ----------

    async def action_quit(self) -> None:
        """统一退出路径:若已 /finish 优先等其正常收尾;否则走 kill switch 清理。"""
        loop = self.active_loop
        if loop is not None:
            if loop.finish_requested:
                if self._run_task is not None:
                    try:
                        await asyncio.wait_for(self._run_task, timeout=5.0)
                    except (TimeoutError, asyncio.CancelledError):
                        pass
                loop = self.active_loop
            if loop is not None:
                loop.kill("操作员退出 TUI")
                if self._run_task is not None:
                    try:
                        await asyncio.wait_for(self._run_task, timeout=5.0)
                    except (TimeoutError, asyncio.CancelledError):
                        pass  # 清理超时也照常退出(审计每条已 flush,不丢)
        await self._cleanup_resources()
        self.exit(self._exit_code())

    async def _close_retired_backends(self) -> None:
        while self._retired_backends:
            backend = self._retired_backends.pop()
            try:
                await backend.aclose()
            except (OSError, RuntimeError):
                pass

    async def _cleanup_resources(self, *, reason: str = "退出 TUI") -> None:
        """R03/R28:退出及 run 装配失败的统一关闭面(close_run 幂等)。

        仍有 cleanup_pending 时补一次上屏(D2;audit 关闭后补写不进链,
        叙述流是退出前最后的可见面)。
        """
        if self._runtime is not None:
            report = await close_run(self._runtime, run_id="tui", reason=reason)
            warning = cleanup_warning_text(report)
            if warning and self._main is not None:
                self._main.narrative.add_notice("error", warning)
            self._audit = None
            self._engagement_lock = None
            await self._close_retired_backends()
            return
        self._release_engagement_lock()
        # 未开跑(迎宾即退):runtime 未建,其余句柄不存在,只关后端
        try:
            await self.config.backend.aclose()
        except (OSError, RuntimeError):
            pass
        await self._close_retired_backends()

    # ---------- /model 选择器与运行期切换 ----------

    def _current_model_id(self) -> str:
        return str(
            getattr(self.config.backend, "model", "") or self.config.model_label or ""
        ).strip()

    def _record_model_changed(
        self,
        *,
        old_provider: str,
        old_model: str,
        new_provider: str,
        new_model: str,
        profile: str | None = None,
    ) -> None:
        if self._audit is not None and not self.runtime_closed:
            payload: dict[str, Any] = {
                "old_provider": old_provider,
                "old_model": old_model,
                "new_provider": new_provider,
                "new_model": new_model,
            }
            if profile:
                payload["profile"] = profile
            self._audit.append(KIND_MODEL_CHANGED, payload)

    def _remember_model(self, model_id: str) -> None:
        cleaned = model_id.strip()
        if cleaned and cleaned not in self._recent_models:
            self._recent_models.append(cleaned)

    def _local_model_options(self) -> list[tuple[str, str, str]]:
        from foam.cli import DEFAULT_CLAUDE_MODEL, DEFAULT_OPENAI_MODEL

        provider = self.config.backend.provider
        current_model = self._current_model_id()
        options: list[tuple[str, str, str]] = []
        seen_models: set[str] = set()
        if current_model:
            seen_models.add(current_model)
            options.append(
                (
                    "model",
                    current_model,
                    f"● {provider} / {current_model}  [当前]",
                )
            )
        cfg = load_config_dir(self.config.home_path)
        for pname, pdata in list_profiles(cfg).items():
            p_backend = pdata.get("backend") or provider
            p_model = pdata.get("model") or "(默认)"
            raw_url = pdata.get("base_url") or ""
            if raw_url:
                try:
                    url_note = sanitize_url(raw_url)
                except ValueError:
                    url_note = "<已脱敏>"
                desc = f"  @{pname} · {p_backend}/{p_model} ({url_note})"
            else:
                desc = f"  @{pname} · {p_backend}/{p_model}"
            options.append(("profile", pname, desc))
        for recent in self._recent_models:
            if recent not in seen_models:
                seen_models.add(recent)
                options.append(("model", recent, f"  {recent}  [最近使用]"))
        for candidate in (DEFAULT_OPENAI_MODEL, DEFAULT_CLAUDE_MODEL):
            if candidate not in seen_models:
                seen_models.add(candidate)
                options.append(
                    ("model", candidate, f"  {candidate}  [内置默认]")
                )
        return options

    @staticmethod
    def _merge_model_options(
        local_options: list[tuple[str, str, str]],
        remote_models: Sequence[str],
    ) -> tuple[list[tuple[str, str, str]], int]:
        seen_models = {
            val for kind, val, _lbl in local_options if kind == "model"
        }
        merged = list(local_options)
        added = 0
        for mid in remote_models:
            if mid not in seen_models:
                seen_models.add(mid)
                merged.append(("model", mid, f"  {mid}  [端点发现]"))
                added += 1
        return merged, added

    def _notify_ui(self, kind: str, text: str) -> None:
        if self._main is not None:
            self._main.narrative.add_notice(kind, text)
            return
        if isinstance(self.screen, LandingScreen):
            self.screen.show_status(kind, text)

    def _refresh_active_model_ui(self, *, recheck_probe: bool = False) -> None:
        if self._main is not None:
            self._main.refresh_header()
            return
        if isinstance(self.screen, LandingScreen):
            self.screen.refresh_model(recheck_probe=recheck_probe)

    def open_model_picker(self) -> None:
        if self._main is None and not isinstance(self.screen, LandingScreen):
            return
        if self._model_card is not None and self._model_card.is_mounted:
            try:
                self._model_card.query_one("#model-list").focus()
            except NoMatches:
                return
            return
        card = ModelPickerCard()
        self._model_card = card
        if self._main is not None:
            self._main.narrative.mount_model_card(card)
        else:
            self.screen.mount_model_card(card)
        local_options = self._local_model_options()
        self.run_worker(self._populate_model_picker(card, local_options))

    async def _populate_model_picker(
        self, card: ModelPickerCard, local_options: list[tuple[str, str, str]]
    ) -> None:
        try:
            await card.mounted_event.wait()
            if self._model_card is not card or not card.is_mounted:
                return
            cached = self._cached_remote_models or ()
            if cached:
                merged_cached, cached_added = self._merge_model_options(
                    local_options, cached
                )
            else:
                merged_cached, cached_added = local_options, 0
            initial_status = (
                f"共 {len(merged_cached)} 项(从端点发现 {cached_added} 个模型)"
                " · Enter 切换 / Esc 取消"
                if cached_added
                else "本地模型与 profile 已就绪,正在查询后端可用模型…"
            )
            await card.set_options(merged_cached, status=initial_status)
            try:
                card.query_one("#model-list").focus()
            except NoMatches:
                pass  # 卡片已被移除
            remote_models = await self.config.backend.list_models()
            if self._model_card is not card or not card.is_mounted:
                return
            if remote_models:
                self._cached_remote_models = tuple(remote_models)
                merged, added = self._merge_model_options(
                    local_options, remote_models
                )
            elif cached:
                merged, added = merged_cached, cached_added
            else:
                merged, added = local_options, 0
            if added:
                status = (
                    f"共 {len(merged)} 项(从端点发现 {added} 个模型)"
                    " · Enter 切换 / Esc 取消"
                )
            else:
                status = (
                    f"共 {len(merged)} 个本地项(可下方输入任意模型 ID)"
                    " · Enter 切换 / Esc 取消"
                )
            await card.set_options(merged, status=status)
        except Exception as exc:
            if self._model_card is card and card.is_mounted:
                try:
                    card.query_one("#model-card-status").update(
                        f"端点模型查询失败({exc!r});可从列表选择或直接输入模型 ID"
                    )
                except NoMatches:
                    return

    def close_model_card(self) -> None:
        card = self._model_card
        self._model_card = None
        if card is not None and card.is_mounted:
            self.run_worker(card.remove())
        if self._main is not None:
            try:
                self._main.input_dock.input_box.focus()
            except NoMatches:
                return
            return
        if isinstance(self.screen, LandingScreen):
            self.screen.clear_model_card_slot()
            try:
                self.screen.query_one("#landing-input", LandingPromptInput).focus()
            except NoMatches:
                return

    def handle_model_picker_action(self, msg: ModelPickerAction) -> None:
        self.close_model_card()
        if msg.action == "cancel":
            return
        if msg.action == "select_profile":
            self.switch_profile(msg.value)
        elif msg.action == "select_model":
            self.switch_model(msg.value)

    def _commit_model_selection(
        self,
        *,
        old_provider: str,
        old_model: str,
        new_provider: str,
        new_model: str,
        notice: str,
        profile: str | None = None,
        recheck_probe: bool = False,
    ) -> None:
        self.config.model_label = new_model
        self._remember_model(old_model)
        self._remember_model(new_model)
        self._refresh_active_model_ui(recheck_probe=recheck_probe)
        self._record_model_changed(
            old_provider=old_provider,
            old_model=old_model,
            new_provider=new_provider,
            new_model=new_model,
            profile=profile,
        )
        self._notify_ui("success", notice)

    def switch_model(self, model_name: str) -> bool:
        if self._main is None and not isinstance(self.screen, LandingScreen):
            return False
        if self.run_handle is not None and self.active_loop is None:
            self._notify_ui("info", "run 已结束,模型不可切换")
            return False
        cleaned = model_name.strip()
        if not cleaned:
            self._notify_ui("error", "模型 ID 不能为空")
            return False
        backend = self.config.backend
        old_model = self._current_model_id()
        try:
            backend.set_model(cleaned)
        except (NotImplementedError, ValueError) as exc:
            self._notify_ui("error", f"模型切换失败:{exc}")
            return False
        self._commit_model_selection(
            old_provider=backend.provider,
            old_model=old_model,
            new_provider=backend.provider,
            new_model=cleaned,
            notice=f"模型已切换为: {self.backend_label}",
        )
        return True

    def switch_profile(self, profile_name: str) -> bool:
        from foam.cli import (
            DEFAULT_BASE_URL,
            DEFAULT_CLAUDE_MODEL,
            DEFAULT_OPENAI_MODEL,
            ENV_BASE_URL,
            ENV_MODEL,
            _build_backend,
        )

        if self._main is None and not isinstance(self.screen, LandingScreen):
            return False
        if self.run_handle is not None and self.active_loop is None:
            self._notify_ui("info", "run 已结束,不可切换 profile")
            return False
        cfg = load_config_dir(self.config.home_path)
        profile = get_profile(cfg, profile_name)
        if profile is None:
            self._notify_ui("error", f"未找到 profile '{profile_name}'")
            return False
        old_backend = self.config.backend
        old_provider = old_backend.provider
        old_model = self._current_model_id()
        new_provider = profile.get("backend") or old_provider
        new_model = profile.get("model") or ""
        new_base_url = profile.get("base_url") or ""

        if new_provider == old_provider:
            cur_url = str(getattr(old_backend, "_base_url", "") or "").rstrip("/")
            target_url = new_base_url.rstrip("/")
            if not target_url or target_url == cur_url:
                resolved_model = (
                    new_model
                    or os.environ.get(ENV_MODEL)
                    or (
                        DEFAULT_CLAUDE_MODEL
                        if new_provider == "claude"
                        else DEFAULT_OPENAI_MODEL
                    )
                )
                try:
                    old_backend.set_model(resolved_model)
                except (NotImplementedError, ValueError) as exc:
                    self._notify_ui(
                        "error", f"切换 profile @{profile_name} 失败:{exc}"
                    )
                    return False
                self._commit_model_selection(
                    old_provider=old_provider,
                    old_model=old_model,
                    new_provider=old_provider,
                    new_model=resolved_model,
                    profile=profile_name,
                    notice=(
                        f"已切换至 profile @{profile_name}: "
                        f"{new_provider} · {resolved_model}"
                    ),
                )
                return True

        resolved_base = (
            new_base_url
            or os.environ.get(ENV_BASE_URL)
            or (DEFAULT_BASE_URL if new_provider == "claude" else None)
        )
        ns = argparse.Namespace(
            backend=new_provider,
            model=new_model or None,
            base_url=resolved_base,
        )
        try:
            new_backend = _build_backend(ns)
        except ConfigError as exc:
            self._notify_ui("error", f"切换 profile @{profile_name} 失败:{exc}")
            return False
        loop = self.active_loop
        if loop is not None:
            loop.set_backend(new_backend)
        if self._runtime is not None:
            self._runtime.backend = new_backend
        self._retired_backends.append(old_backend)
        self.config.backend = new_backend
        self._cached_remote_models = None
        resolved_label = new_backend.model or new_model
        shown_model = resolved_label or new_backend.provider
        self._commit_model_selection(
            old_provider=old_provider,
            old_model=old_model,
            new_provider=new_backend.provider,
            new_model=resolved_label,
            profile=profile_name,
            recheck_probe=True,
            notice=(
                f"已切换至 profile @{profile_name}: "
                f"{new_backend.provider} · {shown_model}"
            ),
        )
        return True

    def _exit_code(self) -> int:
        """与 headless 对齐:finished/未开始 0,killed 130,stopped/error 1。"""
        if self._final_result is not None:
            return {"finished": 0, "killed": 130, "error": 1}.get(
                self._final_result.status, 1
            )
        if self._fatal is not None:
            return 1
        return 0


def run_tui(config: TUIConfig) -> int:
    """同步运行 TUI,返回进程退出码(0/130/1);WP-10 的入口走 :func:`main`。"""
    app = TuiApp(config)
    app.run()
    return app._exit_code()


def main(args) -> int:
    """TUI 入口(直接运行 CLI 或 ``tui`` 子命令)。

    支持 Strix 对齐的 ``-t/--target`` 与 ``--instruction``,默认 Target+Instruction
    模式直入主界面;传入 ``--scope``/``--scope-text`` 或 ``--protected`` 时按需
    启用参数级/网络级硬护栏。
    """
    from foam.cli import (
        ENV_MODEL,
        EXIT_USAGE,
        _build_backend,
        _resolve_callback_ports,
        _resolve_execution_mode,
        _resolve_pinned_hosts,
        _scope_from_protected_targets,
    )
    from foam.guard.scope import parse_scope

    try:
        _resolve_execution_mode(args)
        callback_ports = _resolve_callback_ports(args)
        pinned_hosts = _resolve_pinned_hosts(args)
        exact_workdir, engagements_dir = validate_tui_workdir_args(
            getattr(args, "workdir", None),
            getattr(args, "workdir_parent", None),
        )
    except (ConfigError, ValueError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE

    targets = [
        str(t).strip()
        for t in (getattr(args, "targets", None) or ())
        if str(t).strip()
    ]
    instruction = str(getattr(args, "instruction", "") or "").strip()
    scope_text = getattr(args, "scope_text", None)

    scope: Scope | None = None
    scope_source = ""
    scope_bytes: bytes | None = None
    host_bindings: tuple[HostBinding, ...] = ()
    host_bindings_source = ""
    pending_host_confirm = False
    if getattr(args, "scope", None) is not None:
        try:
            scope_bytes = Path(args.scope).read_bytes()
            scope = parse_scope(scope_bytes.decode("utf-8"))
        except (OSError, ValueError) as exc:
            print(f"[错误] scope 加载失败: {exc}", file=sys.stderr)
            return EXIT_USAGE
        scope_source = str(args.scope)
    elif args.execution_mode == "protected" and scope_text is None:
        if targets:
            try:
                scope, scope_source, scope_bytes, _ = _scope_from_protected_targets(
                    targets
                )
            except ConfigError as exc:
                print(f"[错误] {exc}", file=sys.stderr)
                return EXIT_USAGE
        # protected 无 --scope 且无 -t 时仍允许进主屏走 startup scope 确认仪式
        # (如果启动时边界创建失败,start_run 仍 fail-closed 且不回退 legacy)
    if args.execution_mode == "protected" and scope is not None:
        try:
            req = extract_scope_hosts(scope)
            extra = sorted(set(pinned_hosts) - set(req.exact_hosts))
            if extra:
                raise BoundaryError(
                    "--pin-host 包含不在当前 scope 内的主机名: "
                    f"{', '.join(extra)}; 拒绝扩权"
                )
            if req.needs_confirmation:
                unpinned = [h for h in req.exact_hosts if h not in pinned_hosts]
                if not unpinned and not req.url_ip_hosts:
                    _, host_bindings = resolve_scope_host_bindings(
                        scope, pinned_hosts=pinned_hosts
                    )
                    host_bindings_source = "cli_pin"
                else:
                    pending_host_confirm = True
        except BoundaryError as exc:
            print(f"[错误] {exc};不回退 legacy", file=sys.stderr)
            return EXIT_USAGE
    try:
        backend = _build_backend(args)
    except ConfigError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    kwargs: dict[str, Any] = {}
    if getattr(args, "max_context_tokens", None) is not None:
        kwargs["max_context_tokens"] = args.max_context_tokens
    if getattr(args, "first_event_timeout", None) is not None:
        kwargs["first_event_timeout"] = args.first_event_timeout
    config = TUIConfig(
        scope=scope,
        scope_source=scope_source,
        backend=backend,
        model_label=(
            getattr(args, "model", None)
            or os.environ.get(ENV_MODEL)
            or getattr(backend, "model", "")
            or ""
        ),
        execution_mode=args.execution_mode,
        engagements_dir=engagements_dir,
        workdir=exact_workdir,
        max_rounds=getattr(args, "max_rounds", 0) or 0,
        max_total_tokens=getattr(args, "max_total_tokens", 0) or 0,
        max_wall_time=getattr(args, "max_wall_time", 0) or 0,
        scope_bytes=scope_bytes,
        targets=targets,
        instruction=instruction,
        scope_text=scope_text,
        callback_ports=callback_ports,
        host_bindings=host_bindings,
        host_bindings_source=host_bindings_source,
        pinned_hosts=pinned_hosts,
        pending_host_confirm=pending_host_confirm,
        theme=getattr(args, "theme", None),
        intent_confirmation_gate=True,
        http_proxy=bool(getattr(args, "http_proxy", False)),
        **kwargs,
    )
    return run_tui(config)
