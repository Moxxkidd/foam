"""命令行入口(WP-10 闭环):run / resume / replay / report / tui。

职责:加载 scope → 建/开 engagement 目录(WP-06 布局)→ 装配 exec/会话/
状态三组工具(WP-01/05/06,经 ToolRegistry.register_module)→ 主环(WP-04)
跑完一个 objective;replay/report 只读审计链与索引库(实现见 replay.py)。

- resume:重建 system prompt + ENGAGEMENT.md(每轮必载机制)+ 最近 N 轮
  审计元信息简报(经 loop.interject 注入);明确不做全量对话回放恢复。
- replay:先校验哈希链(WP-02 语义),链断报断点 seq 并中止;完整才只读
  重放元信息时间线。
- report:中文 markdown(目标/范围/时间线/发现含证据/凭证全值/loot/插话)。
- tui:全屏 TUI(WP-09 已交付)——模块不可导入时给明确报错;入口约定
  ``foam.tui.app:main(args)``(args 含 --scope/--backend/--model/--base-url/
  --workdir;objective 由 TUI 主界面输入框首条消息提供,见 WP-09 定案 Q1)。

退出码:0 = finished/成功;130 = killed(含 Ctrl-C);1 = error/stopped(含审计链
校验未通过;预算停止不冒充目标成功);2 = 参数/配置/前置条件错误(缺文件、TUI 依赖缺失等)。
编译失败(--scope-text,含后端错误包装)归 2——scope 输入前置条件,
operator 修正声明后重跑(W14b-4);freeze 落盘 OSError 归 1(写盘故障)。
密钥只走环境变量(各后端自己的 env key);本文件不接触 key 本体。

配置持久化(P1-1,2026-09-12 冻结契约):入口只读加载 ./.env(注入缺省
环境变量,绝不写它);run/resume/tui 装配前经 resolve_backend_args 就地回填
backend/model/base_url,优先级(每键独立):CLI flag > 环境变量
(FOAM_LLM_MODEL/FOAM_LLM_BASE_URL)> profile(--profile 指定,否则
active_profile)> 内置默认(k3/claude-sonnet-5);backend 无 env 通道。
env base_url 对 claude 同样生效(经 resolve_backend_args 回填进
args.base_url;P1-1 起的行为改进,README 已文档化)。
--save-profile 在装配成功后落盘(~/.foam/config.json,0600,白名单仅
backend/model/base_url——密钥永不落盘);坏配置(ConfigError)不落盘。
2026-09-12 对抗审查修复:profile 名先过 validate_profile_name(非法→
ConfigError 路径,退出码 2);落盘副本与上屏副本的 base_url 经
sanitize_url 脱敏(剥 userinfo、敏感 query 打码),运行时传给后端的
args.base_url 原值不动;tui 在 --save-profile 落盘前先 _build_backend
预检(与 run/resume 口径拉齐)。
2026-09-12 第三轮(fail-closed 反转):sanitize_url 改 fail-closed——
畸形或含凭证却剥不出干净 host 的 base_url 抛 ValueError;--save-profile
路径捕获后转 ConfigError(stderr 中文「base_url 无法解析,为防凭证泄漏
已拒绝保存 profile」+ 退出码 2,不回显原 URL,零落盘);[config] 可见性行
的 base_url 脱敏失败时显示占位符 <无法解析,已脱敏>,profile 名两条回显
路径(--profile 指定名 / active_profile 名)统一过 _printable 可打印过滤
(非可打印字符转义,防 ANSI 染色与换行伪造日志行)。

WP-14b(2026-09-18,headless 双通道与 resume 对账):run 的 --scope 与
--scope-text 互斥组必给其一;--scope-text 走 WP-14a 编译器一次性编译 +
自动冻结(成功:canonical 全文上屏 + scope_confirmed(source="nl") 审计;
失败:中文报错 + 退出码 2,无进程内重试,Q6);file 流装配后补写
scope_confirmed(source="file")(Q8:零仪式 ≠ 无审计,与 scope_loaded
相邻、run_started 之前);同目录已有冻结 scope 时 NL 流拒绝(W14b-1,
fail-closed);tui --scope 改可选(缺席的 NL 确认仪式归 WP-14c,本片
只放行,None 下行不处理);resume 经 WP-14a replay 归一化零适配消费
scope_loaded/scope_confirmed/scope_updated 三 kind(D13,不新增分支),
--scope 显式覆盖时同样补确认记录(W14b-3);ENGAGEMENT.md 动态段两写入点
(file 流装配时、resume 对账完成时)各经 render_scope_section +
update_scope_section 落盘(D6,裁定归本片)。

R02-B(2026-10-06,CLI 持久恢复):

- **覆盖持久化(E03 收口)**:resume --scope/--objective 按 R02 提交协议
  写 engagement.json——确认记录先落链(scope_confirmed),随后
  commit_revision 原子重写 meta(绝对路径 + 提交标记);再次 plain resume
  始终恢复最新授权(AC01/02)。仅 --objective 时 marker 指向本次装配的
  scope_loaded 记录,目标文本的链上锚点是随后的 run_started(崩溃窗口
  由 reconcile_with_chain 重建)。
- **单次读盘绑定**:run/resume 装配全程一次 read_bytes,parse/对账/
  meta/审计/动态段共用同一份字节与其 sha256(消灭 4 读/2 读 TOCTOU 窗口)。
- **meta 绝对路径**:file 流 engagement.json 记录 resolve 后绝对路径
  (resume 不依赖 cwd,AC03);审计 payload/动态段 source 仍记 as-given
  原串(W14b-2 展示口径不变,与 NL 流的既有双轨一致)。
- **单写者锁**:run/resume 在 create/open 后立即 acquire_engagement_lock,
  第二写者中文报错 + 退出码 2(AC07);所有退出路径(含 KeyboardInterrupt)
  finally 释放;只读命令(replay/report)不取锁。
- **状态生命周期**:start/resume 经 mark_active 置 active;finished 经
  mark_closed 置 closed(re-finish 刷新 closed_at);stopped/killed/crash 保持
  active + 锁随进程释放 = 停止/中断可恢复(资源收口归 R03)。

R03(2026-10-06,统一运行时资源关闭,E04 收口):

- **统一关闭面**:`foam.runtime.close_run` 为唯一关闭入口——收割(bash/
  session aclose,各自有界)→ state → engagement → **审计最后** → 后端 →
  放锁;全程幂等,装配中途失败(句柄随建随挂进 ``_Runtime``)也走同一面。
  修复旧 `_drive` finally 先关审计后收割会话的倒挂,与 file 流锁拒绝路径
  的 backend 泄漏;`_drive` 的 backend 形参退役(归 runtime 持有)。
- **cleanup_pending(D2)**:清理报告 partial 时 stderr 打
  ``[cleanup_pending]`` 警示行,不粉饰「全部完成」;退出码契约不变
  (0/130/1/2)。loop 终态记录(run_finished/kill_switch)携 cleanup
  载荷;外部取消路径新增 run_finished(status=cancelled)(R03.md §7)。
- **停止派发**:loop 终态置派发闸拒绝新工具调用;bash/session 在 aclose
  后拒绝新命令/新会话(工具层兜底)。

R09(2026-10-12,verify 与终态证据):

- ``verify`` 子命令:只读核验(chain/files/references/coverage 四维,
  evidence.py);退出码 0/1/2/3(新增 EXIT_UNKNOWN=3,fail 优先于
  unknown);--json 时 stdout 纯 JSON([config] .env 注记对 verify 改道
  stderr)。
- run 终态(finished/stopped/killed/error/cancelled)在 close_run 之后生成
  证据 manifest 与结项页(``_write_terminal_evidence``;失败只 stderr
  警告,不反转 run 退出码),TUI ``_run_to_end`` 同构接线。

R11-B(2026-11-04,执行边界入口):

- run/resume/tui 必须显式选择 ``--execution-mode protected|legacy``;
  不从 env/profile 推断。protected 绑定授权字节 digest,为 Bash/PTY
  注入同一 ToolExecutor;任何 boundary 错误均拒绝启动,不回退 legacy。
- legacy 明示仅有 Bash 参数级护栏、无网络强制、继承完整环境,已有连接
  不随 scope 撤销;protected 显示 boundary_id 与 epoch。

本文件所有权:WP-04 初版 → WP-10 接管(两 WP 开发日志均有声明)→
WP-14b(headless 双通道与 resume 对账)。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import signal
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from foam import __app_name__, __version__
from foam.agent.backends.base import (
    ConfigError,
    LLMBackend,
    ToolCall,
    require_env_key,
)
from foam.agent.backends.claude import (
    DEFAULT_BASE_URL,
    ClaudeBackend,
)
from foam.agent.backends.claude import ENV_API_KEY as CLAUDE_ENV_API_KEY
from foam.agent.backends.openai_compat import (
    ENV_API_KEY as OPENAI_ENV_API_KEY,
)
from foam.agent.backends.openai_compat import OpenAICompatBackend
from foam.agent.budget import BudgetLedger, BudgetLimits, format_budget
from foam.agent.intent import (
    ParsedIntent,
    parse_objective_intent,
    seed_initial_task_board,
)
from foam.agent.loop import (
    AgentLoop,
    FallbackTarget,
    LoopObserver,
    RunResult,
    ToolRegistry,
)
from foam.agent.orchestrator import (
    ORCHESTRATOR_TOOL_SCHEMAS,
    SubagentOrchestrator,
)
from foam.agent.prompts import build_system_prompt, render_scope_section
from foam.agent.scope_compiler import (
    ScopeCompileError,
    compile_scope,
    freeze_scope,
    scope_event_payload,
)
from foam.agent.toolmap import render_startup_line, render_tool_map, scan_tools
from foam.config import (
    THEME_CHOICES,
    active_profile,
    get_profile,
    load_config,
    load_dotenv,
    put_profile,
    sanitize_url,
    validate_profile_name,
)
from foam.diagnostics import collect_doctor, collect_status, redact
from foam.events import EventBus
from foam.evidence import (
    render_human,
    result_to_dict,
    verify_engagement,
    write_manifest,
)
from foam.guard.audit import (
    KIND_CALLBACK_PORTS_AUTHORIZED,
    KIND_HOST_BINDINGS_CONFIRMED,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_TARGET_DECLARED,
    AuditLog,
)
from foam.guard.host_binding import (
    HostBinding,
    extract_scope_hosts,
    format_host_bindings_inline,
    format_host_confirmation_block,
    parse_pin_hosts,
    resolve_scope_host_bindings,
)
from foam.guard.network import (
    CALLBACK_PROTOCOL,
    BoundaryError,
    ExecutionUnsupportedError,
    NetworkBoundary,
    parse_callback_ports,
    protected_remediation,
)
from foam.guard.scope import GuardDecision, Scope, parse_scope, scope_payload
from foam.replay import (
    build_report,
    chain_errors,
    find_chain_break,
    format_timeline,
    read_records,
)
from foam.runtime import (
    RunRuntime,
    cleanup_warning_text,
    close_run,
    merge_cleanup_reports,
)
from foam.state.files import (
    Engagement,
    EngagementLock,
    EngagementLockedError,
    acquire_engagement_lock,
)
from foam.state.heartbeat import HeartbeatWriter
from foam.tasks import (
    DEFAULT_RECENT_ROUNDS,
    ResumePreflightError,
    ResumeRequest,
    prepare_resume,
    scope_from_cidr_targets,
    scope_from_protected_targets,
    validate_tui_workdir_args,
    validate_workdir_pair,
)
from foam.tools.bash import TOOL_SCHEMAS as BASH_TOOL_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.board import TOOL_SCHEMAS as BOARD_TOOL_SCHEMAS
from foam.tools.board import BoardTool
from foam.tools.browser import (
    BROWSER_TOOL_SCHEMAS,
    BrowserTool,
    is_playwright_available,
)
from foam.tools.execution import ToolExecutor
from foam.tools.http_proxy import HTTP_PROXY_TOOL_SCHEMAS, HttpEvidenceProxy
from foam.tools.session import TOOL_SCHEMAS as SESSION_TOOL_SCHEMAS
from foam.tools.session import SessionTool, mask_call_arguments
from foam.tools.state import TOOL_SCHEMAS as STATE_TOOL_SCHEMAS
from foam.tools.state import StateTool

#: openai_compat 的默认模型(WP-03 实测模型);可用 --model 或 env 覆盖。
DEFAULT_OPENAI_MODEL = "deepseek-flash"
#: claude 后端的默认模型;可用 --model 或 env 覆盖。
DEFAULT_CLAUDE_MODEL = "claude-sonnet-5"
#: 非密钥配置环境变量(API key 由各后端自己的 env 读取,不经本文件)。
ENV_BASE_URL = "FOAM_LLM_BASE_URL"
ENV_MODEL = "FOAM_LLM_MODEL"

#: 退出码
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_KILLED = 130
#: R09(verify,决策 1 冻结):证据不足或运行未完成(无 fail 但存在
#: unknown/pending)。fail → EXIT_ERROR;run/resume/replay/report 不变。
EXIT_UNKNOWN = 3

BackendFactory = Callable[[argparse.Namespace], LLMBackend]


class _CliObserver(LoopObserver):
    """headless 渲染:模型文本流式上屏,工具/护栏/纠正各一行摘要。"""

    def __init__(self, out: Any = None) -> None:
        self._out = out or sys.stdout

    def _line(self, text: str) -> None:
        print(text, file=self._out, flush=True)

    def on_text_delta(self, text: str) -> None:
        print(text, end="", file=self._out, flush=True)

    def on_tool_call(self, call: ToolCall) -> None:
        # R07(AC04):session_send 的 text 只露字节数(与 TUI 卡头同一 helper,
        # 口令等敏感输入不上屏)
        args = json.dumps(
            mask_call_arguments(call.name, call.arguments), ensure_ascii=False
        )
        if len(args) > 200:
            args = args[:200] + "…"
        self._line(f"\n[tool→] {call.name} {args}")

    def on_guard(self, decision: GuardDecision) -> None:
        if decision.allowed:
            targets = ", ".join(decision.targets) or "(无网络目标)"
            self._line(f"[guard] 放行:{targets}")
        else:
            self._line(f"[guard] 拒绝:越界目标 {list(decision.violations)}")

    def on_tool_result(self, name: str, result: dict[str, Any]) -> None:
        if "error" in result:
            self._line(f"[result] {name}: error={result['error'][:160]}")
            return
        parts = [f"[result] {name}:"]
        for key in (
            "status",
            "exit_code",
            "duration_ms",
            "quiet_seconds",
            "timeout_reason",
            "total_bytes",
        ):
            if result.get(key) is not None:
                parts.append(f"{key}={result[key]}")
        if result.get("sha256"):
            parts.append(f"sha256={str(result['sha256'])[:12]}…")
        if result.get("exit_note"):
            parts.append(f"({result['exit_note']})")
        self._line(" ".join(parts))
        if result.get("status") == "running" and result.get("output_view"):
            self._line(str(result["output_view"]))

    def on_job_exit(self, event: Any) -> None:
        label = {
            "completed": "已完成",
            "timeout": "超时",
            "killed": "被终止",
        }.get(event.reason, event.reason)
        parts = [f"[job {event.job_id}] {label}"]
        if event.duration_ms is not None:
            parts.append(f"duration_ms={event.duration_ms}")
        if event.quiet_seconds is not None:
            parts.append(f"quiet_seconds={event.quiet_seconds}")
        if event.timeout_seconds is not None:
            parts.append(f"timeout_seconds={event.timeout_seconds}")
        if event.timeout_reason is not None:
            parts.append(f"timeout_reason={event.timeout_reason}")
        parts.append("read_output 可读取完整产物")
        self._line(" ".join(parts))

    def on_correction(self, reason: str) -> None:
        self._line(f"[纠正] {reason}:已向模型回灌纠正说明")

    def on_retry(self, attempt: int, error: str) -> None:
        self._line(f"[重试] 第 {attempt} 次:{error[:160]}")

    def on_compressed(self, info: dict[str, Any]) -> None:
        self._line(
            "[context] 压缩:估算 "
            f"{info['estimated_tokens_before']}→{info['estimated_tokens_after']} "
            f"tokens(预算 {info['budget']},压 tool 结果 "
            f"{info['tool_results_compressed']} 条、对话 "
            f"{info['conversation_compressed']} 条)"
        )

    def on_status(self, status: str) -> None:
        if status in ("paused", "killed", "error"):
            self._line(f"[status] {status}")

    def on_fallback(self, info: dict[str, Any]) -> None:
        self._line(
            f"\n[fallback] 主后端 {info['old_provider']}/{info['old_model'] or '?'} "
            f"可重试错误已耗尽({info['trigger_error_type']}),"
            f"即将切换至已预授权 profile '@{_printable(str(info['profile']))}' "
            f"({info['new_provider']}/{info['new_model'] or '?'}, "
            f"endpoint={info['endpoint']}) 并向其发送当前会话上下文"
        )


# ---------------------------------------------------------------------------
# 参数面
# ---------------------------------------------------------------------------


def _add_backend_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--backend",
        choices=["openai_compat", "claude"],
        default=None,
        help="LLM 后端(不给时按解析链:--profile / 上次保存的 profile > "
        "内置默认 openai_compat;backend 无环境变量通道,维持现状)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help=f"模型 id(解析链:flag > env {ENV_MODEL} > profile > 内置默认:"
        f"openai_compat={DEFAULT_OPENAI_MODEL} / claude={DEFAULT_CLAUDE_MODEL})",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help=f"API base url(解析链:flag > env {ENV_BASE_URL} > profile;"
        "openai_compat 必填,claude 缺省为官方端点)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        metavar="NAME",
        help="使用指定 profile(~/.foam/config.json 里保存的 backend/model/"
        "base-url;不给时用 active_profile,即上次 --save-profile 记住的选择)",
    )
    parser.add_argument(
        "--save-profile",
        default=None,
        metavar="NAME",
        help="本次装配成功后,把解析出的 backend/model/base-url 存为 profile "
        "并设为 active(下次启动自动生效;密钥永不落盘,仍只走环境变量;"
        "base-url 落盘副本脱敏——剥 userinfo、敏感 query 打码,运行时原值不动)",
    )
    parser.add_argument(
        "--execution-mode",
        choices=("protected", "legacy"),
        default=None,
        help="执行边界(默认 legacy):legacy=常规自由 bash;protected=Linux root 隔离执行",
    )
    parser.add_argument(
        "--protected",
        action="store_true",
        help="启用 protected 执行边界(等价 --execution-mode protected;不回退 legacy)",
    )
    parser.add_argument(
        "--allow-callback-port",
        action="append",
        dest="callback_ports",
        default=[],
        metavar="SPEC",
        help="仅 protected 可用(可重复):显式授权受控 TCP 回连端口/窄区间"
        "(1024-65535,上限 16 个,仅放行当前冻结 scope CIDR 源地址入站)",
    )
    parser.add_argument(
        "--pin-host",
        action="append",
        dest="pinned_hosts",
        default=[],
        metavar="HOST=IP[,IP...]",
        help="仅 protected 可用(可重复):显式固化精确主机名/URL host 对应的固定 IP"
        "(严禁通配域;单主机上限 8 个 IP;用于 headless/resume 非交互确认或离线环境)",
    )


def _add_fallback_arg(parser: argparse.ArgumentParser) -> None:
    """R21-C:仅 CLI/headless 预授权 --fallback-profile(TUI 用 /model @profile)。"""
    parser.add_argument(
        "--fallback-profile",
        default=None,
        metavar="NAME",
        help="可选(仅 CLI/headless):显式预授权的备用 profile 名"
        "(仅在主后端可重试网络/429/5xx 耗尽时切换并明示上下文发送目标;"
        "鉴权/审核拒绝绝不自动切换;TUI 请直接用 /model @<profile>)",
    )


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    """添加 Strix 对齐的目标与指示参数(-t/--target、--target-list、--instruction)。"""
    parser.add_argument(
        "-t",
        "--target",
        action="append",
        dest="targets",
        default=[],
        metavar="TARGET",
        help="目标(IP/CIDR/域名/URL/路径,可重复多次)",
    )
    parser.add_argument(
        "--target-list",
        default=None,
        metavar="FILE",
        help="目标清单文件(每行一个目标,支持 # 注释与空行)",
    )
    parser.add_argument(
        "--instruction",
        default=None,
        help="附加测试指示/任务说明(注入系统上下文与 ENGAGEMENT.md)",
    )
    parser.add_argument(
        "--instruction-file",
        default=None,
        metavar="FILE",
        help="从文件读取附加测试指示",
    )


def _add_loop_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-context-tokens",
        type=int,
        default=None,
        help="context 压缩预算(token 粗估,默认 120000;resume 缺省继承)",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=None,
        help="累计 token 上限(含编译/重试/恢复;0 为不限,缺省继承)",
    )
    parser.add_argument(
        "--max-rounds",
        type=int,
        default=None,
        help="累计 LLM 轮数上限,0 为不限(缺省不限;resume 缺省继承)",
    )
    parser.add_argument(
        "--max-wall-time",
        type=float,
        default=None,
        help="累计运行墙钟秒数上限(不含进程外间隔;0 为不限,缺省继承)",
    )
    parser.add_argument(
        "--first-event-timeout",
        type=float,
        default=None,
        help="等 LLM 首事件的超时秒数(默认 30,实测最慢 16.24s)",
    )
    parser.add_argument(
        "--http-proxy",
        action="store_true",
        default=False,
        help="可选(仅 legacy 模式): 启用纯 Python HTTP 证据代理,绑定本机回环随机端口并"
        "自动注入工具/浏览器,实时过 Scope 校验并拦截 3xx/云元数据 SSRF",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=__app_name__.lower(),
        description=f"{__app_name__} {__version__} —— 自主渗透测试 harness\n"
        f"直接运行 `{__app_name__.lower()}` 或 "
        f"`{__app_name__.lower()} -t <目标>` 进入全屏 TUI;"
        f"加 `-n/--non-interactive` 走 headless 执行。",
        epilog="常用示例:\n"
        f"  {__app_name__.lower()}                                 "
        "直接进入全屏 TUI\n"
        f"  {__app_name__.lower()} --theme light                   "
        "浅色 TUI（可选 auto、light、dark）\n"
        f"  {__app_name__.lower()} -t 10.0.0.1 --instruction '...'  "
        "带目标进 TUI\n"
        f"  {__app_name__.lower()} -n -t 10.0.0.1                  "
        "headless 非交互运行\n"
        f"  {__app_name__.lower()} --protected -t 10.0.0.0/24      "
        "protected 网络隔离运行",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"{__app_name__} {__version__}"
    )
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser(
        "run",
        help="headless 跑一个目标/objective(新 engagement)",
        epilog="Ctrl-C 一次触发 kill switch(杀活动 job 与会话、写审计、退出码 "
        "130);再按一次立即强制退出。",
    )
    scope_group = run.add_mutually_exclusive_group(required=False)
    scope_group.add_argument(
        "--scope", default=None, help="scope 授权范围文件路径(启用参数级硬护栏)"
    )
    scope_group.add_argument(
        "--scope-text",
        default=None,
        metavar="NL",
        help="自然语言授权声明(headless 非交互自动确认,Q6):经 WP-14a 编译器"
        "一次性编译 → canonical 全文上屏 + 自动冻结;编译失败中文报错 + "
        "退出码 2,无进程内重试,修正声明后重跑",
    )
    run.add_argument(
        "--objective",
        default="",
        help="本次 engagement 的目标描述(可用 -t/--instruction 替代)",
    )
    run.add_argument(
        "--workdir",
        default=None,
        help="精确 engagement 目录(默认由父目录按 <日期>-<目标 slug> 自动派生;"
        "已存在且参数一致时幂等复开)",
    )
    run.add_argument(
        "--workdir-parent",
        default=None,
        help="存放多个 engagement 子目录的父目录(默认 engagements)",
    )
    _add_target_args(run)
    _add_backend_args(run)
    _add_fallback_arg(run)
    _add_loop_args(run)

    resume = sub.add_parser(
        "resume",
        help="从 engagement 目录恢复继续跑(最近 N 轮简报,非全量回放)",
        description="重建 system prompt + ENGAGEMENT.md(每轮必载)+ 最近 N 轮 "
        "审计元信息简报。objective/scope 依次取:命令行覆盖 > engagement.json "
        "> 审计链恢复;审计链校验未通过则拒绝 resume。",
    )
    resume.add_argument("engagement_dir", help="engagement 目录路径")
    resume.add_argument("--scope", default=None, help="scope 文件(覆盖恢复值)")
    resume.add_argument("--objective", default=None, help="目标描述(覆盖恢复值)")
    resume.add_argument(
        "--recent-rounds",
        type=int,
        default=DEFAULT_RECENT_ROUNDS,
        help=f"简报携带的最近轮数(默认 {DEFAULT_RECENT_ROUNDS})",
    )
    _add_backend_args(resume)
    _add_fallback_arg(resume)
    _add_loop_args(resume)

    replay = sub.add_parser(
        "replay",
        help="校验哈希链并只读重放审计时间线(链断报断点 seq)",
    )
    replay.add_argument("engagement_dir", help="engagement 目录路径")

    report = sub.add_parser(
        "report",
        help="生成中文 markdown 报告(索引库 + ENGAGEMENT.md + 审计链)",
    )
    report.add_argument("engagement_dir", help="engagement 目录路径")
    report.add_argument(
        "--out",
        default=None,
        help="报告输出文件(默认打印到 stdout;凭证节为全值,注意去向)",
    )
    report.add_argument(
        "--redact",
        action="store_true",
        help="凭证节脱敏(secret 全掩;注意:其余章节未脱敏);默认全值(红线,注意去向)",
    )

    verify = sub.add_parser(
        "verify",
        help="只读核验 engagement 证据完整性(审计链/产物 hash/证据引用/覆盖)",
        description="只读核验(R09):chain/files/references/coverage 四维独立判定"
        "(pass/fail/unknown/pending);不开写连接、不取锁、不创建文件、不执行"
        "旧命令、不跟随目录外引用。退出码:0=全部通过且无未知项,1=已确认不"
        "一致,2=输入/使用错误,3=证据不足或运行未完成。本地哈希链仅供篡改"
        "检测,未外部锚定,不构成外部不可抵赖。",
    )
    verify.add_argument("engagement_dir", help="engagement 目录路径")
    verify.add_argument(
        "--json",
        action="store_true",
        help="机读 JSON 输出(stdout 仅承载 JSON;[config] 注记改道 stderr)",
    )

    doctor = sub.add_parser(
        "doctor",
        help="只读诊断配置、后端与执行环境(默认零网络)",
    )
    doctor.add_argument("--json", action="store_true", help="机读 JSON 输出")
    doctor.add_argument("--online", action="store_true", help="仅 DNS/TCP/TLS 探测")
    doctor.add_argument("--profile", default=None, metavar="NAME")
    doctor.add_argument("--backend", choices=["openai_compat", "claude"], default=None)
    doctor.add_argument("--model", default=None)
    doctor.add_argument("--base-url", default=None)
    doctor.add_argument("--workdir", default=None)
    doctor.add_argument("--workdir-parent", default=None)

    status = sub.add_parser(
        "status",
        help="只读显示 engagement 静态状态(R13-A;不取锁、不验链)",
    )
    status.add_argument("engagement_dir", help="engagement 目录路径")
    status.add_argument("--json", action="store_true", help="机读 JSON 输出")

    tui = sub.add_parser(
        "tui",
        help="全屏 TUI(textual 界面;依赖缺失时给出明确报错)",
        description=(
            "TUI 入口:直接运行 CLI 默认进入本界面;支持 -t/--target 与 --instruction。"
        ),
    )
    tui_scope_group = tui.add_mutually_exclusive_group(required=False)
    tui_scope_group.add_argument(
        "--scope",
        default=None,
        help="可选:scope 授权范围文件路径(传入即启用参数级硬护栏)",
    )
    tui_scope_group.add_argument(
        "--scope-text",
        default=None,
        metavar="NL",
        help="可选:自然语言授权声明(在 TUI 中确认后启用参数级硬护栏)",
    )
    tui.add_argument("--objective", default="", help="可选:预填本次评估目标描述")
    tui.add_argument(
        "--workdir",
        default=None,
        help="精确 engagement 目录(同 run;多任务父目录请用 --workdir-parent)",
    )
    tui.add_argument(
        "--workdir-parent",
        default=None,
        help="存放多个 engagement 子目录的父目录(默认 engagements)",
    )
    _add_theme_arg(tui)
    _add_target_args(tui)
    _add_backend_args(tui)
    _add_loop_args(tui)
    return parser


def _add_theme_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--theme",
        choices=THEME_CHOICES,
        help="TUI 主题，优先于 FOAM_THEME 和本地偏好（默认 auto）",
    )


def _build_root_launch_parser() -> argparse.ArgumentParser:
    """顶层 Strix 风格直入解析器(默认进入 TUI,加 -n/--non-interactive 走 headless)。"""
    parser = argparse.ArgumentParser(
        prog=__app_name__.lower(),
        description=(
            f"{__app_name__} {__version__} —— 直接运行进入全屏 TUI;-n 切换 headless"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"{__app_name__} {__version__}"
    )
    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help="非交互 headless 模式执行(等价 `run` 子命令)",
    )
    scope_group = parser.add_mutually_exclusive_group(required=False)
    scope_group.add_argument(
        "--scope",
        default=None,
        help="可选:scope 授权范围文件路径(启用参数级硬护栏)",
    )
    scope_group.add_argument(
        "--scope-text",
        default=None,
        metavar="NL",
        help="可选:自然语言授权声明",
    )
    parser.add_argument("--objective", default="", help="本次评估的目标描述")
    parser.add_argument(
        "--workdir",
        default=None,
        help="精确 engagement 目录(多任务父目录请用 --workdir-parent)",
    )
    parser.add_argument(
        "--workdir-parent",
        default=None,
        help="存放多个 engagement 子目录的父目录(默认 engagements)",
    )
    _add_theme_arg(parser)
    _add_target_args(parser)
    _add_backend_args(parser)
    _add_fallback_arg(parser)
    _add_loop_args(parser)
    return parser


# ---------------------------------------------------------------------------
# 装配(run/resume 共用;tui 亦可复用)
# ---------------------------------------------------------------------------


#: profile 中 backend 的合法值;其余值忽略并警告(配置文件可手编,读侧防线)。
_VALID_BACKENDS = ("openai_compat", "claude")

#: 启动可见性行的键序(与 config 模块白名单同序,只含非密钥三元组)。
_PROFILE_DISPLAY_KEYS = ("backend", "model", "base_url")

#: [config] 可见性行上 base_url 脱敏失败时的占位符(fail-closed:绝不原样上屏)。
_UNPARSEABLE_BASE_URL_PLACEHOLDER = "<无法解析,已脱敏>"


def _printable(text: str) -> str:
    """上屏用可打印过滤:非可打印字符一律转义(\\n、\\x1b 形态,2026-09-12 第三轮)。

    profile 名来自可手编的 config.json 或命令行,原样上屏会被控制字符
    利用(ANSI 染色、换行伪造 [config] 日志行);两条回显路径(--profile
    指定名与 active_profile 名)统一先过本函数。
    """
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )


@dataclass(frozen=True)
class BackendResolution:
    """无输出的后端解析结果;wrapper 与 doctor 共用同一优先级链。"""

    backend: str
    model: str
    base_url: str | None
    sources: dict[str, str]
    profile_name: str | None = None
    profile: dict | None = None
    missing_profile: bool = False
    warn_missing: bool = False
    invalid_backend: Any = None

    @property
    def effective_base_url(self) -> str | None:
        if self.base_url is not None:
            return self.base_url
        return DEFAULT_BASE_URL if self.backend == "claude" else None


def resolve_backend_values(args: argparse.Namespace) -> BackendResolution:
    """纯解析 flag/env/profile/default;不打印、不构造后端、不写配置。"""
    config = load_config(Path.home())
    requested = getattr(args, "profile", None)
    name = None
    profile = None
    missing = False
    if requested:
        name = requested
        profile = get_profile(config, requested)
        missing = profile is None
    else:
        active_name = config.get("active_profile")
        if isinstance(active_name, str) and active_name:
            name = active_name
            profile = active_profile(config)
            missing = profile is None
    invalid_backend = None
    if profile is not None:
        raw_backend = profile.get("backend")
        if raw_backend is not None and raw_backend not in _VALID_BACKENDS:
            invalid_backend = raw_backend
            profile = {key: value for key, value in profile.items() if key != "backend"}
        if not profile:
            profile = None
    resolved = profile or {}

    if args.backend is not None:
        backend = args.backend
        backend_source = "flag"
    elif resolved.get("backend"):
        backend = resolved["backend"]
        backend_source = "profile"
    else:
        backend = "openai_compat"
        backend_source = "default"

    if args.model is not None:
        model = args.model
        model_source = "flag"
    elif os.environ.get(ENV_MODEL):
        model = os.environ[ENV_MODEL]
        model_source = "env"
    elif resolved.get("model"):
        model = resolved["model"]
        model_source = "profile"
    else:
        model = DEFAULT_CLAUDE_MODEL if backend == "claude" else DEFAULT_OPENAI_MODEL
        model_source = "default"

    if args.base_url is not None:
        base_url = args.base_url
        base_source = "flag"
    elif os.environ.get(ENV_BASE_URL):
        base_url = os.environ[ENV_BASE_URL]
        base_source = "env"
    elif resolved.get("base_url"):
        base_url = resolved["base_url"]
        base_source = "profile"
    else:
        base_url = None
        base_source = "default" if backend == "claude" else "none"
    return BackendResolution(
        backend=backend,
        model=model,
        base_url=base_url,
        sources={
            "backend": backend_source,
            "model": model_source,
            "base_url": base_source,
        },
        profile_name=name,
        profile=profile,
        missing_profile=missing,
        warn_missing=bool(requested and missing),
        invalid_backend=invalid_backend,
    )


def resolve_backend_args(args: argparse.Namespace) -> None:
    """保持既有输出并就回填 args;纯值由 resolve_backend_values 提供。"""
    resolution = resolve_backend_values(args)
    name = resolution.profile_name
    profile = resolution.profile
    if resolution.warn_missing:
        print(
            f"[config] 警告:profile '{_printable(name)}' 不存在或为空"
            "(已忽略,按优先级链继续解析)",
            file=sys.stderr,
        )
    if resolution.invalid_backend is not None:
        print(
            f"[config] 警告:profile '{_printable(name)}' 的 backend 值"
            f"「{_printable(str(resolution.invalid_backend))}」非法"
            f"(仅支持 {'/'.join(_VALID_BACKENDS)},已忽略该键)",
            file=sys.stderr,
        )
    if profile is not None:
        display = {}
        for key, value in profile.items():
            if key == "base_url":
                try:
                    display[key] = sanitize_url(value)
                except ValueError:
                    display[key] = _UNPARSEABLE_BASE_URL_PLACEHOLDER
            else:
                display[key] = value
        details = " ".join(
            f"{key}={display[key]}"
            for key in _PROFILE_DISPLAY_KEYS
            if key in display
        )
        print(f"[config] profile '{_printable(name)}':{details}", flush=True)
    args.backend = resolution.backend
    args.model = resolution.model
    args.base_url = resolution.base_url


def _save_profile_if_requested(args: argparse.Namespace) -> None:
    """--save-profile:装配成功后落盘解析结果并设为 active(0600)。

    只在后端装配成功之后调用(坏配置不落盘)。profile 名先过
    validate_profile_name(Fix-1):非法抛 ConfigError——与装配失败同一条
    报错路径(stderr 中文报错 + 退出码 2);报错文案绝不回现名字本身
    (名字可能正是 key 值,回显即二次泄漏)。put_profile 白名单是红线
    防线——base_url 为 None 自动剔除,任何 key/token/secret 字样的键
    即使混入也绝不落盘;落盘副本的 base_url 过 sanitize_url(Fix-2:
    剥 userinfo、敏感 query 打码),args.base_url 运行时原值不动。
    2026-09-12 第三轮 fail-closed:sanitize_url 对畸形/含凭证却剥不出
    干净 host 的 base_url 抛 ValueError,在此转 ConfigError( stderr
    中文 + 退出码 2,文案不回显原 URL,且零落盘)。
    """
    name = getattr(args, "save_profile", None)
    if not name:
        return
    reason = validate_profile_name(name)
    if reason is not None:
        raise ConfigError(f"--save-profile 的 profile 名非法:{reason}")
    try:
        # 落盘副本脱敏(fail-closed):畸形/藏凭证的 base_url 抛 ValueError,
        # 绝不原样落盘(凭证串落盘即红线事故);put_profile 内还有一层。
        sanitized_base_url = sanitize_url(args.base_url) if args.base_url else None
        put_profile(
            Path.home(),
            name,
            {
                "backend": args.backend,
                "model": args.model,
                "base_url": sanitized_base_url,
            },
        )
    except ValueError as exc:
        # exc 为 config 模块的中文原因(不回显 URL);原 URL 绝不进报错文案。
        raise ConfigError(
            f"base_url 无法解析,为防凭证泄漏已拒绝保存 profile({exc})"
        ) from None
    print(
        f"[config] profile '{name}' 已保存并设为 active(下次启动自动生效)",
        flush=True,
    )


def _build_backend(args: argparse.Namespace) -> LLMBackend:
    """按参数构造后端;密钥由后端自己从 env 读取(缺失抛 ConfigError)。"""
    model = args.model or os.environ.get(ENV_MODEL)
    if args.backend == "claude":
        # args.base_url 已含 env 回填(resolve_backend_args):
        # FOAM_LLM_BASE_URL 对 claude 同样生效(P1-1 起的行为改进,
        # README 已文档化);都不给时退官方端点。
        return ClaudeBackend(
            model=model or DEFAULT_CLAUDE_MODEL,
            base_url=args.base_url or DEFAULT_BASE_URL,
        )
    base_url = args.base_url or os.environ.get(ENV_BASE_URL)
    if not base_url:
        raise ConfigError(
            f"openai_compat 需要 base url:--base-url 或环境变量 {ENV_BASE_URL}",
            provider="openai_compat",
        )
    return OpenAICompatBackend(base_url=base_url, model=model or DEFAULT_OPENAI_MODEL)


def _resolve_fallback_target(
    args: argparse.Namespace, backend_factory: BackendFactory
) -> FallbackTarget | None:
    """R21-C:按显式 --fallback-profile 解析并预检备用后端(严格 fail-closed)。

    - 未指定 --fallback-profile 时返回 None(绝不隐式借用 config.json 中其他 profile);
    - 仅从白名单 profile 读 backend/model/base_url,绝不从配置文件读密钥;
    - 展示/审计用 endpoint 过 sanitize_url(fail-closed,含凭证脱敏);
    - 默认 _build_backend 路径启动期即校验目标后端环境变量密钥是否存在。
    """
    raw_name = getattr(args, "fallback_profile", None)
    if not raw_name:
        return None
    name = str(raw_name)
    reason = validate_profile_name(name)
    if reason is not None:
        raise ConfigError(f"--fallback-profile 的 profile 名非法:{reason}")
    config = load_config(Path.home())
    profile = get_profile(config, name)
    if profile is None:
        raise ConfigError(
            f"--fallback-profile '{_printable(name)}' 不存在或为空;"
            "请先在 ~/.foam/config.json 保存该 profile 后再显式授权 fallback"
        )
    fb_backend = profile.get("backend")
    if fb_backend not in _VALID_BACKENDS:
        raise ConfigError(
            f"--fallback-profile '{_printable(name)}' 的 backend 必须显式声明为 "
            f"{'/'.join(_VALID_BACKENDS)}"
        )
    fb_model = profile.get("model") or (
        DEFAULT_CLAUDE_MODEL if fb_backend == "claude" else DEFAULT_OPENAI_MODEL
    )
    fb_base_url = profile.get("base_url") or (
        DEFAULT_BASE_URL if fb_backend == "claude" else None
    )
    if fb_backend == "openai_compat" and not fb_base_url:
        raise ConfigError(
            f"--fallback-profile '{_printable(name)}' 缺少 base_url"
            "(openai_compat 备用后端必须显式指定 base_url)"
        )
    try:
        display_endpoint = (
            sanitize_url(fb_base_url) if fb_base_url else DEFAULT_BASE_URL
        )
    except ValueError as exc:
        raise ConfigError(
            f"--fallback-profile '{_printable(name)}' 的 base_url 无法安全解析({exc})"
        ) from None
    if backend_factory is _build_backend:
        env_var = CLAUDE_ENV_API_KEY if fb_backend == "claude" else OPENAI_ENV_API_KEY
        require_env_key(env_var, provider=fb_backend)
    fallback_ns = argparse.Namespace(
        backend=fb_backend,
        model=fb_model,
        base_url=fb_base_url,
        profile=name,
        is_fallback=True,
    )
    print(
        f"[fallback] 已预授权备用 profile '@{_printable(name)}': "
        f"backend={fb_backend} model={fb_model} endpoint={display_endpoint}"
        "(仅在主后端可重试网络/429/5xx 耗尽时切换并向该后端发送当前会话上下文)",
        flush=True,
    )
    return FallbackTarget(
        profile_name=name,
        provider=fb_backend,
        model=fb_model,
        endpoint=display_endpoint,
        build_backend=lambda: backend_factory(fallback_ns),
    )


@dataclass
class _Runtime(RunRuntime):
    """一次 run/resume 的装配产物(R03:资源句柄集归 RunRuntime,close_run 收口)。"""

    toolmap_line: str = ""
    intent: ParsedIntent | None = None
    #: 装配时落链的 scope_loaded 记录(R02:仅 --objective 覆盖时的提交标记点)。
    scope_loaded_record: dict[str, Any] | None = None
    #: 装配时落链的 target_declared 记录(无 scope 时 --objective 覆盖锚点)。
    target_declared_record: dict[str, Any] | None = None


def _confirm_intent_gate(
    intent: ParsedIntent,
    *,
    interactive: bool,
    input_fn: Callable[[str], str] = input,
) -> bool:
    """R35-B 启动前意图确认门:清晰输入直接放行,歧义/高危交互核对(不绕过 scope 冻结)。"""
    needs_prompt = bool(intent.ambiguities or intent.high_risk_flags)
    if not needs_prompt:
        return True
    print(f"[intent][确认提示]\n{intent.render_confirmation_prompt()}", flush=True)
    if not interactive:
        return True
    try:
        answer = input_fn("确认按上述目标继续执行？[y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes", "是", "确认")


def _resolve_execution_mode(args: argparse.Namespace) -> str:
    """解析执行边界:默认 legacy;--protected 等价 --execution-mode protected。"""
    protected = bool(getattr(args, "protected", False))
    mode = getattr(args, "execution_mode", None)
    if protected:
        if mode == "legacy":
            raise ConfigError("--protected 与 --execution-mode legacy 冲突;请二选一")
        args.execution_mode = "protected"
    elif not mode:
        args.execution_mode = "legacy"
    return str(args.execution_mode)


def _resolve_callback_ports(args: argparse.Namespace) -> tuple[int, ...]:
    """R30-A:校验 --allow-callback-port(仅 protected 允许;非 protected/非法即拒)。"""
    raw_specs = getattr(args, "callback_ports", None) or ()
    if not raw_specs:
        return ()
    if getattr(args, "execution_mode", "legacy") != "protected":
        raise ConfigError(
            "--allow-callback-port 仅适用于 protected 模式"
            "(请显式指定 --protected 或 --execution-mode protected);"
            "legacy 模式无网络隔离,已拒绝启动"
        )
    try:
        return parse_callback_ports(raw_specs)
    except (ValueError, BoundaryError) as exc:
        raise ConfigError(f"--allow-callback-port 参数非法:{exc}") from None


def _resolve_pinned_hosts(
    args: argparse.Namespace,
) -> dict[str, tuple[Any, ...]]:
    """R30-B:校验 --pin-host(仅 protected 允许;非 protected/非法即拒)。"""
    raw_specs = getattr(args, "pinned_hosts", None) or ()
    if not raw_specs:
        return {}
    if getattr(args, "execution_mode", "legacy") != "protected":
        raise ConfigError(
            "--pin-host 仅适用于 protected 模式"
            "(请显式指定 --protected 或 --execution-mode protected);"
            "legacy 模式无网络隔离,已拒绝启动"
        )
    try:
        return parse_pin_hosts(raw_specs)
    except (ValueError, BoundaryError) as exc:
        raise ConfigError(f"--pin-host 参数非法:{exc}") from None


def _load_targets_and_instruction(
    args: argparse.Namespace,
) -> tuple[list[str], str]:
    """收集并清洗 -t/--target、--target-list 与 --instruction/--instruction-file。"""
    raw_targets = list(getattr(args, "targets", None) or [])
    target_list_path = getattr(args, "target_list", None)
    if target_list_path:
        try:
            text = Path(target_list_path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"目标清单文件读取失败: {exc}") from exc
        for line in text.splitlines():
            cleaned = line.split("#", 1)[0].strip()
            if cleaned:
                raw_targets.append(cleaned)
    targets: list[str] = []
    seen: set[str] = set()
    for item in raw_targets:
        cleaned = str(item).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            targets.append(cleaned)

    raw_inst = getattr(args, "instruction", None)
    inst_file = getattr(args, "instruction_file", None)
    if raw_inst is not None and inst_file is not None:
        raise ConfigError("--instruction 与 --instruction-file 不能同时指定")
    instruction = ""
    if inst_file is not None:
        try:
            instruction = Path(inst_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"指示文件读取失败: {exc}") from exc
    elif raw_inst is not None:
        instruction = str(raw_inst).strip()
    return targets, instruction


def _synthesize_objective(
    objective: str | None, targets: Sequence[str], instruction: str
) -> str:
    """当未显式传 --objective 时,由 -t/--instruction 自动合成 objective。"""
    obj = str(objective or "").strip()
    if obj:
        return obj
    if targets and instruction:
        return f"对目标 {', '.join(targets)} 执行评估:{instruction}"
    if targets:
        return f"对目标 {', '.join(targets)} 进行安全评估"
    if instruction:
        return instruction
    return ""


def _scope_from_cidr_targets(
    targets: Sequence[str],
) -> tuple[Scope, str, bytes, str]:
    """protected 无 --scope 时,要求 targets 全为 IP/CIDR 并编译边界(fail-closed)。"""
    try:
        return scope_from_cidr_targets(targets)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None


def _scope_from_protected_targets(
    targets: Sequence[str],
) -> tuple[Scope, str, bytes, str]:
    """protected 无 --scope 时,从 -t/--target 编译 CIDR/精确主机名/URL 边界。"""
    try:
        return scope_from_protected_targets(targets)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None


def _confirm_protected_host_bindings(
    scope: Scope,
    *,
    pinned_hosts: Mapping[str, tuple[Any, ...]],
    callback_ports: Sequence[int] = (),
    prior_record: Mapping[str, Any] | None = None,
) -> tuple[tuple[HostBinding, ...], bool, str]:
    """R30-B: protected 模式主机名/URL IP 固定绑定确认闸门（fail-closed，绝不盲签）。"""
    try:
        req = extract_scope_hosts(scope)
    except BoundaryError as exc:
        raise ConfigError(f"{exc};不回退 legacy") from None
    extra = sorted(set(pinned_hosts) - set(req.exact_hosts))
    if extra:
        raise ConfigError(
            f"--pin-host 包含不在当前 scope 内的主机名: {', '.join(extra)};"
            "拒绝扩权且不回退 legacy"
        )
    if not req.needs_confirmation:
        return (), False, ""

    unpinned = [h for h in req.exact_hosts if h not in pinned_hosts]
    needs_url_ip_confirm = bool(req.url_ip_hosts)
    if not unpinned and not needs_url_ip_confirm:
        _, bindings = resolve_scope_host_bindings(scope, pinned_hosts=pinned_hosts)
        block = format_host_confirmation_block(
            req,
            bindings,
            scope_cidrs=scope.cidrs,
            callback_ports=callback_ports,
            prior_record=prior_record,
        )
        print(f"[protected-hosts]\n{block}", flush=True)
        return bindings, False, "cli_pin"

    if not sys.stdin.isatty():
        hints: list[str] = []
        if unpinned:
            examples = " ".join(f"--pin-host {h}=<IP>" for h in unpinned[:3])
            hints.append(
                f"未固化的精确主机名: {', '.join(unpinned)}（请显式传 {examples}）"
            )
        if needs_url_ip_confirm:
            url_ips = ", ".join(str(ip) for ip in req.url_ip_hosts)
            hints.append(
                f"含字面量 IP 的 URL 规则 ({url_ips}) "
                "需交互确认 L3/L4 边界或改用显式 CIDR"
            )
        if prior_record and prior_record.get("bindings"):
            prior_summary = ", ".join(
                f"{b.get('hostname')}={','.join(str(i) for i in (b.get('ips') or ()))}"
                for b in prior_record.get("bindings") or ()
                if b.get("hostname")
            )
            if prior_summary:
                hints.append(
                    f"上次审计记录(仅供参考,绝不自动继承): {prior_summary}"
                )
        raise ConfigError(
            "protected 模式在非交互终端拒绝盲签或隐式解析主机名/URL 边界: "
            + "；".join(hints)
            + "；请改在交互 TTY 确认或使用 --pin-host，拒绝启动且不回退 legacy"
        )

    _, bindings = resolve_scope_host_bindings(scope, pinned_hosts=pinned_hosts)
    block = format_host_confirmation_block(
        req,
        bindings,
        scope_cidrs=scope.cidrs,
        callback_ports=callback_ports,
        prior_record=prior_record,
    )
    print(f"\n[protected-hosts]\n{block}\n", flush=True)
    try:
        answer = (
            input("确认以上固定 IP 边界并承担共享主机风险？[y/N]: ")
            .strip()
            .lower()
        )
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer not in ("y", "yes"):
        raise ConfigError(
            "操作员未确认 protected 主机名固定 IP 边界;已中止启动且不回退 legacy"
        )
    return bindings, needs_url_ip_confirm, "cli_interactive"


def _report_cleanup_pending(report: dict[str, Any]) -> None:
    """D2:cleanup_pending 上 stderr(不粉饰「全部完成」;退出码契约不变)。"""
    warning = cleanup_warning_text(report)
    if warning:
        print(f"[cleanup_pending] {warning}", file=sys.stderr)


def _write_terminal_evidence(runtime: _Runtime) -> None:
    """R09(决策 3):run 终态在 close_run 之后生成证据 manifest/结项页。

    从纯读源重建(审计链文件 + mode=ro 索引 + engagement.json),不干扰
    R03 关闭序、不改 audit/index 既有字节;无 run_finished(装配失败/
    崩溃)不写、不补造。生成失败只 stderr 警告,**不反转 run 退出码**;
    成功时 stdout 打印两行摘要要点(不刷屏)。
    """
    engagement = runtime.engagement
    if engagement is None:
        return
    try:
        written = write_manifest(engagement.paths.root)
    except Exception as exc:  # 证据面故障如实上报,不影响 run 退出码
        print(
            f"[evidence] 证据清单生成失败:{exc!r}(run 退出码不受影响)",
            file=sys.stderr,
        )
        return
    if written is None:
        return  # 无终态记录(装配失败/崩溃),不补造
    json_path, md_path, manifest = written
    chain = manifest["chain"]
    diverged = sum(
        1 for s in manifest["loot_snapshots"] if s["status"] == "diverged"
    )
    print(
        f"[evidence] 证据清单:evidence/{json_path.name}"
        f"(结项页 evidence/{md_path.name})",
        flush=True,
    )
    print(
        f"[evidence] 链{'完整' if chain['verify'] else '**未通过**'}"
        f"({chain['records']} 条)· 产物 {len(manifest['artifacts'])} 项 · "
        f"loot 快照分叉 {diverged} 项 · 未外部锚定(本地哈希链仅供篡改检测,"
        f"可用 verify 子命令复核)",
        flush=True,
    )


def _budget_from_args(
    args: argparse.Namespace, records: Sequence[dict[str, Any]] | None = None
) -> BudgetLedger:
    names = {
        "context": "max_context_tokens",
        "total_tokens": "max_total_tokens",
        "rounds": "max_rounds",
        "wall_time": "max_wall_time",
    }
    if records is not None:
        overrides = {
            dimension: getattr(args, arg_name)
            for dimension, arg_name in names.items()
            if getattr(args, arg_name, None) is not None
        }
        return BudgetLedger.from_records(records, overrides=overrides, operator="cli")
    limits: dict[str, Any] = {}
    for dimension, arg_name in names.items():
        value = getattr(args, arg_name, None)
        if value is not None:
            limits[BudgetLedger.limit_field(dimension)] = value or None
    return BudgetLedger(BudgetLimits(**limits))


def _assemble_runtime(
    args: argparse.Namespace,
    *,
    runtime: _Runtime,
    scope: Scope | None,
    scope_source: str | None,
    scope_digest: str | None,
    backend: LLMBackend,
    observer: LoopObserver,
    budget: BudgetLedger | None = None,
    targets: Sequence[str] = (),
    instruction: str = "",
    fallback: FallbackTarget | None = None,
    callback_ports: tuple[int, ...] = (),
    host_bindings: tuple[HostBinding, ...] = (),
    allow_url_ip_hosts: bool = False,
    host_bindings_source: str = "",
) -> _Runtime:
    """engagement 布局 + 三组工具 + 主环的一次性装配(WP-10 接线点①③)。

    R03:句柄随建随挂进 ``runtime``——装配中途异常时,已建句柄由调用方经
    close_run 统一收口(旧实现异常路径泄漏 audit/backend/index 句柄)。
    """
    engagement = runtime.engagement
    audit = AuditLog(engagement.paths.audit_jsonl)
    runtime.audit = audit
    if scope is not None:
        runtime.scope_loaded_record = audit.append(
            KIND_SCOPE_LOADED, scope_payload(scope, scope_source or "")
        )
    else:
        runtime.scope_loaded_record = None
    cleaned_targets = [t.strip() for t in targets if t and t.strip()]
    cleaned_inst = instruction.strip()
    if cleaned_targets or cleaned_inst or scope is None:
        runtime.target_declared_record = audit.append(
            KIND_TARGET_DECLARED,
            {
                "targets": cleaned_targets,
                "instruction": cleaned_inst,
                "guard_mode": "scope_guard" if scope is not None else "target_only",
            },
        )
    scratch_dir: Path | None = None
    if args.execution_mode == "protected":
        if scope is None or scope_digest is None:
            raise BoundaryError(
                "protected 模式缺少冻结 scope 边界;拒绝启动且不回退 legacy"
            )
        create_kwargs: dict[str, Any] = {"digest": scope_digest}
        if callback_ports:
            create_kwargs["callback_ports"] = callback_ports
        if host_bindings:
            create_kwargs["host_bindings"] = host_bindings
        if allow_url_ip_hosts:
            create_kwargs["allow_url_ip_hosts"] = True
        boundary = NetworkBoundary.create(scope, **create_kwargs)
        runtime.boundary = boundary
        executor = ToolExecutor(boundary=boundary)
        effective = getattr(boundary, "effective_cidrs", None)
        bound_cidrs = [
            str(net)
            for net in (effective if effective is not None else scope.cidrs)
        ]
        if callback_ports:
            audit.append(
                KIND_CALLBACK_PORTS_AUTHORIZED,
                {
                    "action": "authorized",
                    "execution_mode": "protected",
                    "boundary_id": boundary.boundary_id,
                    "epoch": boundary.epoch,
                    "protocol": CALLBACK_PROTOCOL,
                    "ports": list(callback_ports),
                    "bound_cidrs": bound_cidrs,
                    "scope_digest": scope_digest,
                    "source": "cli_flag",
                    "operator": "cli",
                },
            )
        if host_bindings or allow_url_ip_hosts:
            url_ip_hosts = (
                [str(ip) for ip in extract_scope_hosts(scope).url_ip_hosts]
                if allow_url_ip_hosts
                else []
            )
            audit.append(
                KIND_HOST_BINDINGS_CONFIRMED,
                {
                    "action": "confirmed",
                    "execution_mode": "protected",
                    "boundary_id": boundary.boundary_id,
                    "epoch": boundary.epoch,
                    "scope_digest": scope_digest,
                    "source": host_bindings_source or "cli_pin",
                    "operator": "cli",
                    "shared_host_risk_acknowledged": True,
                    "bindings": [b.as_audit_dict() for b in host_bindings],
                    "url_ip_hosts": url_ip_hosts,
                },
            )
    else:
        scratch_dir = engagement.ensure_scratch_dir()
        executor = ToolExecutor(scratch_dir=scratch_dir)
    bash = BashTool(engagement.paths.outputs, executor=executor)
    runtime.bash = bash
    session = SessionTool(engagement.paths.outputs / "sessions", executor=executor)
    runtime.session = session
    state = StateTool(engagement)
    runtime.state = state
    event_bus = EventBus(run_id="", events_path=engagement.paths.events_jsonl)
    runtime.event_bus = event_bus
    board = BoardTool(
        state.index, agent_id="main", event_bus=event_bus, audit=audit
    )
    http_proxy: HttpEvidenceProxy | None = None
    if getattr(args, "http_proxy", False):
        if args.execution_mode == "protected":
            raise BoundaryError(
                "protected 模式禁止启用宿主机 --http-proxy"
                "(严禁借宿主机代理逃逸隔离 netns)"
            )
        http_proxy = HttpEvidenceProxy(
            engagement.paths.root,
            index=state.index,
            scope=scope,
            audit=audit,
            event_bus=event_bus,
        )
        runtime.http_proxy = http_proxy
    browser: BrowserTool | None = None
    if args.execution_mode != "protected" and is_playwright_available():
        browser = BrowserTool(
            engagement.paths.root,
            index=state.index,
            scope=scope,
            audit=audit,
            event_bus=event_bus,
            proxy_provider=(lambda: http_proxy.proxy_url) if http_proxy else None,
        )
        runtime.browser = browser
    registry = ToolRegistry()
    registry.register_module(BASH_TOOL_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_TOOL_SCHEMAS, session.dispatch)
    registry.register_module(STATE_TOOL_SCHEMAS, state.dispatch)
    registry.register_module(BOARD_TOOL_SCHEMAS, board.dispatch)
    if http_proxy is not None:
        registry.register_module(HTTP_PROXY_TOOL_SCHEMAS, http_proxy.dispatch)
    if browser is not None:
        registry.register_module(BROWSER_TOOL_SCHEMAS, browser.dispatch)
    # WP-08 / R35-A / R35-B 接线:意图结构化解析 + 初始看板播种 + 场景加权 Top 25 地图
    objective_text = (
        getattr(args, "objective", "")
        or str(engagement.metadata().get("objective") or "")
    )
    intent = parse_objective_intent(
        objective_text,
        targets=cleaned_targets,
        instruction=cleaned_inst,
        guard_enabled=scope is not None,
        execution_mode=args.execution_mode,
    )
    seed_initial_task_board(state.index, intent)
    scan = scan_tools()
    tool_map_text = render_tool_map(scan, profile=intent.profile)
    system_prompt = build_system_prompt(
        workdir=engagement.paths.root,
        tool_map_text=tool_map_text,
        execution_mode=args.execution_mode,
        guard_enabled=scope is not None,
        targets=cleaned_targets,
        instruction=cleaned_inst,
        callback_ports=callback_ports,
        host_bindings=host_bindings,
        scratch_dir=scratch_dir,
        intent_section=intent.render_prompt_section(),
    )
    loop_kwargs: dict[str, Any] = {}
    if args.max_context_tokens is not None:
        loop_kwargs["max_context_tokens"] = args.max_context_tokens
    if args.first_event_timeout is not None:
        loop_kwargs["first_event_timeout"] = args.first_event_timeout
    effective_budget = budget or _budget_from_args(args)
    orchestrator = SubagentOrchestrator(
        main_backend=backend,
        engagement=engagement,
        audit=audit,
        budget=effective_budget,
        executor=executor,
        index=state.index,
        state=state,
        board=board,
        session=session,
        scope=scope,
        event_bus=event_bus,
        tool_map_text=tool_map_text,
    )
    runtime.orchestrator = orchestrator
    registry.register_module(ORCHESTRATOR_TOOL_SCHEMAS, orchestrator.dispatch)
    heartbeat = HeartbeatWriter(
        engagement.paths.root,
        run_id="",
        entry="cli-run" if args.command == "run" else "cli-resume",
    )
    runtime.heartbeat = heartbeat
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=engagement.paths.root,
        system_prompt=system_prompt,
        registry=registry,
        observer=heartbeat.observer(observer),
        event_bus=event_bus,
        session=session,
        engagement=engagement,
        index=state.index,  # WP-11:解析层 facts 与 state 工具共用同一连接
        max_rounds=args.max_rounds or 0,
        budget=effective_budget,
        fallback=fallback,
        intent=intent,
        http_proxy=http_proxy,
        browser=browser,
        rate_limiter=orchestrator.rate_limiter,
        orchestrator=orchestrator,
        **loop_kwargs,
    )
    event_bus.run_id = loop._run_id
    if http_proxy is not None:
        http_proxy.set_scope_provider(lambda: loop._scope)
    if browser is not None:
        browser.set_scope_provider(lambda: loop._scope)
    heartbeat.run_id = loop._run_id
    heartbeat.start()
    runtime.loop = loop
    runtime.toolmap_line = render_startup_line(scan)
    runtime.intent = intent
    runtime.backend = backend
    if not intent.is_greeting_only:
        print(f"[intent] {intent.render_echo()}", flush=True)
    if runtime.boundary is not None:
        cb_suffix = (
            f" callback_ports={CALLBACK_PROTOCOL}:"
            f"{','.join(str(p) for p in callback_ports)}"
            if callback_ports
            else ""
        )
        hosts_suffix = (
            f" hosts={format_host_bindings_inline(host_bindings)}"
            if host_bindings
            else ""
        )
        print(
            f"[execution] mode=protected boundary={runtime.boundary.boundary_id} "
            f"epoch={runtime.boundary.epoch}{cb_suffix}{hosts_suffix}",
            flush=True,
        )
    elif scope is not None:
        print(
            "[execution] mode=legacy (scope 参数级硬护栏已启用,无网络强制)",
            flush=True,
        )
    else:
        target_summary = (
            ", ".join(cleaned_targets) if cleaned_targets else "(对话/objective)"
        )
        print(
            f"[execution] mode=target_only targets={target_summary}",
            flush=True,
        )
    return runtime


async def _drive(
    runtime: _Runtime,
    *,
    objective: str,
    interject: str | None = None,
) -> int:
    """驱动主环到底:SIGINT 两次语义、统一关闭(close_run)、退出码映射。"""
    loop = runtime.loop
    if interject:
        loop.interject(interject)
    print(f"[{runtime.toolmap_line}]", flush=True)

    # Ctrl-C:第一次走 kill switch;第二次立即强制退出(审计每条已 flush,不丢)。
    running_loop = asyncio.get_running_loop()
    sigint_seen = False

    def _on_sigint() -> None:
        nonlocal sigint_seen
        if loop.status in ("finished", "error", "killed"):
            return
        if sigint_seen:
            os._exit(EXIT_KILLED)
        sigint_seen = True
        print(
            "\n[操作员] Ctrl-C:触发 kill switch(再按一次强制退出)",
            file=sys.stderr,
            flush=True,
        )
        loop.kill("操作员 Ctrl-C")

    running_loop.add_signal_handler(signal.SIGINT, _on_sigint)
    result: RunResult | None = None
    try:
        if runtime.http_proxy is not None:
            proxy_url = await runtime.http_proxy.start()
            if runtime.bash is not None:
                runtime.bash.executor.set_proxy_url(proxy_url)
            print(f"[http-proxy] listening={proxy_url}", flush=True)
        result = await loop.run(objective)
    finally:
        running_loop.remove_signal_handler(signal.SIGINT)
        if result is not None and result.status == "finished":
            # R02:finished 置 closed(re-finish 刷新 closed_at);元数据收尾
            # 先于 close_run(写 engagement.json 时索引/审计仍在开)
            runtime.engagement.mark_closed()
        # R03 统一关闭面:收割→state→engagement→审计最后→后端→放锁;
        # 修复旧 finally 先关审计后收割的倒挂;幂等(装配失败路径由命令层调)
        report = await close_run(runtime, run_id="cli", reason="run 收尾")
        merged_cleanup = merge_cleanup_reports(
            result.cleanup if result is not None else None, report
        )
        _report_cleanup_pending(merged_cleanup)
        # R09:终态证据 manifest(close_run 之后,纯读源;不反转退出码)
        _write_terminal_evidence(runtime)

    budget_text = (
        format_budget(result.budget)
        if result.budget is not None
        else f"tokens 输入 {result.input_tokens} / 输出 {result.output_tokens}"
    )
    goal_status = result.goal_status or (
        "unfinished" if result.status == "stopped" else "unknown"
    )
    print(
        f"\n[run {result.status}] {result.rounds} 轮 · "
        f"goal_status={goal_status} · "
        f"cleanup_status={merged_cleanup['cleanup_status']}\n"
        f"[budget] {budget_text}",
        flush=True,
    )
    if result.error:
        print(f"[error] {result.error}", file=sys.stderr)
    return {
        "finished": EXIT_OK,
        "killed": EXIT_KILLED,
        "error": EXIT_ERROR,
    }.get(result.status, EXIT_ERROR)


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


def _create_engagement(
    args: argparse.Namespace,
    *,
    scope_bytes: bytes | None = None,
    targets: Sequence[str] = (),
    instruction: str = "",
    guard_mode: str | None = None,
) -> Engagement:
    """WP-10 接线点①:目录创建走 WP-06 Engagement.create(幂等复开)。

    R02:file 流 meta 落 resolve 后绝对路径(resume 不依赖 cwd,AC03);
    审计 payload/动态段的 source 仍是 as-given 原串(本函数只管 meta 口径)。
    ``scope_bytes`` 把加载期读出的同一份字节绑进 meta 哈希(单次读盘)。
    """
    scope_path = _absolute_scope_path(args.scope) if args.scope else None
    if args.workdir:
        root = Path(args.workdir)
        return Engagement.create(
            base_dir=root.parent if str(root.parent) else Path("."),
            objective=args.objective,
            scope_path=scope_path,
            engagement_id=root.name,
            scope_bytes=scope_bytes,
            targets=targets,
            instruction=instruction,
            guard_mode=guard_mode,
        )
    workdir_parent = getattr(args, "workdir_parent", None)
    return Engagement.create(
        base_dir=Path(workdir_parent) if workdir_parent else Path("engagements"),
        objective=args.objective,
        scope_path=scope_path,
        scope_bytes=scope_bytes,
        targets=targets,
        instruction=instruction,
        guard_mode=guard_mode,
    )


def _absolute_scope_path(scope_arg: str) -> str:
    """meta 落盘口径(R02):as-given 串 resolve 为绝对路径(resume 不依赖 cwd)。"""
    return str(Path(scope_arg).resolve())


def _read_scope_bytes(scope_arg: str) -> tuple[Scope, bytes, str]:
    """R02 单次读盘绑定:一次 read_bytes → parse_scope + sha256(同步小文件 IO)。

    run/resume 装配共用:解析、meta、审计、动态段绑定同一份字节与其摘要,
    消灭「多处各自重读、字节可能漂移」的 TOCTOU 窗口。
    """
    data = Path(scope_arg).read_bytes()
    return parse_scope(data.decode("utf-8")), data, hashlib.sha256(data).hexdigest()


def _acquire_lock_or_report(engagement: Engagement) -> EngagementLock | None:
    """R02:取单写者锁;第二写者打印中文报错并返回 None(调用方归退出码 2)。"""
    try:
        return acquire_engagement_lock(engagement.paths.root)
    except EngagementLockedError as exc:
        print(
            f"[错误] {exc};并发写会破坏审计链与元数据,已拒绝。"
            "请确认没有其他 run/resume 进程在跑该目录后重试",
            file=sys.stderr,
        )
        return None


def _append_file_scope_confirm(
    audit: AuditLog, scope: Scope, scope_source: str, digest: str
) -> dict:
    """file 流补写 scope_confirmed(source="file")(Q8:零仪式 ≠ 无审计)。

    payload 语义(W14b-2,经 WP-14a scope_event_payload 单源构造):
    path=as-given 原串(与 scope_loaded.source 同串)、
    canonical_sha256=scope 文件字节 sha256(=meta sha256,冻结物=文件本体)、
    四键=scope.summary()。时机(W14b-3):仅命令行显式传 --scope 时补写,
    与 scope_loaded 相邻、run_started 之前。
    ``digest`` 由调用方经单次读盘算好传入(R02,不二次读盘);返回落链记录
    (R02 提交标记用)。
    """
    return audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            scope, source="file", path=scope_source, canonical_sha256=digest
        ),
    )


def _write_scope_section(
    engagement: Engagement, scope: Scope, scope_source: str, digest: str
) -> None:
    """ENGAGEMENT.md 动态段写入(D6,cli.py 两写入点共用)。

    渲染唯一来源 WP-14d prompts.render_scope_section(经 14a 交付);
    写入经 WP-14a Engagement.update_scope_section(markers 间原子重写,
    容错附加恢复)。sha256=scope 文件字节 sha256(与 file 流 meta 同口径;
    ``digest`` 由调用方经单次读盘算好传入,R02 不二次读盘);
    frozen_at=写入时刻(resume 对账完成时为幂等重写,仅信息面)。
    """
    section = render_scope_section(
        scope.rules,
        source=scope_source,
        sha256=digest,
        frozen_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    engagement.update_scope_section(section)


def _format_protected_boundary_error(exc: BoundaryError) -> str:
    """R29-AC02:对受支持环境/路径不满足的拒绝给出与 doctor 一致的中文处置。"""
    message = f"[错误] protected 执行边界创建失败:{exc};未回退 legacy"
    if isinstance(exc, ExecutionUnsupportedError):
        return f"{message};处置:{protected_remediation(str(exc))}"
    return message


async def _cmd_run(args: argparse.Namespace, backend_factory: BackendFactory) -> int:
    try:
        validate_workdir_pair(
            getattr(args, "workdir", None), getattr(args, "workdir_parent", None)
        )
        _resolve_execution_mode(args)
        callback_ports = _resolve_callback_ports(args)
        pinned_hosts = _resolve_pinned_hosts(args)
        targets, instruction = _load_targets_and_instruction(args)
    except (ConfigError, ValueError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    objective = _synthesize_objective(
        getattr(args, "objective", ""), targets, instruction
    )
    if not objective:
        print(
            "[错误] headless 执行至少需要 --target/-t、"
            "--instruction 或 --objective 之一",
            file=sys.stderr,
        )
        return EXIT_USAGE
    args.objective = objective
    resolve_backend_args(args)  # P1-1:flag > env > profile > 内置默认,就地回填
    if getattr(args, "scope_text", None) is not None:
        return await _cmd_run_nl(
            args,
            backend_factory,
            targets=targets,
            instruction=instruction,
            callback_ports=callback_ports,
            pinned_hosts=pinned_hosts,
        )

    scope: Scope | None = None
    scope_bytes: bytes | None = None
    scope_digest: str | None = None
    scope_source: str | None = None
    host_bindings: tuple[HostBinding, ...] = ()
    allow_url_ip_hosts = False
    host_bindings_source = ""
    if args.scope:
        try:
            # R02 单次读盘绑定:parse/meta/审计/动态段共用同一份字节与其 sha256
            scope, scope_bytes, scope_digest = _read_scope_bytes(args.scope)
            scope_source = str(args.scope)
        except (OSError, ValueError) as exc:
            print(f"[错误] scope 加载失败: {exc}", file=sys.stderr)
            return EXIT_USAGE
    elif args.execution_mode == "protected":
        try:
            scope, scope_source, scope_bytes, scope_digest = (
                _scope_from_protected_targets(targets)
            )
        except ConfigError as exc:
            print(f"[错误] {exc}", file=sys.stderr)
            return EXIT_USAGE

    if args.execution_mode == "protected" and scope is not None:
        try:
            host_bindings, allow_url_ip_hosts, host_bindings_source = (
                _confirm_protected_host_bindings(
                    scope,
                    pinned_hosts=pinned_hosts,
                    callback_ports=callback_ports,
                )
            )
        except ConfigError as exc:
            print(f"[错误] {exc}", file=sys.stderr)
            return EXIT_USAGE
        except BoundaryError as exc:
            print(_format_protected_boundary_error(exc), file=sys.stderr)
            return EXIT_ERROR

    pre_intent = parse_objective_intent(
        args.objective,
        targets=targets,
        instruction=instruction,
        guard_enabled=scope is not None,
        execution_mode=args.execution_mode,
    )
    if not _confirm_intent_gate(
        pre_intent,
        interactive=sys.stdin.isatty() and sys.stdout.isatty(),
    ):
        print("[intent] 操作员取消执行。", file=sys.stderr)
        return EXIT_USAGE

    try:
        fallback = _resolve_fallback_target(args, backend_factory)
        backend = backend_factory(args)
        _save_profile_if_requested(args)  # 装配成功才落盘:坏配置/坏名不留痕
    except ConfigError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        engagement = _create_engagement(
            args,
            scope_bytes=scope_bytes,
            targets=targets,
            instruction=instruction,
            guard_mode="scope_guard" if scope is not None else "target_only",
        )
    except (OSError, ValueError) as exc:
        print(f"[错误] engagement 目录创建失败: {exc}", file=sys.stderr)
        await backend.aclose()
        return EXIT_USAGE
    lock = _acquire_lock_or_report(engagement)
    if lock is None:
        engagement.close()
        await backend.aclose()  # R03:file 流锁拒绝路径补齐后端关闭(对齐 NL 流)
        return EXIT_USAGE  # AC07:第二写者拒绝
    runtime = _Runtime(engagement=engagement, backend=backend, lock=lock)
    driven = False
    try:
        # R02:start 置 active(幂等复开 closed 目录时清 closed_at)
        engagement.mark_active()
        print(
            f"[run] engagement={engagement.paths.root} backend={args.backend}",
            flush=True,
        )
        if scope is not None and scope_source is not None:
            print(
                f"[scope] {len(scope.rules)} 条规则已加载({scope_source});"
                "越界命令将被护栏拒绝并记审计",
                flush=True,
            )
        try:
            _assemble_runtime(
                args,
                runtime=runtime,
                scope=scope,
                scope_source=scope_source,
                scope_digest=scope_digest,
                backend=backend,
                observer=_CliObserver(),
                targets=targets,
                instruction=instruction,
                fallback=fallback,
                callback_ports=callback_ports,
                host_bindings=host_bindings,
                allow_url_ip_hosts=allow_url_ip_hosts,
                host_bindings_source=host_bindings_source,
            )
        except BoundaryError as exc:
            print(_format_protected_boundary_error(exc), file=sys.stderr)
            return EXIT_ERROR
        if scope is not None and scope_source is not None and scope_digest is not None:
            if args.scope:
                # Q8:file 流装配后补确认记录(与 scope_loaded 相邻、run_started 之前)
                _append_file_scope_confirm(
                    runtime.audit, scope, scope_source, scope_digest
                )
            # D6 写入点①:装配时落动态段
            _write_scope_section(engagement, scope, scope_source, scope_digest)
        driven = True
        return await _drive(runtime, objective=args.objective)
    finally:
        if not driven:
            # 装配中途失败:_drive 未接管,同一关闭面收口(R03;句柄随建随挂)
            report = await close_run(runtime, run_id="cli", reason="装配失败")
            _report_cleanup_pending(report)


async def _cmd_run_nl(
    args: argparse.Namespace,
    backend_factory: BackendFactory,
    *,
    targets: Sequence[str] = (),
    instruction: str = "",
    callback_ports: tuple[int, ...] = (),
    pinned_hosts: Mapping[str, tuple[Any, ...]] | None = None,
) -> int:
    """run --scope-text:NL 一次性编译 → 自动冻结 → 装配(headless 非交互,Q6)。

    顺序(规格钉死):后端装配(ConfigError → 2 照旧)→ 建/开 engagement
    (args.scope=None → meta["scope"]=None)→ W14b-1 已冻结拒绝 → 自建
    AuditLog → compile_scope(D7 llm_exchange_meta 由编译器现场落,含失败
    路径,本侧不重复)→ ScopeCompileError → rc 2 无重试(W14b-4)→
    freeze_scope(D13 写序在 14a 内部,OSError → rc 1)→ 关自建 audit →
    canonical 全文上屏 → _assemble_runtime(scope_loaded 落链)→ _drive。
    链上顺序:llm_exchange_meta → scope_confirmed → scope_loaded(D9 同构)。
    """
    try:
        fallback = _resolve_fallback_target(args, backend_factory)
        backend = backend_factory(args)
        _save_profile_if_requested(args)  # 装配成功才落盘:坏配置/坏名不留痕
    except ConfigError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        engagement = _create_engagement(
            args,
            targets=targets,
            instruction=instruction,
            guard_mode="scope_guard",
        )
    except (OSError, ValueError) as exc:
        print(f"[错误] engagement 目录创建失败: {exc}", file=sys.stderr)
        await backend.aclose()
        return EXIT_USAGE
    lock = _acquire_lock_or_report(engagement)
    if lock is None:
        engagement.close()
        await backend.aclose()
        return EXIT_USAGE  # AC07:第二写者拒绝
    runtime = _Runtime(engagement=engagement, backend=backend, lock=lock)
    driven = False
    try:
        # W14b-1:同目录已有冻结 scope → 拒绝(headless 无换 scope 通道,fail-closed)
        if engagement.metadata().get("scope") is not None:
            print(
                "[错误] 该 engagement 目录已有冻结 scope;headless 无换 scope 通道,"
                "请换 --workdir 或另建 engagement",
                file=sys.stderr,
            )
            return EXIT_USAGE
        budget = _budget_from_args(args)
        audit = AuditLog(engagement.paths.audit_jsonl)
        try:
            compilation = await compile_scope(
                args.scope_text, backend, audit=audit, budget=budget
            )
        except ScopeCompileError as exc:
            print(f"[错误] scope 编译失败: {exc}", file=sys.stderr)
            audit.close()
            return EXIT_USAGE  # W14b-4:编译失败归 2,无进程内重试(Q6)
        host_bindings: tuple[HostBinding, ...] = ()
        allow_url_ip_hosts = False
        host_bindings_source = ""
        if args.execution_mode == "protected":
            try:
                host_bindings, allow_url_ip_hosts, host_bindings_source = (
                    _confirm_protected_host_bindings(
                        compilation.scope,
                        pinned_hosts=pinned_hosts or {},
                        callback_ports=callback_ports,
                    )
                )
            except ConfigError as exc:
                print(f"[错误] {exc}", file=sys.stderr)
                audit.close()
                return EXIT_USAGE
            except BoundaryError as exc:
                print(_format_protected_boundary_error(exc), file=sys.stderr)
                audit.close()
                return EXIT_ERROR
        try:
            scope_digest = freeze_scope(
                engagement, audit, compilation, source="nl", nl_text=args.scope_text
            )
        except OSError as exc:
            print(f"[错误] scope 冻结落盘失败: {exc}", file=sys.stderr)
            audit.close()
            return EXIT_ERROR  # 写盘故障归 1(W14b-4)
        audit.close()

        # scope.confirmed 文件名按 D1 硬编码(14a 未导出常量,一致性请求 3 声明);
        # resolve 口径与 freeze_scope 落 meta/payload 的 path 同串(一致性请求 4)。
        confirmed_path = (engagement.paths.root / "scope.confirmed").resolve()
        print(
            f"[run] engagement={engagement.paths.root} backend={args.backend}",
            flush=True,
        )
        # Q6 非交互自动确认的上屏面:canonical 全文([scope] 行 + 规则逐行)。
        print(
            f"[scope] 编译完成:{len(compilation.rules)} 条规则已冻结"
            f"({confirmed_path});越界命令将被护栏拒绝并记审计",
            flush=True,
        )
        for rule in compilation.rules:
            print(f"  {rule}", flush=True)
        if not compilation.rules:
            print("  (空——任何网络目标都会被拒)", flush=True)  # Q9 醒目行
        try:
            _assemble_runtime(
                args,
                runtime=runtime,
                scope=compilation.scope,
                scope_source=str(confirmed_path),
                scope_digest=scope_digest,
                backend=backend,
                observer=_CliObserver(),
                budget=budget,
                targets=targets,
                instruction=instruction,
                fallback=fallback,
                callback_ports=callback_ports,
                host_bindings=host_bindings,
                allow_url_ip_hosts=allow_url_ip_hosts,
                host_bindings_source=host_bindings_source,
            )
        except BoundaryError as exc:
            print(_format_protected_boundary_error(exc), file=sys.stderr)
            return EXIT_ERROR
        driven = True
        return await _drive(runtime, objective=args.objective)
    finally:
        if not driven:
            # 编译/冻结/装配失败:同一关闭面收口(R03;编译期自建 audit 已就地关)
            report = await close_run(runtime, run_id="cli", reason="装配失败")
            _report_cleanup_pending(report)


# ---------------------------------------------------------------------------
# resume
# ---------------------------------------------------------------------------


def _resume_preflight(args: argparse.Namespace):
    """CLI resume 适配器:调用共享 ``foam.tasks.prepare_resume`` 并将错误落 stderr。"""
    try:
        return prepare_resume(
            ResumeRequest(
                engagement_dir=args.engagement_dir,
                scope=getattr(args, "scope", None),
                objective=getattr(args, "objective", None),
                execution_mode=getattr(args, "execution_mode", "legacy"),
                recent_rounds=getattr(args, "recent_rounds", DEFAULT_RECENT_ROUNDS),
            )
        )
    except ResumePreflightError as exc:
        print(f"[错误] {exc.message}", file=sys.stderr)
        for line in exc.details:
            print(line, file=sys.stderr)
        return exc.exit_code


async def _cmd_resume(args: argparse.Namespace, backend_factory: BackendFactory) -> int:
    try:
        _resolve_execution_mode(args)
        callback_ports = _resolve_callback_ports(args)
        pinned_hosts = _resolve_pinned_hosts(args)
    except ConfigError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    resolve_backend_args(args)  # P1-1:与 run 同一条解析链,就地回填
    plan = _resume_preflight(args)
    if isinstance(plan, int):
        return plan
    engagement = plan.engagement
    lock = plan.lock
    scope = plan.scope
    scope_source = plan.scope_source
    scope_digest = plan.scope_digest
    objective = plan.objective
    briefing = plan.briefing
    record_count = plan.record_count
    targets = plan.targets
    instruction = plan.instruction
    runtime = _Runtime(engagement=engagement, lock=lock)
    driven = False
    try:
        host_bindings: tuple[HostBinding, ...] = ()
        allow_url_ip_hosts = False
        host_bindings_source = ""
        if args.execution_mode == "protected" and scope is not None:
            try:
                host_bindings, allow_url_ip_hosts, host_bindings_source = (
                    _confirm_protected_host_bindings(
                        scope,
                        pinned_hosts=pinned_hosts,
                        callback_ports=callback_ports,
                        prior_record=plan.prior_host_bindings,
                    )
                )
            except ConfigError as exc:
                print(f"[错误] {exc}", file=sys.stderr)
                return EXIT_USAGE
            except BoundaryError as exc:
                print(_format_protected_boundary_error(exc), file=sys.stderr)
                return EXIT_ERROR
        try:
            fallback = _resolve_fallback_target(args, backend_factory)
            backend = backend_factory(args)
            _save_profile_if_requested(args)  # 装配成功才落盘:坏配置/坏名不留痕
        except ConfigError as exc:
            print(f"[错误] {exc}", file=sys.stderr)
            return EXIT_USAGE
        runtime.backend = backend

        budget = _budget_from_args(args, plan.records)
        print(
            f"[resume] engagement={engagement.paths.root} backend={args.backend} "
            f"(历史 {record_count} 条审计记录,链完整;简报取最近 "
            f"{args.recent_rounds} 轮;{format_budget(budget.snapshot())})",
            flush=True,
        )
        print(f"[resume] {plan.prior_sessions_note}", flush=True)
        try:
            _assemble_runtime(
                args,
                runtime=runtime,
                scope=scope,
                scope_source=scope_source,
                scope_digest=scope_digest,
                backend=backend,
                observer=_CliObserver(),
                budget=budget,
                targets=targets,
                instruction=instruction,
                fallback=fallback,
                callback_ports=callback_ports,
                host_bindings=host_bindings,
                allow_url_ip_hosts=allow_url_ip_hosts,
                host_bindings_source=host_bindings_source,
            )
        except BoundaryError as exc:
            print(_format_protected_boundary_error(exc), file=sys.stderr)
            return EXIT_ERROR
        if args.scope and scope is not None and scope_digest is not None:
            # W14b-3:--scope 显式覆盖 = 命令行重新授权,与 run file 流同义补写
            # (Q8;plain resume 不补,确认计数不变)。R02 提交协议:确认记录
            # 落链后立即持久化 meta(绝对路径 + 提交标记)——E03 收口,再次
            # plain resume 始终恢复本次授权(AC01)。
            record = _append_file_scope_confirm(
                runtime.audit, scope, str(args.scope), scope_digest
            )
            engagement.commit_revision(
                scope={
                    "path": _absolute_scope_path(args.scope),
                    "sha256": scope_digest,
                },
                objective=args.objective or None,
                marker=record,
            )
        elif args.objective:
            marker = runtime.scope_loaded_record or runtime.target_declared_record
            if marker is not None:
                # R02:仅 --objective 覆盖——marker 指向本次装配的 scope_loaded/
                # target_declared 记录;目标文本的链上锚点是随后的 run_started,
                # 崩溃窗口由 reconcile_with_chain 从链重建(AC02)。
                engagement.commit_revision(objective=args.objective, marker=marker)
        driven = True
        return await _drive(runtime, objective=objective, interject=briefing)
    finally:
        if not driven:
            # 后端装配/装配失败:同一关闭面收口(R03;engagement 与锁在此释放)
            report = await close_run(runtime, run_id="cli", reason="装配失败")
            _report_cleanup_pending(report)


# ---------------------------------------------------------------------------
# replay / report / verify / tui
# ---------------------------------------------------------------------------


def _cmd_replay(args: argparse.Namespace) -> int:
    """先校验哈希链;链断报断点 seq 并中止,链完整才只读重放。"""
    root = Path(args.engagement_dir)
    if not root.is_dir():
        print(f"[错误] engagement 目录不存在:{root}", file=sys.stderr)
        return EXIT_USAGE
    audit_path = root / "audit.jsonl"
    if not audit_path.is_file():
        print(
            f"[错误] 缺 audit.jsonl:{root} 下没有审计链,无可回放内容",
            file=sys.stderr,
        )
        return EXIT_USAGE

    problems = chain_errors(audit_path)
    if problems:
        brk = find_chain_break(audit_path)
        print("[错误] 审计链校验未通过,中止回放:", file=sys.stderr)
        print(f"  {brk.describe() if brk else problems[0]}", file=sys.stderr)
        if len(problems) > 1:
            print(f"  (共 {len(problems)} 处问题,仅报首个断点)", file=sys.stderr)
        return EXIT_ERROR

    records = read_records(audit_path)
    print(f"[replay] {root}:审计链完整,{len(records)} 条记录,只读回放:")
    for line in format_timeline(records):
        print(line)
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace, *, dotenv) -> int:
    result = collect_doctor(args, dotenv=dotenv)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(result.render_human(), end="")
    return result.exit_code


def _cmd_status(args: argparse.Namespace) -> int:
    root = Path(args.engagement_dir)
    if not root.is_dir():
        print(redact(f"[错误] engagement 目录不存在:{root}"), file=sys.stderr)
        return EXIT_USAGE
    try:
        recognized = (root / "engagement.json").is_file() or (
            root / "audit.jsonl"
        ).is_file()
    except OSError:
        recognized = True  # 无权限不是用法错误;交给 status 只读降级为 unknown
    if not recognized:
        print(
            redact(
                f"[错误] {root} 不是 engagement 目录"
                "(缺 engagement.json 与 audit.jsonl)"
            ),
            file=sys.stderr,
        )
        return EXIT_USAGE
    result = collect_status(root)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(result.render_human(), end="")
    return result.exit_code


def _cmd_verify(args: argparse.Namespace) -> int:
    """R09:只读核验 engagement 证据完整性(chain/files/references/coverage)。

    退出码(决策 1 冻结):0=全部通过且无未知项;1=已确认不一致;
    2=输入/使用错误(目录不存在/非 engagement);3=证据不足或运行未完成
    (无 fail 但存在 unknown/pending)。人读默认 stdout,--json 上 stdout
    (同一 VerifyResult 两种渲染,AC07);错误一律 stderr。
    """
    root = Path(args.engagement_dir)
    if not root.is_dir():
        print(f"[错误] engagement 目录不存在:{root}", file=sys.stderr)
        return EXIT_USAGE
    if not (root / "engagement.json").is_file() and not (
        root / "audit.jsonl"
    ).is_file():
        print(
            f"[错误] {root} 不是 engagement 目录"
            "(缺 engagement.json 与 audit.jsonl)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    result = verify_engagement(root)
    if args.json:
        print(json.dumps(result_to_dict(result), ensure_ascii=False, indent=2))
    else:
        print(render_human(result), end="")
    return {"pass": EXIT_OK, "fail": EXIT_ERROR}.get(result.overall, EXIT_UNKNOWN)


def _atomic_write_report(out_path: Path, text: str) -> None:
    """报告原子导出:同目录临时文件写完后 os.replace(R04-AC05/D5)。

    任何失败(建临时文件/写盘/替换)都清理临时文件——已有报告逐字节不动,
    不留貌似完整的半成品;目标目录不存在时 mkstemp 抛 OSError,归退出码 2。
    """
    fd, tmp_name = tempfile.mkstemp(
        dir=out_path.parent, prefix=out_path.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, out_path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _cmd_report(args: argparse.Namespace) -> int:
    root = Path(args.engagement_dir)
    if not root.is_dir():
        print(f"[错误] engagement 目录不存在:{root}", file=sys.stderr)
        return EXIT_USAGE
    try:
        text = build_report(root, redact=args.redact)
    except Exception as exc:
        # R04(D4):生成失败(分页空页/快照被破坏/读取故障等)→ rc 1,
        # 目标文件不动,不产出貌似完整的报告;此前异常未捕获直接抛栈。
        print(f"[错误] 报告生成失败: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.out:
        out_path = Path(args.out)
        try:
            _atomic_write_report(out_path, text)
        except OSError as exc:
            print(f"[错误] 报告写入失败: {exc}", file=sys.stderr)
            return EXIT_USAGE
        # D4:成功提示只在原子替换完成之后
        if args.redact:
            # R08(AC05):脱敏分享视图——提示口径与内容一致,不谎称含全值;
            # 评审收口:明示其余章节未脱敏,不误导「整篇可安全外发」
            print(
                f"[report] 已写入 {out_path}(凭证节已脱敏;其余章节未脱敏,"
                "外发前审阅全文)",
                flush=True,
            )
        else:
            print(f"[report] 已写入 {out_path}(含凭证全值,按红线处理)", flush=True)
    else:
        print(text)
    return EXIT_OK


_KNOWN_SUBCOMMANDS = frozenset(
    {"run", "resume", "replay", "report", "verify", "doctor", "status", "tui"}
)


def _cmd_tui(args: argparse.Namespace) -> int:
    """TUI 入口接线(WP-09 定案):入口约定 foam.tui.app:main(args)。

    ImportError 兜底为合理防御(2026-09-11 注):TUI 已交付,此处失败意味
    textual 依赖缺失或安装损坏,按可行动指引报错。
    """
    if getattr(args, "fallback_profile", None):
        print(
            "[错误] --fallback-profile 仅适用于 CLI/headless 模式(run/resume/-n);"
            "TUI 请直接在运行期使用 /model @<profile> 手动切换",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        from foam.tui.app import main as tui_main
    except ImportError:
        print(
            "[错误] TUI 模块不可导入:foam.tui.app 加载失败"
            "(textual 依赖缺失或安装损坏)。\n"
            "处置:重装本项目及其依赖(如 pip install --force-reinstall .),"
            "确认 textual 可导入后重试。\n"
            f"当前可用:`{__app_name__.lower()} -n` 或 "
            f"`{__app_name__.lower()} run` 的 headless 模式。",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        validate_tui_workdir_args(
            getattr(args, "workdir", None), getattr(args, "workdir_parent", None)
        )
        _resolve_execution_mode(args)
        _resolve_callback_ports(args)
        _resolve_pinned_hosts(args)
        targets, instruction = _load_targets_and_instruction(args)
    except (ConfigError, ValueError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    args.targets = targets
    args.instruction = instruction
    # P1-1:同一解析链就地回填(app.py 零改动,经 args 自然生效)。
    resolve_backend_args(args)
    # Fix-4(坏配置不落盘):--save-profile 落盘前先 _build_backend 预检——
    # 构造即读 key env,ConfigError(缺 key/缺 base_url/坏 profile 名)在此
    # 提前暴露,与 run/resume 口径拉齐;预检成功才保存。该构造无副作用
    # (不发起网络,httpx 客户端首请求才建连),TUI 内装配会自行再构造;
    # 预检产物随即关停,不带进 TUI。
    try:
        preflight = _build_backend(args)
        _save_profile_if_requested(args)
    except ConfigError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return EXIT_USAGE
    asyncio.run(preflight.aclose())
    return int(tui_main(args))


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------


def main(
    argv: Sequence[str] | None = None, *, backend_factory: BackendFactory | None = None
) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if raw_args and raw_args[0] in _KNOWN_SUBCOMMANDS:
        args = parser.parse_args(raw_args)
    elif raw_args in (["-h"], ["--help"], ["--version"]):
        args = parser.parse_args(raw_args)
    else:
        root_parser = _build_root_launch_parser()
        args = root_parser.parse_args(raw_args)
        args.command = "run" if args.non_interactive else "tui"
    # P1-1:只读加载 ./.env(永不写它,红线)。只上屏键名,值绝不上屏;
    # 畸形行中文警告(带行号)走 stderr;文件不存在静默。
    # R09/R13:verify/doctor/status 的 stdout 预留给结果(--json 时必须纯
    # JSON),[config] 注入注记改道 stderr;其余命令形态不变。
    injected, dotenv_warnings = load_dotenv(Path.cwd() / ".env")
    for warning in dotenv_warnings:
        message = f"[config] .env {warning}"
        if args.command in ("doctor", "status"):
            message = redact(message)
        print(message, file=sys.stderr)
    if injected:
        message = f"[config] .env 注入 {len(injected)} 个变量:{', '.join(injected)}"
        if args.command in ("doctor", "status"):
            message = redact(message)
        print(
            message,
            file=sys.stderr
            if args.command in ("verify", "doctor", "status")
            else sys.stdout,
            flush=True,
        )
    factory = backend_factory or _build_backend
    if args.command in ("run", "resume"):
        try:
            if args.command == "run":
                return asyncio.run(_cmd_run(args, factory))
            return asyncio.run(_cmd_resume(args, factory))
        except KeyboardInterrupt:
            return EXIT_KILLED
    if args.command == "replay":
        return _cmd_replay(args)
    if args.command == "report":
        return _cmd_report(args)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "doctor":
        return _cmd_doctor(args, dotenv=(injected, dotenv_warnings))
    if args.command == "status":
        return _cmd_status(args)
    if args.command == "tui":
        return _cmd_tui(args)
    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
