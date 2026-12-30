"""run 级运行时资源所有权与统一关闭(R03)。

CLI/TUI 共享同一关闭服务 :func:`close_run`——修复前各入口各自为战(CLI
``_drive`` finally、TUI ``_cleanup_resources`` 顺序还倒挂:先关审计后收割),
后台 job 在 finished/error/cancel 路径无人收割(E04)。

固定顺序(D5):

1. **收割本 run 进程**:``bash.aclose()`` → ``session.aclose()``(各自幂等、
   各自有总上界;loop 收尾已先收割时此处为幂等空转)。收割阶段总上界 =
   两层上界之和(文档化约定,单层见 tools/bash.py、tools/session.py 的
   ``CLOSE_REAP_TIMEOUT_SECONDS``)。
2. **清理执行边界**(R11):后台完成事件排空后清理 boundary；legacy 无此步。
3. **关闭索引/状态**:state(StateTool 的 Index 连接)→ engagement(含其
   懒加载 Index)。
4. **关闭审计**(永远最后:终态记录必须先于它落链;loop 在调用本服务前
   已写妥 run_finished)。
5. **关闭后端**(httpx 连接等)。
6. **写终态心跳**(R13-C;失败记报告但不改变 run 结果)。
7. **释放单写者锁**(R02/R28;未持锁的 run 其 lock 为 None)。

任一步失败如实记入返回报告(``cleanup_status="partial"`` +
``remaining_resources``/``errors``),**不跳过后续步骤**(AC06);全程幂等,
二次调用短路返回首次结果对象(AC04)。停止派发由两层承担:loop 终态置
``_dispatch_stopped``(主闸),工具层 aclose 后拒绝新命令/新会话(兜底)。
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any


@dataclass
class RunRuntime:
    """一次 run 的资源句柄集(全部可选:装配中途失败也走同一关闭面)。

    CLI 的 ``_Runtime`` 与 TUI 的 run 装配共用本结构;``loop`` 只作引用
    (派发停止由 loop 自己落,本服务不反向调用)。
    """

    bash: Any = None  # BashTool
    session: Any = None  # SessionTool
    orchestrator: Any = None  # R36-B SubagentOrchestrator
    event_bus: Any = None  # R34-B/R36 EventBus
    browser: Any = None  # R37-B BrowserTool(可选 Playwright 插件)
    http_proxy: Any = None  # R37-A HttpEvidenceProxy
    boundary: Any = None  # R11 NetworkBoundary;None = legacy
    state: Any = None  # StateTool
    engagement: Any = None  # Engagement
    audit: Any = None  # AuditLog
    backend: Any = None  # LLMBackend
    lock: Any = None  # EngagementLock(R02/R28;未持锁时为 None)
    heartbeat: Any = None  # HeartbeatWriter(R13-C;关闭时写 closed)
    loop: Any = None  # AgentLoop(引用;不由本服务驱动)
    closed: bool = False
    close_result: dict[str, Any] | None = None
    _close_task: asyncio.Task | None = None


async def close_run(
    runtime: RunRuntime,
    *,
    run_id: str = "",
    reason: str = "",
    drain: Callable[[], Awaitable[Any]] | None = None,
) -> dict[str, Any]:
    """统一关闭入口;固定顺序(见模块 docstring),全程幂等且并发安全。

    ``run_id``/``reason`` 只进返回报告,供入口层(CLI stderr / TUI 通知)
    展示;本服务不写审计——终态记录由 loop 在收割后、本调用前落链(D6)。
    返回 ``{cleanup_status, remaining_resources, errors, run_id, reason}``。

    R06:``drain`` 为可选的后台终态事件排空回调(loop.drain_job_exits),
    在收割步骤后、state.close 前 await(异常记 errors,不跳后续);未显式
    传入时从 ``runtime.loop`` 兜底获取(CLI/TUI 调用点不改,见 R06 §7)。
    loop 的 ``_finish`` 已排空时此处为幂等空转。

    幂等(AC04):完成后二次调用短路返回首次结果对象。并发安全:首个调用
    把关闭体建成共享任务,并发调用方 shield 等待同一任务(TUI 的
    ``action_quit`` 超时与 ``_run_to_end`` 收尾可能同时到达);调用方被
    取消不中断共享关闭(与 loop 收割的 shield 语义一致)。
    """
    if runtime.close_result is not None:
        return runtime.close_result
    if runtime._close_task is None:
        runtime._close_task = asyncio.ensure_future(
            _close_run_impl(runtime, run_id=run_id, reason=reason, drain=drain)
        )
    return await asyncio.shield(runtime._close_task)


async def _close_run_impl(
    runtime: RunRuntime,
    *,
    run_id: str,
    reason: str,
    drain: Callable[[], Awaitable[Any]] | None,
) -> dict[str, Any]:
    runtime.closed = True  # 关闭开始即置位(runtime_closed 读取面;单任务执行)
    remaining: list[dict[str, Any]] = []
    errors: list[str] = []

    # 1. 收割子代理池、本 run 进程、可选浏览器与代理(各自有界;幂等)
    for label, tool in (
        ("orchestrator", runtime.orchestrator),
        ("bash", runtime.bash),
        ("session", runtime.session),
        ("browser", runtime.browser),
        ("http_proxy", runtime.http_proxy),
    ):
        if tool is None:
            continue
        try:
            report = await tool.aclose()
        except Exception as exc:
            errors.append(f"{label} 收割异常: {exc!r}")
            continue
        if report:  # 旧式 None 返回(测试桩)按 ok 处理
            remaining.extend(report.get("remaining_resources", []))
            errors.extend(report.get("errors", []))

    # 1.5 R06:排空后台终态事件消费(收割后、关索引前;drain 内已自清接线)
    drain_fn = drain
    if drain_fn is None and runtime.loop is not None:
        drain_fn = getattr(runtime.loop, "drain_job_exits", None)
    if drain_fn is not None:
        try:
            await drain_fn()
        except Exception as exc:
            errors.append(f"job_exit 排空异常: {exc!r}")

    # 1.75 R11:工具与完成事件收割后清理 boundary;失败不跳过后续关闭。
    if runtime.boundary is not None:
        try:
            report = await asyncio.to_thread(runtime.boundary.aclose)
        except Exception as exc:
            errors.append(f"boundary 清理异常: {exc!r}")
            report = None
        if report:
            remaining.extend(report.get("remaining_resources", []))
            errors.extend(report.get("errors", []))

    # 2. 关闭索引/状态
    if runtime.state is not None:
        try:
            runtime.state.close()
        except Exception as exc:
            errors.append(f"state 关闭异常: {exc!r}")
    if runtime.engagement is not None:
        try:
            runtime.engagement.close()
        except Exception as exc:
            errors.append(f"engagement 关闭异常: {exc!r}")

    # 3. 审计永远最后关闭(终态记录须先落链;修复 CLI 先关审计后收割的倒挂)
    if runtime.audit is not None:
        try:
            runtime.audit.close()
        except Exception as exc:
            errors.append(f"audit 关闭异常: {exc!r}")

    if runtime.event_bus is not None:
        try:
            runtime.event_bus.close()
        except Exception as exc:
            errors.append(f"event_bus 关闭异常: {exc!r}")

    # 4. 关闭后端(含 R21-C 运行期 fallback 切换后的活动后端与已退休旧后端,按对象去重)
    backends: list[Any] = []
    seen_backends: set[int] = set()
    candidates: list[Any] = [runtime.backend]
    if runtime.loop is not None:
        candidates.append(getattr(runtime.loop, "backend", None))
        candidates.extend(getattr(runtime.loop, "retired_backends", ()) or ())
    for backend in candidates:
        if backend is None or id(backend) in seen_backends:
            continue
        seen_backends.add(id(backend))
        backends.append(backend)
    for backend in backends:
        try:
            await backend.aclose()
        except Exception as exc:
            errors.append(f"backend 关闭异常: {exc!r}")

    # 5. 写终态心跳;失败如实记清理报告,不改变 run 结果
    if runtime.heartbeat is not None:
        try:
            error = await runtime.heartbeat.aclose()
            if error:
                errors.append(f"心跳收尾异常: {error}")
        except Exception as exc:
            errors.append(f"心跳收尾异常: {exc!r}")

    # 6. 释放单写者锁(R28 顺序不变:心跳先于锁)
    if runtime.lock is not None:
        try:
            runtime.lock.release()
        except Exception as exc:
            errors.append(f"锁释放异常: {exc!r}")

    result: dict[str, Any] = {
        "cleanup_status": "partial" if (remaining or errors) else "ok",
        "remaining_resources": remaining,
        "errors": errors,
        "run_id": run_id,
        "reason": reason,
    }
    runtime.close_result = result
    return result


def merge_cleanup_reports(
    *reports: dict[str, Any] | None,
) -> dict[str, Any]:
    """合并多次收割/收尾清理报告(保留所有 partial/remaining/errors,R18)。

    一旦任一来源为 ``partial`` 或合并后仍有 ``remaining_resources``/``errors``,
    结果必为 ``partial``——即使后续幂等 ``aclose()`` 返回 ``ok`` 也不掩盖首次失败。
    """
    present = [report for report in reports if report is not None]
    if not present:
        return {
            "cleanup_status": "unknown",
            "remaining_resources": [],
            "errors": [],
        }
    remaining: list[dict[str, Any]] = []
    seen_remaining: set[tuple[Any, ...]] = set()
    errors: list[str] = []
    seen_errors: set[str] = set()
    partial_flag = False
    for report in present:
        if report.get("cleanup_status") == "partial":
            partial_flag = True
        for item in report.get("remaining_resources") or ():
            key = (
                item.get("kind"),
                item.get("job_id"),
                item.get("session_id"),
                item.get("pid"),
            )
            if key not in seen_remaining:
                seen_remaining.add(key)
                remaining.append(dict(item))
        for err in report.get("errors") or ():
            err_str = str(err)
            if err_str and err_str not in seen_errors:
                seen_errors.add(err_str)
                errors.append(err_str)
    status = "partial" if (partial_flag or remaining or errors) else "ok"
    return {
        "cleanup_status": status,
        "remaining_resources": remaining,
        "errors": errors,
    }


def cleanup_warning_text(result: dict[str, Any]) -> str | None:
    """cleanup_pending 展示面(D2):partial 时给中文警示行,否则 None。

    AC06:清理失败必须可见,不得呈现「全部完成」。CLI 上 stderr、TUI 上
    叙述流通知,共用这个文本;退出码契约不变(不由本函数干预)。
    """
    if result.get("cleanup_status") != "partial":
        return None
    parts = ["清理未全部完成(cleanup_pending)"]
    remaining = result.get("remaining_resources") or []
    if remaining:
        desc = ", ".join(
            "{}:{}(pid {})".format(
                r.get("kind", "?"),
                r.get("job_id") or r.get("session_id") or "?",
                r.get("pid", "?"),
            )
            for r in remaining
        )
        parts.append(f"上界内未收割 {len(remaining)} 项:{desc}")
    errors = result.get("errors") or []
    if errors:
        parts.append("异常:" + ";".join(str(e)[:200] for e in errors))
    parts.append("请人工核查残留进程")
    return ";".join(parts)
