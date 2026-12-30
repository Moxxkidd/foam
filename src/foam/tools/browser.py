"""R37-B: 可选 Playwright 无头浏览器与无头证据截图插件。

设计要点:
- 核心包零重依赖: 绝不将 Playwright 加入核心必选依赖, 模块顶层不导入 playwright;
  通过 :func:`probe_playwright` 运行时动态探测可用性, 未安装时平稳降级不影响启动;
- 统一授权边界与防绕过: 导航入口、Playwright 路由拦截器 (``context.route``)
  与响应 3xx 监听均实时过同一 :func:`foam.tools.http_proxy.check_url_in_scope`,
  严防 ``file://``、越界域/IP、云元数据 IP 与 302 重定向 SSRF;
- ``protected`` 边界不可绕过: 传入非空 ``boundary`` 时 fail-closed 拒绝在宿主机
  启动无头浏览器, 绝不逃逸隔离 netns;
- 脱敏与证据闭环: DOM/Console/网络摘要全量脱敏, 无头截图原子落盘(0600)至
  ``evidence/attachments/screenshots/`` 并以 ``kind="screenshot_headless"``
  登记 sha256 写入 ``evidence_attachments``(为 v0.6.0 ``screenshot_gui`` 预留
  同一表结构), 自动纳入 ``foam verify`` 篡改核验;
- 零残留进程组收割: ``aclose()`` 有界关闭 page/context/browser/playwright 并
  统一向追踪的浏览器进程组发信号收割, 绝不遗留孤儿 Chromium 进程。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import importlib.util
import logging
import os
import re
import signal
import tempfile
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from foam.events import LEVEL_MILESTONE, LEVEL_TOOL_ACTIVITY, redact_text
from foam.guard.audit import KIND_BROWSER_DENIED
from foam.guard.scope import Scope
from foam.tools.http_proxy import (
    UrlScopeDecision,
    check_url_in_scope,
    redact_headers,
    redact_url_for_evidence,
)

if TYPE_CHECKING:
    from foam.events import EventBus
    from foam.guard.audit import AuditLog
    from foam.state.index import Index

logger = logging.getLogger(__name__)

#: 关闭与收割浏览器进程组的总超时上界(秒)。
CLOSE_REAP_TIMEOUT_SECONDS = 5.0
#: DOM/文本抓取的默认字符上限(防灌爆 LLM 上下文)。
DEFAULT_INSPECT_MAX_CHARS = 16_000
#: 最大保留 console 与网络记录条数。
_MAX_EVENT_LOGS = 200
#: 安全文件名标签正则。
_SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._-]+")
#: Console/DOM 文本中的常见内联敏感键值(防 token=/password: 等明文泄露)。
_INLINE_SECRET_KV_RE = re.compile(
    r"(\b(?:token|api_key|apikey|access_token|refresh_token|auth_token|"
    r"session_token|secret|password|passwd|pwd)\s*[:=]\s*)([^\s'\"<>;&,]+)",
    re.IGNORECASE,
)


def _redact_browser_text(text: str) -> str:
    cleaned = redact_text(text)
    return _INLINE_SECRET_KV_RE.sub(r"\1<REDACTED>", cleaned)
#: 允许的交互动作白名单。
ALLOWED_INTERACT_ACTIONS = frozenset(
    {"click", "fill", "type", "select", "press", "wait_for"}
)
#: 允许的等待状态白名单。
ALLOWED_WAIT_UNTIL = frozenset({"load", "domcontentloaded", "networkidle", "commit"})

#: LLM 工具 Schema(provider 中立)。
BROWSER_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "browser_navigate",
        "description": (
            "使用可选 Playwright 无头浏览器导航至授权目标 URL(SPA/现代 Web 专用)。"
            "导航 URL、子资源与 3xx 重定向目标均实时过同一授权 scope 与云元数据"
            "防线,越界请求自动拦截并记审计。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "目标 http/https URL(须在授权范围内)。",
                },
                "wait_until": {
                    "type": "string",
                    "enum": ["load", "domcontentloaded", "networkidle", "commit"],
                    "default": "domcontentloaded",
                    "description": "页面就绪等待条件。",
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 500,
                    "maximum": 60000,
                    "default": 15000,
                    "description": "导航超时毫秒数。",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_interact",
        "description": (
            "在当前无头浏览器页面执行确定性交互动作(click/fill/type/select/"
            "press/wait_for),用于驱动 SPA 表单、登录流与前端交互。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["click", "fill", "type", "select", "press", "wait_for"],
                    "description": "交互动作类型。",
                },
                "selector": {
                    "type": "string",
                    "description": "CSS/Playwright 元素选择器。",
                },
                "value": {
                    "type": "string",
                    "description": "fill/type/select 使用的输入值。",
                },
                "key": {
                    "type": "string",
                    "description": "press 动作使用的按键名(如 Enter)。",
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 500,
                    "maximum": 60000,
                    "default": 10000,
                    "description": "元素等待与交互超时毫秒数。",
                },
            },
            "required": ["action", "selector"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_inspect",
        "description": (
            "抓取当前页面的脱敏 DOM/可见文本、Console 消息与网络请求摘要。"
            "所有敏感头与凭据均已自动脱敏,输出按 max_chars 截断。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "include_dom": {
                    "type": "boolean",
                    "default": True,
                    "description": "是否包含当前页面 HTML 与可见文本摘要。",
                },
                "selector": {
                    "type": "string",
                    "description": "可选:仅抓取指定 CSS 选择器对应的局部 DOM/文本。",
                },
                "include_console": {
                    "type": "boolean",
                    "default": True,
                    "description": "是否包含已捕获的浏览器 Console 日志。",
                },
                "include_network": {
                    "type": "boolean",
                    "default": True,
                    "description": "是否包含已脱敏的页面网络请求/响应摘要。",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": 256,
                    "maximum": 65536,
                    "default": DEFAULT_INSPECT_MAX_CHARS,
                    "description": "DOM 文本截断字符上限。",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_screenshot",
        "description": (
            "捕获当前页面(或先安全导航至指定 URL)的无头证据截图 PNG,"
            "0600 原子落盘至 evidence/attachments/screenshots/ 并计算 sha256 "
            "写入 evidence_attachments(kind='screenshot_headless')。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "label": {
                    "type": "string",
                    "description": "可选文件名标签(如 sqli-login)。",
                },
                "url": {
                    "type": "string",
                    "description": "可选:截图前先导航至此 URL(须过 scope 校验)。",
                },
                "selector": {
                    "type": "string",
                    "description": "可选:仅截取匹配选择器的元素。",
                },
                "full_page": {
                    "type": "boolean",
                    "default": True,
                    "description": "是否截取整页(未指定 selector 时生效)。",
                },
                "finding_kind": {
                    "type": "string",
                    "enum": ["vuln", "cred", "host", "loot", "task"],
                    "description": "可选:关联发现类型。",
                },
                "finding_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "可选:关联发现正整数 ID(与 finding_kind 同用)。",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
]

TOOL_SCHEMAS = BROWSER_TOOL_SCHEMAS


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _atomic_write_bytes_0600(path: Path, data: bytes) -> None:
    """0600 原子写二进制产物(截图 PNG);失败清理临时文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=path.name + ".", suffix=".tmp"
    )
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class BrowserAvailability:
    """Playwright 可选插件运行时探测结果。"""

    available: bool
    reason: str = ""
    engine: str = "chromium"


def probe_playwright(
    *,
    spec_finder: Callable[[str], Any] | None = None,
) -> BrowserAvailability:
    """零副作用动态探测 Playwright 是否已安装(不导入重依赖)。"""
    finder = spec_finder or importlib.util.find_spec
    try:
        base_spec = finder("playwright")
        if base_spec is None:
            return BrowserAvailability(
                available=False,
                reason=(
                    "未检测到可选插件 playwright(核心包零重依赖;"
                    "可按需安装 playwright 后启用无头浏览器与截图)"
                ),
            )
        async_spec = finder("playwright.async_api")
        if async_spec is None:
            return BrowserAvailability(
                available=False,
                reason="检测到 playwright 但缺少 playwright.async_api 模块",
            )
    except (ImportError, ModuleNotFoundError, ValueError) as exc:
        return BrowserAvailability(
            available=False,
            reason=f"探测 playwright 失败: {exc}",
        )
    return BrowserAvailability(available=True, reason="ready")


def is_playwright_available(
    *,
    spec_finder: Callable[[str], Any] | None = None,
) -> bool:
    return probe_playwright(spec_finder=spec_finder).available


async def _default_playwright_starter() -> Any:
    """仅在真正启用浏览器工具时惰性导入并启动 Playwright。"""
    from playwright.async_api import async_playwright

    return await async_playwright().start()


def _extract_browser_pids(playwright_obj: Any, browser_obj: Any) -> set[int]:
    """尽力从 Playwright driver 与 browser 实例中提取底层 OS 进程 PID。"""
    pids: set[int] = set()
    for candidate in (browser_obj, playwright_obj):
        if candidate is None:
            continue
        direct = getattr(candidate, "_pid", None)
        if isinstance(direct, int) and direct > 1:
            pids.add(direct)
        for attr in ("_impl_obj", "_connection", "_transport", "_proc", "process"):
            obj = getattr(candidate, attr, None)
            if obj is None:
                continue
            for sub in (
                obj,
                getattr(obj, "_proc", None),
                getattr(obj, "_transport", None),
            ):
                if sub is None:
                    continue
                pid = getattr(sub, "pid", None)
                if isinstance(pid, int) and pid > 1:
                    pids.add(pid)
                proc = getattr(sub, "_proc", None)
                if proc is not None and isinstance(getattr(proc, "pid", None), int):
                    pids.add(int(proc.pid))
    return pids


def _reap_if_direct_child(pid: int) -> None:
    """若 pid 为当前进程已退出的直接子进程,非阻塞回收其僵尸态。"""
    with contextlib.suppress(ChildProcessError, OSError):
        os.waitpid(pid, os.WNOHANG)


def _is_linux_zombie(pid: int) -> bool:
    """Linux 平台检测 /proc/<pid>/stat 是否已进入 Z(Zombie) 态。"""
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        content = stat_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    rparen = content.rfind(")")
    if rparen == -1:
        return False
    fields = content[rparen + 1 :].split()
    return bool(fields and fields[0] == "Z")


def _pid_alive(pid: int) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    _reap_if_direct_child(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if _is_linux_zombie(pid):
        return False
    return True


async def _terminate_pid_group(pid: int, *, grace_seconds: float = 1.0) -> bool:
    """优雅终止并按需强杀单个浏览器进程组(严禁触碰当前主进程组)。"""
    if not _pid_alive(pid):
        return True
    my_pid = os.getpid()
    my_pgid = os.getpgrp()

    def _send(sig: int) -> None:
        if pid == my_pid:
            return
        try:
            pgid = os.getpgid(pid)
        except ProcessLookupError:
            return
        except PermissionError:
            pgid = my_pgid
        if pgid > 1 and pgid != my_pgid:
            try:
                os.killpg(pgid, sig)
                return
            except (ProcessLookupError, PermissionError):
                pass
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, sig)

    _send(signal.SIGTERM)
    deadline = asyncio.get_running_loop().time() + grace_seconds
    while asyncio.get_running_loop().time() < deadline:
        if not _pid_alive(pid):
            return True
        await asyncio.sleep(0.05)

    _send(signal.SIGKILL)
    kill_deadline = asyncio.get_running_loop().time() + 0.5
    while asyncio.get_running_loop().time() < kill_deadline:
        if not _pid_alive(pid):
            return True
        await asyncio.sleep(0.05)
    return not _pid_alive(pid)


class BrowserTool:
    """可选 Playwright 无头浏览器与无头证据截图插件入口。"""

    def __init__(
        self,
        engagement_root: str | Path,
        *,
        index: Index | None = None,
        scope: Scope | None = None,
        scope_provider: Callable[[], Scope | None] | None = None,
        audit: AuditLog | None = None,
        event_bus: EventBus | None = None,
        agent_id: str = "main",
        proxy_url: str | None = None,
        proxy_provider: Callable[[], str | None] | None = None,
        boundary: Any | None = None,
        headless: bool = True,
        spec_finder: Callable[[str], Any] | None = None,
        playwright_starter: Callable[[], Awaitable[Any]] | None = None,
    ) -> None:
        if boundary is not None:
            raise ValueError(
                "protected 模式禁止在宿主机启动无头浏览器"
                "(严禁借宿主机浏览器逃逸隔离 netns)"
            )
        self._root = Path(engagement_root).resolve()
        self._shots_dir = self._root / "evidence" / "attachments" / "screenshots"
        self._poc_dir = self._root / "evidence" / "attachments" / "poc"
        self._index = index
        self._scope = scope
        self._scope_provider = scope_provider
        self._audit = audit
        self._event_bus = event_bus
        self._agent_id = str(agent_id or "main").strip() or "main"
        self._proxy_url = (
            str(proxy_url).strip() if proxy_url and str(proxy_url).strip() else None
        )
        self._proxy_provider = proxy_provider
        self._headless = bool(headless)
        self._spec_finder = spec_finder
        self._playwright_starter = playwright_starter

        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._tracked_pids: set[int] = set()
        self._console_logs: deque[dict[str, Any]] = deque(maxlen=_MAX_EVENT_LOGS)
        self._network_logs: deque[dict[str, Any]] = deque(maxlen=_MAX_EVENT_LOGS)
        self._blocked_requests: deque[dict[str, Any]] = deque(maxlen=_MAX_EVENT_LOGS)
        self._shot_seq = 0
        self._closed = False
        self._close_result: dict[str, Any] | None = None
        self._lock = asyncio.Lock()

    def availability(self) -> BrowserAvailability:
        if self._playwright_starter is not None:
            return BrowserAvailability(available=True, reason="ready(injected)")
        return probe_playwright(spec_finder=self._spec_finder)

    @property
    def available(self) -> bool:
        return self.availability().available

    def set_scope(self, scope: Scope | None) -> None:
        self._scope = scope

    def set_scope_provider(self, provider: Callable[[], Scope | None] | None) -> None:
        """绑定动态 scope 读取回调(例如 ``lambda: loop._scope``)。"""
        self._scope_provider = provider

    def _current_scope(self) -> Scope | None:
        if self._scope_provider is not None:
            return self._scope_provider()
        return self._scope

    def _effective_proxy_url(self) -> str | None:
        if self._proxy_provider is not None:
            val = self._proxy_provider()
            if val:
                return str(val).strip()
        return self._proxy_url

    def _unavailable_response(self) -> dict[str, Any]:
        avail = self.availability()
        return {
            "available": False,
            "degraded": True,
            "error": avail.reason or "Playwright 不可用",
        }

    def _record_denial(
        self,
        *,
        action: str,
        decision: UrlScopeDecision,
    ) -> dict[str, Any]:
        safe_url = redact_url_for_evidence(decision.url)
        safe_from = (
            redact_url_for_evidence(decision.redirect_from)
            if decision.redirect_from
            else None
        )
        entry: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "action": action,
            "url": safe_url,
            "violation": decision.violation,
            "reason": decision.reason,
            "is_cloud_metadata": decision.is_cloud_metadata,
            "redirect_from": safe_from,
            "agent_id": self._agent_id,
        }
        self._blocked_requests.append(entry)
        if self._audit is not None:
            with contextlib.suppress(Exception):
                self._audit.append(KIND_BROWSER_DENIED, entry)
        if self._event_bus is not None:
            with contextlib.suppress(Exception):
                self._event_bus.emit(
                    LEVEL_MILESTONE,
                    "guard_denied",
                    {
                        "source": "browser",
                        "allowed": False,
                        "targets": [safe_url],
                        "violations": [decision.violation or safe_url],
                        "reason": decision.reason,
                        "is_cloud_metadata": decision.is_cloud_metadata,
                        "redirect_from": safe_from,
                    },
                    agent_id=self._agent_id,
                )
        return entry

    async def _handle_route(self, route: Any) -> None:
        """Playwright 路由实时拦截器: 主文档/子资源/3xx 下一跳全过同一 Scope 校验。"""
        req = route.request
        req_url = str(getattr(req, "url", "") or "")
        redirected_from = getattr(req, "redirected_from", None)
        redirect_from_url = (
            str(getattr(redirected_from, "url", "") or "")
            if redirected_from is not None
            else None
        )
        decision = check_url_in_scope(
            req_url,
            self._current_scope(),
            block_cloud_metadata=True,
            redirect_from=redirect_from_url,
        )
        if not decision.allowed:
            self._record_denial(
                action="route_redirect" if redirect_from_url else "route_request",
                decision=decision,
            )
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    def _on_console(self, msg: Any) -> None:
        msg_type = str(getattr(msg, "type", "log") or "log")
        raw_text = str(getattr(msg, "text", "") or "")
        self._console_logs.append(
            {
                "ts": _utc_now_iso(),
                "type": msg_type,
                "text": _redact_browser_text(raw_text)[:1000],
            }
        )

    def _on_request(self, req: Any) -> None:
        req_url = redact_url_for_evidence(str(getattr(req, "url", "") or ""))
        headers = getattr(req, "headers", None) or {}
        safe_headers = redact_headers(headers) if isinstance(headers, dict) else []
        self._network_logs.append(
            {
                "ts": _utc_now_iso(),
                "direction": "request",
                "method": str(getattr(req, "method", "GET") or "GET"),
                "url": req_url,
                "resource_type": str(getattr(req, "resource_type", "") or ""),
                "headers": [{"name": k, "value": v} for k, v in safe_headers],
            }
        )

    def _on_response(self, resp: Any) -> None:
        resp_url = str(getattr(resp, "url", "") or "")
        status = int(getattr(resp, "status", 0) or 0)
        headers = getattr(resp, "headers", None) or {}
        safe_headers = redact_headers(headers) if isinstance(headers, dict) else []
        # 3xx 响应 Location 监控(作为路由拦截之外的二次审计留痕)
        if 300 <= status < 400 and isinstance(headers, dict):
            loc = next(
                (v for k, v in headers.items() if str(k).lower() == "location"), ""
            )
            if loc:
                target_abs = urljoin(resp_url, str(loc).strip())
                decision = check_url_in_scope(
                    target_abs,
                    self._current_scope(),
                    block_cloud_metadata=True,
                    redirect_from=resp_url,
                )
                if not decision.allowed:
                    self._record_denial(
                        action="response_redirect", decision=decision
                    )
        self._network_logs.append(
            {
                "ts": _utc_now_iso(),
                "direction": "response",
                "status": status,
                "url": redact_url_for_evidence(resp_url),
                "headers": [{"name": k, "value": v} for k, v in safe_headers],
            }
        )

    async def _ensure_page(self) -> Any:
        if self._closed:
            raise RuntimeError("浏览器插件已关闭,不可继续操作")
        if self._page is not None:
            return self._page
        starter = self._playwright_starter or _default_playwright_starter
        self._playwright = await starter()
        launch_kwargs: dict[str, Any] = {"headless": self._headless}
        proxy_url = self._effective_proxy_url()
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}
        self._browser = await self._playwright.chromium.launch(**launch_kwargs)
        self._tracked_pids.update(
            _extract_browser_pids(self._playwright, self._browser)
        )
        self._context = await self._browser.new_context(ignore_https_errors=True)
        await self._context.route("**/*", self._handle_route)
        self._page = await self._context.new_page()
        self._page.on("console", self._on_console)
        self._page.on("request", self._on_request)
        self._page.on("response", self._on_response)
        return self._page

    # ---------- LLM 工具分发面 ----------

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handlers: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {
            "browser_navigate": self.browser_navigate,
            "browser_interact": self.browser_interact,
            "browser_inspect": self.browser_inspect,
            "browser_screenshot": self.browser_screenshot,
        }
        handler = handlers[name]
        try:
            return await handler(**arguments)
        except (TypeError, ValueError) as exc:
            return {"error": str(exc)}

    async def browser_navigate(
        self,
        url: str,
        *,
        wait_until: str = "domcontentloaded",
        timeout_ms: int = 15000,
    ) -> dict[str, Any]:
        if not self.available:
            return self._unavailable_response()
        if wait_until not in ALLOWED_WAIT_UNTIL:
            raise ValueError(
                f"无效 wait_until={wait_until!r};可选:{sorted(ALLOWED_WAIT_UNTIL)}"
            )
        decision = check_url_in_scope(
            url, self._current_scope(), block_cloud_metadata=True
        )
        if not decision.allowed:
            self._record_denial(action="navigate", decision=decision)
            return {
                "status": "denied_by_scope_guard",
                "violation": decision.violation,
                "reason": decision.reason,
                "is_cloud_metadata": decision.is_cloud_metadata,
            }

        async with self._lock:
            page = await self._ensure_page()
            blocked_before = len(self._blocked_requests)
            try:
                resp = await page.goto(
                    url, wait_until=wait_until, timeout=int(timeout_ms)
                )
            except Exception as exc:
                new_blocks = list(self._blocked_requests)[blocked_before:]
                if new_blocks:
                    last = new_blocks[-1]
                    return {
                        "status": "denied_by_scope_guard",
                        "redirect_blocked": bool(last.get("redirect_from")),
                        "violation": last.get("violation"),
                        "reason": last.get("reason"),
                        "blocked_requests": new_blocks,
                    }
                return {"status": "error", "error": f"页面导航失败: {exc}"}

            new_blocks = list(self._blocked_requests)[blocked_before:]
            final_url = str(getattr(page, "url", "") or url)
            if final_url and final_url != "about:blank":
                final_decision = check_url_in_scope(
                    final_url,
                    self._current_scope(),
                    block_cloud_metadata=True,
                    redirect_from=url if final_url != url else None,
                )
                if not final_decision.allowed:
                    self._record_denial(
                        action="post_navigate_check", decision=final_decision
                    )
                    return {
                        "status": "denied_by_scope_guard",
                        "redirect_blocked": True,
                        "violation": final_decision.violation,
                        "reason": final_decision.reason,
                    }
            title = ""
            with contextlib.suppress(Exception):
                title = redact_text(str(await page.title()))
            text_excerpt = ""
            with contextlib.suppress(Exception):
                text_excerpt = redact_text(str(await page.inner_text("body")))[:1500]
            return {
                "status": "ok",
                "url": redact_url_for_evidence(final_url),
                "http_status": int(getattr(resp, "status", 0) or 0) if resp else None,
                "title": title,
                "text_excerpt": text_excerpt,
                "blocked_requests": new_blocks,
            }

    async def browser_interact(
        self,
        action: str,
        selector: str,
        *,
        value: str | None = None,
        key: str | None = None,
        timeout_ms: int = 10000,
    ) -> dict[str, Any]:
        if not self.available:
            return self._unavailable_response()
        norm_action = str(action or "").strip().lower()
        if norm_action not in ALLOWED_INTERACT_ACTIONS:
            raise ValueError(
                f"不支持的交互动作 {action!r};"
                f"可选:{sorted(ALLOWED_INTERACT_ACTIONS)}"
            )
        clean_sel = str(selector or "").strip()
        if not clean_sel:
            raise ValueError("selector 不能为空")

        async with self._lock:
            if self._page is None:
                return {
                    "status": "error",
                    "error": "尚无打开页面,请先调用 browser_navigate",
                }
            page = self._page
            timeout = int(timeout_ms)
            try:
                if norm_action == "click":
                    await page.click(clean_sel, timeout=timeout)
                elif norm_action == "fill":
                    await page.fill(clean_sel, str(value or ""), timeout=timeout)
                elif norm_action == "type":
                    await page.type(clean_sel, str(value or ""), timeout=timeout)
                elif norm_action == "select":
                    await page.select_option(
                        clean_sel, str(value or ""), timeout=timeout
                    )
                elif norm_action == "press":
                    await page.press(clean_sel, str(key or "Enter"), timeout=timeout)
                elif norm_action == "wait_for":
                    await page.wait_for_selector(clean_sel, timeout=timeout)
            except Exception as exc:
                return {
                    "status": "error",
                    "error": f"交互动作 {norm_action} 失败: {exc}",
                }

            current_url = str(getattr(page, "url", "") or "")
            if current_url and current_url != "about:blank":
                decision = check_url_in_scope(
                    current_url, self._current_scope(), block_cloud_metadata=True
                )
                if not decision.allowed:
                    self._record_denial(action="post_interact_check", decision=decision)
                    return {
                        "status": "denied_by_scope_guard",
                        "violation": decision.violation,
                        "reason": decision.reason,
                    }
            title = ""
            with contextlib.suppress(Exception):
                title = redact_text(str(await page.title()))
            return {
                "status": "ok",
                "action": norm_action,
                "selector": clean_sel,
                "url": redact_url_for_evidence(current_url),
                "title": title,
            }

    async def browser_inspect(
        self,
        *,
        include_dom: bool = True,
        selector: str | None = None,
        include_console: bool = True,
        include_network: bool = True,
        max_chars: int = DEFAULT_INSPECT_MAX_CHARS,
    ) -> dict[str, Any]:
        if not self.available:
            return self._unavailable_response()
        limit = max(256, min(int(max_chars), 65536))
        async with self._lock:
            if self._page is None:
                return {
                    "status": "error",
                    "error": "尚无打开页面,请先调用 browser_navigate",
                }
            page = self._page
            result: dict[str, Any] = {
                "status": "ok",
                "url": redact_url_for_evidence(str(getattr(page, "url", "") or "")),
            }
            with contextlib.suppress(Exception):
                result["title"] = redact_text(str(await page.title()))
            if include_dom:
                if selector and str(selector).strip():
                    loc = page.locator(str(selector).strip()).first
                    html = _redact_browser_text(str(await loc.inner_html()))
                    text = _redact_browser_text(str(await loc.inner_text()))
                else:
                    html = _redact_browser_text(str(await page.content()))
                    text = _redact_browser_text(str(await page.inner_text("body")))
                result["dom_html"] = html[:limit]
                result["dom_html_truncated"] = len(html) > limit
                result["dom_text"] = text[:limit]
                result["dom_text_truncated"] = len(text) > limit
            if include_console:
                result["console"] = list(self._console_logs)[-50:]
            if include_network:
                result["network"] = list(self._network_logs)[-50:]
                result["blocked_requests"] = list(self._blocked_requests)[-20:]
            return result

    async def capture_evidence_screenshot(
        self,
        *,
        label: str | None = None,
        url: str | None = None,
        selector: str | None = None,
        full_page: bool = True,
        finding_kind: str | None = None,
        finding_id: int | None = None,
        attachment_kind: str = "screenshot_headless",
    ) -> dict[str, Any]:
        """捕获无头截图并登记至 evidence_attachments(供 LLM 与 PoC 复验复用)。"""
        if not self.available:
            return self._unavailable_response()
        if url is not None and str(url).strip():
            nav = await self.browser_navigate(str(url).strip())
            if nav.get("status") != "ok":
                return {**nav, "captured": False}

        async with self._lock:
            if self._page is None:
                return {
                    "captured": False,
                    "error": "尚无打开页面,请先调用 browser_navigate 或传入 url",
                }
            page = self._page
            current_url = str(getattr(page, "url", "") or "")
            if current_url and current_url != "about:blank":
                decision = check_url_in_scope(
                    current_url, self._current_scope(), block_cloud_metadata=True
                )
                if not decision.allowed:
                    self._record_denial(action="screenshot", decision=decision)
                    return {
                        "captured": False,
                        "status": "denied_by_scope_guard",
                        "reason": decision.reason,
                    }

            try:
                if selector and str(selector).strip():
                    png_bytes = bytes(
                        await page.locator(str(selector).strip()).first.screenshot()
                    )
                else:
                    png_bytes = bytes(
                        await page.screenshot(full_page=bool(full_page))
                    )
            except Exception as exc:
                return {"captured": False, "error": f"无头截图失败: {exc}"}

            self._shot_seq += 1
            safe_label = _SAFE_LABEL_RE.sub("-", str(label or "shot")).strip("-")[:32]
            if not safe_label:
                safe_label = "shot"
            target_dir = (
                self._poc_dir
                if attachment_kind == "poc_replay"
                else self._shots_dir
            )
            target_dir.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(target_dir, 0o700)
            filename = f"{safe_label}-{self._shot_seq:05d}-{uuid.uuid4().hex[:8]}.png"
            file_path = target_dir / filename
            captured_at = _utc_now_iso()
            _atomic_write_bytes_0600(file_path, png_bytes)

            try:
                if self._index is not None:
                    att = self._index.add_evidence_attachment(
                        kind=attachment_kind,
                        path=file_path,
                        mime_type="image/png",
                        finding_kind=finding_kind,
                        finding_id=finding_id,
                        agent_id=self._agent_id,
                        captured_at=captured_at,
                        redacted=False,
                        engagement_root=self._root,
                    )
                    rel_path = str(att["path"])
                    sha256 = str(att["sha256"])
                    att_id: int | None = int(att["id"])
                else:
                    rel_path = str(file_path.relative_to(self._root))
                    sha256 = hashlib.sha256(png_bytes).hexdigest()
                    att_id = None
            except Exception as exc:
                # 登记失败时清理落盘文件,避免 evidence/attachments 滞留未登记文件
                file_path.unlink(missing_ok=True)
                return {"captured": False, "error": f"截图登记索引失败: {exc}"}

            title = ""
            with contextlib.suppress(Exception):
                title = redact_text(str(await page.title()))
            if self._event_bus is not None:
                with contextlib.suppress(Exception):
                    self._event_bus.emit(
                        LEVEL_TOOL_ACTIVITY,
                        "screenshot_captured",
                        {
                            "attachment_id": att_id,
                            "kind": attachment_kind,
                            "path": rel_path,
                            "sha256": sha256,
                            "url": redact_url_for_evidence(current_url),
                        },
                        agent_id=self._agent_id,
                    )
            return {
                "captured": True,
                "attachment_id": att_id,
                "kind": attachment_kind,
                "path": rel_path,
                "sha256": sha256,
                "mime_type": "image/png",
                "size_bytes": len(png_bytes),
                "url": redact_url_for_evidence(current_url),
                "title": title,
            }

    async def browser_screenshot(
        self,
        *,
        label: str | None = None,
        url: str | None = None,
        selector: str | None = None,
        full_page: bool = True,
        finding_kind: str | None = None,
        finding_id: int | None = None,
    ) -> dict[str, Any]:
        return await self.capture_evidence_screenshot(
            label=label,
            url=url,
            selector=selector,
            full_page=full_page,
            finding_kind=finding_kind,
            finding_id=finding_id,
            attachment_kind="screenshot_headless",
        )

    async def aclose(self) -> dict[str, Any]:
        """幂等、有界关闭浏览器实例并统一收割关联进程组(零残留)。"""
        if self._close_result is not None:
            return self._close_result
        self._closed = True
        errors: list[str] = []
        remaining: list[dict[str, Any]] = []

        # 收集关闭前已追踪的全部底层 PID
        self._tracked_pids.update(
            _extract_browser_pids(self._playwright, self._browser)
        )

        for label, obj, method in (
            ("page", self._page, "close"),
            ("context", self._context, "close"),
            ("browser", self._browser, "close"),
            ("playwright", self._playwright, "stop"),
        ):
            if obj is None:
                continue
            fn = getattr(obj, method, None)
            if fn is None:
                continue
            try:
                await asyncio.wait_for(fn(), timeout=CLOSE_REAP_TIMEOUT_SECONDS / 2)
            except Exception as exc:
                errors.append(f"browser {label}.{method} 异常: {exc!r}")

        self._page = None
        self._context = None
        self._browser = None
        self._playwright = None

        # 收割所有仍存活的浏览器进程组
        for pid in sorted(self._tracked_pids):
            try:
                reaped = await _terminate_pid_group(pid, grace_seconds=1.0)
            except Exception as exc:
                errors.append(f"browser 进程组 pid={pid} 收割异常: {exc!r}")
                reaped = False
            if not reaped:
                remaining.append({"kind": "browser_process", "pid": pid})

        result: dict[str, Any] = {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
        }
        self._close_result = result
        return result
