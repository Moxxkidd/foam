"""R37-B 回归测试:可选 Playwright 无头浏览器与无头截图插件。

覆盖 R37-AC02:
- 核心包 pyproject.toml 零 Playwright 必选依赖;
- 无 Playwright 干净环境中动态探测优雅降级、导入/调用/关闭全绿;
- 模拟 Playwright 可用环境:SPA 导航/表单交互/DOM+Console+Network 脱敏抓取、
  无头证据截图落盘 0600 + sha256 写入 evidence_attachments(kind="screenshot_headless")
  并通过 foam verify;
- 导航 URL、子资源与 3xx 重定向越界/云元数据 SSRF 拦截(含失败对照突变自检);
- protected 模式拒绝绕过 netns;
- 退出时统一收割浏览器进程组(真实子进程组验证零残留)。
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import pytest

from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.events import LEVEL_MILESTONE, EventBus
from foam.evidence import verify_engagement, write_manifest
from foam.guard.audit import AuditLog
from foam.guard.scope import parse_scope
from foam.runtime import RunRuntime, close_run
from foam.state.files import Engagement
from foam.tools.browser import (
    BROWSER_TOOL_SCHEMAS,
    BrowserTool,
    is_playwright_available,
    probe_playwright,
)

# 最小合法 1x1 透明 PNG 字节(合成测试固件)
_FAKE_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0bIDATx\x9cc``\x00"
    b"\x00\x00\x02\x00\x01\xe2!\xbc3\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _FakeRequest:
    def __init__(
        self,
        url: str,
        *,
        method: str = "GET",
        resource_type: str = "document",
        headers: dict[str, str] | None = None,
        redirected_from: _FakeRequest | None = None,
    ) -> None:
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.headers = dict(headers or {})
        self.redirected_from = redirected_from

    def is_navigation_request(self) -> bool:
        return self.resource_type == "document"


class _FakeRoute:
    def __init__(self, request: _FakeRequest) -> None:
        self.request = request
        self.aborted: str | None = None
        self.continued: bool = False

    async def abort(self, error_code: str = "failed") -> None:
        self.aborted = error_code

    async def continue_(self) -> None:
        self.continued = True


class _FakeResponse:
    def __init__(
        self,
        url: str,
        status: int = 200,
        headers: dict[str, str] | None = None,
        request: _FakeRequest | None = None,
    ) -> None:
        self.url = url
        self.status = status
        self.headers = dict(headers or {})
        self.request = request or _FakeRequest(url)


class _FakeConsoleMsg:
    def __init__(self, msg_type: str, text: str) -> None:
        self.type = msg_type
        self.text = text


class _FakeLocator:
    def __init__(self, page: _FakePage, selector: str) -> None:
        self._page = page
        self._selector = selector

    @property
    def first(self) -> _FakeLocator:
        return self

    async def inner_html(self) -> str:
        return f"<div id='target'>{self._page.dom_text}</div>"

    async def inner_text(self) -> str:
        return self._page.dom_text

    async def screenshot(self, *, path: str | None = None, **_kw: Any) -> bytes:
        if path:
            Path(path).write_bytes(_FAKE_PNG_BYTES)
        return _FAKE_PNG_BYTES


class _FakePage:
    def __init__(self, context: _FakeContext) -> None:
        self._context = context
        self.url = "about:blank"
        self.dom_text = "Welcome SPA"
        self._title = "Demo SPA"
        self._listeners: dict[str, list[Any]] = {}
        self.closed = False
        self.actions: list[tuple[str, Any]] = []

    def on(self, event: str, callback: Any) -> None:
        self._listeners.setdefault(event, []).append(callback)

    def _emit(self, event: str, payload: Any) -> None:
        for cb in self._listeners.get(event, ()):
            cb(payload)

    async def goto(
        self, url: str, *, wait_until: str = "domcontentloaded", **_kw: Any
    ) -> _FakeResponse:
        # 模拟先过 context route 拦截器
        req = _FakeRequest(
            url,
            headers={"Authorization": "Bearer TESTONLY-browser-jwt-123"},
        )
        route = _FakeRoute(req)
        await self._context.dispatch_route(route)
        if route.aborted:
            raise RuntimeError(f"net::ERR_BLOCKED_BY_CLIENT ({route.aborted})")

        # 模拟目标站点的 302 重定向链(目标在 /redir-out 时跳向圈外或云元数据)
        redirect_map = self._context.redirect_map
        if url in redirect_map:
            loc = redirect_map[url]
            first_resp = _FakeResponse(
                url, status=302, headers={"location": loc}, request=req
            )
            self._emit("response", first_resp)
            next_url = urljoin(url, loc)
            hop_req = _FakeRequest(next_url, redirected_from=req)
            hop_route = _FakeRoute(hop_req)
            await self._context.dispatch_route(hop_route)
            if hop_route.aborted:
                raise RuntimeError(f"net::ERR_BLOCKED_BY_CLIENT ({hop_route.aborted})")
            url = next_url
            req = hop_req

        self.url = url
        resp = _FakeResponse(
            url,
            status=200,
            headers={"Set-Cookie": "sid=TESTONLY-browser-cookie-456; HttpOnly"},
            request=req,
        )
        self._emit("request", req)
        self._emit("response", resp)
        self._emit(
            "console",
            _FakeConsoleMsg("warning", "token=TESTONLY-console-tok loaded"),
        )
        return resp

    async def title(self) -> str:
        return self._title

    async def content(self) -> str:
        return f"<html><body><h1>{self.dom_text}</h1></body></html>"

    async def inner_text(self, selector: str) -> str:
        return self.dom_text

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(self, selector)

    async def click(self, selector: str, **_kw: Any) -> None:
        self.actions.append(("click", selector))
        self.dom_text = f"Clicked {selector}"

    async def fill(self, selector: str, value: str, **_kw: Any) -> None:
        self.actions.append(("fill", selector, value))
        self.dom_text = f"Filled {selector}"

    async def type(self, selector: str, value: str, **_kw: Any) -> None:
        self.actions.append(("type", selector, value))

    async def select_option(self, selector: str, value: str, **_kw: Any) -> None:
        self.actions.append(("select", selector, value))

    async def press(self, selector: str, key: str, **_kw: Any) -> None:
        self.actions.append(("press", selector, key))

    async def wait_for_selector(self, selector: str, **_kw: Any) -> None:
        self.actions.append(("wait_for", selector))

    async def screenshot(
        self, *, path: str | None = None, full_page: bool = True, **_kw: Any
    ) -> bytes:
        if path:
            Path(path).write_bytes(_FAKE_PNG_BYTES)
        return _FAKE_PNG_BYTES

    async def close(self) -> None:
        self.closed = True


class _FakeContext:
    def __init__(self, redirect_map: dict[str, str] | None = None) -> None:
        self._route_handler: Any = None
        self.redirect_map = dict(redirect_map or {})
        self.pages: list[_FakePage] = []
        self.closed = False

    async def route(self, pattern: str, handler: Any) -> None:
        self._route_handler = handler

    async def dispatch_route(self, route: _FakeRoute) -> None:
        if self._route_handler is not None:
            await self._route_handler(route)
        else:
            await route.continue_()

    async def new_page(self) -> _FakePage:
        page = _FakePage(self)
        self.pages.append(page)
        return page

    async def close(self) -> None:
        self.closed = True


class _FakeBrowser:
    def __init__(
        self,
        *,
        launch_kwargs: dict[str, Any],
        redirect_map: dict[str, str] | None = None,
        pid: int | None = None,
    ) -> None:
        self.launch_kwargs = launch_kwargs
        self.redirect_map = dict(redirect_map or {})
        self.contexts: list[_FakeContext] = []
        self.closed = False
        self._pid = pid

    async def new_context(self, **_kw: Any) -> _FakeContext:
        ctx = _FakeContext(redirect_map=self.redirect_map)
        self.contexts.append(ctx)
        return ctx

    async def close(self) -> None:
        self.closed = True


class _FakePlaywrightRuntime:
    def __init__(
        self,
        *,
        redirect_map: dict[str, str] | None = None,
        pid: int | None = None,
    ) -> None:
        self.redirect_map = dict(redirect_map or {})
        self.pid = pid
        self.stopped = False
        self.launched: list[_FakeBrowser] = []
        self.chromium = self

    async def launch(self, **kwargs: Any) -> _FakeBrowser:
        browser = _FakeBrowser(
            launch_kwargs=kwargs, redirect_map=self.redirect_map, pid=self.pid
        )
        self.launched.append(browser)
        return browser

    async def stop(self) -> None:
        self.stopped = True


def test_pyproject_has_no_mandatory_playwright_dependency():
    """R37-AC02: 核心必选依赖绝不包含 playwright。"""
    repo_root = Path(__file__).resolve().parent.parent
    with open(repo_root / "pyproject.toml", "rb") as fh:
        data = tomllib.load(fh)
    deps = data["project"]["dependencies"]
    assert all("playwright" not in str(dep).lower() for dep in deps)


def test_browser_tool_schemas_serializable():
    names = {s["name"] for s in BROWSER_TOOL_SCHEMAS}
    assert names == {
        "browser_navigate",
        "browser_interact",
        "browser_inspect",
        "browser_screenshot",
    }
    json.dumps(BROWSER_TOOL_SCHEMAS)


async def test_browser_graceful_degradation_when_playwright_absent(tmp_path: Path):
    """R37-AC02: 无 Playwright 干净环境动态探测不可用,调用与关闭均优雅降级不炸。"""
    avail = probe_playwright(spec_finder=lambda _name: None)
    assert avail.available is False
    assert "playwright" in avail.reason.lower()
    assert is_playwright_available(spec_finder=lambda _name: None) is False

    eng = Engagement.create(tmp_path, objective="TESTONLY no playwright")
    try:
        tool = BrowserTool(
            eng.paths.root,
            index=eng.index,
            spec_finder=lambda _name: None,
        )
        res = await tool.dispatch(
            "browser_navigate", {"url": "http://192.0.2.10/"}
        )
        assert res["available"] is False
        assert res["degraded"] is True
        assert "error" in res
        shot = await tool.dispatch("browser_screenshot", {"label": "home"})
        assert shot["available"] is False
        rep = await tool.aclose()
        assert rep["cleanup_status"] == "ok"
    finally:
        eng.close()


async def test_browser_spa_interact_screenshot_and_verify(tmp_path: Path):
    """模拟 Playwright 环境: 导航/交互/脱敏 DOM+Console+Network/截图过 verify。"""
    eng = Engagement.create(tmp_path, objective="TESTONLY browser spa")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37b-spa", events_path=eng.paths.events_jsonl)
    scope = parse_scope("http://192.0.2.10:3000/\n")
    fake_pw = _FakePlaywrightRuntime()

    async def _fake_starter():
        return fake_pw

    tool = BrowserTool(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
        proxy_url="http://127.0.0.1:41234",
        playwright_starter=_fake_starter,
    )
    try:
        nav = await tool.dispatch(
            "browser_navigate", {"url": "http://192.0.2.10:3000/app"}
        )
        assert nav["status"] == "ok"
        assert nav["url"] == "http://192.0.2.10:3000/app"
        assert nav["title"] == "Demo SPA"
        # 验证自动向 Playwright 注入代理配置
        assert fake_pw.launched[0].launch_kwargs["proxy"] == {
            "server": "http://127.0.0.1:41234"
        }

        # 表单交互
        inter = await tool.dispatch(
            "browser_interact",
            {"action": "fill", "selector": "#user", "value": "alice"},
        )
        assert inter["status"] == "ok"
        click_res = await tool.dispatch(
            "browser_interact",
            {"action": "click", "selector": "#submit"},
        )
        assert click_res["status"] == "ok"

        # DOM / Console / Network 抓取且敏感凭据自动脱敏
        insp = await tool.dispatch(
            "browser_inspect",
            {"include_dom": True, "include_console": True, "include_network": True},
        )
        assert insp["status"] == "ok"
        assert "Clicked #submit" in insp["dom_text"]
        dumped_insp = json.dumps(insp, ensure_ascii=False)
        assert "TESTONLY-browser-jwt-123" not in dumped_insp
        assert "TESTONLY-browser-cookie-456" not in dumped_insp
        assert "TESTONLY-console-tok" not in dumped_insp

        # 登记漏洞并关联无头证据截图
        vuln_id, _ = eng.index.add_vuln("192.0.2.10", "xss", "TESTONLY Stored XSS")
        shot = await tool.dispatch(
            "browser_screenshot",
            {
                "label": "xss-proof",
                "full_page": True,
                "finding_kind": "vuln",
                "finding_id": vuln_id,
            },
        )
        assert shot["captured"] is True
        assert shot["mime_type"] == "image/png"
        assert shot["path"].startswith("evidence/attachments/screenshots/")
        shot_file = eng.paths.root / shot["path"]
        assert shot_file.is_file()
        assert stat.S_IMODE(shot_file.stat().st_mode) == 0o600
        assert shot_file.read_bytes() == _FAKE_PNG_BYTES

        # 查 evidence_attachments 表
        atts = eng.index.list_evidence_attachments(kind="screenshot_headless")
        assert len(atts) == 1
        assert atts[0]["sha256"] == shot["sha256"]
        assert atts[0]["finding_kind"] == "vuln"
        assert atts[0]["finding_id"] == vuln_id

        # 写终态 + manifest 验证 foam verify 全 pass
        audit.append(KIND_RUN_STARTED, {"run_id": "r37b-spa", "objective": "spa"})
        audit.append(
            KIND_RUN_FINISHED,
            {
                "run_id": "r37b-spa",
                "status": "finished",
                "rounds": 1,
                "input_tokens": 1,
                "output_tokens": 1,
            },
        )
        await tool.aclose()
        bus.close()
        audit.close()
        eng.close()

        assert write_manifest(eng.paths.root) is not None
        vr = verify_engagement(eng.paths.root)
        assert vr.dimensions["files"].status == "pass", vr.dimensions["files"]
        assert vr.overall == "pass", vr
    finally:
        await tool.aclose()


async def test_browser_scope_and_302_redirect_guard_with_mutation_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """URL、file://、云元数据与 302 越界重定向全拦截(含突变自检)与 protected 拒启。"""
    eng = Engagement.create(tmp_path, objective="TESTONLY browser guard")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37b-guard", events_path=eng.paths.events_jsonl)
    scope = parse_scope("http://192.0.2.10:3000/\n")

    # protected 模式禁止在宿主机启动浏览器绕过 netns
    with pytest.raises(ValueError, match="protected"):
        BrowserTool(eng.paths.root, boundary=object())

    redirect_map = {
        "http://192.0.2.10:3000/redir-out": "http://198.51.100.99/evil",
        "http://192.0.2.10:3000/redir-meta": "http://169.254.169.254/latest/meta-data/",
    }
    fake_pw = _FakePlaywrightRuntime(redirect_map=redirect_map)

    async def _fake_starter():
        return fake_pw

    tool = BrowserTool(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
        playwright_starter=_fake_starter,
    )
    try:
        # 1. 直接导航到圈外 URL 与 file:// 与云元数据 -> 全部被拒
        for bad_url in (
            "http://198.51.100.99/admin",
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
        ):
            r = await tool.dispatch("browser_navigate", {"url": bad_url})
            assert r["status"] == "denied_by_scope_guard"

        # 2. 合法页面触发 302 跳转到圈外 -> 路由拦截器实时拦截
        r_out = await tool.dispatch(
            "browser_navigate", {"url": "http://192.0.2.10:3000/redir-out"}
        )
        assert r_out["status"] == "denied_by_scope_guard"
        assert r_out["redirect_blocked"] is True

        # 3. 合法页面触发 302 跳转到云元数据 -> 路由拦截器实时拦截
        r_meta = await tool.dispatch(
            "browser_navigate", {"url": "http://192.0.2.10:3000/redir-meta"}
        )
        assert r_meta["status"] == "denied_by_scope_guard"
        assert r_meta["redirect_blocked"] is True

        # 事件总线收到 guard_denied milestone
        assert any(
            ev.kind == "guard_denied" for ev in bus.history(levels=[LEVEL_MILESTONE])
        )

        # 突变自检: 关闭路由拦截器检查,验证 302 会穿透到达圈外 URL(防线非空壳)
        async def _allow_all_route(route):
            await route.continue_()

        monkeypatch.setattr(tool, "_handle_route", _allow_all_route)
        # 重新把该 route 挂进 fake context 以验证未受保护时的穿透
        await tool._context.route("**/*", tool._handle_route)
        mutated_page = tool._page
        resp = await mutated_page.goto("http://192.0.2.10:3000/redir-out")
        assert resp.url == "http://198.51.100.99/evil"
    finally:
        await tool.aclose()
        bus.close()
        audit.close()
        eng.close()


async def test_browser_reaps_process_group_on_close_run(tmp_path: Path):
    """R37-AC02: 退出/close_run 时统一收割浏览器进程组,零残留进程。"""
    eng = Engagement.create(tmp_path, objective="TESTONLY browser reap")
    audit = AuditLog(eng.paths.audit_jsonl)

    # 启动一个独立进程组的真实子进程模拟顽固无头浏览器进程组
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(60)",
        start_new_session=True,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    fake_pw = _FakePlaywrightRuntime(pid=proc.pid)

    async def _fake_starter():
        return fake_pw

    tool = BrowserTool(
        eng.paths.root,
        index=eng.index,
        scope=parse_scope("http://192.0.2.10/\n"),
        audit=audit,
        playwright_starter=_fake_starter,
    )
    try:
        nav = await tool.dispatch(
            "browser_navigate", {"url": "http://192.0.2.10/"}
        )
        assert nav["status"] == "ok"
        assert proc.returncode is None  # 进程组仍在运行

        runtime = RunRuntime(browser=tool, engagement=eng, audit=audit)
        rep = await close_run(runtime, run_id="r37b-reap", reason="test")
        assert rep["cleanup_status"] == "ok"
        assert fake_pw.stopped is True

        # 等内核回收后确认子进程确实已被终结
        await asyncio.wait_for(proc.wait(), timeout=3.0)
        assert proc.returncode is not None
        with pytest.raises(ProcessLookupError):
            os.kill(proc.pid, 0)
    finally:
        if proc.returncode is None:
            proc.kill()
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        await tool.aclose()
        audit.close()
        eng.close()
