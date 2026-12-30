"""R37-A 回归测试:纯 Python HTTP 证据代理、3xx 越界/云元数据 SSRF 拦截与检索。

覆盖 R37-AC01 及安全防线失败对照突变自检。
"""

from __future__ import annotations

import asyncio
import json
import shutil
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest

from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.events import LEVEL_MILESTONE, EventBus
from foam.evidence import verify_engagement, write_manifest
from foam.guard.audit import KIND_HTTP_PROXY_DENIED, AuditLog
from foam.guard.scope import parse_scope
from foam.replay import format_record, read_records
from foam.runtime import RunRuntime, close_run
from foam.state.files import Engagement
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor
from foam.tools.http_proxy import (
    HTTP_PROXY_TOOL_SCHEMAS,
    HttpEvidenceProxy,
    check_url_in_scope,
    redact_headers,
    redact_url_for_evidence,
)


class _MiniHttpServer:
    """纯 asyncio 本地测试 HTTP 靶标(零外部依赖,精准计数请求是否真实触达)。"""

    def __init__(self, handler):
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.requests: list[dict[str, Any]] = []

    async def start(self) -> str:
        self._server = await asyncio.start_server(
            self._handle_client, "127.0.0.1", 0
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return f"http://127.0.0.1:{self.port}"

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except (
            asyncio.IncompleteReadError,
            ConnectionResetError,
            asyncio.LimitOverrunError,
        ):
            writer.close()
            return
        try:
            head_text = raw_head.decode("latin-1")
            lines = head_text.split("\r\n")
            method, path, _ver = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length") or "0")
            body = await reader.readexactly(cl) if cl > 0 else b""
            rec = {"method": method, "path": path, "headers": headers, "body": body}
            self.requests.append(rec)
            status, reason, resp_headers, resp_body = self._handler(rec)
            hdr_lines = [f"HTTP/1.1 {status} {reason}"]
            has_cl = any(k.lower() == "content-length" for k, _ in resp_headers)
            for k, v in resp_headers:
                hdr_lines.append(f"{k}: {v}")
            if not has_cl:
                hdr_lines.append(f"Content-Length: {len(resp_body)}")
            hdr_lines.append("Connection: close")
            raw_head_out = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1")
            writer.write(raw_head_out + resp_body)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def test_http_proxy_tool_schemas_serializable():
    names = {s["name"] for s in HTTP_PROXY_TOOL_SCHEMAS}
    assert names == {"http_history_query"}
    json.dumps(HTTP_PROXY_TOOL_SCHEMAS)


def test_url_scope_check_blocks_ssrf_metadata_and_ambiguous_ips():
    scope = parse_scope("http://127.0.0.1:8080/\n192.0.2.0/24\n*.example.com\n")
    assert check_url_in_scope("http://127.0.0.1:8080/api/v1", scope).allowed
    assert check_url_in_scope("https://api.example.com/health", scope).allowed
    assert check_url_in_scope("http://192.0.2.15/login", scope).allowed

    # 越界域/IP/端口
    assert not check_url_in_scope("http://127.0.0.1:9999/admin", scope).allowed
    assert not check_url_in_scope("http://198.51.100.10/", scope).allowed
    assert not check_url_in_scope("https://evil.org/", scope).allowed

    # 危险 scheme
    for bad_scheme in (
        "file:///etc/passwd",
        "gopher://127.0.0.1:8080/_test",
        "ftp://192.0.2.10/pub",
        "javascript:alert(1)",
    ):
        assert not check_url_in_scope(bad_scheme, scope).allowed

    # 云元数据 IP/域名(即便在超网 0.0.0.0/0 或 scope=None 下也默认拦截)
    broad_scope = parse_scope("0.0.0.0/0\n::/0\n")
    for meta_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        d1 = check_url_in_scope(meta_url, scope)
        d2 = check_url_in_scope(meta_url, broad_scope)
        d3 = check_url_in_scope(meta_url, None)
        assert not d1.allowed and d1.is_cloud_metadata
        assert not d2.allowed and d2.is_cloud_metadata
        assert not d3.allowed and d3.is_cloud_metadata

    # 模糊 IP 变形绕过(十进制/十六进制/八进制/短点分)
    for obf_url in (
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://127.1:8080/",
    ):
        assert not check_url_in_scope(obf_url, broad_scope).allowed

    # 仅精确显式授权 /32 时允许
    explicit_meta = parse_scope("169.254.169.254/32\n")
    assert check_url_in_scope("http://169.254.169.254/latest/", explicit_meta).allowed

    # 代理自连环路拒绝
    assert not check_url_in_scope(
        "http://127.0.0.1:8080/",
        scope,
        blocked_self_ports=frozenset({8080}),
    ).allowed


def test_header_and_url_redaction():
    redacted = redact_headers(
        [
            ("Authorization", "Bearer TESTONLY-jwt-secret-999"),
            ("Cookie", "sid=TESTONLY-cookie-val; theme=light"),
            ("Set-Cookie", "session=TESTONLY-setcookie; HttpOnly; Path=/"),
            ("X-API-Key", "TESTONLY-apikey-val"),
            ("User-Agent", "FoamTest/1.0"),
        ]
    )
    as_map = dict(redacted)
    assert "TESTONLY-jwt-secret-999" not in as_map["Authorization"]
    assert as_map["Authorization"].startswith("Bearer ")
    assert "TESTONLY-cookie-val" not in as_map["Cookie"]
    assert "sid=" in as_map["Cookie"]
    assert "TESTONLY-setcookie" not in as_map["Set-Cookie"]
    assert "HttpOnly" in as_map["Set-Cookie"]
    assert "TESTONLY-apikey-val" not in as_map["X-API-Key"]
    assert as_map["User-Agent"] == "FoamTest/1.0"

    safe_url = redact_url_for_evidence(
        "http://user:TESTONLY-pass@127.0.0.1:8080/api"
        "?page=1&api_key=TESTONLY-qkey&token=TESTONLY-tok"
    )
    assert "TESTONLY-pass" not in safe_url
    assert "TESTONLY-qkey" not in safe_url
    assert "TESTONLY-tok" not in safe_url
    assert "page=1" in safe_url


async def test_proxy_captures_redacted_exchange_and_passes_verify(tmp_path: Path):
    """R37-AC01: 捕获 Python/curl 请求,脱敏落盘附件并过 foam verify。"""
    def app(req):
        if req["path"].startswith("/echo"):
            payload = {"ok": True, "method": req["method"], "path": req["path"]}
            body = json.dumps(payload).encode()
            return (
                200,
                "OK",
                [
                    ("Content-Type", "application/json"),
                    ("Set-Cookie", "sid=TESTONLY-setcookie-789; HttpOnly; Path=/"),
                    ("X-Server-Tag", "foam-lab"),
                ],
                body,
            )
        return (404, "Not Found", [("Content-Type", "text/plain")], b"not found")

    server = _MiniHttpServer(app)
    base_url = await server.start()
    eng = Engagement.create(tmp_path, objective="TESTONLY proxy capture")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37a-1", events_path=eng.paths.events_jsonl)
    scope = parse_scope(f"{base_url}/\n")
    proxy = HttpEvidenceProxy(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
    )
    try:
        proxy_url = await proxy.start()
        assert proxy_url.startswith("http://127.0.0.1:")

        # 1) Python httpx 经代理发带敏感头的 POST 请求
        async with httpx.AsyncClient(proxy=proxy_url, trust_env=False) as client:
            resp = await client.post(
                f"{base_url}/echo?api_key=TESTONLY-query-secret",
                headers={
                    "Authorization": "Bearer TESTONLY-bearer-secret-999",
                    "Cookie": "auth=TESTONLY-cookie-xyz; pref=1",
                    "X-API-Key": "TESTONLY-xapikey-123",
                },
                content=b'{"probe":"hello"}',
            )
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

        # 2) 若本机有 curl,通过 BashTool + ToolExecutor 自动注入代理实测
        if shutil.which("curl"):
            executor = ToolExecutor(
                scratch_dir=eng.ensure_scratch_dir(), proxy_url=proxy_url
            )
            bash = BashTool(eng.paths.outputs, executor=executor)
            try:
                cmd = (
                    "curl -sS -H 'Authorization: Bearer TESTONLY-curl-tok' "
                    f"{base_url}/echo"
                )
                res = await bash.run_command(cmd)
                assert res["status"] == "completed"
                assert res["exit_code"] == 0
                assert '"ok": true' in res["output_view"] or (
                    '"ok":true' in res["output_view"]
                )
            finally:
                await bash.aclose()

        # 校验 evidence_attachments 落盘、权限 0600 与零敏感明文(含上游回显)
        attachments = eng.index.list_evidence_attachments(kind="http_exchange")
        expected_min = 2 if shutil.which("curl") else 1
        assert len(attachments) >= expected_min
        for att in attachments:
            assert att["redacted"] == 1
            assert att["mime_type"] == "message/http"
            full_path = eng.paths.root / att["path"]
            assert full_path.is_file()
            assert stat.S_IMODE(full_path.stat().st_mode) == 0o600
            raw_text = full_path.read_text(encoding="utf-8")
            assert "=== REQUEST ===" in raw_text
            assert "=== RESPONSE ===" in raw_text
            for leaked in (
                "TESTONLY-bearer-secret-999",
                "TESTONLY-cookie-xyz",
                "TESTONLY-xapikey-123",
                "TESTONLY-query-secret",
                "TESTONLY-setcookie-789",
                "TESTONLY-curl-tok",
            ):
                assert leaked not in raw_text

        # 校验 http_history_query 工具检索与脱敏
        q = await proxy.dispatch(
            "http_history_query",
            {"method": "POST", "path_contains": "/echo", "include_bodies": True},
        )
        assert q["proxy_running"] is True
        assert q["total"] == 1
        entry = q["entries"][0]
        assert entry["status_code"] == 200
        assert entry["attachment_path"].startswith("evidence/attachments/http/")
        dumped_q = json.dumps(q, ensure_ascii=False)
        for leaked in (
            "TESTONLY-bearer-secret-999",
            "TESTONLY-cookie-xyz",
            "TESTONLY-xapikey-123",
            "TESTONLY-query-secret",
            "TESTONLY-setcookie-789",
        ):
            assert leaked not in dumped_q

        # 写入闭合 run + manifest 以验证 foam verify files=pass
        audit.append(KIND_RUN_STARTED, {"run_id": "r37a-1", "objective": "proxy"})
        audit.append(
            KIND_RUN_FINISHED,
            {
                "run_id": "r37a-1",
                "status": "finished",
                "rounds": 1,
                "input_tokens": 1,
                "output_tokens": 1,
            },
        )
        for extra_out in eng.paths.outputs.glob("*"):
            if extra_out.is_file():
                extra_out.unlink()
        await proxy.aclose()
        audit.close()
        bus.close()
        eng.close()

        assert write_manifest(eng.paths.root) is not None
        vr = verify_engagement(eng.paths.root)
        assert vr.dimensions["files"].status == "pass", vr.dimensions["files"]
        assert vr.overall == "pass", vr

        # 篡改对照: 改写已登记 .http 文件任意字节 -> foam verify files 必 fail
        first_file = eng.paths.root / attachments[0]["path"]
        first_file.write_text(
            first_file.read_text(encoding="utf-8") + "\nTAMPERED\n",
            encoding="utf-8",
        )
        vr_tampered = verify_engagement(eng.paths.root)
        assert vr_tampered.dimensions["files"].status == "fail"
    finally:
        await proxy.aclose()
        await server.close()


async def test_proxy_blocks_out_of_scope_and_302_ssrf_with_mutation_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R37-AC01 + 突变自检: 直接越界/302 跳圈外/云元数据均拦截;突变则失守。"""
    outside_server = _MiniHttpServer(
        lambda req: (200, "OK", [("Content-Type", "text/plain")], b"OUTSIDE_SECRET")
    )
    outside_url = await outside_server.start()

    def in_scope_app(req):
        if req["path"] == "/redir-outside":
            return (
                302,
                "Found",
                [("Location", f"{outside_url}/steal")],
                b"redirecting",
            )
        if req["path"] == "/redir-metadata":
            return (
                302,
                "Found",
                [("Location", "http://169.254.169.254/latest/meta-data/iam/")],
                b"redirecting",
            )
        if req["path"] == "/redir-ok":
            return (302, "Found", [("Location", "/final-ok")], b"redirecting")
        if req["path"] == "/final-ok":
            return (200, "OK", [("Content-Type", "text/plain")], b"ALLOWED_OK")
        return (200, "OK", [("Content-Type", "text/plain")], b"ok")

    target_server = _MiniHttpServer(in_scope_app)
    target_url = await target_server.start()

    eng = Engagement.create(tmp_path, objective="TESTONLY 302 ssrf guard")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37a-ssrf", events_path=eng.paths.events_jsonl)
    scope = parse_scope(f"{target_url}/\n")
    proxy = HttpEvidenceProxy(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
    )
    try:
        proxy_url = await proxy.start()
        async with httpx.AsyncClient(
            proxy=proxy_url, follow_redirects=True, trust_env=False
        ) as client:
            # 1. 直接访问圈外目标 -> 403 拦截,圈外服务器零命中
            r_direct = await client.get(f"{outside_url}/direct")
            assert r_direct.status_code == 403
            assert len(outside_server.requests) == 0

            # 2. 合法目标 302 跳圈外 -> 实时拦截 403,无 Location,圈外零触达
            r_redir_out = await client.get(f"{target_url}/redir-outside")
            assert r_redir_out.status_code == 403
            assert "location" not in {k.lower() for k in r_redir_out.headers}
            assert "OUTSIDE_SECRET" not in r_redir_out.text
            assert len(outside_server.requests) == 0

            # 3. 合法目标 302 跳云元数据 169.254.169.254 -> 403 拦截
            r_redir_meta = await client.get(f"{target_url}/redir-metadata")
            assert r_redir_meta.status_code == 403
            assert "location" not in {k.lower() for k in r_redir_meta.headers}

            # 4. 圈内合法 302 跳转 -> 正常放行并完成两跳
            r_ok = await client.get(f"{target_url}/redir-ok")
            assert r_ok.status_code == 200
            assert r_ok.text == "ALLOWED_OK"

        # 5. CONNECT 越界隧道 -> 403 拒绝且零触达圈外
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        try:
            writer.write(
                f"CONNECT 127.0.0.1:{outside_server.port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{outside_server.port}\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            connect_resp = await reader.read(4096)
            assert b"403" in connect_resp.splitlines()[0]
            assert len(outside_server.requests) == 0
        finally:
            writer.close()
            await writer.wait_closed()

        # 校验审计链、replay 渲染与事件总线
        records = read_records(eng.paths.audit_jsonl)
        denied_recs = [r for r in records if r["kind"] == KIND_HTTP_PROXY_DENIED]
        assert len(denied_recs) >= 4
        assert any(
            (r["payload"] or {}).get("redirect_from") == f"{target_url}/redir-outside"
            for r in denied_recs
        )
        assert any(
            (r["payload"] or {}).get("is_cloud_metadata") is True
            for r in denied_recs
        )
        for rec in denied_recs:
            assert "HTTP代理拒绝" in format_record(rec)
        milestone_events = bus.history(levels=[LEVEL_MILESTONE])
        assert any(ev.kind == "guard_denied" for ev in milestone_events)

        # 突变自检: 停用 3xx 校验分支,验证未受保护时确实透传 302 Location
        monkeypatch.setattr(
            proxy, "_check_redirect_location", lambda *_a, **_kw: None
        )
        async with httpx.AsyncClient(
            proxy=proxy_url, follow_redirects=False, trust_env=False
        ) as client:
            mutated = await client.get(f"{target_url}/redir-outside")
            assert mutated.status_code == 302
            assert mutated.headers.get("location") == f"{outside_url}/steal"
    finally:
        await proxy.aclose()
        bus.close()
        audit.close()
        eng.close()
        await target_server.close()
        await outside_server.close()


async def test_proxy_dynamic_scope_protected_refusal_and_close_run(tmp_path: Path):
    """动态 scope 生效、protected 拒绝逃逸 netns、close_run 统一关闭端口。"""
    server = _MiniHttpServer(
        lambda req: (200, "OK", [("Content-Type", "text/plain")], b"OK")
    )
    target_url = await server.start()
    eng = Engagement.create(tmp_path, objective="TESTONLY dynamic scope")
    audit = AuditLog(eng.paths.audit_jsonl)

    fake_boundary = object()
    with pytest.raises(ValueError, match="protected"):
        ToolExecutor(boundary=fake_boundary, proxy_url="http://127.0.0.1:8888")
    with pytest.raises(ValueError, match="protected"):
        HttpEvidenceProxy(eng.paths.root, boundary=fake_boundary)

    current_scope = [parse_scope(f"{target_url}/\n")]
    proxy = HttpEvidenceProxy(
        eng.paths.root,
        index=eng.index,
        scope_provider=lambda: current_scope[0],
        audit=audit,
    )
    try:
        proxy_url = await proxy.start()
        port = proxy.port
        async with httpx.AsyncClient(proxy=proxy_url, trust_env=False) as client:
            assert (await client.get(f"{target_url}/a")).status_code == 200
            current_scope[0] = parse_scope("192.0.2.0/24\n")
            assert (await client.get(f"{target_url}/b")).status_code == 403

        runtime = RunRuntime(
            http_proxy=proxy,
            engagement=eng,
            audit=audit,
        )
        rep = await close_run(runtime, run_id="r37a-close", reason="test")
        assert rep["cleanup_status"] == "ok"
        assert not proxy.is_running
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", port)
        rep2 = await proxy.aclose()
        assert rep2["cleanup_status"] == "ok"
    finally:
        await proxy.aclose()
        audit.close()
        eng.close()
        await server.close()


def test_cli_http_proxy_flag_and_protected_rejection():
    """CLI 支持 --http-proxy 开关; protected 下在装配层 fail-closed 拒绝。"""
    from foam.cli import build_parser

    parser = build_parser()
    parsed = parser.parse_args(["run", "--http-proxy", "-t", "192.0.2.10"])
    assert parsed.http_proxy is True
    default_parsed = parser.parse_args(["run", "-t", "192.0.2.10"])
    assert default_parsed.http_proxy is False

