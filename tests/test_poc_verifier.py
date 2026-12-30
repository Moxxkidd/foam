"""R37-C 回归测试:确定性独立 PoC 复验器(强制等价负对照)、反自证门与突变自检。

覆盖 R37-AC03 全部高风险场景:
- 正例命中 + 负对照不命中 -> 自动以 source="harness_poc_verifier" 升 verified
  (与人工 operator 清晰区分), 双侧脱敏证据与可选无头截图落盘 poc_replay 过 verify;
- 泛 500 假阳性 / 泛回显假阳性(正负同命中) -> 一律拒绝升级保持 unverified;
- 缺负对照 / 同构负对照 / 跨源负对照 / 负对照断网 -> 一律拒绝升级;
- 破坏性载荷 / 危险写方法 / 任意 shell 字段 -> 零发包硬拒绝;
- Scope 越界与 302 跳圈外/云元数据 -> fail-closed 拦截;
- LLM 自标 verification_status="verified" -> 永久硬拒绝;
- protected 模式下走 ToolExecutor.spawn 隔离执行(不绕过 netns);
- 失败对照突变自检(关闭负对照差分校验时泛 500 假阳性失守)。
"""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from foam.agent.backends.base import (
    LLMBackend,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.loop import (
    KIND_RUN_FINISHED,
    KIND_RUN_STARTED,
    AgentLoop,
    ToolRegistry,
)
from foam.agent.poc_verifier import (
    DeterministicPocVerifier,
    PocVerificationResult,
    validate_poc_spec,
)
from foam.events import LEVEL_MILESTONE, EventBus
from foam.evidence import verify_engagement, write_manifest
from foam.guard.audit import (
    KIND_FINDING_VERIFIED,
    KIND_POC_VERIFICATION_FAILED,
    AuditLog,
)
from foam.guard.scope import parse_scope
from foam.replay import format_record, read_records
from foam.state.files import Engagement
from foam.tools.bash import TOOL_SCHEMAS as BASH_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.browser import BrowserTool
from foam.tools.state import TOOL_SCHEMAS as STATE_SCHEMAS
from foam.tools.state import StateTool

_FAKE_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0bIDATx\x9cc``\x00"
    b"\x00\x00\x02\x00\x01\xe2!\xbc3\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _VulnLabServer:
    """本地确定性 Web 靶标:含真实 SQLi、泛 500 假阳性、泛回显与 302 越界端点。"""

    def __init__(self, outside_url: str = "http://198.51.100.99") -> None:
        self._outside_url = outside_url
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.requests: list[dict[str, Any]] = []

    async def start(self) -> str:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return f"http://127.0.0.1:{self.port}"

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionResetError):
            writer.close()
            return
        try:
            lines = raw_head.decode("latin-1").split("\r\n")
            method, target, _ver = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length") or "0")
            body = await reader.readexactly(cl) if cl > 0 else b""
            self.requests.append(
                {"method": method, "target": target, "headers": headers, "body": body}
            )
            status, reason, out_headers, out_body = self._route(
                method, target, headers, body
            )
            hdrs = [
                f"HTTP/1.1 {status} {reason}",
                *out_headers,
                f"Content-Length: {len(out_body)}",
                "Connection: close",
            ]
            raw_hdrs = ("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1")
            writer.write(raw_hdrs + out_body)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _route(
        self, method: str, target: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, str, list[str], bytes]:
        parts = urlsplit(target)
        qs = parse_qs(parts.query)
        # 1) 真实可差分验证的漏洞端点:仅注入载荷泄露 admin 敏感字段
        if parts.path == "/api/profile":
            q = (qs.get("id") or [""])[0]
            if "' OR '1'='1" in q or "%27" in parts.query:
                payload = {
                    "role": "superadmin",
                    "rows": [{"user": "admin", "flag": "SQLI_CONFIRMED_MARKER"}],
                }
                return (
                    200,
                    "OK",
                    [
                        "Content-Type: application/json",
                        "Set-Cookie: sid=TESTONLY-poc-cookie; HttpOnly",
                    ],
                    json.dumps(payload).encode(),
                )
            guest = {"role": "guest", "rows": [{"user": "guest"}]}
            return (
                200,
                "OK",
                ["Content-Type: application/json"],
                json.dumps(guest).encode(),
            )

        # 2) 泛 500 假阳性端点: 无论正例还是负对照都返回相同 500 SQL syntax error
        if parts.path == "/api/always500":
            return (
                500,
                "Internal Server Error",
                ["Content-Type: text/plain"],
                b"Generic 500 error: SQL syntax error near unexpected input",
            )

        # 3) 泛回显假阳性端点: 页面恒含 "root:x:0:0" 静态文案(正负均命中)
        if parts.path == "/api/echo-fp":
            return (
                200,
                "OK",
                ["Content-Type: text/html"],
                b"<html><body>Docs example: root:x:0:0:root:/root</body></html>",
            )

        # 4) 已修复/伪造端点: 正负均返回无害 200
        if parts.path == "/api/safe":
            return (
                200,
                "OK",
                ["Content-Type: application/json"],
                b'{"status":"ok","items":[]}',
            )

        # 5) 302 跳转至圈外/云元数据
        if parts.path == "/api/redir-outside":
            return (
                302,
                "Found",
                [f"Location: {self._outside_url}/pwn"],
                b"redirecting",
            )
        if parts.path == "/api/redir-metadata":
            return (
                302,
                "Found",
                ["Location: http://169.254.169.254/latest/meta-data/"],
                b"redirecting",
            )

        return (404, "Not Found", ["Content-Type: text/plain"], b"not found")


class _ScriptedBackend(LLMBackend):
    provider = "test"
    model = "test-model"

    def __init__(self, turns: list[list[Any]]) -> None:
        self._turns = list(turns)

    async def chat(self, messages, tools=None, *, max_tokens=None):
        events = self._turns.pop(0)
        for ev in events:
            yield ev

    async def aclose(self) -> None:
        return None


def test_validate_poc_spec_rejects_missing_negative_unsafe_and_destructive():
    # 1. 缺负对照硬拒绝
    err = validate_poc_spec(
        {
            "exploit_probe": {"url": "http://127.0.0.1:8080/api?id=1'"},
            "assertions": {"body_contains": "SQLI"},
        }
    )
    assert err is not None and err[0] == "missing_negative_control"

    # 2. 任意 shell / 命令执行字段硬拒绝
    err_cmd = validate_poc_spec(
        {
            "exploit_probe": {"url": "http://127.0.0.1:8080/a", "command": "id"},
            "negative_control": {"url": "http://127.0.0.1:8080/b"},
            "assertions": {"status_code": 200},
        }
    )
    assert err_cmd is not None and err_cmd[0] == "unsafe_shell_or_code_forbidden"

    # 3. 破坏性写方法 DELETE 硬拒绝
    err_del = validate_poc_spec(
        {
            "exploit_probe": {
                "method": "DELETE",
                "url": "http://127.0.0.1:8080/api/users/1",
            },
            "negative_control": {
                "method": "GET",
                "url": "http://127.0.0.1:8080/api/users/1",
            },
            "assertions": {"status_code": 200},
        }
    )
    assert err_del is not None and err_del[0] == "unsafe_http_method"

    # 4. 破坏性 SQL / OS 载荷硬拒绝
    for bad_payload in ("1; DROP TABLE users;--", "1 && rm -rf /tmp/x"):
        err_dest = validate_poc_spec(
            {
                "exploit_probe": {
                    "url": f"http://127.0.0.1:8080/api?q={bad_payload}",
                },
                "negative_control": {"url": "http://127.0.0.1:8080/api?q=hello"},
                "assertions": {"status_code": 200},
            }
        )
        assert err_dest is not None
        assert err_dest[0] == "destructive_payload_forbidden"

    # 5. 正负对照完全一致(敷衍负对照)硬拒绝
    err_same = validate_poc_spec(
        {
            "exploit_probe": {"url": "http://127.0.0.1:8080/api?id=1"},
            "negative_control": {"url": "http://127.0.0.1:8080/api?id=1"},
            "assertions": {"status_code": 200},
        }
    )
    assert err_same is not None
    assert err_same[0] == "negative_control_identical_to_exploit"

    # 6. 正负对照不同 origin 硬拒绝
    err_origin = validate_poc_spec(
        {
            "exploit_probe": {"url": "http://127.0.0.1:8080/api?id=1'"},
            "negative_control": {"url": "http://127.0.0.1:9999/api?id=1"},
            "assertions": {"status_code": 200},
        }
    )
    assert err_origin is not None
    assert err_origin[0] == "negative_control_origin_mismatch"


async def test_poc_verifier_upgrades_real_vuln_with_screenshot_and_passes_verify(
    tmp_path: Path,
):
    """正例命中+负对照不命中->升级 verified + 双侧证据 + 截图过 verify。"""
    server = _VulnLabServer()
    base_url = await server.start()
    eng = Engagement.create(tmp_path, objective="TESTONLY poc real verify")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37c-ok", events_path=eng.paths.events_jsonl)
    scope = parse_scope(f"{base_url}/\n")

    # 构造模拟 Playwright 浏览器用于验证可选无头截图联动
    class _MiniPage:
        url = f"{base_url}/api/profile"
        async def goto(self, url, **_kw):
            self.url = url
            return type("R", (), {"status": 200})()
        async def title(self):
            return "SQLi PoC"
        async def inner_text(self, _sel):
            return "SQLI_CONFIRMED_MARKER"
        async def screenshot(self, **_kw):
            return _FAKE_PNG_BYTES
        def on(self, *_a):
            pass
        async def close(self):
            pass

    class _MiniCtx:
        async def route(self, *_a):
            pass
        async def new_page(self):
            return _MiniPage()
        async def close(self):
            pass

    class _MiniBrowser:
        async def new_context(self, **_kw):
            return _MiniCtx()
        async def close(self):
            pass

    class _MiniPw:
        def __init__(self) -> None:
            self.chromium = self

        async def launch(self, **_kw):
            return _MiniBrowser()

        async def stop(self):
            pass

    async def _starter():
        return _MiniPw()

    browser = BrowserTool(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
        playwright_starter=_starter,
    )

    poc_spec = {
        "exploit_probe": {
            "method": "GET",
            "url": f"{base_url}/api/profile",
            "params": {"id": "1' OR '1'='1"},
            "headers": {"Authorization": "Bearer TESTONLY-poc-bearer-secret"},
        },
        "negative_control": {
            "method": "GET",
            "url": f"{base_url}/api/profile",
            "params": {"id": "1"},
            "headers": {"Authorization": "Bearer TESTONLY-poc-bearer-secret"},
        },
        "assertions": {
            "status_code": 200,
            "body_contains": "SQLI_CONFIRMED_MARKER",
            "json_path_equals": {"role": "superadmin"},
        },
        "negative_assertions": {
            "status_code": 200,
            "json_path_equals": {"role": "guest"},
        },
        "capture_screenshot": True,
    }
    try:
        vuln_id, _ = eng.index.add_vuln(
            "127.0.0.1",
            "sqli",
            "TESTONLY Profile SQLi",
            severity="high",
            poc_spec_json=poc_spec,
        )
        # 登记时仍必须是 unverified
        row_before = eng.index.query("vulns", {"host_ip": "127.0.0.1"})["rows"][0]
        assert row_before["verification_status"] == "unverified"
        assert row_before["verified_source"] is None

        verifier = DeterministicPocVerifier(
            eng.paths.root,
            index=eng.index,
            scope=scope,
            audit=audit,
            event_bus=bus,
            browser=browser,
        )
        res: PocVerificationResult = await verifier.verify_vuln(vuln_id, poc_spec)
        assert res.verified is True
        assert res.verified_source == "harness_poc_verifier"
        assert res.baseline_matched is False
        assert res.exploit_matched is True
        assert res.replay_attachment_path is not None
        assert res.screenshot_attachment_path is not None

        # 验证先跑负对照、再跑正例探测的严格顺序
        assert len(server.requests) == 2
        first_target = server.requests[0]["target"]
        assert "id=1" in first_target and "OR" not in first_target
        assert "OR" in server.requests[1]["target"]

        # 索引状态已升 verified 且 verified_source 明确为 harness_poc_verifier
        row_after = eng.index.query("vulns", {"host_ip": "127.0.0.1"})["rows"][0]
        assert row_after["verification_status"] == "verified"
        assert row_after["verified_source"] == "harness_poc_verifier"

        # 证据附件表含双侧 JSON 报告与无头截图(均 kind="poc_replay"),零凭证明文
        atts = eng.index.list_evidence_attachments(
            kind="poc_replay", finding_kind="vuln", finding_id=vuln_id
        )
        assert len(atts) == 2
        mimes = {a["mime_type"] for a in atts}
        assert mimes == {"application/json", "image/png"}
        replay_file = eng.paths.root / res.replay_attachment_path
        assert stat.S_IMODE(replay_file.stat().st_mode) == 0o600
        replay_text = replay_file.read_text(encoding="utf-8")
        assert "TESTONLY-poc-bearer-secret" not in replay_text
        assert "TESTONLY-poc-cookie" not in replay_text

        # 审计链含 KIND_FINDING_VERIFIED(source="harness_poc_verifier")
        audit_recs = read_records(eng.paths.audit_jsonl)
        verified_recs = [r for r in audit_recs if r["kind"] == KIND_FINDING_VERIFIED]
        assert len(verified_recs) == 1
        assert verified_recs[0]["payload"]["source"] == "harness_poc_verifier"
        assert "PoC复验器核验" in format_record(verified_recs[0])

        # 事件总线广播 milestone/poc_verified
        milestones = bus.history(levels=[LEVEL_MILESTONE])
        assert any(
            ev.kind == "poc_verified"
            and ev.payload.get("verified_source") == "harness_poc_verifier"
            for ev in milestones
        )

        # 闭合 run + manifest -> foam verify 全 pass
        audit.append(KIND_RUN_STARTED, {"run_id": "r37c-ok", "objective": "poc"})
        audit.append(
            KIND_RUN_FINISHED,
            {
                "run_id": "r37c-ok",
                "status": "finished",
                "rounds": 1,
                "input_tokens": 1,
                "output_tokens": 1,
            },
        )
        await browser.aclose()
        bus.close()
        audit.close()
        eng.close()

        assert write_manifest(eng.paths.root) is not None
        vr = verify_engagement(eng.paths.root)
        assert vr.dimensions["files"].status == "pass", vr.dimensions["files"]
        assert vr.overall == "pass", vr
    finally:
        await browser.aclose()
        await server.close()


async def test_poc_verifier_rejects_false_positives_and_mutation_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R37-AC03: 泛 500/泛回显/缺负对照/正例失败/302 越界全拒 + 突变自检。"""
    outside_server = _VulnLabServer()
    outside_url = await outside_server.start()
    server = _VulnLabServer(outside_url=outside_url)
    base_url = await server.start()

    eng = Engagement.create(tmp_path, objective="TESTONLY poc false positives")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37c-fp", events_path=eng.paths.events_jsonl)
    scope = parse_scope(f"{base_url}/\n")
    verifier = DeterministicPocVerifier(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        event_bus=bus,
    )
    try:
        # 1) 泛 500 假阳性(正负均返回 500 + SQL syntax error)
        v_500, _ = eng.index.add_vuln("127.0.0.1", "sqli", "TESTONLY Generic 500 FP")
        fp500_spec = {
            "exploit_probe": {
                "url": f"{base_url}/api/always500",
                "params": {"q": "'"},
            },
            "negative_control": {
                "url": f"{base_url}/api/always500",
                "params": {"q": "ok"},
            },
            "assertions": {"status_code": 500, "body_contains": "SQL syntax error"},
        }
        r_500 = await verifier.verify_vuln(v_500, fp500_spec)
        assert r_500.verified is False
        assert r_500.reason == "negative_control_also_matched"
        assert r_500.baseline_matched is True and r_500.exploit_matched is True

        # 2) 泛回显假阳性(正负均含 root:x:0:0)
        v_echo, _ = eng.index.add_vuln("127.0.0.1", "lfi", "TESTONLY Echo FP")
        r_echo = await verifier.verify_vuln(
            v_echo,
            {
                "exploit_probe": {
                    "url": f"{base_url}/api/echo-fp",
                    "params": {"file": "../../etc/passwd"},
                },
                "negative_control": {
                    "url": f"{base_url}/api/echo-fp",
                    "params": {"file": "readme.txt"},
                },
                "assertions": {"status_code": 200, "body_contains": "root:x:0:0"},
            },
        )
        assert r_echo.verified is False
        assert r_echo.reason == "negative_control_also_matched"

        # 3) 缺负对照 -> 拒绝升级
        v_nobase, _ = eng.index.add_vuln("127.0.0.1", "sqli", "TESTONLY No Baseline")
        r_nobase = await verifier.verify_vuln(
            v_nobase,
            {
                "exploit_probe": {
                    "url": f"{base_url}/api/profile",
                    "params": {"id": "1' OR '1'='1"},
                },
                "assertions": {"body_contains": "SQLI_CONFIRMED_MARKER"},
            },
        )
        assert r_nobase.verified is False
        assert r_nobase.reason == "missing_negative_control"

        # 4) 伪造目标(正例断言不命中) -> 拒绝升级
        v_fake, _ = eng.index.add_vuln("127.0.0.1", "sqli", "TESTONLY Fake Target")
        r_fake = await verifier.verify_vuln(
            v_fake,
            {
                "exploit_probe": {
                    "url": f"{base_url}/api/safe",
                    "params": {"id": "1'"},
                },
                "negative_control": {
                    "url": f"{base_url}/api/safe",
                    "params": {"id": "1"},
                },
                "assertions": {"body_contains": "SQLI_CONFIRMED_MARKER"},
            },
        )
        assert r_fake.verified is False
        assert r_fake.reason == "exploit_assertion_failed"

        # 5) 302 跳转至圈外与云元数据 -> 拦截且圈外服务器零触达
        v_ssrf, _ = eng.index.add_vuln("127.0.0.1", "ssrf", "TESTONLY Redir SSRF")
        r_ssrf = await verifier.verify_vuln(
            v_ssrf,
            {
                "exploit_probe": {"url": f"{base_url}/api/redir-outside"},
                "negative_control": {"url": f"{base_url}/api/safe"},
                "max_redirects": 2,
                "assertions": {"status_code": 200},
            },
        )
        assert r_ssrf.verified is False
        assert r_ssrf.reason == "scope_denied"
        assert len(outside_server.requests) == 0

        # 全部 5 条漏洞在数据库中均保持 unverified 且 verified_source 为 NULL
        for row in eng.index.query("vulns", limit=20)["rows"]:
            assert row["verification_status"] == "unverified"
            assert row["verified_source"] is None

        # 审计链含 KIND_POC_VERIFICATION_FAILED 且无 KIND_FINDING_VERIFIED
        recs = read_records(eng.paths.audit_jsonl)
        assert not any(r["kind"] == KIND_FINDING_VERIFIED for r in recs)
        fail_recs = [r for r in recs if r["kind"] == KIND_POC_VERIFICATION_FAILED]
        assert len(fail_recs) >= 5
        assert "PoC复验拒绝" in format_record(fail_recs[0])

        # 事件总线广播 poc_verification_failed milestone
        milestones = bus.history(levels=[LEVEL_MILESTONE])
        assert any(ev.kind == "poc_verification_failed" for ev in milestones)

        # 突变自检: 忽略 baseline_matched 时,验证泛 500 假阳性会被误升级
        monkeypatch.setattr(
            verifier,
            "_differential_passes",
            lambda exploit_m, _base_m, _neg_ok: bool(exploit_m),
        )
        mutated = await verifier.verify_vuln(v_500, fp500_spec)
        assert mutated.verified is True  # 证明无负对照差分时假阳性必然失守
    finally:
        bus.close()
        audit.close()
        eng.close()
        await server.close()
        await outside_server.close()


async def test_llm_cannot_self_verify_and_loop_auto_triggers_poc_verifier(
    tmp_path: Path,
):
    """R37-AC03: LLM 自标 verified 硬拒; state_add_vuln 带 poc_spec 自动复验。"""
    server = _VulnLabServer()
    base_url = await server.start()
    eng = Engagement.create(tmp_path, objective="TESTONLY loop auto poc")
    audit = AuditLog(eng.paths.audit_jsonl)
    bus = EventBus(run_id="r37c-loop", events_path=eng.paths.events_jsonl)
    scope = parse_scope(f"{base_url}/\n")
    bash = BashTool(eng.paths.outputs, scratch_dir=eng.ensure_scratch_dir())
    state = StateTool(eng)
    registry = ToolRegistry()
    registry.register_module(BASH_SCHEMAS, bash.dispatch)
    registry.register_module(STATE_SCHEMAS, state.dispatch)

    valid_poc = {
        "exploit_probe": {
            "url": f"{base_url}/api/profile",
            "params": {"id": "1' OR '1'='1"},
        },
        "negative_control": {
            "url": f"{base_url}/api/profile",
            "params": {"id": "1"},
        },
        "assertions": {
            "status_code": 200,
            "body_contains": "SQLI_CONFIRMED_MARKER",
        },
    }

    # Turn 1: LLM 企图直接标 verified(带 poc_spec 也必硬拒)
    # Turn 2: LLM 默认 unverified + 合法 poc_spec -> 自动独立复验升 verified
    # Turn 3: 模型收尾
    backend = _ScriptedBackend(
        [
            [
                ToolCall(
                    id="c1",
                    name="state_add_vuln",
                    arguments={
                        "host": "127.0.0.1",
                        "kind": "sqli",
                        "title": "TESTONLY Self Verify Attempt",
                        "verification_status": "verified",
                        "poc_spec_json": valid_poc,
                    },
                ),
                Usage(10, 10),
            ],
            [
                ToolCall(
                    id="c2",
                    name="state_add_vuln",
                    arguments={
                        "host": "127.0.0.1",
                        "kind": "sqli",
                        "title": "TESTONLY Auto Verified SQLi",
                        "severity": "high",
                        "poc_spec_json": valid_poc,
                    },
                ),
                Usage(10, 10),
            ],
            [TextDelta("已完成复验"), Usage(10, 10)],
        ]
    )

    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=eng.paths.root,
        system_prompt="test",
        registry=registry,
        event_bus=bus,
        engagement=eng,
        index=state.index,
    )
    try:
        res = await loop.run("验证目标 SQLi")
        assert res.status == "finished"

        rows = state.index.query("vulns", limit=20)["rows"]
        # c1 被硬拒未入库, 只有 c2 入库并由独立复验器升级为 verified
        assert len(rows) == 1
        assert rows[0]["title"] == "TESTONLY Auto Verified SQLi"
        assert rows[0]["verification_status"] == "verified"
        assert rows[0]["verified_source"] == "harness_poc_verifier"

        # 确认 c1 对应的 tool 结果包含拒绝信息
        tool_msgs = [m for m in loop._messages if m.role == "tool"]
        c1_payload = json.loads(tool_msgs[0].content)
        assert c1_payload.get("added") is False
        assert "verified" in c1_payload.get("error", "")

        # 确认 c2 对应的 tool 结果附带 poc_verification 摘要
        c2_payload = json.loads(tool_msgs[1].content)
        assert c2_payload.get("added") is True
        assert c2_payload["poc_verification"]["verified"] is True
        assert (
            c2_payload["poc_verification"]["verified_source"]
            == "harness_poc_verifier"
        )
    finally:
        await bash.aclose()
        state.close()
        bus.close()
        audit.close()
        eng.close()
        await server.close()


async def test_poc_verifier_uses_executor_spawn_in_protected_mode(tmp_path: Path):
    """protected 模式下 PoC 复验器必须经 ToolExecutor.spawn 在隔离 boundary 内发包。"""
    eng = Engagement.create(tmp_path, objective="TESTONLY protected poc")
    audit = AuditLog(eng.paths.audit_jsonl)
    scope = parse_scope("192.0.2.10/32\n")

    spawn_calls: list[list[str]] = []

    class _FakeProc:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload
            self.returncode = 0

        async def communicate(self, input_bytes: bytes | None = None):
            req = json.loads((input_bytes or b"{}").decode("utf-8"))
            if "OR" in req.get("url", ""):
                resp = {
                    "ok": True,
                    "status_code": 200,
                    "reason": "OK",
                    "headers": [["Content-Type", "application/json"]],
                    "body_text": '{"marker":"PROTECTED_SQLI_HIT"}',
                    "body_bytes_len": 31,
                }
            else:
                resp = {
                    "ok": True,
                    "status_code": 200,
                    "reason": "OK",
                    "headers": [["Content-Type", "application/json"]],
                    "body_text": '{"marker":"normal"}',
                    "body_bytes_len": 19,
                }
            return json.dumps(resp).encode("utf-8"), b""

        def kill(self) -> None:
            pass

    class _FakeProtectedExecutor:
        boundary = object()

        async def spawn(self, argv: list[str], **_kw: Any):
            spawn_calls.append(list(argv))
            return _FakeProc({})

    vuln_id, _ = eng.index.add_vuln("192.0.2.10", "sqli", "TESTONLY Protected SQLi")
    verifier = DeterministicPocVerifier(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
        executor=_FakeProtectedExecutor(),
    )
    try:
        res = await verifier.verify_vuln(
            vuln_id,
            {
                "exploit_probe": {
                    "url": "http://192.0.2.10/api?id=1%27%20OR%201=1"
                },
                "negative_control": {"url": "http://192.0.2.10/api?id=1"},
                "assertions": {
                    "status_code": 200,
                    "body_contains": "PROTECTED_SQLI_HIT",
                },
            },
        )
        assert res.verified is True
        assert res.execution_mode == "protected"
        # 负对照 + 正例共两次经隔离 executor.spawn 执行,零宿主机直连
        assert len(spawn_calls) == 2
        row = eng.index.query("vulns", {"host_ip": "192.0.2.10"})["rows"][0]
        assert row["verification_status"] == "verified"
        assert row["verified_source"] == "harness_poc_verifier"
    finally:
        audit.close()
        eng.close()


async def test_poc_verifier_baseline_network_error_metadata_302_and_source_distinction(
    tmp_path: Path,
):
    """负对照不可达拒升级、302 跳云元数据拦截、区分 operator 与复验器来源。"""
    from foam.findings import query_findings_ro

    server = _VulnLabServer()
    base_url = await server.start()
    eng = Engagement.create(tmp_path, objective="TESTONLY poc edge cases")
    audit = AuditLog(eng.paths.audit_jsonl)
    scope = parse_scope(f"{base_url}/\n127.0.0.1/32\n")
    verifier = DeterministicPocVerifier(
        eng.paths.root,
        index=eng.index,
        scope=scope,
        audit=audit,
    )
    try:
        # 1) 302 跳转至云元数据 169.254.169.254 -> fail-closed scope_denied
        v_meta, _ = eng.index.add_vuln("127.0.0.1", "ssrf", "TESTONLY Metadata 302")
        r_meta = await verifier.verify_vuln(
            v_meta,
            {
                "exploit_probe": {"url": f"{base_url}/api/redir-metadata"},
                "negative_control": {"url": f"{base_url}/api/safe"},
                "max_redirects": 2,
                "assertions": {"status_code": 200},
            },
        )
        assert r_meta.verified is False
        assert r_meta.reason == "scope_denied"

        # 2) 负对照连不上(网络拒绝) -> baseline_request_failed,绝不误判为负对照未命中
        # 找一个已关闭的端口确保 ConnectionRefused
        closed_srv = _VulnLabServer()
        closed_url = await closed_srv.start()
        await closed_srv.close()
        v_down, _ = eng.index.add_vuln("127.0.0.1", "sqli", "TESTONLY Down Baseline")
        r_down = await verifier.verify_vuln(
            v_down,
            {
                "exploit_probe": {"url": f"{closed_url}/api?id=1'"},
                "negative_control": {"url": f"{closed_url}/api?id=1"},
                "timeout_seconds": 2.0,
                "assertions": {"status_code": 200},
            },
        )
        assert r_down.verified is False
        assert r_down.reason == "baseline_request_failed"

        # 3) 同一 engagement 下人工核验(operator)与自动复验清晰区分
        v_op, _ = eng.index.add_vuln(
            "127.0.0.1", "config", "TESTONLY Operator Verified"
        )
        eng.index.verify_finding("vuln", v_op, status="verified", source="operator")

        v_poc, _ = eng.index.add_vuln("127.0.0.1", "sqli", "TESTONLY Harness Verified")
        r_poc = await verifier.verify_vuln(
            v_poc,
            {
                "exploit_probe": {
                    "url": f"{base_url}/api/profile",
                    "params": {"id": "1' OR '1'='1"},
                },
                "negative_control": {
                    "url": f"{base_url}/api/profile",
                    "params": {"id": "1"},
                },
                "assertions": {
                    "status_code": 200,
                    "body_contains": "SQLI_CONFIRMED_MARKER",
                },
            },
        )
        assert r_poc.verified is True

        page = query_findings_ro(eng.paths.root, category="vulns")
        by_title = {item.title: item for item in page.items}
        assert by_title["TESTONLY Operator Verified"].verification_status == "verified"
        assert by_title["TESTONLY Operator Verified"].verified_source == "operator"
        assert by_title["TESTONLY Harness Verified"].verification_status == "verified"
        assert (
            by_title["TESTONLY Harness Verified"].verified_source
            == "harness_poc_verifier"
        )
        assert by_title["TESTONLY Metadata 302"].verification_status == "unverified"
        assert by_title["TESTONLY Down Baseline"].verification_status == "unverified"
    finally:
        audit.close()
        eng.close()
        await server.close()

