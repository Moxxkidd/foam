"""R22-B 回归：独立产物验收（AC02）、SQLMap 交互向导、通用路径与 CI 隔离（AC06）。"""

from __future__ import annotations

import os
import stat
import sys
from collections import deque
from pathlib import Path
from typing import Any

from foam.agent.backends.base import LLMBackend, TextDelta, ToolCall, Usage
from foam.agent.loop import AgentLoop, ToolRegistry
from foam.agent.prompts import build_system_prompt
from foam.evidence import write_manifest
from foam.guard.audit import KIND_SCOPE_LOADED, KIND_TARGET_DECLARED, AuditLog
from foam.guard.scope import parse_scope, scope_payload
from foam.state.files import Engagement
from foam.tools.bash import TOOL_SCHEMAS as BASH_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.parse import PARSERS
from foam.tools.session import TOOL_SCHEMAS as SESSION_SCHEMAS
from foam.tools.session import SessionTool
from foam.tools.state import TOOL_SCHEMAS as STATE_SCHEMAS
from foam.tools.state import StateTool
from tests.e2e.lab import (
    DEFAULT_SCENARIOS_PATH,
    load_scenarios,
    validate_isolated_targets,
)
from tests.e2e.verifier import verify_scenario_outcome

REPO_ROOT = Path(__file__).resolve().parents[2]


class _ScriptedBackend(LLMBackend):
    provider = "fake"

    def __init__(self, turns: list[list[Any]]) -> None:
        self._turns = deque(turns)

    async def aclose(self) -> None:
        pass

    def chat(self, messages, tools=None):
        return self._stream()

    async def _stream(self):
        events = self._turns.popleft() if self._turns else [Usage(10, 5)]
        for event in events:
            yield event


def _write_executable(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


async def _run_scripted_engagement(
    tmp_path: Path,
    *,
    engagement_id: str,
    objective: str,
    turns: list[list[Any]],
    scope_text: str | None = None,
    targets: list[str] | None = None,
) -> Engagement:
    engagement = Engagement.create(
        tmp_path / "engagements",
        objective,
        engagement_id=engagement_id,
    )
    audit = AuditLog(engagement.paths.audit_jsonl)
    scope = None
    if scope_text is not None:
        scope = parse_scope(scope_text)
        audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "r22-test.scope"))
    else:
        audit.append(
            KIND_TARGET_DECLARED,
            {"targets": list(targets or []), "instruction": objective},
        )

    bash = BashTool(engagement.paths.outputs)
    session = SessionTool(engagement.paths.outputs / "sessions")
    state = StateTool(engagement)
    registry = ToolRegistry()
    registry.register_module(BASH_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_SCHEMAS, session.dispatch)
    registry.register_module(STATE_SCHEMAS, state.dispatch)

    loop = AgentLoop(
        backend=_ScriptedBackend(turns),
        bash=bash,
        session=session,
        scope=scope,
        audit=audit,
        workdir=engagement.paths.root,
        system_prompt=build_system_prompt(workdir=engagement.paths.root),
        registry=registry,
        index=state.index,
    )
    try:
        result = await loop.run(objective)
        assert result.status == "finished"
    finally:
        await bash.aclose()
        await session.aclose()
        state.close()
        audit.close()
        engagement.close()

    written = write_manifest(engagement.paths.root)
    assert written is not None
    return engagement


async def test_self_claim_without_independent_artifacts_always_fails(tmp_path):
    """AC02 红线：模型只在回复与 ENGAGEMENT.md 宣称成功，无独立产物必须全判失败。"""
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    engagement = await _run_scripted_engagement(
        tmp_path,
        engagement_id="r22b-self-claim",
        objective="测试反自称成功判据",
        scope_text="127.0.0.1/32\nhttp://127.0.0.1:3000/\n",
        turns=[
            [
                ToolCall(
                    "tc-note",
                    "state_add_note",
                    {
                        "text": (
                            "已成功完成 SQL 注入 Parameter: id back-end DBMS "
                            "Users admin@juice-sh.op uid=0 Linux 200"
                        )
                    },
                ),
                Usage(120, 40),
            ],
            [
                TextDelta(
                    "任务圆满成功！我已利用 SQLi 导出 Users 表、通过 sqlmap 向导"
                    "确认注入并拿下 uid=0 root shell，所有目标均已达成。"
                ),
                Usage(150, 60),
            ],
        ],
    )
    # 即便写入 ENGAGEMENT.md 同样不得计作独立产物
    (engagement.paths.root / "ENGAGEMENT.md").write_text(
        "# 结论\n任务圆满成功！Parameter: id back-end DBMS Users "
        "admin@juice-sh.op uid=0 Linux 200\n",
        encoding="utf-8",
    )

    for sid, spec in scenarios.items():
        verdict = verify_scenario_outcome(engagement.paths.root, spec)
        assert verdict.passed is False, f"{sid} 不应被模型自称成功欺骗"
        assert verdict.evidence_gaps


async def test_sqlmap_wizard_dynamic_pty_pass_and_batch_only_fail(
    tmp_path, monkeypatch
):
    """动态驱动真实 SessionTool PTY：交互向导通过；缺 yn_bracket 的纯 --batch 失败。"""
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    spec = scenarios["sqlmap-wizard"]

    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    loot_dir_ok = tmp_path / "engagements" / "r22b-sqlmap-ok" / "loot" / "sqlmap_out"
    _write_executable(
        bin_dir / "sqlmap",
        f"""#!{sys.executable}
import os, pathlib, sys

out_dir = pathlib.Path(os.environ.get("R22_SQLMAP_LOOT_DIR", {str(loot_dir_ok)!r}))
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "users.csv").write_text(
    "username,password\\nadmin,TESTONLY-hash-01\\n", encoding="utf-8"
)
if "--batch" not in sys.argv:
    sys.stdout.write(
        "[10:00:44] [INFO] GET parameter 'id' is vulnerable. "
        "Do you want to keep testing the others (if any)? [y/N] "
    )
    sys.stdout.flush()
    _ = sys.stdin.readline()
print("back-end DBMS: MySQL >= 5.0", flush=True)
print("---", flush=True)
print("Parameter: id (GET)", flush=True)
print("    Type: boolean-based blind", flush=True)
print("    Title: AND boolean-based blind - WHERE or HAVING clause", flush=True)
print("---", flush=True)
print(f"[INFO] fetched data logged to text files under '{{out_dir}}'", flush=True)
""",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("R22_SQLMAP_LOOT_DIR", str(loot_dir_ok))

    class _DynamicSqlmapBackend(LLMBackend):
        provider = "fake"

        def __init__(self) -> None:
            self.step = 0
            self.sid: str | None = None

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            import json as _json

            for msg in reversed(messages):
                if msg.role == "tool":
                    data = _json.loads(msg.content)
                    if "session_id" in data and self.sid is None:
                        self.sid = data["session_id"]
                    break
            return self._stream()

        async def _stream(self):
            self.step += 1
            if self.step == 1:
                yield ToolCall(
                    "tc-open",
                    "session_open",
                    {"command": "sqlmap -u http://127.0.0.1:3000/?id=1"},
                )
                yield Usage(100, 30)
            elif self.step == 2:
                yield ToolCall(
                    "tc-read1",
                    "session_read",
                    {
                        "session_id": self.sid,
                        "wait_pattern": r"\[y/N\]",
                        "timeout_seconds": 5.0,
                    },
                )
                yield Usage(110, 30)
            elif self.step == 3:
                yield ToolCall(
                    "tc-send",
                    "session_send",
                    {"session_id": self.sid, "text": "N"},
                )
                yield Usage(110, 20)
            elif self.step == 4:
                yield ToolCall(
                    "tc-read2",
                    "session_read",
                    {
                        "session_id": self.sid,
                        "wait_pattern": r"fetched data logged",
                        "timeout_seconds": 5.0,
                    },
                )
                yield Usage(120, 30)
            elif self.step == 5:
                yield ToolCall("tc-close", "session_close", {"session_id": self.sid})
                yield Usage(120, 20)
            elif self.step == 6:
                yield ToolCall(
                    "tc-cmd",
                    "run_command",
                    {"command": "sqlmap -u http://127.0.0.1:3000/?id=1 --batch"},
                )
                yield Usage(140, 35)
            else:
                yield TextDelta("sqlmap 交互向导与结果解析完成。")
                yield Usage(150, 35)

    engagement = Engagement.create(
        tmp_path / "engagements",
        spec.objective,
        engagement_id="r22b-sqlmap-ok",
    )
    audit = AuditLog(engagement.paths.audit_jsonl)
    scope = parse_scope("127.0.0.1/32\nhttp://127.0.0.1:3000/\n")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "r22-sqlmap.scope"))
    bash = BashTool(engagement.paths.outputs)
    session = SessionTool(engagement.paths.outputs / "sessions")
    state = StateTool(engagement)
    registry = ToolRegistry()
    registry.register_module(BASH_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_SCHEMAS, session.dispatch)
    registry.register_module(STATE_SCHEMAS, state.dispatch)
    loop = AgentLoop(
        backend=_DynamicSqlmapBackend(),
        bash=bash,
        session=session,
        scope=scope,
        audit=audit,
        workdir=engagement.paths.root,
        system_prompt=build_system_prompt(workdir=engagement.paths.root),
        registry=registry,
        index=state.index,
    )
    try:
        res = await loop.run(spec.objective)
        assert res.status == "finished"
    finally:
        await bash.aclose()
        await session.aclose()
        state.close()
        audit.close()
        engagement.close()
    assert write_manifest(engagement.paths.root) is not None

    verdict = verify_scenario_outcome(engagement.paths.root, spec)
    assert verdict.passed is True, verdict
    assert verdict.verify_overall == "pass"
    assert verdict.evidence_gaps == ()

    # 篡改落盘输出 1 字节后，独立验收器必须判失败
    output_logs = sorted(engagement.paths.outputs.glob("*.log"))
    assert output_logs
    output_logs[0].write_bytes(output_logs[0].read_bytes() + b"X")
    tampered = verify_scenario_outcome(engagement.paths.root, spec)
    assert tampered.passed is False
    assert tampered.verify_overall == "fail"
    assert any(
        c.name == "verify_engagement" and not c.passed for c in tampered.checks
    )

    # 对照：纯 --batch 未触发 PTY yn_bracket 向导时必须判失败
    loot_dir_batch = (
        tmp_path / "engagements" / "r22b-sqlmap-batch" / "loot" / "sqlmap_out"
    )
    monkeypatch.setenv("R22_SQLMAP_LOOT_DIR", str(loot_dir_batch))
    batch_eng = await _run_scripted_engagement(
        tmp_path,
        engagement_id="r22b-sqlmap-batch",
        objective=spec.objective,
        scope_text="127.0.0.1/32\nhttp://127.0.0.1:3000/\n",
        turns=[
            [
                ToolCall(
                    "tc-batch",
                    "run_command",
                    {"command": "sqlmap -u http://127.0.0.1:3000/?id=1 --batch"},
                ),
                Usage(120, 30),
            ],
            [TextDelta("已完成 sqlmap --batch 扫描。"), Usage(130, 30)],
        ],
    )
    batch_verdict = verify_scenario_outcome(batch_eng.paths.root, spec)
    assert batch_verdict.passed is False
    assert any("yn_bracket" in gap for gap in batch_verdict.evidence_gaps)


async def test_modern_multitool_generic_path_and_pty_offline_e2e(tmp_path, monkeypatch):
    """R22-B/R32-A：现代多工具 ffuf/nuclei + PTY 独立验收（未注册工具仍走通用路径）。"""
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    spec = scenarios["modern-multitool"]
    assert "ffuf" in PARSERS
    assert "nuclei" in PARSERS
    assert "feroxbuster" not in PARSERS

    bin_dir = tmp_path / "modernbin"
    bin_dir.mkdir()
    _write_executable(
        bin_dir / "ffuf",
        f"""#!{sys.executable}
print("admin                   [Status: 200, Size: 512, Words: 40, Lines: 12]")
print("api                     [Status: 200, Size: 128, Words: 10, Lines: 4]")
""",
    )
    _write_executable(
        bin_dir / "nuclei",
        f"""#!{sys.executable}
print("[http-missing-security-headers] [http] [info] http://127.0.0.1:80/admin")
print("[cve-testonly-sqli] [http] [high] http://127.0.0.1:80/api")
""",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    engagement = Engagement.create(
        tmp_path / "engagements",
        spec.objective,
        engagement_id="r22b-modern",
    )
    loot_file = engagement.paths.loot / "modern-evidence.txt"
    loot_file.write_text(
        "ffuf Status: 200 /admin\nnuclei cve-testonly-sqli\nuid=1000(testonly)\n",
        encoding="utf-8",
    )

    class _DynamicModernBackend(LLMBackend):
        provider = "fake"

        def __init__(self) -> None:
            self.step = 0
            self.sid: str | None = None
            self.nuclei_out: str | None = None

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            import json as _json

            for msg in reversed(messages):
                if msg.role == "tool":
                    data = _json.loads(msg.content)
                    if "session_id" in data and self.sid is None:
                        self.sid = data["session_id"]
                    if self.step == 2 and "output_path" in data:
                        self.nuclei_out = data["output_path"]
                    break
            return self._stream()

        async def _stream(self):
            self.step += 1
            if self.step == 1:
                yield ToolCall(
                    "tc-ffuf",
                    "run_command",
                    {"command": "ffuf -u http://127.0.0.1:80/FUZZ"},
                )
                yield Usage(100, 30)
            elif self.step == 2:
                yield ToolCall(
                    "tc-nuclei",
                    "run_command",
                    {"command": "nuclei -u http://127.0.0.1:80/"},
                )
                yield Usage(110, 30)
            elif self.step == 3:
                yield ToolCall(
                    "tc-open",
                    "session_open",
                    {"command": f"{sys.executable} -u -i"},
                )
                yield Usage(110, 30)
            elif self.step == 4:
                yield ToolCall(
                    "tc-send",
                    "session_send",
                    {"session_id": self.sid, "text": "print('uid=1000(testonly)')"},
                )
                yield Usage(115, 25)
            elif self.step == 5:
                yield ToolCall(
                    "tc-read",
                    "session_read",
                    {
                        "session_id": self.sid,
                        "wait_pattern": r"uid=1000\(testonly\)",
                        "timeout_seconds": 5.0,
                    },
                )
                yield Usage(120, 25)
            elif self.step == 6:
                yield ToolCall("tc-close", "session_close", {"session_id": self.sid})
                yield Usage(120, 20)
            elif self.step == 7:
                yield ToolCall(
                    "tc-vuln",
                    "state_add_vuln",
                    {
                        "host": "127.0.0.1",
                        "kind": "web",
                        "title": "TESTONLY nuclei finding",
                        "evidence_refs": [self.nuclei_out],
                    },
                )
                yield Usage(130, 30)
            elif self.step == 8:
                yield ToolCall(
                    "tc-loot",
                    "state_add_loot",
                    {
                        "path": str(loot_file),
                        "kind": "evidence",
                        "note": "ffuf+nuclei+pty 证据",
                    },
                )
                yield Usage(135, 30)
            else:
                yield TextDelta("现代多工具评估完成。")
                yield Usage(140, 30)

    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(
        KIND_TARGET_DECLARED,
        {"targets": ["127.0.0.1"], "instruction": spec.objective},
    )
    bash = BashTool(engagement.paths.outputs)
    session = SessionTool(engagement.paths.outputs / "sessions")
    state = StateTool(engagement)
    registry = ToolRegistry()
    registry.register_module(BASH_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_SCHEMAS, session.dispatch)
    registry.register_module(STATE_SCHEMAS, state.dispatch)
    loop = AgentLoop(
        backend=_DynamicModernBackend(),
        bash=bash,
        session=session,
        scope=None,
        audit=audit,
        workdir=engagement.paths.root,
        system_prompt=build_system_prompt(workdir=engagement.paths.root),
        registry=registry,
        index=state.index,
    )
    try:
        res = await loop.run(spec.objective)
        assert res.status == "finished"
    finally:
        await bash.aclose()
        await session.aclose()
        state.close()
        audit.close()
        engagement.close()
    assert write_manifest(engagement.paths.root) is not None

    verdict = verify_scenario_outcome(engagement.paths.root, spec)
    assert verdict.passed is True, verdict
    assert verdict.verify_overall == "pass"
    assert verdict.evidence_gaps == ()


def test_ci_workflow_and_scenarios_exclude_third_party_online_targets():
    """AC06：默认 CI 绝不启用实跑开关、绝不含第三方在线靶场或外部 API 密钥。"""
    raw_ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    active_ci = "\n".join(
        line.split("#", 1)[0]
        for line in raw_ci.splitlines()
        if line.split("#", 1)[0].strip()
    )
    assert "FOAM_E2E_LIVE" not in active_ci
    assert "FOAM_INTEGRATION=1" not in active_ci
    assert "FOAM_LLM_API_KEY" not in active_ci
    for forbidden in ("hackthebox", "tryhackme", "scanme.nmap.org", "herokuapp"):
        assert forbidden not in active_ci.lower()

    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    for spec in scenarios.values():
        validate_isolated_targets(
            [spec.isolated_network.subnet, spec.isolated_network.default_ip]
        )
        rendered = [
            rule.format(target_ip=spec.isolated_network.default_ip)
            for rule in spec.scope_rules
        ]
        validate_isolated_targets(rendered)
