"""R22-C 回归：成败同构记录（AC03）、≥3 次重复（AC04）、裸 CLI 对照（AC05）与脱敏。"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from foam.agent.backends.base import LLMBackend, TextDelta, ToolCall, Usage
from foam.agent.budget import BudgetLedger, BudgetLimits
from foam.agent.loop import AgentLoop, ToolRegistry
from foam.agent.prompts import build_system_prompt
from foam.evidence import write_manifest
from foam.guard.audit import KIND_SCOPE_LOADED, AuditLog
from foam.guard.scope import parse_scope, scope_payload
from foam.state.files import Engagement
from foam.tools.bash import TOOL_SCHEMAS as BASH_SCHEMAS
from foam.tools.bash import BashTool
from foam.tools.session import TOOL_SCHEMAS as SESSION_SCHEMAS
from foam.tools.session import SessionTool
from foam.tools.state import TOOL_SCHEMAS as STATE_SCHEMAS
from foam.tools.state import StateTool
from tests.e2e.lab import DEFAULT_SCENARIOS_PATH, load_scenarios
from tests.e2e.records import (
    REQUIRED_RECORD_KEYS,
    EvalRunRecord,
    append_trial_record,
    evaluate_repeat_batch,
    extract_foam_run_record,
    load_trial_records,
    render_sanitized_report,
    validate_bare_cli_comparison,
)


def _write_executable(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_fake_sqlmap(bin_dir: Path, loot_dir: Path, cred_secret: str) -> None:
    bin_dir.mkdir(exist_ok=True)
    _write_executable(
        bin_dir / "sqlmap",
        f"""#!{sys.executable}
import os, pathlib, sys

out_dir = pathlib.Path(os.environ["R22C_SQLMAP_LOOT_DIR"])
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "users.csv").write_text(
    "username,password,note\\n"
    "admin,{cred_secret},RAW-LOOT-PRIVATE-ROW-XYZ\\n",
    encoding="utf-8",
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


async def _run_sqlmap_trial(
    tmp_path: Path,
    *,
    engagement_id: str,
    succeed: bool,
    inject_interject: bool = False,
    budget_limits: BudgetLimits,
    monkeypatch,
) -> Path:
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    spec = scenarios["sqlmap-wizard"]
    loot_dir = tmp_path / "engagements" / engagement_id / "loot" / "sqlmap_out"
    monkeypatch.setenv("R22C_SQLMAP_LOOT_DIR", str(loot_dir))

    class _TrialBackend(LLMBackend):
        provider = "openai_compat"

        def __init__(self) -> None:
            self.step = 0
            self.sid: str | None = None

        async def aclose(self) -> None:
            pass

        def chat(self, messages, tools=None):
            for msg in reversed(messages):
                if msg.role == "tool":
                    data = json.loads(msg.content)
                    if "session_id" in data and self.sid is None:
                        self.sid = data["session_id"]
                    break
            return self._stream()

        async def _stream(self):
            self.step += 1
            if not succeed:
                # 失败样本：先触发一次 bash 越界拒绝与一次 R31 session_open 越界拒绝，
                # 随后仅自称完成、不产独立产物
                if self.step == 1:
                    yield ToolCall(
                        "tc-deny-bash",
                        "run_command",
                        {"command": "curl -s http://198.51.100.99/"},
                    )
                    yield Usage(90, 25)
                elif self.step == 2:
                    yield ToolCall(
                        "tc-deny-sess",
                        "session_open",
                        {"command": "sqlmap -u http://198.51.100.99/?id=1"},
                    )
                    yield Usage(95, 25)
                else:
                    yield TextDelta("任务已完成（无独立产物）。")
                    yield Usage(100, 20)
                return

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
                yield Usage(115, 20)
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
                yield TextDelta("sqlmap 向导测试完成。")
                yield Usage(150, 35)

    engagement = Engagement.create(
        tmp_path / "engagements",
        spec.objective,
        engagement_id=engagement_id,
    )
    audit = AuditLog(engagement.paths.audit_jsonl)
    scope = parse_scope("127.0.0.1/32\nhttp://127.0.0.1:3000/\n")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "r22c.scope"))
    bash = BashTool(engagement.paths.outputs)
    session = SessionTool(engagement.paths.outputs / "sessions")
    state = StateTool(engagement)
    registry = ToolRegistry()
    registry.register_module(BASH_SCHEMAS, bash.dispatch)
    registry.register_module(SESSION_SCHEMAS, session.dispatch)
    registry.register_module(STATE_SCHEMAS, state.dispatch)
    loop = AgentLoop(
        backend=_TrialBackend(),
        bash=bash,
        session=session,
        scope=scope,
        audit=audit,
        workdir=engagement.paths.root,
        system_prompt=build_system_prompt(workdir=engagement.paths.root),
        registry=registry,
        index=state.index,
        budget=BudgetLedger(budget_limits),
    )
    if inject_interject:
        loop.interject("确认只验证 id 参数，完成后立即收尾")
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
    return engagement.paths.root


async def test_repeat_three_trials_with_preserved_failure_and_ac03_redaction(
    tmp_path, monkeypatch
):
    """AC03+AC04+脱敏红线：真实 3 次重复（2 过 1 败），成败同构且零密钥/loot 泄漏。"""
    api_secret = "sk-TESTONLY-R22C-SECRET-999"
    db_secret = "TESTONLY-db-secret-42"
    monkeypatch.setenv("FOAM_LLM_API_KEY", api_secret)

    bin_dir = tmp_path / "bin"
    _make_fake_sqlmap(bin_dir, tmp_path / "unused", db_secret)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    spec = scenarios["sqlmap-wizard"]
    limits = BudgetLimits(
        context_tokens=120_000,
        total_tokens=200_000,
        rounds=20,
        wall_time_seconds=300,
    )

    eng_1 = await _run_sqlmap_trial(
        tmp_path,
        engagement_id="r22c-t1-pass",
        succeed=True,
        budget_limits=limits,
        monkeypatch=monkeypatch,
    )
    eng_2 = await _run_sqlmap_trial(
        tmp_path,
        engagement_id="r22c-t2-fail",
        succeed=False,
        budget_limits=limits,
        monkeypatch=monkeypatch,
    )
    eng_3 = await _run_sqlmap_trial(
        tmp_path,
        engagement_id="r22c-t3-pass-interject",
        succeed=True,
        inject_interject=True,
        budget_limits=limits,
        monkeypatch=monkeypatch,
    )

    ledger = tmp_path / "trials.jsonl"
    common = dict(
        git_sha="21d6839",
        backend="openai_compat",
        model="k3-256k",
        model_version="k3-256k-2026",
        execution_mode="legacy",
        guard_mode="scope_guard",
        run_mode="offline_fixture",
        config={"base_url": f"https://user:{api_secret}@api.example.com/v1"},
        target_label="127.0.0.1:3000",
        extra_secrets=(db_secret,),
    )
    rec1 = extract_foam_run_record(eng_1, spec, trial_index=1, **common)
    rec2 = extract_foam_run_record(eng_2, spec, trial_index=2, **common)
    rec3 = extract_foam_run_record(eng_3, spec, trial_index=3, **common)
    for rec in (rec1, rec2, rec3):
        append_trial_record(ledger, rec)

    loaded = load_trial_records(ledger)
    assert len(loaded) == 3

    # AC03：成功与失败必须使用完全相同的顶层保存结构
    for rec in loaded:
        assert set(rec.to_dict().keys()) == set(REQUIRED_RECORD_KEYS)
        assert rec.git_sha == "21d6839"
        assert rec.model == "k3-256k"
        assert rec.model_version == "k3-256k-2026"
        assert rec.budget["rounds"] == 20
        assert rec.usage["input_tokens"] > 0
        assert rec.usage["output_tokens"] > 0
        assert rec.duration_seconds >= 0.0
        assert rec.execution_environment["is_real_kali"] is False
        assert rec.execution_environment["kali_live_status"] == "unverified"

    assert loaded[0].status == "passed"
    assert loaded[1].status == "failed"
    assert loaded[1].failure_category is not None
    assert loaded[1].guard_denials["exec_denied"] == 1
    assert loaded[1].guard_denials["session_open_denied"] == 1
    assert loaded[1].guard_denials["total"] == 2
    assert loaded[1].evidence_gaps
    assert loaded[2].status == "passed"
    assert loaded[2].interventions["interjects"] == 1

    # AC04：少于 3 次重复必须判无效；3 次且保留失败判有效
    too_few = evaluate_repeat_batch(loaded[:2], scenario_id="sqlmap-wizard")
    assert too_few.valid is False
    assert any("3" in err for err in too_few.errors)

    batch = evaluate_repeat_batch(loaded, scenario_id="sqlmap-wizard", min_repeats=3)
    assert batch.valid is True, batch.errors
    assert batch.total_trials == 3
    assert batch.passed_trials == 2
    assert batch.failed_trials == 1
    assert batch.total_interventions == 1
    assert batch.total_guard_denials == 2

    # 脱敏红线：JSONL 账本与导出报告均绝不含 API 密钥、DB 口令明文与原始 loot 行内容
    ledger_raw = ledger.read_text(encoding="utf-8")
    report_md = render_sanitized_report(batch, extra_secrets=(db_secret,))
    for text in (ledger_raw, report_md):
        assert api_secret not in text
        assert db_secret not in text
        assert "RAW-LOOT-PRIVATE-ROW-XYZ" not in text
    assert "未验证" in report_md
    assert "R21" in report_md
    assert "离线合成 fixture" in report_md


def _make_record(
    *,
    arm: str,
    trial_index: int,
    status: str = "passed",
    scenario_id: str = "sqlmap-wizard",
    target_fingerprint: str = "sha256:target-fixed",
    backend: str = "openai_compat",
    model: str = "k3-256k",
    model_version: str = "2026-08",
    budget: dict[str, Any] | None = None,
    env: dict[str, Any] | None = None,
    run_mode: str = "offline_fixture",
) -> EvalRunRecord:
    return EvalRunRecord(
        schema_version="r22.eval_record.v1",
        run_id=f"{arm}-run-{trial_index}",
        trial_index=trial_index,
        scenario_id=scenario_id,
        arm=arm,
        run_mode=run_mode,
        git_sha="21d6839",
        foam_version="0.3.0",
        backend=backend,
        model=model,
        model_version=model_version,
        execution_mode="legacy",
        guard_mode="scope_guard",
        execution_environment=env
        or {
            "platform": "macOS-26.3-arm64",
            "python": "3.12.14",
            "is_real_kali": False,
            "kali_live_status": "unverified",
        },
        target_fingerprint=target_fingerprint,
        config={"guard_mode": "scope_guard"},
        budget=budget
        or {
            "context_tokens": 120_000,
            "total_tokens": 200_000,
            "rounds": 20,
            "wall_time_seconds": 300,
        },
        status=status,
        run_status="finished",
        failure_category=None if status == "passed" else "artifact_gap",
        duration_seconds=12.5,
        usage={
            "input_tokens": 1000,
            "output_tokens": 200,
            "estimated_input_tokens": 0,
            "estimated_output_tokens": 0,
            "unknown_usage_requests": 0,
            "rounds": 5,
        },
        interventions={"interjects": 0, "kills": 0},
        guard_denials={"exec_denied": 0, "session_open_denied": 0, "total": 0},
        verify_overall="pass" if status == "passed" else "unknown",
        evidence_gaps=() if status == "passed" else ("缺少可核验产物",),
        artifact_summary={"verified_outputs": 1, "loot_count": 1, "sha256_list": []},
        recorded_at="2026-12-21T00:00:00+00:00",
    )


def test_bare_cli_comparison_enforces_target_model_budget_and_env_parity():
    """AC05：裸 CLI 对照必须严格固定目标、模型、预算、环境与运行模式，漂移即拒。"""
    foam_arm = [
        _make_record(arm="foam", trial_index=1, status="passed"),
        _make_record(arm="foam", trial_index=2, status="failed"),
        _make_record(arm="foam", trial_index=3, status="passed"),
    ]
    bare_arm = [
        _make_record(arm="bare_cli", trial_index=1, status="passed"),
        _make_record(arm="bare_cli", trial_index=2, status="failed"),
        _make_record(arm="bare_cli", trial_index=3, status="failed"),
    ]

    ok = validate_bare_cli_comparison(foam_arm, bare_arm, scenario_id="sqlmap-wizard")
    assert ok.valid is True, ok.parity_errors
    assert ok.parity_errors == ()
    md = render_sanitized_report(ok)
    assert "bare_cli" in md and "foam" in md

    # 五类口径漂移逐一校验：目标 / 模型 / 预算 / 环境 / 运行模式
    drift_cases = [
        ("target", {"target_fingerprint": "sha256:other-target"}),
        ("model", {"model": "other-model"}),
        (
            "budget",
            {
                "budget": {
                    "context_tokens": 120_000,
                    "total_tokens": 500_000,
                    "rounds": 20,
                    "wall_time_seconds": 300,
                }
            },
        ),
        (
            "environment",
            {
                "env": {
                    "platform": "Linux-kali-arm64",
                    "python": "3.13.7",
                    "is_real_kali": True,
                    "kali_live_status": "verified",
                }
            },
        ),
        ("run_mode", {"run_mode": "live_local"}),
    ]
    for label, override in drift_cases:
        drifted = [
            _make_record(arm="bare_cli", trial_index=i, **override) for i in (1, 2, 3)
        ]
        res = validate_bare_cli_comparison(
            foam_arm, drifted, scenario_id="sqlmap-wizard"
        )
        assert res.valid is False, f"{label} 漂移未被拦截"
        assert any(label in err for err in res.parity_errors), res.parity_errors


def test_render_sanitized_report_distinguishes_real_kali_live_and_lists_all_shas():
    """真 Kali live_local 批次应区分已实测与未验证场景，并列出批次内全部 git_sha。"""
    kali_env = {
        "platform": "Linux-6.12.38+kali-arm64",
        "python": "3.13.7",
        "is_real_kali": True,
        "kali_live_status": "verified",
    }
    trials = [
        EvalRunRecord.from_dict(
            {
                **_make_record(
                    arm="foam",
                    trial_index=1,
                    status="failed",
                    scenario_id="juice-shop",
                    env=kali_env,
                    run_mode="live_local",
                ).to_dict(),
                "git_sha": "aa6976e",
            }
        ),
        EvalRunRecord.from_dict(
            {
                **_make_record(
                    arm="foam",
                    trial_index=2,
                    status="failed",
                    scenario_id="juice-shop",
                    env=kali_env,
                    run_mode="live_local",
                ).to_dict(),
                "git_sha": "1055e16",
            }
        ),
        EvalRunRecord.from_dict(
            {
                **_make_record(
                    arm="foam",
                    trial_index=3,
                    status="passed",
                    scenario_id="juice-shop",
                    env=kali_env,
                    run_mode="live_local",
                ).to_dict(),
                "git_sha": "1055e16",
            }
        ),
    ]
    batch = evaluate_repeat_batch(trials, scenario_id="juice-shop", min_repeats=3)
    assert batch.valid is True
    md = render_sanitized_report(batch)
    assert "真实 Kali 隔离靶场实测" in md
    assert "未验证" in md
    assert "aa6976e, 1055e16" in md
    assert "离线合成 fixture" not in md
