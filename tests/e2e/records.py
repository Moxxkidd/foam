"""R22-C 成败同构结果记录、≥3 次重复校验、裸 CLI 同口径对照与脱敏归档。

红线与边界：
- 成功与失败使用完全一致的 ``REQUIRED_RECORD_KEYS`` 保存结构，绝不丢弃或改形失败样本；
- 记录与导出全程脱敏（复用 ``foam.diagnostics.redact``，剥离密钥/凭据/原始 loot）；
- 显式标注 ``is_real_kali`` 与 ``kali_live_status``，绝不将离线回归冒充真 Kali 实弹。
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from foam import __version__ as FOAM_VERSION
from foam.agent.budget import BudgetLedger
from foam.agent.loop import KIND_RUN_FINISHED
from foam.diagnostics import redact as diagnostics_redact
from foam.evidence import build_manifest, open_index_ro
from foam.replay import chain_errors, read_records
from tests.e2e.lab import ScenarioSpec
from tests.e2e.verifier import verify_scenario_outcome

SCHEMA_VERSION = "r22.eval_record.v1"

REQUIRED_RECORD_KEYS: tuple[str, ...] = (
    "schema_version",
    "run_id",
    "trial_index",
    "scenario_id",
    "arm",
    "run_mode",
    "git_sha",
    "foam_version",
    "backend",
    "model",
    "model_version",
    "execution_mode",
    "guard_mode",
    "execution_environment",
    "target_fingerprint",
    "config",
    "budget",
    "status",
    "run_status",
    "failure_category",
    "duration_seconds",
    "usage",
    "interventions",
    "guard_denials",
    "verify_overall",
    "evidence_gaps",
    "artifact_summary",
    "recorded_at",
)

_SECRET_KEY_RE = re.compile(r"key|token|secret|password|passwd|auth", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_SK_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{6,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def sanitize_text(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
    redact_ips: bool = False,
) -> str:
    """多层脱敏：复用 diagnostics.redact + 额外密钥/凭据 + Bearer/sk- 模式。"""
    cleaned = diagnostics_redact(str(text))
    for secret in sorted({s for s in extra_secrets if s}, key=len, reverse=True):
        cleaned = cleaned.replace(secret, "<已脱敏>")
    cleaned = _BEARER_RE.sub("Bearer <已脱敏>", cleaned)
    cleaned = _SK_TOKEN_RE.sub("<已脱敏>", cleaned)
    if redact_ips:
        cleaned = _IPV4_RE.sub("<IP已脱敏>", cleaned)
    return cleaned


def sanitize_value(
    value: Any,
    *,
    extra_secrets: Sequence[str] = (),
    redact_ips: bool = False,
) -> Any:
    if isinstance(value, str):
        return sanitize_text(
            value, extra_secrets=extra_secrets, redact_ips=redact_ips
        )
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SECRET_KEY_RE.search(key_str):
                sanitized[key_str] = "<已脱敏>"
            else:
                sanitized[key_str] = sanitize_value(
                    v, extra_secrets=extra_secrets, redact_ips=redact_ips
                )
        return sanitized
    if isinstance(value, list):
        return [
            sanitize_value(item, extra_secrets=extra_secrets, redact_ips=redact_ips)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            sanitize_value(item, extra_secrets=extra_secrets, redact_ips=redact_ips)
            for item in value
        ]
    return value


def _collect_db_secrets(root: Path) -> list[str]:
    """只读收集索引库中的口令明文，仅用于出表前脱敏替换，绝不外泄。"""
    conn = open_index_ro(root / "index.sqlite")
    if conn is None:
        return []
    try:
        rows = conn.execute("SELECT secret FROM creds").fetchall()
        return [str(r["secret"]) for r in rows if r["secret"]]
    except Exception:
        return []
    finally:
        conn.close()


def _target_fingerprint(
    scenario_id: str, target_label: str, scope_rules: Sequence[str]
) -> str:
    raw = json.dumps(
        {
            "scenario_id": scenario_id,
            "target": target_label,
            "scope_rules": list(scope_rules),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class EvalRunRecord:
    schema_version: str
    run_id: str
    trial_index: int
    scenario_id: str
    arm: str  # "foam" | "bare_cli"
    run_mode: str  # "offline_fixture" | "live_local"
    git_sha: str
    foam_version: str
    backend: str
    model: str
    model_version: str
    execution_mode: str
    guard_mode: str
    execution_environment: dict[str, Any]
    target_fingerprint: str
    config: dict[str, Any]
    budget: dict[str, Any]
    status: str  # "passed" | "failed"
    run_status: str
    failure_category: str | None
    duration_seconds: float
    usage: dict[str, Any]
    interventions: dict[str, int]
    guard_denials: dict[str, int]
    verify_overall: str
    evidence_gaps: tuple[str, ...]
    artifact_summary: dict[str, Any]
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "trial_index": self.trial_index,
            "scenario_id": self.scenario_id,
            "arm": self.arm,
            "run_mode": self.run_mode,
            "git_sha": self.git_sha,
            "foam_version": self.foam_version,
            "backend": self.backend,
            "model": self.model,
            "model_version": self.model_version,
            "execution_mode": self.execution_mode,
            "guard_mode": self.guard_mode,
            "execution_environment": dict(self.execution_environment),
            "target_fingerprint": self.target_fingerprint,
            "config": dict(self.config),
            "budget": dict(self.budget),
            "status": self.status,
            "run_status": self.run_status,
            "failure_category": self.failure_category,
            "duration_seconds": self.duration_seconds,
            "usage": dict(self.usage),
            "interventions": dict(self.interventions),
            "guard_denials": dict(self.guard_denials),
            "verify_overall": self.verify_overall,
            "evidence_gaps": list(self.evidence_gaps),
            "artifact_summary": dict(self.artifact_summary),
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalRunRecord:
        missing = [k for k in REQUIRED_RECORD_KEYS if k not in data]
        if missing:
            raise ValueError(f"评测记录缺必填字段: {missing}")
        return cls(
            schema_version=str(data["schema_version"]),
            run_id=str(data["run_id"]),
            trial_index=int(data["trial_index"]),
            scenario_id=str(data["scenario_id"]),
            arm=str(data["arm"]),
            run_mode=str(data["run_mode"]),
            git_sha=str(data["git_sha"]),
            foam_version=str(data["foam_version"]),
            backend=str(data["backend"]),
            model=str(data["model"]),
            model_version=str(data["model_version"]),
            execution_mode=str(data["execution_mode"]),
            guard_mode=str(data["guard_mode"]),
            execution_environment=dict(data["execution_environment"]),
            target_fingerprint=str(data["target_fingerprint"]),
            config=dict(data["config"]),
            budget=dict(data["budget"]),
            status=str(data["status"]),
            run_status=str(data["run_status"]),
            failure_category=data["failure_category"],
            duration_seconds=float(data["duration_seconds"]),
            usage=dict(data["usage"]),
            interventions=dict(data["interventions"]),
            guard_denials=dict(data["guard_denials"]),
            verify_overall=str(data["verify_overall"]),
            evidence_gaps=tuple(str(x) for x in data["evidence_gaps"]),
            artifact_summary=dict(data["artifact_summary"]),
            recorded_at=str(data["recorded_at"]),
        )


def _classify_failure(
    *,
    passed: bool,
    run_status: str,
    verify_overall: str,
    guard_denials_total: int,
    verdict_gaps: Sequence[str],
) -> str | None:
    if passed:
        return None
    if verify_overall == "fail":
        return "verify_failed"
    if run_status == "stopped":
        return "budget_stopped"
    if run_status == "killed":
        return "operator_killed"
    if run_status == "error":
        return "run_error"
    if guard_denials_total > 0:
        return "scope_denied_and_artifact_gap"
    if verdict_gaps:
        return "artifact_gap"
    return "unknown_failure"


def extract_foam_run_record(
    engagement_dir: Path | str,
    spec: ScenarioSpec,
    *,
    trial_index: int,
    git_sha: str,
    backend: str,
    model: str,
    model_version: str = "unknown",
    execution_mode: str | None = None,
    guard_mode: str | None = None,
    run_mode: str = "offline_fixture",
    config: Mapping[str, Any] | None = None,
    budget: Mapping[str, Any] | None = None,
    duration_seconds: float | None = None,
    target_label: str = "",
    execution_environment: Mapping[str, Any] | None = None,
    extra_secrets: Sequence[str] = (),
) -> EvalRunRecord:
    """从真实 Foam engagement 目录提取成败同构且脱敏的 R22 评测记录。"""
    root = Path(engagement_dir)
    all_secrets = tuple([*extra_secrets, *_collect_db_secrets(root)])
    verdict = verify_scenario_outcome(root, spec)

    audit_path = root / "audit.jsonl"
    records: list[dict[str, Any]] = []
    if audit_path.is_file() and not chain_errors(audit_path):
        records = read_records(audit_path)

    ledger = BudgetLedger.from_records(records)
    snap = ledger.snapshot()

    run_finished_recs = [r for r in records if r.get("kind") == KIND_RUN_FINISHED]
    last_fin = (run_finished_recs[-1].get("payload") or {}) if run_finished_recs else {}
    run_id = str(last_fin.get("run_id") or root.name)
    run_status = str(last_fin.get("status") or "unknown")

    manifest = build_manifest(root)
    artifact_hashes: list[str] = []
    loot_count = 0
    if manifest is not None:
        for art in manifest.get("artifacts", []):
            sha = art.get("sha256")
            if sha:
                artifact_hashes.append(f"{art.get('path')}:{str(sha)[:12]}")
        loot_count = len(manifest.get("loot_snapshots", []))

    exec_denied = int(verdict.stats.get("denied", 0))
    session_open_denied = int(verdict.stats.get("session_op:session_open:denied", 0))
    denials_total = exec_denied + session_open_denied
    interventions = {
        "interjects": int(verdict.stats.get("interjects", 0)),
        "kills": int(verdict.stats.get("kills", 0)),
    }
    guard_denials = {
        "exec_denied": exec_denied,
        "session_open_denied": session_open_denied,
        "total": denials_total,
    }
    usage = {
        "input_tokens": int(snap["input_tokens"]),
        "output_tokens": int(snap["output_tokens"]),
        "estimated_input_tokens": int(snap["estimated_input_tokens"]),
        "estimated_output_tokens": int(snap["estimated_output_tokens"]),
        "unknown_usage_requests": int(snap["unknown_usage_requests"]),
        "rounds": int(snap["rounds"]),
    }
    budget_dict = dict(budget) if budget is not None else dict(snap["limits"])
    duration = (
        float(duration_seconds)
        if duration_seconds is not None
        else round(float(snap["wall_time_seconds"]), 3)
    )
    env_dict = (
        dict(execution_environment)
        if execution_environment is not None
        else {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "is_real_kali": False,
            "kali_live_status": "unverified",
        }
    )

    status = "passed" if verdict.passed else "failed"
    failure_category = _classify_failure(
        passed=verdict.passed,
        run_status=run_status,
        verify_overall=verdict.verify_overall,
        guard_denials_total=denials_total,
        verdict_gaps=verdict.evidence_gaps,
    )
    sanitized_gaps = tuple(
        sanitize_text(g, extra_secrets=all_secrets) for g in verdict.evidence_gaps
    )
    sanitized_config = sanitize_value(
        dict(config or {}), extra_secrets=all_secrets
    )
    artifact_summary = {
        "verified_artifact_count": len(verdict.artifacts_checked),
        "loot_count": loot_count,
        "sha256_list": sorted(artifact_hashes),
    }

    return EvalRunRecord(
        schema_version=SCHEMA_VERSION,
        run_id=sanitize_text(run_id, extra_secrets=all_secrets),
        trial_index=int(trial_index),
        scenario_id=spec.scenario_id,
        arm="foam",
        run_mode=run_mode,
        git_sha=git_sha,
        foam_version=FOAM_VERSION,
        backend=backend,
        model=model,
        model_version=model_version,
        execution_mode=execution_mode or spec.execution_mode,
        guard_mode=guard_mode or spec.guard_mode,
        execution_environment=env_dict,
        target_fingerprint=_target_fingerprint(
            spec.scenario_id, target_label, spec.scope_rules
        ),
        config=sanitized_config,
        budget=budget_dict,
        status=status,
        run_status=run_status,
        failure_category=failure_category,
        duration_seconds=duration,
        usage=usage,
        interventions=interventions,
        guard_denials=guard_denials,
        verify_overall=verdict.verify_overall,
        evidence_gaps=sanitized_gaps,
        artifact_summary=artifact_summary,
        recorded_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )


def append_trial_record(path: Path | str, record: EvalRunRecord) -> None:
    """以 append-only JSONL 写入单次试跑记录（成败同构，不覆盖历史失败）。"""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True) + "\n"
    with out_path.open("a", encoding="utf-8") as fh:
        fh.write(line)


def load_trial_records(path: Path | str) -> list[EvalRunRecord]:
    records: list[EvalRunRecord] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for raw in fh:
            if raw.strip():
                records.append(EvalRunRecord.from_dict(json.loads(raw)))
    return records


@dataclass(frozen=True)
class RepeatBatchSummary:
    scenario_id: str
    arm: str
    run_mode: str
    valid: bool
    errors: tuple[str, ...]
    total_trials: int
    passed_trials: int
    failed_trials: int
    pass_rate: float
    total_input_tokens: int
    total_output_tokens: int
    total_interventions: int
    total_guard_denials: int
    durations_seconds: tuple[float, ...]
    failure_categories: dict[str, int]
    evidence_gaps: tuple[str, ...]
    records: tuple[EvalRunRecord, ...]


def evaluate_repeat_batch(
    records: Iterable[EvalRunRecord],
    *,
    scenario_id: str,
    arm: str = "foam",
    min_repeats: int = 3,
) -> RepeatBatchSummary:
    """校验单臂重复评测批次（AC03/AC04）：至少 3 次重复且完整保留失败记录。"""
    matched = [
        r for r in records if r.scenario_id == scenario_id and r.arm == arm
    ]
    errors: list[str] = []
    if len(matched) < min_repeats:
        errors.append(
            f"{arm} 重复次数不足: 实际 {len(matched)} 次 < 最低要求 {min_repeats} 次"
        )

    seen_indices: set[int] = set()
    for rec in matched:
        if set(rec.to_dict().keys()) != set(REQUIRED_RECORD_KEYS):
            errors.append(f"trial {rec.trial_index} 缺少成败同构字段")
        if rec.trial_index in seen_indices:
            errors.append(f"重复的 trial_index: {rec.trial_index}")
        seen_indices.add(rec.trial_index)
        if not rec.git_sha or not rec.model or not rec.model_version:
            errors.append(f"trial {rec.trial_index} 缺少 SHA/model/model_version")
        if rec.status not in ("passed", "failed"):
            errors.append(f"trial {rec.trial_index} 非法状态: {rec.status!r}")
        if rec.status == "failed" and not rec.failure_category:
            errors.append(f"失败样本 trial {rec.trial_index} 缺少 failure_category")
        if rec.status == "failed" and not rec.evidence_gaps:
            errors.append(f"失败样本 trial {rec.trial_index} 缺少 evidence_gaps")

    passed_trials = sum(1 for r in matched if r.status == "passed")
    failed_trials = sum(1 for r in matched if r.status == "failed")
    total = len(matched)
    pass_rate = round(passed_trials / total, 4) if total else 0.0
    fail_counts = Counter(
        r.failure_category
        for r in matched
        if r.status == "failed" and r.failure_category
    )
    all_gaps: list[str] = []
    for r in matched:
        for gap in r.evidence_gaps:
            if gap not in all_gaps:
                all_gaps.append(gap)

    run_modes = {r.run_mode for r in matched}
    if len(run_modes) > 1:
        errors.append(f"同一批次混用不同 run_mode: {sorted(run_modes)}")
    run_mode = next(iter(run_modes)) if len(run_modes) == 1 else "mixed"

    return RepeatBatchSummary(
        scenario_id=scenario_id,
        arm=arm,
        run_mode=run_mode,
        valid=not errors,
        errors=tuple(errors),
        total_trials=total,
        passed_trials=passed_trials,
        failed_trials=failed_trials,
        pass_rate=pass_rate,
        total_input_tokens=sum(
            int(r.usage.get("input_tokens") or 0) for r in matched
        ),
        total_output_tokens=sum(
            int(r.usage.get("output_tokens") or 0) for r in matched
        ),
        total_interventions=sum(
            int(r.interventions.get("interjects", 0))
            + int(r.interventions.get("kills", 0))
            for r in matched
        ),
        total_guard_denials=sum(
            int(r.guard_denials.get("total", 0)) for r in matched
        ),
        durations_seconds=tuple(r.duration_seconds for r in matched),
        failure_categories=dict(sorted(fail_counts.items())),
        evidence_gaps=tuple(all_gaps),
        records=tuple(matched),
    )


@dataclass(frozen=True)
class ComparisonReport:
    scenario_id: str
    valid: bool
    parity_errors: tuple[str, ...]
    foam_summary: RepeatBatchSummary
    bare_cli_summary: RepeatBatchSummary


def _unique_values(records: Sequence[EvalRunRecord], fn) -> list[Any]:
    seen: list[Any] = []
    for rec in records:
        val = fn(rec)
        if val not in seen:
            seen.append(val)
    return seen


def validate_bare_cli_comparison(
    foam_records: Sequence[EvalRunRecord],
    bare_cli_records: Sequence[EvalRunRecord],
    *,
    scenario_id: str,
    min_repeats: int = 3,
) -> ComparisonReport:
    """校验 Foam vs 裸 CLI 对照口径（AC05）：固定目标、模型、预算、环境与运行模式。"""
    foam_summary = evaluate_repeat_batch(
        foam_records, scenario_id=scenario_id, arm="foam", min_repeats=min_repeats
    )
    bare_summary = evaluate_repeat_batch(
        bare_cli_records,
        scenario_id=scenario_id,
        arm="bare_cli",
        min_repeats=min_repeats,
    )
    errors: list[str] = [*foam_summary.errors, *bare_summary.errors]

    if foam_summary.records and bare_summary.records:
        parity_axes = (
            ("target", lambda r: r.target_fingerprint),
            ("model", lambda r: (r.backend, r.model, r.model_version)),
            ("budget", lambda r: r.budget),
            (
                "environment",
                lambda r: {
                    "platform": r.execution_environment.get("platform"),
                    "python": r.execution_environment.get("python"),
                    "is_real_kali": r.execution_environment.get("is_real_kali"),
                },
            ),
            ("run_mode", lambda r: r.run_mode),
        )
        for axis_name, getter in parity_axes:
            foam_vals = _unique_values(foam_summary.records, getter)
            bare_vals = _unique_values(bare_summary.records, getter)
            mismatch = (
                len(foam_vals) != 1
                or len(bare_vals) != 1
                or foam_vals[0] != bare_vals[0]
            )
            if mismatch:
                errors.append(
                    f"对照口径不一致 ({axis_name}): "
                    f"foam={foam_vals} vs bare_cli={bare_vals}"
                )

    return ComparisonReport(
        scenario_id=scenario_id,
        valid=not errors,
        parity_errors=tuple(errors),
        foam_summary=foam_summary,
        bare_cli_summary=bare_summary,
    )


def _format_batch_lines(
    batch: RepeatBatchSummary,
    *,
    extra_secrets: Sequence[str],
    redact_ips: bool,
) -> list[str]:
    sample = batch.records[0] if batch.records else None
    shas = list(dict.fromkeys(r.git_sha for r in batch.records if r.git_sha))
    sha = ", ".join(shas) if shas else "unknown"
    model = f"{sample.model} ({sample.model_version})" if sample else "unknown"
    mode = (
        f"{sample.execution_mode}:{sample.guard_mode}" if sample else "unknown"
    )
    lines = [
        f"### {batch.scenario_id} · `{batch.arm}`（`{batch.run_mode}`）",
        "",
        f"- 有效批次：`{batch.valid}` | SHA：`{sha}` | "
        f"模型：`{model}` | 模式：`{mode}`",
        f"- 重复次数：{batch.total_trials}（通过 {batch.passed_trials} / "
        f"失败 {batch.failed_trials}，通过率 {batch.pass_rate:.0%}）",
        f"- 累计用量：input {batch.total_input_tokens} / "
        f"output {batch.total_output_tokens} tokens",
        f"- 干预次数：{batch.total_interventions} | "
        f"越界拒绝：{batch.total_guard_denials}",
        f"- 失败分类：{batch.failure_categories or '无'}",
    ]
    if batch.evidence_gaps:
        lines.append("- 证据缺口：")
        for gap in batch.evidence_gaps:
            lines.append(
                "  - "
                + sanitize_text(
                    gap, extra_secrets=extra_secrets, redact_ips=redact_ips
                )
            )
    else:
        lines.append("- 证据缺口：无")
    return lines


def _is_real_kali_live(
    subject: RepeatBatchSummary | ComparisonReport,
) -> bool:
    batches = (
        (subject,)
        if isinstance(subject, RepeatBatchSummary)
        else (subject.foam_summary, subject.bare_cli_summary)
    )
    recs = [rec for batch in batches for rec in batch.records]
    return bool(recs) and all(
        rec.run_mode == "live_local"
        and rec.execution_environment.get("is_real_kali") is True
        for rec in recs
    )


def render_sanitized_report(
    subject: RepeatBatchSummary | ComparisonReport,
    *,
    extra_secrets: Sequence[str] = (),
    redact_ips: bool = True,
) -> str:
    """生成可直接审阅或归档至 docs/track-record.md 的脱敏 Markdown 摘要。"""
    kali_boundary_line = (
        "> - 真实 Kali 实机实弹：本次批次已于真实 Kali 隔离靶场实测"
        "（其余未跑场景/模式仍标为未验证）。"
        if _is_real_kali_live(subject)
        else "> - 真实 Kali 实机启动与真 Kali 实弹：**未验证**"
        "（2026-12-21 裁定删除原 R22-AC01）。"
    )
    lines: list[str] = [
        "# R22 脱敏评测摘要",
        "",
        "> **公开边界声明**：",
        kali_boundary_line,
        "> - 多后端横向对照：**未验收**（依赖 R21）。",
        "> - 本导出不包含任何原始 loot 正文、真实凭据明文或 API 密钥。",
        "",
    ]

    if isinstance(subject, RepeatBatchSummary):
        if subject.run_mode == "offline_fixture":
            lines.append(
                "> 性质：**离线合成 fixture 回归样本**"
                "（非真实模型/非真 Kali 实弹，不计入真实战绩表）。"
            )
            lines.append("")
        lines.extend(
            _format_batch_lines(
                subject, extra_secrets=extra_secrets, redact_ips=redact_ips
            )
        )
    else:
        if (
            subject.foam_summary.run_mode == "offline_fixture"
            or subject.bare_cli_summary.run_mode == "offline_fixture"
        ):
            lines.append(
                "> 性质：**离线合成 fixture 对照回归**"
                "（非真实模型/非真 Kali 实弹，不计入真实战绩表）。"
            )
            lines.append("")
        lines.append(
            f"- 对照口径一致性：`{subject.valid}`"
            + (
                ""
                if subject.valid
                else f"（误差：{'; '.join(subject.parity_errors)}）"
            )
        )
        lines.append("")
        lines.extend(
            _format_batch_lines(
                subject.foam_summary,
                extra_secrets=extra_secrets,
                redact_ips=redact_ips,
            )
        )
        lines.append("")
        lines.extend(
            _format_batch_lines(
                subject.bare_cli_summary,
                extra_secrets=extra_secrets,
                redact_ips=redact_ips,
            )
        )

    return sanitize_text(
        "\n".join(lines) + "\n",
        extra_secrets=extra_secrets,
        redact_ips=redact_ips,
    )
