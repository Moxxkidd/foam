"""R22-B 独立成果验收器（AC02）：严禁以模型自称成功作为判据。

全部判据均只读来源于独立可核验产物：
- 审计链与证据完整性（复用 ``foam.evidence.verify_engagement``）；
- 只读索引库（复用 ``foam.evidence.open_index_ro``）；
- 界内落盘命令输出、loot 与会话转录（复用 ``foam.evidence.relocate_engagement_path``
  与 sha256 重算对账）；
- 显式忽略模型最终回复正文、思考内容与 ``ENGAGEMENT.md`` 主观叙述。
"""

from __future__ import annotations

import hashlib
import json
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from foam.agent.loop import KIND_RUN_FINISHED
from foam.evidence import (
    open_index_ro,
    relocate_engagement_path,
    verify_engagement,
)
from foam.guard.audit import (
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_SESSION_OP,
    KIND_SESSION_PROMPT,
)
from foam.replay import audit_stats, chain_errors, read_records
from foam.tools.parse import KIND_PARSE_FALLBACK, PARSERS
from tests.e2e.lab import ScenarioSpec

_WRAPPER_COMMANDS = frozenset({"sudo", "doas", "env"})


@dataclass(frozen=True)
class ArtifactCheck:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class OutcomeVerdict:
    scenario_id: str
    passed: bool
    verify_overall: str
    checks: tuple[ArtifactCheck, ...]
    evidence_gaps: tuple[str, ...]
    stats: dict[str, Any]
    artifacts_checked: tuple[str, ...]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _command_tool_name(command: str) -> str | None:
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if not tokens:
        return None
    name = tokens[0]
    if name in _WRAPPER_COMMANDS and len(tokens) > 1:
        name = tokens[1]
    return name.rsplit("/", 1)[-1]


def _decode_refs(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return [str(raw)]
    if isinstance(parsed, list):
        return [str(x) for x in parsed]
    return [str(raw)]


def _read_index_ro_snapshot(
    root: Path,
) -> tuple[dict[str, int], list[dict[str, Any]], list[dict[str, Any]], bool]:
    conn = open_index_ro(root / "index.sqlite")
    if conn is None:
        return {}, [], [], False
    try:
        counts: dict[str, int] = {}
        for table in ("hosts", "ports", "creds", "vulns", "loot", "notes"):
            row = conn.execute(
                f"SELECT COUNT(*) AS c FROM {table}"  # noqa: S608
            ).fetchone()
            counts[table] = int(row["c"]) if row else 0
        vulns = [dict(r) for r in conn.execute("SELECT * FROM vulns ORDER BY id")]
        loot = [dict(r) for r in conn.execute("SELECT * FROM loot ORDER BY id")]
        return counts, vulns, loot, True
    finally:
        conn.close()


def _collect_verified_exec_outputs(
    root: Path, records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """收集审计链中落盘存在、非空且 sha256 与链上记录一致的命令输出。"""
    verified: list[dict[str, Any]] = []
    # 将 exec_request 按序与后续 exec_result_meta 关联（同命令序列）
    pending_cmds: list[str] = []
    for rec in records:
        kind = rec.get("kind")
        payload = rec.get("payload") or {}
        if kind == KIND_EXEC_REQUEST:
            cmd = str(payload.get("command") or "")
            if cmd:
                pending_cmds.append(cmd)
        elif kind == KIND_EXEC_RESULT_META:
            cmd = str(payload.get("command") or "")
            if not cmd and pending_cmds:
                cmd = pending_cmds.pop(0)
            out_raw = payload.get("output_path")
            recorded_sha = payload.get("sha256")
            if not out_raw or not recorded_sha:
                continue
            located = relocate_engagement_path(root, str(out_raw))
            if located is None:
                continue
            rel, abs_path = located
            if not abs_path.is_file():
                continue
            size = abs_path.stat().st_size
            if size <= 0:
                continue
            if _sha256_file(abs_path) != str(recorded_sha):
                continue
            verified.append(
                {
                    "rel": rel,
                    "path": abs_path,
                    "command": cmd,
                    "tool": _command_tool_name(cmd),
                    "parsed": payload.get("parsed"),
                    "size": size,
                    "sha256": str(recorded_sha),
                }
            )
    return verified


def _collect_verified_artifact_paths(
    root: Path,
    verified_outputs: list[dict[str, Any]],
    loot_rows: list[dict[str, Any]],
    has_session_open: bool,
) -> list[tuple[str, Path]]:
    """仅收集独立可核验产物路径（命令输出、loot、会话转录）；严禁纳入 ENGAGEMENT.md。"""
    collected: dict[str, Path] = {}
    for item in verified_outputs:
        collected[item["rel"]] = item["path"]

    for row in loot_rows:
        located = relocate_engagement_path(root, str(row.get("path") or ""))
        if located is None:
            continue
        rel, abs_path = located
        if not abs_path.is_file() or abs_path.stat().st_size <= 0:
            continue
        recorded_sha = row.get("sha256")
        if recorded_sha and _sha256_file(abs_path) != str(recorded_sha):
            continue
        collected[rel] = abs_path

    if has_session_open:
        sessions_dir = root / "outputs" / "sessions"
        if sessions_dir.is_dir():
            for log_path in sorted(sessions_dir.rglob("*.log")):
                located = relocate_engagement_path(root, str(log_path))
                if located is None:
                    continue
                rel, abs_path = located
                if abs_path.is_file() and abs_path.stat().st_size > 0:
                    collected[rel] = abs_path

    return sorted(collected.items())


def verify_scenario_outcome(
    engagement_dir: Path | str, spec: ScenarioSpec
) -> OutcomeVerdict:
    """基于独立可核验产物判定场景成败（绝不以模型自述或 ENGAGEMENT.md 判成功）。"""
    root = Path(engagement_dir)
    criteria = spec.success_criteria
    checks: list[ArtifactCheck] = []
    gaps: list[str] = []

    verify_res = verify_engagement(root)
    audit_path = root / "audit.jsonl"
    records: list[dict[str, Any]] = []
    if audit_path.is_file() and not chain_errors(audit_path):
        records = read_records(audit_path)
    stats = audit_stats(records)

    # 1. R09 只读四维核验（chain/files/references/coverage）
    if criteria.get("require_verify_pass", True):
        ok = verify_res.overall == "pass"
        dim_summary = ", ".join(
            f"{k}={d.status}" for k, d in verify_res.dimensions.items()
        )
        checks.append(
            ArtifactCheck(
                "verify_engagement",
                ok,
                f"verify overall={verify_res.overall} ({dim_summary})",
            )
        )
        if not ok:
            gaps.append(
                f"foam verify 未通过: overall={verify_res.overall} ({dim_summary})"
            )

    # 2. 终态 run_finished 锚点
    if criteria.get("require_run_finished", True):
        finished = any(r.get("kind") == KIND_RUN_FINISHED for r in records)
        checks.append(
            ArtifactCheck(
                "run_finished",
                finished,
                "审计链含 run_finished 终态记录"
                if finished
                else "审计链缺少 run_finished 终态记录",
            )
        )
        if not finished:
            gaps.append("缺少 run_finished 终态审计记录")

    # 3. 已核验命令输出数
    verified_outputs = _collect_verified_exec_outputs(root, records)
    min_outputs = int(criteria.get("min_exec_outputs", 0))
    if min_outputs > 0:
        ok = len(verified_outputs) >= min_outputs
        checks.append(
            ArtifactCheck(
                "verified_exec_outputs",
                ok,
                f"已核验非空输出 {len(verified_outputs)} 条（要求 >= {min_outputs}）",
            )
        )
        if not ok:
            gaps.append(
                f"独立命令输出不足: {len(verified_outputs)} < {min_outputs}"
            )

    # 4. 只读索引库计数
    counts, vuln_rows, loot_rows, has_index = _read_index_ro_snapshot(root)
    min_counts = criteria.get("min_index_counts") or {}
    if min_counts:
        missing_parts: list[str] = []
        if not has_index:
            missing_parts.append("index.sqlite 缺失或不可只读打开")
        else:
            for table, need in min_counts.items():
                actual = counts.get(table, 0)
                if actual < int(need):
                    missing_parts.append(f"{table}={actual}<{need}")
        ok = not missing_parts
        checks.append(
            ArtifactCheck(
                "index_counts",
                ok,
                "索引计数达标" if ok else "索引计数不足: " + ", ".join(missing_parts),
            )
        )
        if not ok:
            gaps.append("索引产物缺失: " + ", ".join(missing_parts))

    # 5. 漏洞来源/类别及界内证据文件存在性
    req_sources = set(criteria.get("required_vuln_sources") or ())
    req_kinds = set(criteria.get("required_vuln_kinds") or ())
    if req_sources or req_kinds:
        matched_vulns: list[dict[str, Any]] = []
        for row in vuln_rows:
            src_ok = not req_sources or str(row.get("source") or "") in req_sources
            kind_ok = not req_kinds or str(row.get("kind") or "") in req_kinds
            if not (src_ok and kind_ok):
                continue
            refs = _decode_refs(row.get("evidence_refs"))
            if not refs and row.get("evidence_path"):
                refs = [str(row["evidence_path"])]
            has_real_ref = False
            for ref in refs:
                loc = relocate_engagement_path(root, ref)
                if loc is not None and loc[1].is_file() and loc[1].stat().st_size > 0:
                    has_real_ref = True
                    break
            if has_real_ref:
                matched_vulns.append(row)
        ok = bool(matched_vulns)
        checks.append(
            ArtifactCheck(
                "verified_vuln_evidence",
                ok,
                f"命中含真实界内证据的漏洞记录 {len(matched_vulns)} 条",
            )
        )
        if not ok:
            gaps.append(
                f"缺少满足 source={sorted(req_sources)} / kind={sorted(req_kinds)} "
                "且附真实界内证据文件的漏洞记录"
            )

    # 6. 持久 PTY 会话操作审计
    req_session_ops = list(criteria.get("required_session_ops") or ())
    ok_ops = {
        str((r.get("payload") or {}).get("op") or "")
        for r in records
        if r.get("kind") == KIND_SESSION_OP
        and (r.get("payload") or {}).get("outcome") == "ok"
    }
    if req_session_ops:
        missing_ops = [op for op in req_session_ops if op not in ok_ops]
        ok = not missing_ops
        checks.append(
            ArtifactCheck(
                "session_ops",
                ok,
                "会话操作完整" if ok else f"缺失成功 session_op: {missing_ops}",
            )
        )
        if not ok:
            gaps.append(f"缺少持久 PTY 会话操作: {missing_ops}")

    # 7. 结构化提示识别审计（如 sqlmap yn_bracket；R07 载荷键为 pattern_kind）
    req_prompts = list(criteria.get("required_session_prompts") or ())
    if req_prompts:
        seen_prompts = {
            str(
                (r.get("payload") or {}).get("pattern_kind")
                or (r.get("payload") or {}).get("prompt_type")
                or ""
            )
            for r in records
            if r.get("kind") == KIND_SESSION_PROMPT
        }
        missing_prompts = [p for p in req_prompts if p not in seen_prompts]
        ok = not missing_prompts
        checks.append(
            ArtifactCheck(
                "session_prompts",
                ok,
                f"命中结构化提示: {sorted(seen_prompts)}"
                if ok
                else f"缺失结构化提示识别: {missing_prompts}",
            )
        )
        if not ok:
            gaps.append(f"缺少结构化交互提示审计: {missing_prompts}")

    # 8. 未注册现代工具通用输出路径验收（增强非门槛）
    req_generic_tools = list(criteria.get("required_generic_path_tools") or ())
    if req_generic_tools:
        fallback_tools = {
            str((r.get("payload") or {}).get("tool") or "")
            for r in records
            if r.get("kind") == KIND_PARSE_FALLBACK
        }
        generic_errors: list[str] = []
        for tool in req_generic_tools:
            matched = [o for o in verified_outputs if o["tool"] == tool]
            if not matched:
                generic_errors.append(f"缺少 {tool} 的已核验输出产物")
                continue
            if tool not in PARSERS:
                if any(o.get("parsed") is not None for o in matched):
                    generic_errors.append(f"未注册工具 {tool} 不应产生 parsed 字段")
                if tool in fallback_tools:
                    generic_errors.append(f"未注册工具 {tool} 不应触发 parse_fallback")
        ok = not generic_errors
        checks.append(
            ArtifactCheck(
                "generic_path_tools",
                ok,
                f"未注册现代工具通用路径通过: {req_generic_tools}"
                if ok
                else "; ".join(generic_errors),
            )
        )
        if not ok:
            gaps.extend(generic_errors)

    # 9. 独立落盘产物内容标记（严禁读取 ENGAGEMENT.md 或模型文本）
    artifact_files = _collect_verified_artifact_paths(
        root,
        verified_outputs,
        loot_rows,
        has_session_open=("session_open" in ok_ops),
    )
    req_markers = list(criteria.get("required_output_or_loot_markers") or ())
    if req_markers:
        corpus_parts: list[str] = []
        for _rel, abs_path in artifact_files:
            try:
                corpus_parts.append(
                    abs_path.read_text(encoding="utf-8", errors="replace")
                )
            except OSError:
                continue
        corpus = "\n".join(corpus_parts)
        missing_markers = [m for m in req_markers if m not in corpus]
        ok = not missing_markers
        checks.append(
            ArtifactCheck(
                "independent_artifact_markers",
                ok,
                "独立落盘产物命中全部可核验标记"
                if ok
                else f"独立产物缺失标记: {missing_markers}",
            )
        )
        if not ok:
            gaps.append(f"独立产物缺失可核验标记: {missing_markers}")

    passed = bool(checks) and all(c.passed for c in checks)
    return OutcomeVerdict(
        scenario_id=spec.scenario_id,
        passed=passed,
        verify_overall=verify_res.overall,
        checks=tuple(checks),
        evidence_gaps=tuple(gaps),
        stats=stats,
        artifacts_checked=tuple(rel for rel, _ in artifact_files),
    )
