"""R17 统一成果与发现只读查询底座(严格零写入/零写锁/零迁移/凭证掩码)。

职责边界:
- 全部 SQLite 读取仅经 ``foam.evidence.open_index_ro`` (`mode=ro` URI + meta
  探针)与 ``PRAGMA table_info`` 列探测完成;绝不触发 ``Engagement.open``、
  ``Index(...)`` 写连接、单写者锁、schema 迁移备份或 ``chmod``。
- 面向 `/tasks` 历史结果查看、运行中 `/findings`、R18 终态摘要导航与升级版
  ``TaskResultScreen`` 工作台提供唯一只读查询与分页数据源,突破 500 条限制。
- 严格区分:
  - ``0`` 条记录 vs ``unverified`` vs ``unknown`` vs ``verified``;
  - 模型自述 ``confidence`` 仅作线索参考,绝不等同于独立验证结果 ``verified``;
  - 当前 schema 无 ``severity`` 列,统一显式标为 ``unknown``,绝不臆造。
- 证据路径预览严格经 ``relocate_engagement_path`` + 无符号链接逃逸检查约束在
  engagement 根目录内,绝不向 shell 传入未受约束命令字符串。
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from foam.evidence import open_index_ro, relocate_engagement_path
from foam.guard.audit import (
    KIND_EXEC_DENIED,
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_FINDING_VERIFIED,
    KIND_SESSION_OP,
)
from foam.replay import chain_errors, format_record, read_records
from foam.tools.output import format_io_error
from foam.tools.state import mask_secret

FINDING_CATEGORIES = ("vulns", "creds", "hosts", "loot")
DEFAULT_PAGE_SIZE = 50
MAX_EVIDENCE_PREVIEW_BYTES = 16_384

CRED_MASK_EXPORT_NOTE = (
    "只读浏览默认使用 mask_secret 掩码凭证(绝不明文回显);"
    "完整值仅落盘于 index.sqlite 及默认 foam report 导出。"
)
CONFIDENCE_VS_VERIFIED_NOTE = (
    "模型 confidence 仅作线索参考,绝不等同于独立验证结果 verified;"
    "当前索引无 severity 列,显式标为 unknown。"
)


@dataclass(frozen=True)
class FindingsFilter:
    """只读发现/成果查询过滤条件。"""

    host_ip: str = ""
    verification_status: str = ""
    severity: str = ""
    source: str = ""
    kind: str = ""
    confidence: str = ""
    query: str = ""

    def has_active_filter(self) -> bool:
        return any(
            (
                self.host_ip.strip(),
                self.verification_status.strip(),
                self.severity.strip(),
                self.source.strip(),
                self.kind.strip(),
                self.confidence.strip(),
                self.query.strip(),
            )
        )


@dataclass(frozen=True)
class FindingSummary:
    """单条发现/凭证/主机/loot 只读摘要。"""

    record_id: str
    category: str
    db_id: int
    host: str = ""
    title: str = ""
    kind: str = ""
    severity: str = "unknown"
    confidence: str = "unknown"
    verification_status: str = "unknown"
    verified_source: str = ""
    source: str = "unknown"
    observed_at: str = ""
    evidence_refs: tuple[str, ...] = ()
    reproduction: str = ""
    remediation: str = ""
    poc_spec_json: str = ""
    masked_secret: str = ""
    username: str = ""
    sensitive: bool = True
    hostname: str = ""
    size_bytes: int | None = None
    sha256: str = ""
    note: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FindingsPage:
    """一页只读查询结果与全库同源计数。"""

    root: Path
    category: str
    index_available: bool
    items: tuple[FindingSummary, ...]
    total: int
    unfiltered_total: int
    category_totals: dict[str, int]
    verification_breakdown: dict[str, int]
    offset: int
    limit: int
    has_prev: bool
    has_next: bool
    available_hosts: tuple[str, ...] = ()
    available_sources: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidencePreview:
    """界内只读证据打开结果。"""

    ref: str
    status: str  # ok / missing / outside_engagement / invalid
    rel_path: str = ""
    diagnostic: str = ""
    content: str = ""
    size_bytes: int | None = None
    sha256: str = ""
    truncated: bool = False
    manifest_status: str = "untracked"  # match / diverged / untracked


@dataclass(frozen=True)
class LinkedCommand:
    """与发现或证据文件关联的历史审计动作。"""

    seq: int
    ts: str
    kind: str
    summary: str
    output_path: str = ""


@dataclass(frozen=True)
class FindingDetail:
    """单条记录完整只读详情(证据预览 + 关联命令 + 时间线 + 核验历史)。"""

    summary: FindingSummary
    root: Path
    evidence_previews: tuple[EvidencePreview, ...]
    linked_commands: tuple[LinkedCommand, ...]
    timeline_excerpts: tuple[str, ...]
    verification_history: tuple[str, ...]
    reference_text: str
    export_note: str
    warnings: tuple[str, ...] = ()


def _ro_table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    if table not in {
        "hosts",
        "ports",
        "creds",
        "vulns",
        "loot",
        "notes",
        "task_board",
        "evidence_attachments",
        "intranet_entities",
        "entity_relations",
    }:
        return set()
    try:
        return {
            row[1]
            for row in conn.execute(f"PRAGMA table_info({table})")  # noqa: S608
        }
    except sqlite3.Error:
        return set()


def _decode_refs(evidence_refs: Any, evidence_path: Any = None) -> tuple[str, ...]:
    refs: list[str] = []
    if evidence_refs:
        try:
            decoded = json.loads(evidence_refs)
        except (json.JSONDecodeError, TypeError):
            decoded = [str(evidence_refs)]
        items = decoded if isinstance(decoded, list) else [str(decoded)]
        for item in items:
            if isinstance(item, str) and item and item not in refs:
                refs.append(item)
    if evidence_path and isinstance(evidence_path, str) and evidence_path not in refs:
        refs.append(evidence_path)
    return tuple(refs)


def _ro_category_totals(conn: sqlite3.Connection) -> dict[str, int]:
    totals: dict[str, int] = {}
    for table in ("hosts", "ports", "creds", "vulns", "loot", "notes"):
        if not _ro_table_columns(conn, table):
            totals[table] = 0
            continue
        row = conn.execute(
            f"SELECT COUNT(*) AS n FROM {table}"  # noqa: S608
        ).fetchone()
        totals[table] = int(row["n"]) if row is not None else 0
    return totals


def _ro_verification_breakdown(
    conn: sqlite3.Connection, category: str
) -> dict[str, int]:
    tally = {"verified": 0, "unverified": 0, "unknown": 0}
    if category not in {"vulns", "creds"}:
        return tally
    cols = _ro_table_columns(conn, category)
    if not cols:
        return tally
    if "verification_status" not in cols:
        row = conn.execute(
            f"SELECT COUNT(*) AS n FROM {category}"  # noqa: S608
        ).fetchone()
        tally["unknown"] = int(row["n"]) if row is not None else 0
        return tally
    for row in conn.execute(
        f"SELECT COALESCE(verification_status, 'unknown') AS vs, COUNT(*) AS n "  # noqa: S608
        f"FROM {category} GROUP BY vs"
    ).fetchall():
        key = str(row["vs"] or "unknown").lower()
        tally[key if key in tally else "unknown"] += int(row["n"])
    return tally


def _build_where_clause(
    category: str,
    cols: set[str],
    flt: FindingsFilter,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    host_ip = flt.host_ip.strip()
    if host_ip:
        if category == "hosts":
            clauses.append("t.ip = ?")
            params.append(host_ip)
        elif category in {"vulns", "creds"}:
            clauses.append("h.ip = ?")
            params.append(host_ip)
        else:
            clauses.append("1 = 0")

    severity = flt.severity.strip().lower()
    if severity:
        if category == "vulns" and "severity" in cols:
            clauses.append(
                "LOWER(COALESCE(NULLIF(TRIM(t.severity), ''), 'unknown')) = ?"
            )
            params.append(severity)
        elif severity != "unknown":
            # 旧 v1–v4 库或非 vulns 类别无 severity 列,统一标为 unknown,绝不臆造。
            clauses.append("1 = 0")

    vstatus = flt.verification_status.strip().lower()
    if vstatus:
        if category in {"vulns", "creds"}:
            if "verification_status" in cols:
                clauses.append("LOWER(COALESCE(t.verification_status, 'unknown')) = ?")
                params.append(vstatus)
            elif vstatus != "unknown":
                clauses.append("1 = 0")
        elif vstatus != "unknown":
            clauses.append("1 = 0")

    source = flt.source.strip()
    if source:
        if category in {"vulns", "creds"}:
            if "source" in cols:
                if source.lower() == "unknown":
                    clauses.append(
                        "(t.source IS NULL OR TRIM(t.source) = '' "
                        "OR LOWER(t.source) = 'unknown')"
                    )
                else:
                    clauses.append("t.source = ?")
                    params.append(source)
            elif source.lower() != "unknown":
                clauses.append("1 = 0")
        else:
            clauses.append("1 = 0")

    kind = flt.kind.strip()
    if kind:
        if category in {"vulns", "loot"} and "kind" in cols:
            clauses.append("t.kind = ?")
            params.append(kind)
        else:
            clauses.append("1 = 0")

    confidence = flt.confidence.strip()
    if confidence:
        if category == "vulns" and "confidence" in cols:
            if confidence.lower() == "unknown":
                clauses.append(
                    "(t.confidence IS NULL OR TRIM(t.confidence) = '' "
                    "OR LOWER(t.confidence) = 'unknown')"
                )
            else:
                clauses.append("LOWER(t.confidence) = LOWER(?)")
                params.append(confidence)
        else:
            clauses.append("1 = 0")

    search = flt.query.strip()
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        if category == "vulns":
            sub = [
                "h.ip LIKE ? ESCAPE '\\'",
                "t.kind LIKE ? ESCAPE '\\'",
                "t.title LIKE ? ESCAPE '\\'",
            ]
            params.extend([pattern, pattern, pattern])
            if "reproduction" in cols:
                sub.append("COALESCE(t.reproduction, '') LIKE ? ESCAPE '\\'")
                params.append(pattern)
            clauses.append("(" + " OR ".join(sub) + ")")
        elif category == "creds":
            clauses.append(
                "(h.ip LIKE ? ESCAPE '\\' OR t.username LIKE ? ESCAPE '\\' "
                "OR COALESCE(t.source, '') LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern, pattern, pattern])
        elif category == "hosts":
            clauses.append(
                "(t.ip LIKE ? ESCAPE '\\' "
                "OR COALESCE(t.hostname, '') LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern, pattern])
        elif category == "loot":
            clauses.append(
                "(t.path LIKE ? ESCAPE '\\' OR COALESCE(t.kind, '') LIKE ? ESCAPE '\\' "
                "OR COALESCE(t.note, '') LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern, pattern, pattern])

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def _select_and_order(category: str, cols: set[str]) -> tuple[str, str, str]:
    if category == "vulns":
        parts = [
            "t.id",
            "t.host_id",
            "h.ip AS host_ip",
            "t.kind",
            "t.title",
            "t.evidence_path",
            "t.confidence",
            "t.first_seen",
            "t.source" if "source" in cols else "NULL AS source",
            "t.evidence_refs" if "evidence_refs" in cols else "NULL AS evidence_refs",
            (
                "t.verification_status"
                if "verification_status" in cols
                else "'unknown' AS verification_status"
            ),
            "t.observed_at" if "observed_at" in cols else "t.first_seen AS observed_at",
            "t.reproduction" if "reproduction" in cols else "NULL AS reproduction",
            "t.severity" if "severity" in cols else "'unknown' AS severity",
            "t.remediation" if "remediation" in cols else "NULL AS remediation",
            "t.poc_spec_json" if "poc_spec_json" in cols else "NULL AS poc_spec_json",
            "t.verified_source"
            if "verified_source" in cols
            else "NULL AS verified_source",
        ]
        return (
            ", ".join(parts),
            "vulns t JOIN hosts h ON h.id = t.host_id",
            "h.ip ASC, t.kind ASC, t.id ASC",
        )
    if category == "creds":
        parts = [
            "t.id",
            "t.host_id",
            "h.ip AS host_ip",
            "t.username",
            "t.secret",
            "t.source" if "source" in cols else "NULL AS source",
            "t.sensitive" if "sensitive" in cols else "1 AS sensitive",
            "t.first_seen",
            "t.evidence_refs" if "evidence_refs" in cols else "NULL AS evidence_refs",
            (
                "t.verification_status"
                if "verification_status" in cols
                else "'unknown' AS verification_status"
            ),
            "t.observed_at" if "observed_at" in cols else "t.first_seen AS observed_at",
        ]
        return (
            ", ".join(parts),
            "creds t JOIN hosts h ON h.id = t.host_id",
            "h.ip ASC, t.username ASC, t.id ASC",
        )
    if category == "hosts":
        parts = ["t.id", "t.ip", "t.hostname", "t.first_seen", "t.last_seen"]
        return ", ".join(parts), "hosts t", "t.ip ASC, t.id ASC"
    parts = [
        "t.id",
        "t.path",
        "t.kind",
        "t.note",
        "t.size_bytes",
        "t.ts",
        "t.sha256" if "sha256" in cols else "NULL AS sha256",
    ]
    return ", ".join(parts), "loot t", "t.ts DESC, t.id ASC"


def _row_to_summary(category: str, row: sqlite3.Row) -> FindingSummary:
    data = dict(row)
    db_id = int(data["id"])
    if category == "vulns":
        refs = _decode_refs(data.get("evidence_refs"), data.get("evidence_path"))
        vstatus = str(data.get("verification_status") or "unknown").lower()
        verified_source = str(data.get("verified_source") or "").strip()
        severity = str(data.get("severity") or "").strip().lower() or "unknown"
        remediation = str(data.get("remediation") or "")
        poc_spec_json = str(data.get("poc_spec_json") or "")
        source = str(data.get("source") or "").strip() or "unknown"
        confidence = str(data.get("confidence") or "").strip() or "unknown"
        host = str(data.get("host_ip") or "")
        raw = {
            "id": db_id,
            "host_id": data.get("host_id"),
            "host": host,
            "kind": data.get("kind"),
            "title": data.get("title"),
            "severity": severity,
            "confidence": confidence,
            "verification_status": vstatus,
            "verified_source": verified_source or None,
            "source": source,
            "observed_at": data.get("observed_at") or data.get("first_seen") or "",
            "evidence_path": data.get("evidence_path") or (refs[0] if refs else None),
            "evidence_refs": list(refs),
            "reproduction": data.get("reproduction") or "",
            "remediation": remediation,
            "poc_spec_json": poc_spec_json or None,
        }
        return FindingSummary(
            record_id=f"vuln:{db_id}",
            category="vulns",
            db_id=db_id,
            host=host,
            title=str(data.get("title") or ""),
            kind=str(data.get("kind") or ""),
            severity=severity,
            confidence=confidence,
            verification_status=vstatus,
            verified_source=verified_source,
            source=source,
            observed_at=str(data.get("observed_at") or data.get("first_seen") or ""),
            evidence_refs=refs,
            reproduction=str(data.get("reproduction") or ""),
            remediation=remediation,
            poc_spec_json=poc_spec_json,
            raw=raw,
        )

    if category == "creds":
        secret_raw = data.pop("secret", "")
        masked = mask_secret(str(secret_raw)) if secret_raw else "****"
        refs = _decode_refs(data.get("evidence_refs"), None)
        vstatus = str(data.get("verification_status") or "unknown").lower()
        source = str(data.get("source") or "").strip() or "unknown"
        host = str(data.get("host_ip") or "")
        username = str(data.get("username") or "")
        raw = {
            "id": db_id,
            "host_id": data.get("host_id"),
            "host": host,
            "username": username,
            "masked_value": masked,
            "sensitive": bool(data.get("sensitive", 1)),
            "source": source,
            "verification_status": vstatus,
            "observed_at": data.get("observed_at") or data.get("first_seen") or "",
            "evidence_refs": list(refs),
            "severity": "unknown",
        }
        return FindingSummary(
            record_id=f"cred:{db_id}",
            category="creds",
            db_id=db_id,
            host=host,
            title=f"{username}:{masked}",
            kind="cred",
            severity="unknown",
            confidence="unknown",
            verification_status=vstatus,
            source=source,
            observed_at=str(data.get("observed_at") or data.get("first_seen") or ""),
            evidence_refs=refs,
            masked_secret=masked,
            username=username,
            sensitive=bool(data.get("sensitive", 1)),
            raw=raw,
        )

    if category == "hosts":
        ip = str(data.get("ip") or "")
        hostname = str(data.get("hostname") or "")
        raw = dict(data)
        raw["severity"] = "unknown"
        return FindingSummary(
            record_id=f"host:{db_id}",
            category="hosts",
            db_id=db_id,
            host=ip,
            title=f"{ip} ({hostname})" if hostname else ip,
            kind="host",
            severity="unknown",
            confidence="unknown",
            verification_status="unknown",
            source="index",
            observed_at=str(data.get("last_seen") or data.get("first_seen") or ""),
            hostname=hostname,
            raw=raw,
        )

    path = str(data.get("path") or "")
    raw = dict(data)
    raw["severity"] = "unknown"
    return FindingSummary(
        record_id=f"loot:{db_id}",
        category="loot",
        db_id=db_id,
        host="",
        title=path,
        kind=str(data.get("kind") or "file"),
        severity="unknown",
        confidence="unknown",
        verification_status="unknown",
        source="loot",
        observed_at=str(data.get("ts") or ""),
        evidence_refs=(path,) if path else (),
        size_bytes=data.get("size_bytes"),
        sha256=str(data.get("sha256") or ""),
        note=str(data.get("note") or ""),
        raw=raw,
    )


def query_findings_ro(
    root: str | Path,
    *,
    category: str = "vulns",
    filters: FindingsFilter | None = None,
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
) -> FindingsPage:
    """只读分页查询指定类别成果与统计(突破 500 条限制,严格零写入)。"""
    if category not in FINDING_CATEGORIES:
        raise ValueError(f"不支持的成果类别 {category!r};可选:{FINDING_CATEGORIES}")
    eng_root = Path(root)
    flt = filters or FindingsFilter()
    safe_limit = max(1, int(limit))
    safe_offset = max(0, int(offset))

    empty_totals = {k: 0 for k in ("hosts", "ports", "creds", "vulns", "loot", "notes")}
    empty_breakdown = {"verified": 0, "unverified": 0, "unknown": 0}
    conn = open_index_ro(eng_root / "index.sqlite")
    if conn is None:
        return FindingsPage(
            root=eng_root,
            category=category,
            index_available=False,
            items=(),
            total=0,
            unfiltered_total=0,
            category_totals=empty_totals,
            verification_breakdown=empty_breakdown,
            offset=safe_offset,
            limit=safe_limit,
            has_prev=False,
            has_next=False,
            warnings=("只读索引不可用(缺 index.sqlite 或存在热日志;未触发写迁移)",),
        )

    warnings: list[str] = []
    try:
        totals = _ro_category_totals(conn)
        breakdown = _ro_verification_breakdown(conn, category)
        cols = _ro_table_columns(conn, category)
        if not cols:
            return FindingsPage(
                root=eng_root,
                category=category,
                index_available=True,
                items=(),
                total=0,
                unfiltered_total=0,
                category_totals=totals,
                verification_breakdown=breakdown,
                offset=safe_offset,
                limit=safe_limit,
                has_prev=False,
                has_next=False,
                warnings=(f"索引库缺少 {category} 表(legacy)",),
            )

        hosts_cols = _ro_table_columns(conn, "hosts")
        available_hosts: tuple[str, ...] = ()
        if hosts_cols:
            available_hosts = tuple(
                str(r["ip"])
                for r in conn.execute("SELECT ip FROM hosts ORDER BY ip ASC").fetchall()
                if r["ip"]
            )

        available_sources: tuple[str, ...] = ()
        if category in {"vulns", "creds"} and "source" in cols:
            srcs = {
                str(r["src"] or "").strip() or "unknown"
                for r in conn.execute(
                    f"SELECT DISTINCT source AS src FROM {category}"  # noqa: S608
                ).fetchall()
            }
            available_sources = tuple(sorted(srcs))
        elif category in {"vulns", "creds"}:
            available_sources = ("unknown",)

        select_cols, from_clause, order_by = _select_and_order(category, cols)
        where, params = _build_where_clause(category, cols, flt)

        total_row = conn.execute(
            f"SELECT COUNT(*) AS n FROM {from_clause} {where}",  # noqa: S608
            params,
        ).fetchone()
        total = int(total_row["n"]) if total_row is not None else 0
        unfiltered_total = totals.get(category, 0)

        rows = conn.execute(
            f"SELECT {select_cols} FROM {from_clause} {where} "  # noqa: S608
            f"ORDER BY {order_by} LIMIT ? OFFSET ?",
            (*params, safe_limit, safe_offset),
        ).fetchall()
        items = tuple(_row_to_summary(category, row) for row in rows)
        if safe_offset > 0 and not items and total > 0:
            # 越界页回退不报错,由调用方决定是否重置 offset
            pass
    except sqlite3.Error as exc:
        warnings.append(f"只读索引查询失败:{exc}")
        return FindingsPage(
            root=eng_root,
            category=category,
            index_available=False,
            items=(),
            total=0,
            unfiltered_total=0,
            category_totals=empty_totals,
            verification_breakdown=empty_breakdown,
            offset=safe_offset,
            limit=safe_limit,
            has_prev=False,
            has_next=False,
            warnings=tuple(warnings),
        )
    finally:
        conn.close()

    return FindingsPage(
        root=eng_root,
        category=category,
        index_available=True,
        items=items,
        total=total,
        unfiltered_total=unfiltered_total,
        category_totals=totals,
        verification_breakdown=breakdown,
        offset=safe_offset,
        limit=safe_limit,
        has_prev=safe_offset > 0,
        has_next=safe_offset + len(items) < total,
        available_hosts=available_hosts,
        available_sources=available_sources,
        warnings=tuple(warnings),
    )


def _norm_rel(root: Path, raw_path: str | None) -> str | None:
    if not raw_path:
        return None
    located = relocate_engagement_path(root, str(raw_path))
    if located is None:
        return None
    return located[0]


def load_audit_context_ro(
    root: str | Path,
) -> tuple[list[dict[str, Any]], dict[str, str], list[str]]:
    """一次只读加载审计记录、已知产物预期哈希与警告(UI 挂载缓存复用)。"""
    eng_root = Path(root)
    warnings: list[str] = []
    records: list[dict[str, Any]] = []
    expected_hashes: dict[str, str] = {}

    audit_path = eng_root / "audit.jsonl"
    if audit_path.is_file():
        try:
            problems = chain_errors(audit_path)
            records = read_records(audit_path)
            if problems:
                warnings.append(f"审计链存在校验异常({problems[0]})")
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
            warnings.append(f"审计链读取降级:{exc}")
            try:
                for line in audit_path.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines():
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        obj = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict):
                        records.append(obj)
            except OSError:
                pass

    for rec in records:
        if rec.get("kind") != KIND_EXEC_RESULT_META:
            continue
        payload = rec.get("payload") or {}
        sha = str(payload.get("sha256") or "").strip()
        rel = _norm_rel(eng_root, payload.get("output_path"))
        if rel and sha:
            expected_hashes[rel] = sha

    evidence_dir = eng_root / "evidence"
    if evidence_dir.is_dir():
        manifests: list[tuple[str, dict[str, Any]]] = []
        for mf in sorted(evidence_dir.glob("manifest-*.json")):
            try:
                data = json.loads(mf.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                manifests.append((str(data.get("generated_at") or ""), data))
        manifests.sort(key=lambda pair: pair[0])
        for _ts, manifest in manifests:
            for item in manifest.get("artifacts") or ():
                if not isinstance(item, dict):
                    continue
                rel = _norm_rel(eng_root, item.get("path"))
                sha = str(item.get("sha256") or "").strip()
                if rel and sha:
                    expected_hashes[rel] = sha
            for snap in manifest.get("loot_snapshots") or ():
                if not isinstance(snap, dict):
                    continue
                rel = _norm_rel(eng_root, snap.get("path"))
                sha = str(snap.get("registered_sha256") or "").strip()
                if rel and sha:
                    expected_hashes[rel] = sha

    conn = open_index_ro(eng_root / "index.sqlite")
    if conn is not None:
        try:
            loot_cols = _ro_table_columns(conn, "loot")
            if loot_cols and "sha256" in loot_cols:
                for row in conn.execute(
                    "SELECT path, sha256 FROM loot WHERE sha256 IS NOT NULL"
                ).fetchall():
                    rel = _norm_rel(eng_root, row["path"])
                    sha = str(row["sha256"] or "").strip()
                    if rel and sha:
                        expected_hashes[rel] = sha
            att_cols = _ro_table_columns(conn, "evidence_attachments")
            if att_cols and {"path", "sha256"} <= att_cols:
                for row in conn.execute(
                    "SELECT path, sha256 FROM evidence_attachments "
                    "WHERE sha256 IS NOT NULL"
                ).fetchall():
                    rel = _norm_rel(eng_root, row["path"])
                    sha = str(row["sha256"] or "").strip()
                    if rel and sha:
                        expected_hashes[rel] = sha
        except sqlite3.Error:
            pass
        finally:
            conn.close()

    return records, expected_hashes, warnings


def inspect_evidence_file_ro(
    root: str | Path,
    ref: str,
    *,
    max_bytes: int = MAX_EVIDENCE_PREVIEW_BYTES,
    expected_sha256: str | None = None,
) -> EvidencePreview:
    """严格界内只读打开并预览证据文件(阻断 .. / 逃逸软链 / 目录 / 外部路径)。"""
    raw_ref = str(ref or "").strip()
    if not raw_ref:
        return EvidencePreview(ref="", status="missing", diagnostic="未登记证据路径")

    eng_root = Path(root)
    try:
        root_res = eng_root.resolve()
    except OSError as exc:
        return EvidencePreview(
            ref=raw_ref, status="outside_engagement", diagnostic=f"根目录不可解析:{exc}"
        )

    if ".." in Path(raw_ref).parts:
        return EvidencePreview(
            ref=raw_ref,
            status="outside_engagement",
            diagnostic=f"已拒绝含 '..' 的界外路径引用:{raw_ref}",
        )

    located = relocate_engagement_path(eng_root, raw_ref)
    if located is None:
        return EvidencePreview(
            ref=raw_ref,
            status="outside_engagement",
            diagnostic=f"已拒绝界外或逃逸符号链接路径(不在根目录内):{raw_ref}",
        )
    rel_path, abs_target = located

    # 再核目标仍在根目录内,并对叶子加 O_NOFOLLOW 防校验后替换
    if not abs_target.is_relative_to(root_res):
        return EvidencePreview(
            ref=raw_ref,
            status="outside_engagement",
            diagnostic=f"已拒绝界外路径:{raw_ref}",
        )

    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(abs_target, flags)
    except FileNotFoundError:
        return EvidencePreview(
            ref=raw_ref,
            status="missing",
            rel_path=rel_path,
            diagnostic=f"证据文件缺失(盘上不存在):{rel_path}",
        )
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            return EvidencePreview(
                ref=raw_ref,
                status="outside_engagement",
                rel_path=rel_path,
                diagnostic=f"已拒绝打开符号链接证据路径 {rel_path}:{exc}",
            )
        return EvidencePreview(
            ref=raw_ref,
            status="unreadable",
            rel_path=rel_path,
            diagnostic=format_io_error("只读打开证据文件", exc, path=rel_path),
        )

    digest = hashlib.sha256()
    chunks: list[bytes] = []
    preview_len = 0
    total_read = 0
    truncated = False
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            return EvidencePreview(
                ref=raw_ref,
                status="invalid",
                rel_path=rel_path,
                diagnostic=f"已拒绝非普通文件(目录/设备/管道):{rel_path}",
            )
        try:
            current = os.lstat(abs_target)
        except OSError as exc:
            return EvidencePreview(
                ref=raw_ref,
                status="outside_engagement",
                rel_path=rel_path,
                diagnostic=f"已拒绝读取校验期间被移动或替换的文件 {rel_path}:{exc}",
            )
        if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            return EvidencePreview(
                ref=raw_ref,
                status="outside_engagement",
                rel_path=rel_path,
                diagnostic=f"已拒绝读取在校验与打开之间被替换的文件:{rel_path}",
            )
        try:
            while True:
                buf = os.read(fd, 65_536)
                if not buf:
                    break
                digest.update(buf)
                total_read += len(buf)
                if preview_len < max_bytes:
                    take = max_bytes - preview_len
                    if len(buf) > take:
                        chunks.append(buf[:take])
                        preview_len += take
                        truncated = True
                    else:
                        chunks.append(buf)
                        preview_len += len(buf)
                else:
                    truncated = True
        except OSError as exc:
            return EvidencePreview(
                ref=raw_ref,
                status="unreadable",
                rel_path=rel_path,
                diagnostic=format_io_error(
                    "读取证据文件内容", exc, path=rel_path
                ),
            )
    finally:
        os.close(fd)

    actual_sha = digest.hexdigest()
    content = b"".join(chunks).decode("utf-8", errors="replace")
    if truncated:
        content += f"\n...(只读预览已截断,显示前 {preview_len} / 共 {total_read} 字节)"

    if expected_sha256:
        if actual_sha == expected_sha256:
            manifest_status = "match"
            diagnostic = (
                f"界内只读预览 ({rel_path}, {total_read} 字节, sha256 一致)"
            )
        else:
            manifest_status = "diverged"
            diagnostic = (
                f"警告: {rel_path} 现值 sha256:{actual_sha[:12]} "
                f"与登记快照 sha256:{expected_sha256[:12]} 不一致(分叉)"
            )
    else:
        manifest_status = "untracked"
        diagnostic = f"界内只读预览 ({rel_path}, {total_read} 字节, 无登记快照哈希对照)"

    return EvidencePreview(
        ref=raw_ref,
        status="ok",
        rel_path=rel_path,
        diagnostic=diagnostic,
        content=content,
        size_bytes=total_read,
        sha256=actual_sha,
        truncated=truncated,
        manifest_status=manifest_status,
    )


def _collect_linked_audit_info(
    eng_root: Path,
    summary: FindingSummary,
    records: list[dict[str, Any]],
) -> tuple[tuple[LinkedCommand, ...], tuple[str, ...], tuple[str, ...]]:
    """按证据路径与目标 IP 从审计链只读关联命令/会话与操作员核验记录。"""
    rel_targets: set[str] = set()
    for ref in summary.evidence_refs:
        rel = _norm_rel(eng_root, ref)
        if rel:
            rel_targets.add(rel)

    matched: list[tuple[dict[str, Any], LinkedCommand]] = []
    host_fallback: list[tuple[dict[str, Any], LinkedCommand]] = []
    verifications: list[str] = []

    last_exec_req: dict[str, Any] | None = None
    for rec in records:
        kind = str(rec.get("kind") or "")
        seq = int(rec.get("seq") or 0)
        ts = str(rec.get("ts") or "")
        payload = rec.get("payload") or {}

        if (
            kind == KIND_FINDING_VERIFIED
            and payload.get("record_id") == summary.record_id
        ):
            verifications.append(format_record(rec))

        if kind == KIND_EXEC_REQUEST:
            last_exec_req = rec
            req_targets = {str(t) for t in (payload.get("targets") or ())}
            if summary.host and summary.host in req_targets:
                host_fallback.append(
                    (
                        rec,
                        LinkedCommand(
                            seq=seq,
                            ts=ts,
                            kind=kind,
                            summary=format_record(rec),
                        ),
                    )
                )
        elif kind == KIND_EXEC_RESULT_META:
            out_rel = _norm_rel(eng_root, payload.get("output_path")) or ""
            if out_rel and out_rel in rel_targets:
                if last_exec_req is not None:
                    req_seq = int(last_exec_req.get("seq") or 0)
                    if not any(item.seq == req_seq for _, item in matched):
                        matched.append(
                            (
                                last_exec_req,
                                LinkedCommand(
                                    seq=req_seq,
                                    ts=str(last_exec_req.get("ts") or ""),
                                    kind=KIND_EXEC_REQUEST,
                                    summary=format_record(last_exec_req),
                                    output_path=out_rel,
                                ),
                            )
                        )
                matched.append(
                    (
                        rec,
                        LinkedCommand(
                            seq=seq,
                            ts=ts,
                            kind=kind,
                            summary=format_record(rec),
                            output_path=out_rel,
                        ),
                    )
                )
        elif kind in {KIND_EXEC_DENIED, KIND_SESSION_OP} and summary.host:
            text_blob = json.dumps(payload, ensure_ascii=False)
            if summary.host in text_blob:
                host_fallback.append(
                    (
                        rec,
                        LinkedCommand(
                            seq=seq,
                            ts=ts,
                            kind=kind,
                            summary=format_record(rec),
                        ),
                    )
                )

    chosen = matched if matched else host_fallback[-10:]
    chosen = chosen[-20:]
    cmds = tuple(item for _rec, item in chosen)
    excerpts = tuple(format_record(rec) for rec, _item in chosen)
    return cmds, excerpts, tuple(verifications)


def _lookup_single_summary(
    conn: sqlite3.Connection, category: str, db_id: int
) -> FindingSummary | None:
    cols = _ro_table_columns(conn, category)
    if not cols:
        return None
    select_cols, from_clause, _order_by = _select_and_order(category, cols)
    row = conn.execute(
        f"SELECT {select_cols} FROM {from_clause} WHERE t.id = ?",  # noqa: S608
        (db_id,),
    ).fetchone()
    if row is None:
        return None
    return _row_to_summary(category, row)


def format_finding_reference(detail: FindingDetail) -> str:
    """生成只读纯文本引用(绝不执行命令,creds 仅含掩码)。"""
    s = detail.summary
    refs = ", ".join(s.evidence_refs) if s.evidence_refs else "(无证据路径)"
    if s.category == "creds":
        return (
            f"[{s.record_id}] host={s.host or '-'} user={s.username} "
            f"secret={s.masked_secret} status={s.verification_status} refs={refs}"
        )
    return (
        f"[{s.record_id}] host={s.host or '-'} kind={s.kind} title={s.title} "
        f"severity={s.severity} confidence={s.confidence} "
        f"status={s.verification_status} refs={refs}"
    )


def get_finding_detail_ro(
    root: str | Path,
    record_id: str,
    *,
    max_preview_bytes: int = MAX_EVIDENCE_PREVIEW_BYTES,
    audit_records: list[dict[str, Any]] | None = None,
    expected_hashes: dict[str, str] | None = None,
) -> FindingDetail | None:
    """只读加载单条成果详情:含界内证据预检、关联审计命令、复现与核验历史。"""
    prefix_map = {
        "vuln": "vulns",
        "cred": "creds",
        "host": "hosts",
        "loot": "loot",
    }
    if ":" not in record_id:
        return None
    raw_kind, raw_id = record_id.split(":", 1)
    category = prefix_map.get(raw_kind.strip().lower())
    if category is None:
        return None
    try:
        db_id = int(raw_id.strip())
    except ValueError:
        return None

    eng_root = Path(root)
    conn = open_index_ro(eng_root / "index.sqlite")
    if conn is None:
        return None
    try:
        summary = _lookup_single_summary(conn, category, db_id)
    finally:
        conn.close()
    if summary is None:
        return None

    warnings: list[str] = []
    if audit_records is None or expected_hashes is None:
        loaded_records, loaded_hashes, ctx_warnings = load_audit_context_ro(eng_root)
        records = audit_records if audit_records is not None else loaded_records
        hashes = expected_hashes if expected_hashes is not None else loaded_hashes
        warnings.extend(ctx_warnings)
    else:
        records = audit_records
        hashes = expected_hashes

    previews: list[EvidencePreview] = []
    for ref in summary.evidence_refs:
        rel = _norm_rel(eng_root, ref)
        exp = hashes.get(rel) if rel else None
        previews.append(
            inspect_evidence_file_ro(
                eng_root,
                ref,
                max_bytes=max_preview_bytes,
                expected_sha256=exp,
            )
        )

    cmds, excerpts, verifications = _collect_linked_audit_info(
        eng_root, summary, records
    )
    export_note = (
        CRED_MASK_EXPORT_NOTE
        if summary.category == "creds"
        else CONFIDENCE_VS_VERIFIED_NOTE
    )
    draft = FindingDetail(
        summary=summary,
        root=eng_root,
        evidence_previews=tuple(previews),
        linked_commands=cmds,
        timeline_excerpts=excerpts,
        verification_history=verifications,
        reference_text="",
        export_note=export_note,
        warnings=tuple(warnings),
    )
    ref_text = format_finding_reference(draft)
    return FindingDetail(
        summary=summary,
        root=eng_root,
        evidence_previews=draft.evidence_previews,
        linked_commands=cmds,
        timeline_excerpts=excerpts,
        verification_history=verifications,
        reference_text=ref_text,
        export_note=export_note,
        warnings=tuple(warnings),
    )
