"""SQLite 自动索引层:渗透状态的结构化家(WP-06)。

六张表:hosts / ports / creds / vulns / loot / notes。文件为主、索引加速:
原始输出在 engagement 目录,本层只做可查询的关系索引;WP-07 解析器与
tools/state.py 的 LLM 工具都走这层统一的 upsert/查询接口。

设计要点:
- 标准库 sqlite3,无 ORM;DDL 幂等(CREATE TABLE IF NOT EXISTS)。
- upsert 语义:hosts 按 ip、ports 按 (host_id, port, proto)、creds 按
  (host_id, username, secret)、vulns 按 (host_id, kind, title) 去重,
  重复上报更新易变字段(service/product/version、source、confidence 等)。
- R08(schema v3):vulns/creds 增证据模型列(source/evidence_refs(JSON
  数组)/verification_status/observed_at/reproduction);add_vuln/add_cred
  改为单事务 read-modify-write(refs 并集追加不丢、verified 不被登记
  路径降级),返回 ``(id, created)``;验证状态枚举冻结:
  unknown(迁移默认)/unverified(登记默认)/verified(保留给独立验证
  流程;登记路径拒绝,当前无生产置位入口)。
- creds.secret 在本层**完整落盘**(供 WP-10 报告);给 LLM 的脱敏在
  tools/state.py 工具层做,本层不涉及——attack_surface 汇总只返回
  username/source,不带 secret。
- 通用 query(kind, filters) 的 filter 字段走表白名单 + 参数化查询,
  列名不拼接外部输入。
- 同步实现:所有操作是毫秒级小 IO;async 包装在 tools/state.py 的
  dispatch 薄壳(与 WP-01 _render_view 同模式)。
"""

from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import os
import shutil
import sqlite3
import stat
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from foam.tools.bash import JobExitEvent

logger = logging.getLogger(__name__)

#: v2(R06):追加 job_events 表(后台 job 终态事件的持久消费记录)。
#: v3(R08):vulns/creds 证据模型补列(来源/证据引用/验证状态/观测时间/
#: 复现步骤)——新库走 _DDL 一次成型,旧库经 _MIGRATION_V3_COLUMNS 探测
#: 缺列后 ALTER 补齐(迁移前备份 index.sqlite.pre-v3.bak,失败回滚可重试)。
#: v4(R09):loot 增 sha256 登记时快照列(可空,旧行 NULL=unknown)——
#: 经 _MIGRATION_V4_COLUMNS 同机制迁移(备份 index.sqlite.pre-v4.bak)。
#: v5(R34):新增 task_board / evidence_attachments / intranet_entities /
#: entity_relations 四表,并在 vulns 增 severity / remediation /
#: poc_spec_json / verified_source 四列(迁移前备份 index.sqlite.pre-v5.bak,
#: 建表与补列在同一显式事务内提交或整事务回滚)。
#: meta 版本号只升不降;旧程序显式列名 INSERT 对新库不受影响(新列可空
#: 或有常量默认)。
SCHEMA_VERSION = 5

_DDL_PRE_V5 = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    hostname TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    port INTEGER NOT NULL,
    proto TEXT NOT NULL DEFAULT 'tcp',
    service TEXT,
    product TEXT,
    version TEXT,
    UNIQUE (host_id, port, proto)
);
CREATE TABLE IF NOT EXISTS creds (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    username TEXT NOT NULL,
    secret TEXT NOT NULL,
    source TEXT,
    sensitive INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    evidence_refs TEXT,
    verification_status TEXT NOT NULL DEFAULT 'unknown',
    observed_at TEXT,
    UNIQUE (host_id, username, secret)
);
CREATE TABLE IF NOT EXISTS vulns (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence_path TEXT,
    confidence TEXT,
    first_seen TEXT NOT NULL,
    source TEXT,
    evidence_refs TEXT,
    verification_status TEXT NOT NULL DEFAULT 'unknown',
    observed_at TEXT,
    reproduction TEXT,
    UNIQUE (host_id, kind, title)
);
CREATE TABLE IF NOT EXISTS loot (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    kind TEXT,
    note TEXT,
    size_bytes INTEGER,
    ts TEXT NOT NULL,
    sha256 TEXT
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ports_port ON ports(port);
CREATE INDEX IF NOT EXISTS idx_creds_host ON creds(host_id);
CREATE INDEX IF NOT EXISTS idx_vulns_host ON vulns(host_id);
-- R06(schema v2):后台 job 终态事件的持久消费记录。event_id 主键幂等;
-- status: consumed(已消费) / pending(drain 超时登记的未消费占位);
-- audit_seq 可空:NULL = 审计未落链(崩溃窗口),恢复重放据此补审计。
CREATE TABLE IF NOT EXISTS job_events (
    event_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    run_id TEXT,
    reason TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    duration_ms INTEGER,
    ended_at TEXT,
    command TEXT,
    output_refs TEXT,
    parse_tool TEXT,
    parse_stats TEXT,
    consumed_at TEXT,
    audit_seq INTEGER
);
"""

#: R34(schema v5):新增表逐条 DDL 语句,确保 v4→v5 迁移在单一显式事务内与
#: vulns ALTER ADD COLUMN 原子提交或整体回滚(不经 executescript 提前提交)。
_V5_TABLE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS task_board (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        asset_ref TEXT,
        priority INTEGER NOT NULL DEFAULT 50,
        status TEXT NOT NULL DEFAULT 'todo'
            CHECK (status IN ('todo', 'in_progress', 'blocked', 'done', 'failed')),
        owner_agent_id TEXT,
        depends_on_json TEXT NOT NULL DEFAULT '[]',
        finding_refs_json TEXT NOT NULL DEFAULT '[]',
        evidence_refs_json TEXT NOT NULL DEFAULT '[]',
        note TEXT,
        created_by TEXT NOT NULL DEFAULT 'main',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_task_board_status_prio "
        "ON task_board(status, priority, created_at)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_task_board_owner "
        "ON task_board(owner_agent_id)"
    ),
    """
    CREATE TABLE IF NOT EXISTS evidence_attachments (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL
            CHECK (kind IN (
                'screenshot_headless',
                'screenshot_gui',
                'http_exchange',
                'poc_replay',
                'artifact'
            )),
        path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
        finding_kind TEXT,
        finding_id INTEGER,
        agent_id TEXT NOT NULL DEFAULT 'main',
        captured_at TEXT NOT NULL,
        redacted INTEGER NOT NULL DEFAULT 0
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_evidence_attachments_path "
        "ON evidence_attachments(path)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_evidence_attachments_finding "
        "ON evidence_attachments(finding_kind, finding_id)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_evidence_attachments_kind "
        "ON evidence_attachments(kind)"
    ),
    """
    CREATE TABLE IF NOT EXISTS intranet_entities (
        id INTEGER PRIMARY KEY,
        entity_kind TEXT NOT NULL,
        name TEXT NOT NULL,
        host_ip TEXT NOT NULL DEFAULT '',
        domain TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        source TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE (entity_kind, name, host_ip, domain)
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_intranet_entities_kind "
        "ON intranet_entities(entity_kind)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_intranet_entities_host "
        "ON intranet_entities(host_ip)"
    ),
    """
    CREATE TABLE IF NOT EXISTS entity_relations (
        id INTEGER PRIMARY KEY,
        source_entity_id INTEGER NOT NULL
            REFERENCES intranet_entities(id) ON DELETE CASCADE,
        target_entity_id INTEGER NOT NULL
            REFERENCES intranet_entities(id) ON DELETE CASCADE,
        relation_type TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        source TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE (source_entity_id, target_entity_id, relation_type)
    )
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_entity_relations_src "
        "ON entity_relations(source_entity_id)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_entity_relations_dst "
        "ON entity_relations(target_entity_id)"
    ),
)

_V5_TABLES: tuple[str, ...] = (
    "task_board",
    "evidence_attachments",
    "intranet_entities",
    "entity_relations",
)

_DDL = (
    _DDL_PRE_V5.replace(
        "    reproduction TEXT,\n    UNIQUE (host_id, kind, title)",
        "    reproduction TEXT,\n"
        "    severity TEXT NOT NULL DEFAULT 'unknown',\n"
        "    remediation TEXT,\n"
        "    poc_spec_json TEXT,\n"
        "    verified_source TEXT,\n"
        "    UNIQUE (host_id, kind, title)",
        1,
    )
    + "\n"
    + ";\n".join(stmt.strip() for stmt in _V5_TABLE_STATEMENTS)
    + ";\n"
)

#: R08(schema v3):vulns/creds 证据模型补列。SQLite 限制:ALTER 新增
#: NOT NULL 列必须有常量默认——旧行由此迁移为 'unknown'(旧记录无从
#: 判断,不臆造,决策 2)。新库走 _DDL 一次成型,探测不到缺列不触发迁移。
_MIGRATION_V3_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "vulns": (
        ("source", "TEXT"),
        ("evidence_refs", "TEXT"),
        ("verification_status", "TEXT NOT NULL DEFAULT 'unknown'"),
        ("observed_at", "TEXT"),
        ("reproduction", "TEXT"),
    ),
    "creds": (
        ("evidence_refs", "TEXT"),
        ("verification_status", "TEXT NOT NULL DEFAULT 'unknown'"),
        ("observed_at", "TEXT"),
    ),
}

#: v3 迁移前的一次性备份文件名后缀(存在不覆盖,保留最初升级前状态)。
PRE_V3_BACKUP_SUFFIX = ".pre-v3.bak"

#: R09(schema v4):loot 登记时快照补列(可空,旧行 NULL=登记时无快照,
#: 不臆造)。新库走 _DDL 一次成型,旧库探测缺列后 ALTER 补齐。
_MIGRATION_V4_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "loot": (("sha256", "TEXT"),),
}

#: v4 迁移前的一次性备份文件名后缀(同 v3 语义:存在不覆盖)。
PRE_V4_BACKUP_SUFFIX = ".pre-v4.bak"

#: R34(schema v5):vulns 增严重度/修复建议/PoC 复验描述/权威核验来源四列。
_MIGRATION_V5_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "vulns": (
        ("severity", "TEXT NOT NULL DEFAULT 'unknown'"),
        ("remediation", "TEXT"),
        ("poc_spec_json", "TEXT"),
        ("verified_source", "TEXT"),
    ),
}

#: v5 迁移前的一次性备份文件名后缀(存在不覆盖,保留纯净 v4 状态)。
PRE_V5_BACKUP_SUFFIX = ".pre-v5.bak"

#: R08 决策 2:验证状态枚举冻结。unknown=旧记录无从判断(迁移默认);
#: unverified=已登记未独立验证(解析器/手工登记默认);verified 保留给
#: 独立验证流程——登记路径(add_vuln/add_cred/state_add_*/apply_facts)
#: 一律拒绝 verified,模型自述不升级;仅经 verify_finding 的受控授权来源
#: (operator / harness_poc_verifier)允许升级。
VERIFICATION_STATES = frozenset({"unknown", "unverified", "verified"})

#: R34:vulns 严重度枚举冻结(缺失与旧库默认 unknown,绝不臆造)。
VULN_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "unknown"})

#: R34:硬反自证门允许将发现升级为 verified 的唯二授权来源。
VERIFIED_SOURCES = frozenset({"operator", "harness_poc_verifier"})

#: R34:task_board 共同任务看板状态与合法状态机迁移表(普通代理遵循;
#: operator_override=True 允许操作员跨状态直接调整)。
TASK_BOARD_STATUSES = frozenset({"todo", "in_progress", "blocked", "done", "failed"})
TASK_BOARD_TRANSITIONS: dict[str, frozenset[str]] = {
    "todo": frozenset({"in_progress", "blocked"}),
    "in_progress": frozenset({"done", "failed", "blocked", "todo"}),
    "blocked": frozenset({"todo", "in_progress", "failed"}),
    "failed": frozenset({"todo"}),
    "done": frozenset(),
}
DEFAULT_TASK_PRIORITY = 50  # 数值越小优先级越高(0=P0, 10=P1, 50=常规, 100=低)

#: R34:evidence_attachments 统一附件类别(涵盖 v0.5.0 无头截图/HTTP/PoC
#: 及 v0.6.0 GUI 截图槽位)。
EVIDENCE_ATTACHMENT_KINDS = frozenset(
    {
        "screenshot_headless",
        "screenshot_gui",
        "http_exchange",
        "poc_replay",
        "artifact",
    }
)

#: R34:推荐内网实体类别与关系类型(非硬锁,便于按场景演进)。
INTRANET_ENTITY_KINDS = frozenset(
    {
        "host",
        "smb_share",
        "domain",
        "ou",
        "spn",
        "ad_object",
        "user",
        "group",
        "cred_scope",
        "pivot",
        "service",
        "subnet",
    }
)
ENTITY_RELATION_TYPES = frozenset(
    {
        "has_share",
        "member_of",
        "valid_on",
        "can_access",
        "pivot_to",
        "delegates_to",
        "trusts",
        "hosts_service",
    }
)

#: query() 通用接口允许的 kind 及各自可过滤字段(白名单)。
QUERY_KINDS: dict[str, dict[str, Any]] = {
    "hosts": {"filters": {"ip", "hostname"}},
    "ports": {"filters": {"port", "proto", "service", "host_ip"}},
    "creds": {"filters": {"host_ip", "username", "source"}},
    "vulns": {
        "filters": {
            "host_ip",
            "kind",
            "confidence",
            "severity",
            "verification_status",
            "verified_source",
        }
    },
    "loot": {"filters": {"kind"}},
    "notes": {"filters": set()},
    "task_board": {
        "filters": {
            "status",
            "owner_agent_id",
            "asset_ref",
            "priority",
            "created_by",
        }
    },
    "evidence_attachments": {
        "filters": {
            "kind",
            "finding_kind",
            "finding_id",
            "agent_id",
            "redacted",
        }
    },
    "intranet_entities": {
        "filters": {"entity_kind", "host_ip", "domain", "name"}
    },
    "entity_relations": {
        "filters": {"source_entity_id", "target_entity_id", "relation_type"}
    },
}

_UNSET: Any = object()

DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 500


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


# ---------- R08:证据引用与验证状态的合并原子 ----------

def _normalize_refs(evidence_refs: Any) -> list[str] | None:
    """规范化证据引用列表:非空字符串、保序去重;空输入归 None(存 NULL)。"""
    if not evidence_refs:
        return None
    refs: list[str] = []
    for ref in evidence_refs:
        if not isinstance(ref, str) or not ref:
            raise ValueError("evidence_refs 元素须为非空字符串")
        if ref not in refs:
            refs.append(ref)
    return refs or None


def _dump_refs(refs: list[str] | None) -> str | None:
    return json.dumps(refs, ensure_ascii=False) if refs else None


def _merge_refs(existing: str | None, new: list[str] | None) -> list[str] | None:
    """既有 JSON 串与新列表的并集(既有顺序在前,追加不丢,决策 1)。"""
    merged: list[str] = []
    if existing:
        try:
            old_refs = json.loads(existing)
        except (json.JSONDecodeError, TypeError):
            old_refs = None
        if isinstance(old_refs, list):
            for ref in old_refs:
                if isinstance(ref, str) and ref and ref not in merged:
                    merged.append(ref)
        else:
            merged.append(existing)  # 非 JSON 旧值:原样保留不丢
    for ref in new or []:
        if ref not in merged:
            merged.append(ref)
    return merged or None


def _check_verification_status(value: str | None) -> None:
    """登记路径的验证状态闸门:枚举外与 verified 一律拒绝(决策 2)。"""
    if value is None:
        return
    if value not in VERIFICATION_STATES - {"verified"}:
        raise ValueError(
            f"登记路径不接受 verification_status={value!r}:可选 unknown/"
            "unverified;verified 需独立验证流程,登记路径与模型自述不升级"
        )


def _merge_verification_status(existing: str | None, new: str | None) -> str | None:
    """冲突合并:verified 不被登记路径降级;无新值保留原值。"""
    if existing == "verified":
        return "verified"
    return new if new is not None else existing


def _normalize_severity(value: str | None) -> str | None:
    """规范化漏洞严重度:None 保留;非空须属于 VULN_SEVERITIES。"""
    if value is None:
        return None
    norm = str(value).strip().lower()
    if norm not in VULN_SEVERITIES:
        raise ValueError(
            f"无效 severity={value!r};可选:{sorted(VULN_SEVERITIES)}"
        )
    return norm


def _merge_severity(existing: str | None, new: str | None) -> str:
    """冲突合并:显式非 unknown 覆盖;None 保留既有;不以 unknown 降级既有明确严重度。"""
    current = (existing or "unknown").strip().lower() or "unknown"
    if new is None:
        return current
    if new == "unknown" and current != "unknown":
        return current
    return new


def _normalize_poc_spec_json(poc_spec_json: str | dict[str, Any] | None) -> str | None:
    """规范化确定性 PoC 复验描述 JSON(可空;非法 JSON 拒绝)。"""
    if poc_spec_json is None:
        return None
    if isinstance(poc_spec_json, str):
        text = poc_spec_json.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"poc_spec_json 不是合法 JSON:{exc}") from None
        if not isinstance(parsed, dict):
            raise ValueError("poc_spec_json 顶层须为 JSON 对象")
        return json.dumps(parsed, ensure_ascii=False, sort_keys=True)
    if isinstance(poc_spec_json, dict):
        return json.dumps(poc_spec_json, ensure_ascii=False, sort_keys=True)
    raise ValueError("poc_spec_json 须为 JSON 字符串或 dict 对象")


def _normalize_str_list(values: Sequence[str] | None, *, field_name: str) -> list[str]:
    """规范化字符串列表(去空白、保序去重,拒绝空元素)。"""
    if not values:
        return []
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{field_name} 须为字符串列表")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field_name} 元素须为非空字符串")
        cleaned = item.strip()
        if cleaned not in out:
            out.append(cleaned)
    return out


def _decode_json_str_list(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(x) for x in parsed if isinstance(x, str) and x]


def _decode_json_dict(raw: Any) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    return dict(parsed) if isinstance(parsed, dict) else {}


def _check_verified_source(source: str | None) -> str:
    """硬反自证门:仅允许 operator 或 harness_poc_verifier 将发现置为 verified。"""
    norm = str(source or "").strip()
    if norm not in VERIFIED_SOURCES:
        raise ValueError(
            f"非法核验来源 source={source!r};仅允许:{sorted(VERIFIED_SOURCES)}"
        )
    return norm


class Index:
    """一个 engagement 一个实例:持有 index.sqlite 连接。

    ``read_only=True`` 使用 SQLite ``mode=ro`` URI 只读连接:严禁创建目录、
    执行 DDL、触发迁移、写入备份或 ``chmod``;供 ``build_report`` 等只读
    查询面面对旧 v1–v4 库保持严格零写入。
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        timeout: float = 5.0,
        read_only: bool = False,
    ):
        self.db_path = Path(db_path)
        self._read_only = bool(read_only)
        self._tx_depth = 0  # R06:显式事务深度;>0 时 upsert 不各自 commit
        if self._read_only:
            self._conn = sqlite3.connect(
                f"file:{quote(str(self.db_path))}?mode=ro",
                uri=True,
                timeout=timeout,
            )
            self._conn.row_factory = sqlite3.Row
            return

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, timeout=timeout)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            is_fresh = not self._table_exists("meta")
            if is_fresh:
                # 新库一次成型至最新 v5 schema,不产生任何历史迁移备份。
                self._conn.executescript(_DDL)
            else:
                # 既有库只补齐 v1–v4 基础表(幂等),绝不把 v5 新表提前建在
                # 备份与显式迁移事务之外,保证故障注入回滚后旧库纯净无残留。
                self._conn.executescript(_DDL_PRE_V5)
            # R08(schema v3)/R09(schema v4):缺列探测 → 迁移前一次性备份 →
            # 单事务逐列 ALTER。失败回滚保留可读旧库,下次打开自动重试。
            for columns_map, backup_suffix in (
                (_MIGRATION_V3_COLUMNS, PRE_V3_BACKUP_SUFFIX),
                (_MIGRATION_V4_COLUMNS, PRE_V4_BACKUP_SUFFIX),
            ):
                missing = self._missing_columns(columns_map)
                if missing:
                    self._backup_pre_migration(backup_suffix)
                    with self._transaction():
                        self._apply_columns(missing)
            # R34(schema v5):缺表或 vulns 缺列 → 迁移前一次性备份 pre-v5.bak
            # → 单事务内同时建 4 张新表与 ALTER vulns 4 列,任一步失败整事务回滚。
            missing_v5_cols = self._missing_columns(_MIGRATION_V5_COLUMNS)
            missing_v5_tables = self._missing_tables(_V5_TABLES)
            if missing_v5_cols or missing_v5_tables:
                self._backup_pre_migration(PRE_V5_BACKUP_SUFFIX)
                with self._transaction():
                    for stmt in _V5_TABLE_STATEMENTS:
                        self._conn.execute(stmt)
                    if missing_v5_cols:
                        self._apply_columns(missing_v5_cols)
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
            # 版本号只升不降(R06 沿用);UPDATE 在迁移提交之后——列与表已补齐、
            # 版本未升的半成品状态(如 meta commit 被拒)重开自愈。
            self._conn.execute(
                "UPDATE meta SET value = ? WHERE key = 'schema_version' "
                "AND CAST(value AS INTEGER) < ?",
                (str(SCHEMA_VERSION), SCHEMA_VERSION),
            )
            self._conn.commit()
            # R08(规格 §1):索引库含完整凭证,权限钉 0600(幂等,每次打开
            # 都钉)。chmod 失败只记 warning 不阻断——纵深加固不是可用性
            # 闸门:库是既有核心状态,阻断会锁死既有 engagement(与 R07
            # 转录「失败即失败」的差异理由见 R08.md §7 决策 9)。
            try:
                os.chmod(self.db_path, 0o600)
            except OSError as exc:
                logger.warning("索引库权限钉 0600 失败(不阻断打开):%s", exc)
        except BaseException:
            # R04:初始化被拒(如报告快照期间 DDL/元信息 commit 拿不到
            # EXCLUSIVE)时关闭连接——不留持 RESERVED 的僵尸连接阻塞后续
            # 写者。timeout 透传 sqlite3(默认 5.0 不变):busy 重试上界。
            self._conn.close()
            raise

    # ---------- R08/R09/R34:schema 迁移(v3/v4/v5 同机制) ----------

    def _table_exists(self, table: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        return row is not None

    def _table_columns(self, table: str) -> set[str]:
        if not self._table_exists(table):
            return set()
        return {
            row[1]
            for row in self._conn.execute(
                f"PRAGMA table_info({table})"  # noqa: S608  # 表名来自模块白名单
            )
        }

    def _missing_tables(self, tables: Sequence[str]) -> list[str]:
        return [t for t in tables if not self._table_exists(t)]

    def _require_writable(self) -> None:
        if self._read_only:
            raise sqlite3.OperationalError("只读 Index 禁止写操作")

    def _missing_columns(
        self, columns_map: dict[str, tuple[tuple[str, str], ...]]
    ) -> dict[str, list[tuple[str, str]]]:
        """探测缺列(PRAGMA table_info);返回 {表: [(列名, 声明)]}。"""
        missing: dict[str, list[tuple[str, str]]] = {}
        for table, columns in columns_map.items():
            existing = {
                row[1] for row in self._conn.execute(f"PRAGMA table_info({table})")
            }
            delta = [(name, decl) for name, decl in columns if name not in existing]
            if delta:
                missing[table] = delta
        return missing

    def _backup_pre_migration(self, suffix: str) -> Path:
        """迁移前一次性备份(已存在不覆盖),并打开快速读校验。

        校验失败(坏备份等于没备份)如实抛错中止迁移——原始库此时尚未
        被 ALTER 触碰,保持可读旧状态。评审收口:既有备份不「存在即
        信任」——早退路径同样过读校验(首次 copyfile 中途失败的截断
        备份会被拒绝)并补钉 0600(copyfile 后 chmod 前崩溃留 0644 的
        窗口,重开补正)。
        """
        backup = self.db_path.with_name(self.db_path.name + suffix)
        if not backup.exists():
            shutil.copyfile(self.db_path, backup)
        try:
            os.chmod(backup, 0o600)
        except OSError as exc:
            logger.warning("迁移备份权限钉 0600 失败(不阻断):%s", exc)
        check = sqlite3.connect(backup)
        try:
            row = check.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
            if row is None:
                raise sqlite3.Error(f"迁移备份 {backup} 缺少 schema_version")
        finally:
            check.close()
        return backup

    def _apply_columns(self, missing: dict[str, list[tuple[str, str]]]) -> None:
        """逐列 ALTER ADD COLUMN(调用方须已包 ``_transaction``)。"""
        for table, columns in missing.items():
            for name, decl in columns:
                # noqa 说明:表名/列名/声明全部来自本模块常量
                # _MIGRATION_V*_COLUMNS,无外部输入拼接。
                self._conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN {name} {decl}"  # noqa: S608
                )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Index:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ---------- R06:显式事务(consume_job_exit 用) ----------

    def _maybe_commit(self) -> None:
        """事务感知提交点:显式事务内不提交(由事务出口统一 COMMIT);
        事务外保持既有逐条 commit 语义,公开方法签名/语义不变。"""
        if self._tx_depth == 0:
            self._conn.commit()

    @contextmanager
    def _transaction(self) -> Iterator[Index]:
        """显式写事务(BEGIN IMMEDIATE … COMMIT/ROLLBACK)。

        事务内 upsert 经 ``_maybe_commit`` 不各自提交;busy(如报告快照
        持读锁期间 COMMIT 拿不到 EXCLUSIVE)如实上抛 sqlite3.Error 并
        ROLLBACK——调用方据此保持事件未消费,不静默丢。不支持嵌套。
        """
        if self._tx_depth > 0:
            raise RuntimeError("Index 写事务不支持嵌套")
        prior = self._conn.isolation_level
        self._conn.isolation_level = None  # 显式事务,关掉隐式 BEGIN
        self._tx_depth += 1
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                self._conn.rollback()
                raise
            else:
                try:
                    self._conn.commit()
                except BaseException:
                    # COMMIT 失败(如 busy 被读锁挡)不回滚会毒化连接:
                    # 滞留开事务,后续 BEGIN 报 cannot start a transaction
                    # within a transaction(2026-10-08 评审坐实,实测钉死)。
                    self._conn.rollback()
                    raise
        finally:
            self._tx_depth -= 1
            self._conn.isolation_level = prior

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        """事务感知的读-改-写包裹(R08):已在显式事务内(consume_job_exit)
        则并入外层事务(_transaction 不支持嵌套);否则开独立事务——
        add_vuln/add_cred 的 refs 并集合并需要原子读-改-写。"""
        if self._tx_depth > 0:
            yield
        else:
            with self._transaction():
                yield

    # ---------- R06:job 终态事件的幂等消费(决策 3/4) ----------

    @staticmethod
    def _job_event_refs(event: JobExitEvent) -> str:
        return json.dumps(
            {
                "output_path": event.output_path,
                "sha256": event.sha256,
                "stdout_path": event.stdout_path,
                "stdout_sha256": event.stdout_sha256,
                "stderr_path": event.stderr_path,
                "stderr_sha256": event.stderr_sha256,
                "total_bytes": event.total_bytes,
                "total_lines": event.total_lines,
            },
            ensure_ascii=False,
            sort_keys=True,
        )

    def consume_job_exit(
        self,
        event: JobExitEvent,
        facts: list[dict[str, Any]],
        *,
        parse_tool: str | None = None,
    ) -> tuple[str, dict[str, int] | None]:
        """幂等消费 job 终态事件:登记行与 facts 写入在同一事务提交。

        返回 ``(outcome, stats)``:

        - ``"consumed"``:首次消费(或补完 drain 登记的 pending 占位行),
          facts 已同事务应用,stats 为 apply_facts 计数;
        - ``"duplicate"``:重复投递(行已 consumed 且审计已回写),
          未动 facts,stats 为 None;
        - ``"replay_audit"``:行已 consumed 但 ``audit_seq`` NULL(崩溃
          窗口),未动 facts——调用方应补审计再 ``mark_job_event_audited``;
          补写产生同 event_id 的可辨识重复审计(规格 §7 允许)。

        busy(报告快照持锁期间)如实以 sqlite3.Error 上抛并 ROLLBACK:
        事件保持未消费,不静默丢。
        """
        from foam.tools.parse import apply_facts  # 延迟导入:避免 tools↔state 环

        self._require_writable()
        refs = self._job_event_refs(event)
        with self._transaction():
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO job_events(
                    event_id, job_id, run_id, reason, status, exit_code,
                    duration_ms, ended_at, command, output_refs,
                    parse_tool, parse_stats, consumed_at, audit_seq
                ) VALUES (?, ?, ?, ?, 'consumed', ?, ?, ?, ?, ?, ?, NULL, ?, NULL)
                """,
                (
                    event.event_id,
                    event.job_id,
                    event.run_id,
                    event.reason,
                    event.exit_code,
                    event.duration_ms,
                    event.ended_at,
                    event.command,
                    refs,
                    parse_tool,
                    _utc_now_iso(),
                ),
            )
            if cursor.rowcount == 0:
                row = self._conn.execute(
                    "SELECT status, audit_seq FROM job_events WHERE event_id = ?",
                    (event.event_id,),
                ).fetchone()
                if row["status"] == "pending":
                    # drain 登记的占位行:补完正式消费(同事务 apply facts)
                    stats = apply_facts(self, facts)
                    self._conn.execute(
                        """
                        UPDATE job_events SET
                            status = 'consumed', reason = ?, exit_code = ?,
                            duration_ms = ?, ended_at = ?, command = ?,
                            output_refs = ?, parse_tool = ?, parse_stats = ?,
                            consumed_at = ?
                        WHERE event_id = ?
                        """,
                        (
                            event.reason,
                            event.exit_code,
                            event.duration_ms,
                            event.ended_at,
                            event.command,
                            refs,
                            parse_tool,
                            json.dumps(stats, sort_keys=True),
                            _utc_now_iso(),
                            event.event_id,
                        ),
                    )
                    return "consumed", stats
                return (
                    "replay_audit" if row["audit_seq"] is None else "duplicate"
                ), None
            stats = apply_facts(self, facts)
            self._conn.execute(
                "UPDATE job_events SET parse_stats = ? WHERE event_id = ?",
                (json.dumps(stats, sort_keys=True), event.event_id),
            )
            return "consumed", stats

    def register_job_exit_pending(self, event: JobExitEvent) -> bool:
        """登记未消费事件占位行(status='pending',AC06 明确登记)。

        已存在任意状态行时不动(返回 False);登记成功返回 True。
        busy/已关闭如实上抛,由调用方记入报告。
        """
        self._require_writable()
        with self._transaction():
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO job_events(
                    event_id, job_id, run_id, reason, status, exit_code,
                    duration_ms, ended_at, command, output_refs,
                    parse_tool, parse_stats, consumed_at, audit_seq
                ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
                """,
                (
                    event.event_id,
                    event.job_id,
                    event.run_id,
                    event.reason,
                    event.exit_code,
                    event.duration_ms,
                    event.ended_at,
                    event.command,
                    self._job_event_refs(event),
                ),
            )
            return cursor.rowcount == 1

    def mark_job_event_audited(self, event_id: str, audit_seq: int) -> None:
        """审计落链后回写 ``job_events.audit_seq``(独立小事务,决策 3c)。

        回写失败(崩溃/已关)时 audit_seq 保持 NULL——恢复重放补一条
        同 event_id 的可辨识重复审计(规格 §7 允许,不谎称恰好一次)。
        """
        self._require_writable()
        self._conn.execute(
            "UPDATE job_events SET audit_seq = ? WHERE event_id = ?",
            (audit_seq, event_id),
        )
        self._conn.commit()

    def job_event(self, event_id: str) -> dict[str, Any] | None:
        """按 event_id 查消费记录(只读;报告/调试/测试对账用)。"""
        row = self._conn.execute(
            "SELECT * FROM job_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    # ---------- upsert(解析器与工具共用) ----------

    def upsert_host(self, ip: str, hostname: str | None = None) -> int:
        """按 ip 去重;传入新 hostname 时覆盖旧的(以最新观测为准)。返回 host_id。"""
        self._require_writable()
        now = _utc_now_iso()
        self._conn.execute(
            """
            INSERT INTO hosts(ip, hostname, first_seen, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                hostname = COALESCE(excluded.hostname, hosts.hostname),
                last_seen = excluded.last_seen
            """,
            (ip, hostname, now, now),
        )
        self._maybe_commit()
        row = self._conn.execute(
            "SELECT id FROM hosts WHERE ip = ?", (ip,)
        ).fetchone()
        return int(row["id"])

    def _host_id(self, host: int | str) -> int:
        """接受 host_id(int)或 ip(str,自动 upsert)。"""
        if isinstance(host, int):
            return host
        return self.upsert_host(host)

    def upsert_port(
        self,
        host: int | str,
        port: int,
        proto: str = "tcp",
        *,
        service: str | None = None,
        product: str | None = None,
        version: str | None = None,
    ) -> int:
        """按 (host, port, proto) 去重;非空新值覆盖旧的 service/product/version。"""
        self._require_writable()
        host_id = self._host_id(host)
        self._conn.execute(
            """
            INSERT INTO ports(host_id, port, proto, service, product, version)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(host_id, port, proto) DO UPDATE SET
                service = COALESCE(excluded.service, ports.service),
                product = COALESCE(excluded.product, ports.product),
                version = COALESCE(excluded.version, ports.version)
            """,
            (host_id, port, proto, service, product, version),
        )
        self._maybe_commit()
        row = self._conn.execute(
            "SELECT id FROM ports WHERE host_id = ? AND port = ? AND proto = ?",
            (host_id, port, proto),
        ).fetchone()
        return int(row["id"])

    def add_cred(
        self,
        host: int | str,
        username: str,
        secret: str,
        *,
        source: str | None = None,
        sensitive: bool = True,
        evidence_refs: list[str] | None = None,
        verification_status: str | None = None,
        observed_at: str | None = None,
    ) -> tuple[int, bool]:
        """按 (host, username, secret) 去重登记;返回 ``(cred_id, created)``。

        R08(决策 1/2):重复登记合并——source 取非空新值、sensitive 无条件
        覆盖(既有例外语义不变)、evidence_refs 并集追加不丢(单事务
        read-modify-write)、verification_status 不可经本路径降级(已有
        verified 保持);新行默认 verification_status='unverified'、
        observed_at=当前 UTC。登记路径拒绝 verified(决策 2)。
        """
        self._require_writable()
        _check_verification_status(verification_status)
        host_id = self._host_id(host)
        refs = _normalize_refs(evidence_refs)
        with self._write_tx():
            row = self._conn.execute(
                "SELECT * FROM creds WHERE host_id = ? AND username = ? "
                "AND secret = ?",
                (host_id, username, secret),
            ).fetchone()
            if row is None:
                cursor = self._conn.execute(
                    """
                    INSERT INTO creds(host_id, username, secret, source,
                                      sensitive, first_seen, evidence_refs,
                                      verification_status, observed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        host_id, username, secret, source, int(sensitive),
                        _utc_now_iso(), _dump_refs(refs),
                        verification_status or "unverified",
                        observed_at or _utc_now_iso(),
                    ),
                )
                return int(cursor.lastrowid), True
            merged = _merge_refs(row["evidence_refs"], refs)
            self._conn.execute(
                """
                UPDATE creds SET
                    source = COALESCE(?, creds.source),
                    sensitive = ?,
                    evidence_refs = COALESCE(?, creds.evidence_refs),
                    verification_status = ?,
                    observed_at = COALESCE(?, creds.observed_at)
                WHERE id = ?
                """,
                (
                    source, int(sensitive), _dump_refs(merged),
                    _merge_verification_status(
                        row["verification_status"], verification_status
                    ),
                    observed_at, row["id"],
                ),
            )
            return int(row["id"]), False

    def add_vuln(
        self,
        host: int | str,
        kind: str,
        title: str,
        *,
        evidence_path: str | None = None,
        confidence: str | None = None,
        source: str | None = None,
        evidence_refs: list[str] | None = None,
        verification_status: str | None = None,
        observed_at: str | None = None,
        reproduction: str | None = None,
        severity: str | None = None,
        remediation: str | None = None,
        poc_spec_json: str | dict[str, Any] | None = None,
    ) -> tuple[int, bool]:
        """按 (host, kind, title) 去重登记;返回 ``(vuln_id, created)``。

        R08(决策 1/2/6):evidence_refs 为新证据模型列(JSON 数组);给了
        refs 而没给 legacy evidence_path 时回填首个 ref(报告旧渲染兼容)。
        重复登记合并:refs 并集追加不丢(单事务 read-modify-write),
        confidence/source/observed_at/reproduction/remediation/poc_spec_json
        显式新值覆盖、None 保留;severity 显式非 unknown 覆盖;
        verification_status 不可经本路径降级且 verified_source 永久只读。
        登记路径永久拒绝 verified(硬反自证门)。
        """
        self._require_writable()
        _check_verification_status(verification_status)
        norm_severity = _normalize_severity(severity)
        norm_poc = _normalize_poc_spec_json(poc_spec_json)
        norm_remediation = (
            remediation.strip()
            if isinstance(remediation, str) and remediation.strip()
            else None
        )
        host_id = self._host_id(host)
        refs = _normalize_refs(evidence_refs)
        if refs and evidence_path is None:
            evidence_path = refs[0]  # legacy 列回填首个 ref(决策 6/7)
        with self._write_tx():
            row = self._conn.execute(
                "SELECT * FROM vulns WHERE host_id = ? AND kind = ? AND title = ?",
                (host_id, kind, title),
            ).fetchone()
            if row is None:
                cursor = self._conn.execute(
                    """
                    INSERT INTO vulns(host_id, kind, title, evidence_path,
                                      confidence, first_seen, source,
                                      evidence_refs, verification_status,
                                      observed_at, reproduction, severity,
                                      remediation, poc_spec_json, verified_source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        host_id, kind, title, evidence_path, confidence,
                        _utc_now_iso(), source, _dump_refs(refs),
                        verification_status or "unverified",
                        observed_at or _utc_now_iso(), reproduction,
                        norm_severity or "unknown", norm_remediation, norm_poc,
                    ),
                )
                return int(cursor.lastrowid), True
            merged = _merge_refs(row["evidence_refs"], refs)
            merged_sev = _merge_severity(row["severity"], norm_severity)
            self._conn.execute(
                """
                UPDATE vulns SET
                    evidence_path = COALESCE(?, vulns.evidence_path),
                    confidence = COALESCE(?, vulns.confidence),
                    source = COALESCE(?, vulns.source),
                    evidence_refs = COALESCE(?, vulns.evidence_refs),
                    verification_status = ?,
                    observed_at = COALESCE(?, vulns.observed_at),
                    reproduction = COALESCE(?, vulns.reproduction),
                    severity = ?,
                    remediation = COALESCE(?, vulns.remediation),
                    poc_spec_json = COALESCE(?, vulns.poc_spec_json)
                WHERE id = ?
                """,
                (
                    evidence_path, confidence, source, _dump_refs(merged),
                    _merge_verification_status(
                        row["verification_status"], verification_status
                    ),
                    observed_at, reproduction, merged_sev,
                    norm_remediation, norm_poc, row["id"],
                ),
            )
            return int(row["id"]), False

    def verify_finding(
        self,
        kind: str,
        record_id: int,
        *,
        status: str = "verified",
        source: str = "operator",
    ) -> dict[str, Any]:
        """受控权威核验入口(R17/R34):仅允许 ``operator`` 或 ``harness_poc_verifier``。

        模型与解析器登记路径(add_vuln/add_cred/state_add_*/apply_facts)仍永久拒绝
        verified;本方法仅更新 ``vulns`` 或 ``creds`` 既有行的 ``verification_status``
        (及 ``vulns.verified_source``),绝不返回凭证明文。
        """
        self._require_writable()
        kind_map = {"vuln": "vuln", "vulns": "vuln", "cred": "cred", "creds": "cred"}
        norm_kind = kind_map.get(kind.strip().lower(), "")
        if not norm_kind:
            raise ValueError(f"不支持的核验类型 {kind!r};仅支持 vuln / cred")
        if status not in VERIFICATION_STATES:
            raise ValueError(
                f"无效核验状态 {status!r};可选:{sorted(VERIFICATION_STATES)}"
            )
        verified_source: str | None = None
        if status == "verified":
            verified_source = _check_verified_source(source)
        table = "vulns" if norm_kind == "vuln" else "creds"
        with self._write_tx():
            if table == "vulns":
                row = self._conn.execute(
                    "SELECT v.id, v.kind, v.title, v.verification_status, "
                    "h.ip AS host_ip FROM vulns v "
                    "JOIN hosts h ON h.id = v.host_id WHERE v.id = ?",
                    (record_id,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT c.id, c.username, c.verification_status, "
                    "h.ip AS host_ip FROM creds c "
                    "JOIN hosts h ON h.id = c.host_id WHERE c.id = ?",
                    (record_id,),
                ).fetchone()
            if row is None:
                raise KeyError(f"未找到 {norm_kind}:{record_id}")
            old_status = str(row["verification_status"] or "unknown")
            if table == "vulns":
                self._conn.execute(
                    "UPDATE vulns SET verification_status = ?, "
                    "verified_source = ? WHERE id = ?",
                    (status, verified_source, record_id),
                )
            else:
                self._conn.execute(
                    "UPDATE creds SET verification_status = ? WHERE id = ?",
                    (status, record_id),
                )
            summary = (
                f"{row['kind']}:{row['title']}"
                if norm_kind == "vuln"
                else str(row["username"])
            )
            return {
                "record_id": f"{norm_kind}:{record_id}",
                "kind": norm_kind,
                "db_id": int(record_id),
                "host": str(row["host_ip"] or ""),
                "summary": summary,
                "old_status": old_status,
                "new_status": status,
                "verified_source": verified_source,
            }

    def add_loot(
        self,
        path: str,
        *,
        kind: str | None = None,
        note: str | None = None,
        size_bytes: int | None = None,
        sha256: str | None = None,
    ) -> int:
        """登记战利品文件(按 path 去重,重复登记更新 kind/note/size)。

        R09(schema v4):``sha256`` 为登记时快照(与校验同一次打开算出,
        见 tools/state.py ``_resolve_contained_file_hashed``)。**首次登记
        快照不可覆盖**:重复登记时已有非空 sha256 保持不动(快照语义:
        登记时点的事实);旧行 sha256 为 NULL(v3 前登记,无快照)时允许
        填入首个真实快照——NULL 不是快照,不算覆盖。
        """
        self._require_writable()
        self._conn.execute(
            """
            INSERT INTO loot(path, kind, note, size_bytes, ts, sha256)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                kind = COALESCE(excluded.kind, loot.kind),
                note = COALESCE(excluded.note, loot.note),
                size_bytes = COALESCE(excluded.size_bytes, loot.size_bytes),
                sha256 = COALESCE(loot.sha256, excluded.sha256)
            """,
            (path, kind, note, size_bytes, _utc_now_iso(), sha256),
        )
        self._maybe_commit()
        row = self._conn.execute(
            "SELECT id FROM loot WHERE path = ?", (path,)
        ).fetchone()
        return int(row["id"])

    def add_note(self, text: str, ts: str | None = None) -> int:
        """追加一条自由笔记(不去重,每次调用一行)。"""
        self._require_writable()
        cursor = self._conn.execute(
            "INSERT INTO notes(ts, text) VALUES (?, ?)",
            (ts or _utc_now_iso(), text),
        )
        self._maybe_commit()
        return int(cursor.lastrowid)

    # ---------- R34-A:共同任务看板(task_board) ----------

    @staticmethod
    def _task_card_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["depends_on"] = _decode_json_str_list(data.get("depends_on_json"))
        data["finding_refs"] = _decode_json_str_list(data.get("finding_refs_json"))
        data["evidence_refs"] = _decode_json_str_list(data.get("evidence_refs_json"))
        return data

    def _unmet_deps(self, depends_on: Sequence[str]) -> list[str]:
        if not depends_on:
            return []
        placeholders = ", ".join("?" for _ in depends_on)
        rows = self._conn.execute(
            f"SELECT id, status FROM task_board WHERE id IN ({placeholders})",  # noqa: S608
            tuple(depends_on),
        ).fetchall()
        status_by_id = {str(r["id"]): str(r["status"]) for r in rows}
        return [dep for dep in depends_on if status_by_id.get(dep) != "done"]

    def _has_dependency_cycle(self, task_id: str, new_deps: Sequence[str]) -> bool:
        if task_id in new_deps:
            return True
        if not new_deps:
            return False
        graph: dict[str, list[str]] = {}
        for row in self._conn.execute(
            "SELECT id, depends_on_json FROM task_board"
        ).fetchall():
            graph[str(row["id"])] = _decode_json_str_list(row["depends_on_json"])
        graph[task_id] = list(new_deps)
        visited: set[str] = set()
        stack = list(new_deps)
        while stack:
            node = stack.pop()
            if node == task_id:
                return True
            if node in visited:
                continue
            visited.add(node)
            stack.extend(graph.get(node, ()))
        return False

    def create_task_card(
        self,
        title: str,
        *,
        task_id: str | None = None,
        asset_ref: str | None = None,
        priority: int = DEFAULT_TASK_PRIORITY,
        status: str = "todo",
        owner_agent_id: str | None = None,
        depends_on: Sequence[str] | None = None,
        finding_refs: Sequence[str] | None = None,
        evidence_refs: Sequence[str] | None = None,
        note: str | None = None,
        created_by: str = "main",
    ) -> dict[str, Any]:
        """创建一条共同看板任务卡(默认 status='todo', priority=50 越小越优先)。"""
        self._require_writable()
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("任务卡 title 不能为空")
        clean_id = (
            str(task_id).strip()
            if task_id is not None
            else f"task-{uuid.uuid4().hex[:12]}"
        )
        if not clean_id:
            raise ValueError("任务卡 task_id 不能为空")
        clean_status = str(status or "todo").strip().lower()
        if clean_status not in TASK_BOARD_STATUSES:
            raise ValueError(
                f"无效任务状态 {status!r};可选:{sorted(TASK_BOARD_STATUSES)}"
            )
        clean_creator = str(created_by or "main").strip()
        if not clean_creator:
            raise ValueError("created_by 不能为空")
        clean_priority = int(priority)
        clean_asset = (
            str(asset_ref).strip()
            if isinstance(asset_ref, str) and asset_ref.strip()
            else None
        )
        clean_owner = (
            str(owner_agent_id).strip()
            if isinstance(owner_agent_id, str) and owner_agent_id.strip()
            else None
        )
        clean_note = (
            str(note).strip() if isinstance(note, str) and note.strip() else None
        )
        deps = _normalize_str_list(depends_on, field_name="depends_on")
        f_refs = _normalize_str_list(finding_refs, field_name="finding_refs")
        e_refs = _normalize_str_list(evidence_refs, field_name="evidence_refs")
        now = _utc_now_iso()
        with self._write_tx():
            if self._has_dependency_cycle(clean_id, deps):
                raise ValueError(f"任务卡 {clean_id} 存在自依赖或循环依赖环")
            if clean_status == "in_progress":
                unmet = self._unmet_deps(deps)
                if unmet:
                    raise ValueError(
                        f"任务卡 {clean_id} 存在未完成依赖:{unmet}"
                    )
            self._conn.execute(
                """
                INSERT INTO task_board(
                    id, title, asset_ref, priority, status, owner_agent_id,
                    depends_on_json, finding_refs_json, evidence_refs_json,
                    note, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_id,
                    clean_title,
                    clean_asset,
                    clean_priority,
                    clean_status,
                    clean_owner,
                    json.dumps(deps, ensure_ascii=False),
                    json.dumps(f_refs, ensure_ascii=False),
                    json.dumps(e_refs, ensure_ascii=False),
                    clean_note,
                    clean_creator,
                    now,
                    now,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM task_board WHERE id = ?", (clean_id,)
            ).fetchone()
            return self._task_card_row_to_dict(row)

    def get_task_card(self, task_id: str) -> dict[str, Any] | None:
        """按 id 读取单张任务卡(旧库无 task_board 表时只读降级返回 None)。"""
        if self._read_only and not self._table_exists("task_board"):
            return None
        row = self._conn.execute(
            "SELECT * FROM task_board WHERE id = ?", (task_id,)
        ).fetchone()
        return self._task_card_row_to_dict(row) if row is not None else None

    def unmet_task_dependencies(self, task_id: str) -> list[str]:
        """返回任务卡尚未进入 done 状态的依赖 ID 列表。"""
        card = self.get_task_card(task_id)
        if card is None:
            raise KeyError(f"未找到任务卡:{task_id}")
        return self._unmet_deps(card["depends_on"])

    def list_task_cards(
        self,
        *,
        status: str | None = None,
        owner_agent_id: str | None = None,
        asset_ref: str | None = None,
        ready_only: bool = False,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """按 priority ASC, created_at ASC 列出任务卡;ready_only=True 仅返就绪 todo。"""
        if self._read_only and not self._table_exists("task_board"):
            return []
        clauses: list[str] = []
        params: list[Any] = []
        effective_status = "todo" if ready_only else status
        if effective_status is not None:
            clauses.append("status = ?")
            params.append(effective_status)
        if owner_agent_id is not None:
            clauses.append("owner_agent_id = ?")
            params.append(owner_agent_id)
        if asset_ref is not None:
            clauses.append("asset_ref = ?")
            params.append(asset_ref)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), MAX_QUERY_LIMIT))
        off = max(0, int(offset))
        if not ready_only:
            rows = self._conn.execute(
                f"SELECT * FROM task_board {where} "  # noqa: S608
                "ORDER BY priority ASC, created_at ASC, id ASC LIMIT ? OFFSET ?",
                (*params, lim, off),
            ).fetchall()
            return [self._task_card_row_to_dict(r) for r in rows]

        rows = self._conn.execute(
            f"SELECT * FROM task_board {where} "  # noqa: S608
            "ORDER BY priority ASC, created_at ASC, id ASC",
            params,
        ).fetchall()
        ready: list[dict[str, Any]] = []
        for row in rows:
            card = self._task_card_row_to_dict(row)
            if not self._unmet_deps(card["depends_on"]):
                ready.append(card)
        return ready[off : off + lim]

    def claim_task_card(
        self,
        agent_id: str,
        *,
        task_id: str | None = None,
        asset_ref: str | None = None,
    ) -> dict[str, Any] | None:
        """并发原子认领:BEGIN IMMEDIATE + 条件 UPDATE 保同一 todo 仅唯一胜出。

        - 指定 ``task_id`` 时尝试认领该卡;若非 todo 或存在未完成依赖返回 None。
        - 未指定 ``task_id`` 时按 ``priority ASC, created_at ASC`` 挑选首张依赖全部
          done 的 todo 卡(可按 asset_ref 过滤)并原子认领。
        """
        self._require_writable()
        clean_agent = str(agent_id or "").strip()
        if not clean_agent:
            raise ValueError("认领任务卡必须提供非空 agent_id")
        now = _utc_now_iso()
        with self._write_tx():
            if task_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM task_board WHERE id = ?", (task_id,)
                ).fetchone()
                if row is None or row["status"] != "todo":
                    return None
                deps = _decode_json_str_list(row["depends_on_json"])
                if self._unmet_deps(deps):
                    return None
                cursor = self._conn.execute(
                    "UPDATE task_board SET status = 'in_progress', "
                    "owner_agent_id = ?, updated_at = ? "
                    "WHERE id = ? AND status = 'todo'",
                    (clean_agent, now, task_id),
                )
                if cursor.rowcount != 1:
                    return None
                claimed = self._conn.execute(
                    "SELECT * FROM task_board WHERE id = ?", (task_id,)
                ).fetchone()
                return self._task_card_row_to_dict(claimed)

            clauses = ["status = 'todo'"]
            params: list[Any] = []
            if asset_ref is not None:
                clauses.append("asset_ref = ?")
                params.append(asset_ref)
            where = "WHERE " + " AND ".join(clauses)
            candidates = self._conn.execute(
                f"SELECT * FROM task_board {where} "  # noqa: S608
                "ORDER BY priority ASC, created_at ASC, id ASC",
                params,
            ).fetchall()
            for row in candidates:
                deps = _decode_json_str_list(row["depends_on_json"])
                if self._unmet_deps(deps):
                    continue
                cursor = self._conn.execute(
                    "UPDATE task_board SET status = 'in_progress', "
                    "owner_agent_id = ?, updated_at = ? "
                    "WHERE id = ? AND status = 'todo'",
                    (clean_agent, now, row["id"]),
                )
                if cursor.rowcount == 1:
                    claimed = self._conn.execute(
                        "SELECT * FROM task_board WHERE id = ?", (row["id"],)
                    ).fetchone()
                    return self._task_card_row_to_dict(claimed)
            return None

    def update_task_card(
        self,
        task_id: str,
        *,
        status: str | None = None,
        title: str | None = None,
        asset_ref: Any = _UNSET,
        priority: int | None = None,
        owner_agent_id: Any = _UNSET,
        depends_on: Sequence[str] | None = None,
        add_finding_refs: Sequence[str] | None = None,
        finding_refs: Sequence[str] | None = None,
        add_evidence_refs: Sequence[str] | None = None,
        evidence_refs: Sequence[str] | None = None,
        note: Any = _UNSET,
        actor_agent_id: str | None = None,
        operator_override: bool = False,
    ) -> dict[str, Any]:
        """更新看板任务卡:遵循状态机/依赖/持有权约束;operator_override 允许覆盖。"""
        self._require_writable()
        if status is not None:
            norm_status = str(status).strip().lower()
            if norm_status not in TASK_BOARD_STATUSES:
                raise ValueError(
                    f"无效任务状态 {status!r};可选:{sorted(TASK_BOARD_STATUSES)}"
                )
        else:
            norm_status = None

        with self._write_tx():
            row = self._conn.execute(
                "SELECT * FROM task_board WHERE id = ?", (task_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"未找到任务卡:{task_id}")
            cur_status = str(row["status"])
            cur_owner = row["owner_agent_id"]

            if not operator_override:
                if (
                    actor_agent_id is not None
                    and cur_status == "in_progress"
                    and cur_owner
                    and cur_owner != actor_agent_id
                ):
                    raise ValueError(
                        f"任务卡 {task_id} 当前由 {cur_owner} 持有,"
                        f"拒绝 {actor_agent_id} 越权修改"
                    )
                if (
                    owner_agent_id is not _UNSET
                    and cur_status == "in_progress"
                    and cur_owner
                    and owner_agent_id != cur_owner
                    and not (
                        owner_agent_id is None
                        and (actor_agent_id is None or actor_agent_id == cur_owner)
                    )
                ):
                    raise ValueError(
                        f"任务卡 {task_id} 当前由 {cur_owner} 持有,"
                        "重派需 operator_override=True"
                    )
                if norm_status is not None and norm_status != cur_status:
                    allowed_next = TASK_BOARD_TRANSITIONS.get(cur_status, frozenset())
                    if norm_status not in allowed_next:
                        raise ValueError(
                            f"非法任务状态迁移:{cur_status} -> {norm_status}"
                        )

            new_deps = (
                _normalize_str_list(depends_on, field_name="depends_on")
                if depends_on is not None
                else _decode_json_str_list(row["depends_on_json"])
            )
            if depends_on is not None and self._has_dependency_cycle(task_id, new_deps):
                raise ValueError(f"任务卡 {task_id} 存在循环依赖环")

            next_status = norm_status if norm_status is not None else cur_status
            if not operator_override and next_status == "in_progress":
                unmet = self._unmet_deps(new_deps)
                if unmet:
                    raise ValueError(f"任务卡 {task_id} 存在未完成依赖:{unmet}")

            if title is not None:
                new_title = str(title).strip()
                if not new_title:
                    raise ValueError("任务卡 title 不能为空")
            else:
                new_title = str(row["title"])

            if asset_ref is _UNSET:
                new_asset = row["asset_ref"]
            elif asset_ref is None:
                new_asset = None
            else:
                new_asset = str(asset_ref).strip() or None

            new_priority = (
                int(priority) if priority is not None else int(row["priority"])
            )

            if owner_agent_id is _UNSET:
                new_owner = cur_owner
            elif owner_agent_id is None:
                new_owner = None
            else:
                new_owner = str(owner_agent_id).strip() or None

            if finding_refs is not None:
                new_f_refs = _normalize_str_list(
                    finding_refs, field_name="finding_refs"
                )
            else:
                new_f_refs = _decode_json_str_list(row["finding_refs_json"])
            if add_finding_refs:
                for ref in _normalize_str_list(
                    add_finding_refs, field_name="add_finding_refs"
                ):
                    if ref not in new_f_refs:
                        new_f_refs.append(ref)

            if evidence_refs is not None:
                new_e_refs = _normalize_str_list(
                    evidence_refs, field_name="evidence_refs"
                )
            else:
                new_e_refs = _decode_json_str_list(row["evidence_refs_json"])
            if add_evidence_refs:
                for ref in _normalize_str_list(
                    add_evidence_refs, field_name="add_evidence_refs"
                ):
                    if ref not in new_e_refs:
                        new_e_refs.append(ref)

            if note is _UNSET:
                new_note = row["note"]
            elif note is None:
                new_note = None
            else:
                new_note = str(note).strip() or None

            self._conn.execute(
                """
                UPDATE task_board SET
                    title = ?,
                    asset_ref = ?,
                    priority = ?,
                    status = ?,
                    owner_agent_id = ?,
                    depends_on_json = ?,
                    finding_refs_json = ?,
                    evidence_refs_json = ?,
                    note = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_title,
                    new_asset,
                    new_priority,
                    next_status,
                    new_owner,
                    json.dumps(new_deps, ensure_ascii=False),
                    json.dumps(new_f_refs, ensure_ascii=False),
                    json.dumps(new_e_refs, ensure_ascii=False),
                    new_note,
                    _utc_now_iso(),
                    task_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM task_board WHERE id = ?", (task_id,)
            ).fetchone()
            return self._task_card_row_to_dict(updated)

    # ---------- R34-A:统一证据附件(evidence_attachments) ----------

    @staticmethod
    def _open_and_hash_attachment(
        root: Path, raw_path: str | Path
    ) -> tuple[str, str]:
        """界内路径约束 + 单次打开流式 sha256(防 .. / 符号链接逃逸 / 替换)。"""
        text = str(raw_path or "").strip()
        if not text:
            raise ValueError("证据附件路径不能为空")
        p = Path(text)
        if ".." in p.parts:
            raise ValueError(f"证据附件路径禁止包含 '..':{text!r}")
        root_res = root.resolve()
        candidate = p if p.is_absolute() else (root_res / p)
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"证据附件路径无法解析:{text!r}({exc})") from None
        if not resolved.is_relative_to(root_res) or resolved == root_res:
            raise ValueError(f"证据附件路径越界(不在 engagement 目录内):{text!r}")
        try:
            fd = os.open(resolved, os.O_RDONLY | os.O_NONBLOCK)
        except FileNotFoundError:
            raise ValueError(f"证据附件文件不存在:{text!r}") from None
        except OSError as exc:
            raise ValueError(f"证据附件文件不可打开:{text!r}({exc})") from None
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError(f"证据附件不是常规文件(拒绝目录/FIFO 等):{text!r}")
            try:
                current = os.stat(resolved)
            except OSError as exc:
                raise ValueError(
                    f"证据附件在校验与打开之间消失或被替换:{text!r}({exc})"
                ) from None
            if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError(f"证据附件在校验与打开之间被替换:{text!r}")
            digest = hashlib.sha256()
            while chunk := os.read(fd, 1 << 20):
                digest.update(chunk)
        finally:
            os.close(fd)
        return str(resolved.relative_to(root_res)), digest.hexdigest()

    def add_evidence_attachment(
        self,
        *,
        kind: str,
        path: str | Path,
        mime_type: str | None = None,
        finding_kind: str | None = None,
        finding_id: int | None = None,
        agent_id: str = "main",
        captured_at: str | None = None,
        redacted: bool = False,
        engagement_root: str | Path | None = None,
        sha256: str | None = None,
    ) -> dict[str, Any]:
        """登记受管证据附件:强制界内路径约束、单次打开计算 sha256 并防伪造。"""
        self._require_writable()
        norm_kind = str(kind or "").strip().lower()
        if norm_kind not in EVIDENCE_ATTACHMENT_KINDS:
            raise ValueError(
                f"无效证据附件 kind={kind!r};可选:{sorted(EVIDENCE_ATTACHMENT_KINDS)}"
            )
        norm_agent = str(agent_id or "main").strip()
        if not norm_agent:
            raise ValueError("evidence_attachments.agent_id 不能为空")

        norm_fkind: str | None = None
        norm_fid: int | None = None
        if finding_kind is not None or finding_id is not None:
            fkind_map = {
                "vuln": "vuln",
                "vulns": "vuln",
                "cred": "cred",
                "creds": "cred",
                "host": "host",
                "hosts": "host",
                "loot": "loot",
                "task": "task",
                "task_board": "task",
            }
            norm_fkind = fkind_map.get(str(finding_kind or "").strip().lower())
            if norm_fkind is None:
                raise ValueError(f"无效 finding_kind={finding_kind!r}")
            if finding_id is None or int(finding_id) <= 0:
                raise ValueError("提供 finding_kind 时须同时提供正整数 finding_id")
            norm_fid = int(finding_id)

        root = (
            Path(engagement_root)
            if engagement_root is not None
            else self.db_path.parent
        )
        rel_path, actual_sha = self._open_and_hash_attachment(root, path)
        if sha256 is not None and str(sha256).strip().lower() != actual_sha:
            raise ValueError(
                f"证据附件 sha256 与文件内容不符:传入 {sha256!r} != 实测 {actual_sha}"
            )
        guessed_mime = (
            str(mime_type).strip()
            if isinstance(mime_type, str) and mime_type.strip()
            else (mimetypes.guess_type(rel_path)[0] or "application/octet-stream")
        )
        ts = captured_at or _utc_now_iso()
        with self._write_tx():
            existing = self._conn.execute(
                "SELECT * FROM evidence_attachments "
                "WHERE path = ? AND kind = ? "
                "AND COALESCE(finding_kind, '') = ? "
                "AND COALESCE(finding_id, -1) = ?",
                (
                    rel_path,
                    norm_kind,
                    norm_fkind or "",
                    norm_fid if norm_fid is not None else -1,
                ),
            ).fetchone()
            if existing is not None:
                # 幂等去重且首次登记 sha256 快照不可覆盖(篡改由 foam verify 检出)
                self._conn.execute(
                    "UPDATE evidence_attachments SET mime_type = ?, "
                    "redacted = ? WHERE id = ?",
                    (guessed_mime, int(bool(redacted)), existing["id"]),
                )
                row = self._conn.execute(
                    "SELECT * FROM evidence_attachments WHERE id = ?", (existing["id"],)
                ).fetchone()
                return dict(row)
            cursor = self._conn.execute(
                """
                INSERT INTO evidence_attachments(
                    kind, path, sha256, mime_type, finding_kind, finding_id,
                    agent_id, captured_at, redacted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    norm_kind,
                    rel_path,
                    actual_sha,
                    guessed_mime,
                    norm_fkind,
                    norm_fid,
                    norm_agent,
                    ts,
                    int(bool(redacted)),
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM evidence_attachments WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
            return dict(row)

    def list_evidence_attachments(
        self,
        *,
        kind: str | None = None,
        finding_kind: str | None = None,
        finding_id: int | None = None,
        agent_id: str | None = None,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """列出证据附件(只读打开旧库缺表时返回空列表)。"""
        if self._read_only and not self._table_exists("evidence_attachments"):
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if finding_kind is not None:
            clauses.append("finding_kind = ?")
            params.append(finding_kind)
        if finding_id is not None:
            clauses.append("finding_id = ?")
            params.append(int(finding_id))
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), MAX_QUERY_LIMIT))
        off = max(0, int(offset))
        rows = self._conn.execute(
            f"SELECT * FROM evidence_attachments {where} "  # noqa: S608
            "ORDER BY captured_at DESC, id ASC LIMIT ? OFFSET ?",
            (*params, lim, off),
        ).fetchall()
        return _rows_to_dicts(rows)

    # ---------- R34-A:轻量化内网拓扑(intranet_entities / entity_relations) ----------

    def upsert_intranet_entity(
        self,
        entity_kind: str,
        name: str,
        *,
        host_ip: str | None = None,
        domain: str | None = None,
        metadata: dict[str, Any] | None = None,
        source: str | None = None,
    ) -> int:
        """按 (entity_kind, name, host_ip, domain) 去重登记内网实体(空值归一 '')。"""
        self._require_writable()
        clean_kind = str(entity_kind or "").strip().lower()
        clean_name = str(name or "").strip()
        if not clean_kind or not clean_name:
            raise ValueError("intranet_entities 的 entity_kind 与 name 均不能为空")
        clean_ip = str(host_ip or "").strip()
        clean_domain = str(domain or "").strip()
        meta_in = dict(metadata) if isinstance(metadata, dict) else {}
        now = _utc_now_iso()
        with self._write_tx():
            row = self._conn.execute(
                "SELECT id, metadata_json FROM intranet_entities "
                "WHERE entity_kind = ? AND name = ? AND host_ip = ? AND domain = ?",
                (clean_kind, clean_name, clean_ip, clean_domain),
            ).fetchone()
            if row is None:
                cursor = self._conn.execute(
                    """
                    INSERT INTO intranet_entities(
                        entity_kind, name, host_ip, domain, metadata_json,
                        source, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        clean_kind,
                        clean_name,
                        clean_ip,
                        clean_domain,
                        json.dumps(meta_in, ensure_ascii=False, sort_keys=True),
                        source,
                        now,
                        now,
                    ),
                )
                return int(cursor.lastrowid)
            merged_meta = _decode_json_dict(row["metadata_json"])
            merged_meta.update(meta_in)
            self._conn.execute(
                """
                UPDATE intranet_entities SET
                    metadata_json = ?,
                    source = COALESCE(?, intranet_entities.source),
                    last_seen = ?
                WHERE id = ?
                """,
                (
                    json.dumps(merged_meta, ensure_ascii=False, sort_keys=True),
                    source,
                    now,
                    row["id"],
                ),
            )
            return int(row["id"])

    def upsert_entity_relation(
        self,
        source_entity_id: int,
        target_entity_id: int,
        relation_type: str,
        *,
        metadata: dict[str, Any] | None = None,
        source: str | None = None,
    ) -> int:
        """按 (source_entity_id, target_entity_id, relation_type) 去重登记关系。"""
        self._require_writable()
        clean_rel = str(relation_type or "").strip().lower()
        if not clean_rel:
            raise ValueError("entity_relations.relation_type 不能为空")
        src_id = int(source_entity_id)
        dst_id = int(target_entity_id)
        meta_in = dict(metadata) if isinstance(metadata, dict) else {}
        now = _utc_now_iso()
        with self._write_tx():
            row = self._conn.execute(
                "SELECT id, metadata_json FROM entity_relations "
                "WHERE source_entity_id = ? AND target_entity_id = ? "
                "AND relation_type = ?",
                (src_id, dst_id, clean_rel),
            ).fetchone()
            if row is None:
                cursor = self._conn.execute(
                    """
                    INSERT INTO entity_relations(
                        source_entity_id, target_entity_id, relation_type,
                        metadata_json, source, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        src_id,
                        dst_id,
                        clean_rel,
                        json.dumps(meta_in, ensure_ascii=False, sort_keys=True),
                        source,
                        now,
                        now,
                    ),
                )
                return int(cursor.lastrowid)
            merged_meta = _decode_json_dict(row["metadata_json"])
            merged_meta.update(meta_in)
            self._conn.execute(
                """
                UPDATE entity_relations SET
                    metadata_json = ?,
                    source = COALESCE(?, entity_relations.source),
                    last_seen = ?
                WHERE id = ?
                """,
                (
                    json.dumps(merged_meta, ensure_ascii=False, sort_keys=True),
                    source,
                    now,
                    row["id"],
                ),
            )
            return int(row["id"])

    def list_intranet_topology(self, *, limit: int = 100) -> dict[str, Any]:
        """返回轻量化内网实体与已解析名称的关系清单(只读打开旧库缺表返回空集)。"""
        if self._read_only and (
            not self._table_exists("intranet_entities")
            or not self._table_exists("entity_relations")
        ):
            return {"entities": [], "relations": []}
        lim = max(1, min(int(limit), MAX_QUERY_LIMIT))
        entities = _rows_to_dicts(
            self._conn.execute(
                "SELECT * FROM intranet_entities "
                "ORDER BY entity_kind ASC, name ASC, id ASC LIMIT ?",
                (lim,),
            ).fetchall()
        )
        relations = _rows_to_dicts(
            self._conn.execute(
                """
                SELECT r.id, r.source_entity_id, r.target_entity_id,
                       r.relation_type, r.metadata_json, r.source,
                       r.first_seen, r.last_seen,
                       s.entity_kind AS source_kind, s.name AS source_name,
                       s.host_ip AS source_host_ip, s.domain AS source_domain,
                       t.entity_kind AS target_kind, t.name AS target_name,
                       t.host_ip AS target_host_ip, t.domain AS target_domain
                FROM entity_relations r
                JOIN intranet_entities s ON s.id = r.source_entity_id
                JOIN intranet_entities t ON t.id = r.target_entity_id
                ORDER BY r.relation_type ASC, r.id ASC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
        )
        return {"entities": entities, "relations": relations}

    # ---------- 关系查询 ----------

    def hosts_with_port(self, port: int, proto: str | None = None) -> list[dict]:
        """按端口反查 host:「哪些 host 开了 445」。"""
        if proto is None:
            rows = self._conn.execute(
                """
                SELECT h.ip, h.hostname, p.port, p.proto, p.service,
                       p.product, p.version
                FROM ports p JOIN hosts h ON h.id = p.host_id
                WHERE p.port = ?
                ORDER BY h.ip
                """,
                (port,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT h.ip, h.hostname, p.port, p.proto, p.service,
                       p.product, p.version
                FROM ports p JOIN hosts h ON h.id = p.host_id
                WHERE p.port = ? AND p.proto = ?
                ORDER BY h.ip
                """,
                (port, proto),
            ).fetchall()
        return _rows_to_dicts(rows)

    def attack_surface(self, host: int | str) -> dict[str, Any] | None:
        """按 host 汇总攻击面:开放端口 + 漏洞 + 凭据(username/source,**不含
        secret**——脱敏红线在索引层就守住,工具层与 WP-10 各取所需)。"""
        if isinstance(host, int):
            host_row = self._conn.execute(
                "SELECT * FROM hosts WHERE id = ?", (host,)
            ).fetchone()
        else:
            host_row = self._conn.execute(
                "SELECT * FROM hosts WHERE ip = ?", (host,)
            ).fetchone()
        if host_row is None:
            return None
        host_id = int(host_row["id"])
        ports = self._conn.execute(
            "SELECT port, proto, service, product, version FROM ports "
            "WHERE host_id = ? ORDER BY port",
            (host_id,),
        ).fetchall()
        vulns = self._conn.execute(
            "SELECT kind, title, evidence_path, confidence FROM vulns "
            "WHERE host_id = ? ORDER BY kind, title",
            (host_id,),
        ).fetchall()
        creds = self._conn.execute(
            "SELECT username, source, sensitive FROM creds WHERE host_id = ? "
            "ORDER BY username",
            (host_id,),
        ).fetchall()
        return {
            "host": dict(host_row),
            "ports": _rows_to_dicts(ports),
            "vulns": _rows_to_dicts(vulns),
            "creds": _rows_to_dicts(creds),
            "creds_count": len(creds),
        }

    # ---------- 通用查询(state_query 用) ----------

    def query(
        self,
        kind: str,
        filters: dict[str, Any] | None = None,
        *,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """通用查询入口。filter 字段表白名单,值参数化;返回
        {kind, count, total, truncated, rows}(count 为本页行数)。"""
        if kind not in QUERY_KINDS:
            raise ValueError(
                f"未知查询类别 {kind!r};可选:{sorted(QUERY_KINDS)}"
            )
        allowed = QUERY_KINDS[kind]["filters"]
        filters = dict(filters or {})
        unknown = set(filters) - allowed
        if unknown:
            raise ValueError(
                f"{kind} 不支持的过滤字段 {sorted(unknown)};可选:{sorted(allowed)}"
            )
        limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        offset = max(0, int(offset))

        # 只读打开旧 v1–v4 库时缺表/缺列按只读降级返回空集,绝不报错或触发写迁移。
        if self._read_only and not self._table_exists(kind):
            return {
                "kind": kind,
                "total": 0,
                "count": 0,
                "truncated": False,
                "rows": [],
            }
        if self._read_only and filters:
            table_cols = self._table_columns(kind)
            for field_name, value in filters.items():
                if field_name == "host_ip":
                    continue
                if field_name not in table_cols:
                    if (
                        field_name in {"severity", "verification_status"}
                        and str(value).strip().lower() == "unknown"
                    ):
                        continue
                    return {
                        "kind": kind,
                        "total": 0,
                        "count": 0,
                        "truncated": False,
                        "rows": [],
                    }
            filters = {
                k: v
                for k, v in filters.items()
                if k == "host_ip" or k in table_cols
            }

        # noqa 说明:from_clause/where/order_by 全部来自本模块白名单常量与
        # 内部构造,外部值一律经参数化绑定,S608 为字符串构造的静态误报。
        where, params = self._build_where(kind, filters)
        from_clause = self._from_clause(kind)
        total = self._conn.execute(
            f"SELECT COUNT(*) AS n FROM {from_clause} {where}",  # noqa: S608
            params,
        ).fetchone()["n"]
        rows = self._conn.execute(
            f"SELECT * FROM {from_clause} {where} "  # noqa: S608
            f"ORDER BY {self._order_by(kind)} LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        return {
            "kind": kind,
            "total": int(total),
            "count": len(rows),
            "truncated": offset + len(rows) < int(total),
            "rows": _rows_to_dicts(rows),
        }

    @staticmethod
    def _from_clause(kind: str) -> str:
        # ports/creds/vulns 预 join hosts,host_ip 过滤与展示都靠它
        if kind in ("ports", "creds", "vulns"):
            return f"{kind} t JOIN hosts h ON h.id = t.host_id"
        return f"{kind} t"

    @staticmethod
    def _build_where(kind: str, filters: dict[str, Any]) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for field_name, value in filters.items():
            column = "h.ip" if field_name == "host_ip" else f"t.{field_name}"
            clauses.append(f"{column} = ?")
            params.append(value)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    @staticmethod
    def _order_by(kind: str) -> str:
        # R04(D1):末尾 t.id 兜底——并列(同端口 tcp/udp、同用户不同 secret、
        # 同 kind 不同标题、秒级 ts 并列)时排序确定,分页跨页不重不漏;
        # 只影响并列行的相对顺序,输出字段与签名不变。
        return {
            "hosts": "t.ip, t.id",
            "ports": "h.ip, t.port, t.id",
            "creds": "h.ip, t.username, t.id",
            "vulns": "h.ip, t.kind, t.id",
            "loot": "t.ts DESC, t.id",
            "notes": "t.ts DESC, t.id",
            "task_board": "t.priority ASC, t.created_at ASC, t.id ASC",
            "evidence_attachments": "t.captured_at DESC, t.id ASC",
            "intranet_entities": "t.entity_kind ASC, t.name ASC, t.id ASC",
            "entity_relations": "t.relation_type ASC, t.id ASC",
        }[kind]

    # ---------- 汇总(ENGAGEMENT.md / 报告用) ----------

    @contextmanager
    def snapshot(self) -> Iterator[Index]:
        """同一连接上的显式只读事务(BEGIN … COMMIT/ROLLBACK):事务内全部
        query 看到同一个数据库快照(R04-AC04,报告分页用)。

        rollback-journal 模式下,快照期间并发写者的 COMMIT 拿不到
        EXCLUSIVE 锁:pysqlite 默认 timeout=5.0 的 busy 重试耗尽后以
        SQLITE_BUSY 明确失败(快照很短时,写者也可能只是被延迟到快照结束
        后才提交成功——两种结果下读者看到的都是同一快照,报告一致)。拒绝
        只发生在快照期间,快照结束后写入恢复。注意 Index.__init__ 的
        DDL/元信息写入发生在进入快照之前,不属于快照内容;快照期间新建
        Index 的初始化 commit 同样会被拒。新增接口,纯叠加不改既有方法语义。
        """
        prior = self._conn.isolation_level
        self._conn.isolation_level = None  # 显式事务,关掉隐式 BEGIN
        try:
            self._conn.execute("BEGIN")
            try:
                yield self
            except BaseException:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()
        finally:
            self._conn.isolation_level = prior

    def counts(self) -> dict[str, int]:
        """各表行数,供 ENGAGEMENT.md 进展段、事实锚点与报告头部使用(表名均为上方白名单
        常量,故 f-string 构造安全)。只读打开旧库缺新表时按 0 降级。"""
        result = {}
        for table in (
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
        ):
            if self._read_only and not self._table_exists(table):
                result[table] = 0
                continue
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}"  # noqa: S608
            ).fetchone()
            result[table] = int(row["n"])
        return result
