"""R34-A 回归测试:SQLite Schema v5、迁移回滚、共同看板、证据附件与内网拓扑。

覆盖 R34-AC01 / R34-AC02 / R34-AC03 及反自证/迁移故障注入对照自检。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from foam.state.index import Index

#: 独立自包含 v4 DDL(用于构造真实 v4 旧库 fixture,不依赖被测源码)。
_LEGACY_V4_DDL = """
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


def _meta_version(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _table_names(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }


def _make_v4_db(db_path: Path) -> None:
    """构造真实 v4 旧库(含 hosts/vulns/creds/loot,无 v5 列与表)。"""
    conn = sqlite3.connect(db_path)
    conn.executescript(_LEGACY_V4_DDL)
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '4')")
    conn.execute(
        "INSERT INTO hosts(id, ip, hostname, first_seen, last_seen) "
        "VALUES (1, '192.0.2.10', 'web01.example.com', "
        "'2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO vulns(host_id, kind, title, evidence_path, confidence, "
        "first_seen, source, evidence_refs, verification_status, observed_at, "
        "reproduction) VALUES (1, 'sqli', 'TESTONLY 旧库 SQLi', "
        "'outputs/sqli.log', 'high', '2026-12-01T00:00:00+00:00', 'sqlmap', "
        "'[\"outputs/sqli.log\"]', 'unverified', '2026-12-01T00:00:00+00:00', "
        "'curl http://192.0.2.10/?id=1')"
    )
    conn.execute(
        "INSERT INTO creds(host_id, username, secret, source, sensitive, "
        "first_seen, evidence_refs, verification_status, observed_at) "
        "VALUES (1, 'admin', 'TESTONLY-v4-secret', 'manual', 1, "
        "'2026-12-01T00:00:00+00:00', '[\"outputs/sqli.log\"]', 'unverified', "
        "'2026-12-01T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO loot(path, kind, note, size_bytes, ts, sha256) "
        "VALUES ('loot/v4.txt', 'dump', 'TESTONLY v4 loot', 8, "
        "'2026-12-01T00:00:00+00:00', ?)",
        (hashlib.sha256(b"TESTONLY").hexdigest(),),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# R34-AC01: Schema v5 新建 / v4→v5 迁移 / 备份 0600 / 故障注入单事务回滚
# ---------------------------------------------------------------------------


def test_schema_v5_fresh_db_has_all_tables_columns_and_no_backup(tmp_path: Path):
    from foam.state.index import PRE_V5_BACKUP_SUFFIX, SCHEMA_VERSION

    db = tmp_path / "index.sqlite"
    with Index(db) as index:
        assert SCHEMA_VERSION == 5
        assert _meta_version(index._conn) == "5"
        tables = _table_names(index._conn)
        assert {
            "task_board",
            "evidence_attachments",
            "intranet_entities",
            "entity_relations",
        } <= tables
        vuln_cols = {
            r[1] for r in index._conn.execute("PRAGMA table_info(vulns)")
        }
        assert {
            "severity",
            "remediation",
            "poc_spec_json",
            "verified_source",
        } <= vuln_cols
    assert stat.S_IMODE(db.stat().st_mode) == 0o600
    assert not (tmp_path / f"index.sqlite{PRE_V5_BACKUP_SUFFIX}").exists()


def test_schema_v4_to_v5_migration_preserves_data_and_backup_0600(tmp_path: Path):
    from foam.state.index import PRE_V5_BACKUP_SUFFIX

    db = tmp_path / "index.sqlite"
    _make_v4_db(db)
    os.chmod(db, 0o644)

    with Index(db) as index:
        assert _meta_version(index._conn) == "5"
        tables = _table_names(index._conn)
        assert {
            "task_board",
            "evidence_attachments",
            "intranet_entities",
            "entity_relations",
        } <= tables
        row = index.query("vulns")["rows"][0]
        assert row["title"] == "TESTONLY 旧库 SQLi"
        assert row["severity"] == "unknown"
        assert row["remediation"] is None
        assert row["poc_spec_json"] is None
        assert row["verified_source"] is None

    assert stat.S_IMODE(db.stat().st_mode) == 0o600
    backup = tmp_path / f"index.sqlite{PRE_V5_BACKUP_SUFFIX}"
    assert backup.is_file()
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    backup_bytes = backup.read_bytes()

    # 备份必须是纯净 v4 状态(不含 v5 新表与新列)
    bconn = sqlite3.connect(backup)
    try:
        assert _meta_version(bconn) == "4"
        btables = _table_names(bconn)
        assert "task_board" not in btables
        assert "evidence_attachments" not in btables
        assert "intranet_entities" not in btables
        assert "entity_relations" not in btables
        bcols = {r[1] for r in bconn.execute("PRAGMA table_info(vulns)")}
        assert "severity" not in bcols
    finally:
        bconn.close()

    # 重开不覆盖既有备份
    with Index(db):
        pass
    assert backup.read_bytes() == backup_bytes


def test_schema_v5_migration_fault_injection_rolls_back_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R34-AC01 故障注入:v5 迁移中途失败必须整事务回滚(新表与新列均不残留),
    备份保留,恢复后重开自动迁移成功且旧数据完整。"""
    import foam.state.index as index_module

    db = tmp_path / "index.sqlite"
    _make_v4_db(db)

    bad_cols = {
        table: list(cols)
        for table, cols in index_module._MIGRATION_V5_COLUMNS.items()
    }
    bad_cols["vulns"].append(("r34_injected_bogus", "TEXT NOT NULL"))
    monkeypatch.setattr(
        index_module,
        "_MIGRATION_V5_COLUMNS",
        {table: tuple(cols) for table, cols in bad_cols.items()},
    )

    with pytest.raises(sqlite3.Error):
        Index(db)

    # 回滚后旧库仍是纯净可读 v4:既无半截新列,也无提前落盘的 v5 新表
    conn = sqlite3.connect(db)
    try:
        assert _meta_version(conn) == "4"
        tables = _table_names(conn)
        assert "task_board" not in tables
        assert "evidence_attachments" not in tables
        assert "intranet_entities" not in tables
        assert "entity_relations" not in tables
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
        assert "severity" not in cols
        assert "verified_source" not in cols
        assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 1
    finally:
        conn.close()
    assert (tmp_path / f"index.sqlite{index_module.PRE_V5_BACKUP_SUFFIX}").is_file()

    # 移除故障后重开自动恢复迁移成功
    monkeypatch.undo()
    with Index(db) as index:
        assert _meta_version(index._conn) == "5"
        row = index.query("vulns")["rows"][0]
        assert row["title"] == "TESTONLY 旧库 SQLi"
        assert row["severity"] == "unknown"


# ---------------------------------------------------------------------------
# R34-AC03: vulns 扩展列与硬反自证门(operator vs harness_poc_verifier)
# ---------------------------------------------------------------------------


def test_vulns_v5_fields_and_anti_self_verification_gate(tmp_path: Path):
    """LLM/解析器登记路径永久拒绝 verified;verify_finding 严格区分
    operator 与 harness_poc_verifier 并拒绝非法 source。"""
    with Index(tmp_path / "index.sqlite") as index:
        # 登记路径拒绝 verified
        with pytest.raises(ValueError, match="verified"):
            index.add_vuln(
                "192.0.2.10",
                "sqli",
                "TESTONLY self-verified attempt",
                severity="high",
                verification_status="verified",
            )
        # 登记路径拒绝非法 severity
        with pytest.raises(ValueError, match="severity"):
            index.add_vuln(
                "192.0.2.10",
                "sqli",
                "TESTONLY bad sev",
                severity="catastrophic",
            )

        vid, created = index.add_vuln(
            "192.0.2.10",
            "sqli",
            "TESTONLY 登录注入",
            severity="high",
            remediation="使用参数化查询",
            poc_spec_json={"method": "GET", "url": "http://192.0.2.10/login"},
        )
        assert created is True
        row = index.query("vulns")["rows"][0]
        assert row["severity"] == "high"
        assert row["remediation"] == "使用参数化查询"
        assert json.loads(row["poc_spec_json"])["method"] == "GET"
        assert row["verification_status"] == "unverified"
        assert row["verified_source"] is None

        # verify_finding 拒绝非法 source (如 llm/model/manual)
        for bad_source in ("llm", "model", "manual", "agent", ""):
            with pytest.raises(ValueError, match="source"):
                index.verify_finding("vuln", vid, status="verified", source=bad_source)
        assert index.query("vulns")["rows"][0]["verification_status"] == "unverified"
        assert index.query("vulns")["rows"][0]["verified_source"] is None

        # harness_poc_verifier 合法升格
        res_poc = index.verify_finding(
            "vuln", vid, status="verified", source="harness_poc_verifier"
        )
        assert res_poc["new_status"] == "verified"
        assert res_poc["verified_source"] == "harness_poc_verifier"
        row = index.query("vulns")["rows"][0]
        assert row["verification_status"] == "verified"
        assert row["verified_source"] == "harness_poc_verifier"

        # 重复登记不得降级 verified 也不得抹掉 verified_source
        vid2, created2 = index.add_vuln(
            "192.0.2.10",
            "sqli",
            "TESTONLY 登录注入",
            verification_status="unverified",
            remediation="参数化查询 + 最小权限账号",
        )
        assert (vid2, created2) == (vid, False)
        row = index.query("vulns")["rows"][0]
        assert row["verification_status"] == "verified"
        assert row["verified_source"] == "harness_poc_verifier"
        assert row["remediation"] == "参数化查询 + 最小权限账号"

        # operator 核验同样合法且清晰区分来源
        vid_op, _ = index.add_vuln("192.0.2.10", "xss", "TESTONLY 反射型 XSS")
        res_op = index.verify_finding("vuln", vid_op, status="verified")
        assert res_op["verified_source"] == "operator"
        op_row = [r for r in index.query("vulns")["rows"] if r["id"] == vid_op][0]
        assert op_row["verified_source"] == "operator"
        assert op_row["severity"] == "unknown"


# ---------------------------------------------------------------------------
# R34-AC02: task_board 并发原子认领 / 依赖检查 / 状态机约束 / 操作员覆盖
# ---------------------------------------------------------------------------


async def test_task_board_concurrent_atomic_claim_single_winner(tmp_path: Path):
    """R34-AC02:同一 todo 卡被多协程并发抢占时仅唯一胜出者进入 in_progress。"""
    db = tmp_path / "index.sqlite"
    with Index(db) as index:
        card = index.create_task_card(
            "扫描 Web 管理后台",
            task_id="task-web-admin",
            asset_ref="192.0.2.10:443",
            priority=10,
            created_by="main",
        )
        assert card["status"] == "todo"
        assert card["priority"] == 10

        # 场景 A:多协程共用同一 Index 实例并发认领
        async def _claim_shared(agent: str):
            await asyncio.sleep(0)
            return index.claim_task_card(agent, task_id="task-web-admin")

        shared_results = await asyncio.gather(
            *(_claim_shared(f"sub-{i}") for i in range(12))
        )
        winners = [r for r in shared_results if r is not None]
        assert len(winners) == 1
        assert winners[0]["status"] == "in_progress"
        assert winners[0]["owner_agent_id"].startswith("sub-")

        # 场景 B:多独立连接跨线程并发抢占新 todo 卡(测 BEGIN IMMEDIATE 原子性)
        index.create_task_card(
            "并发连接竞争卡",
            task_id="task-race-conn",
            asset_ref="192.0.2.11:80",
            priority=5,
        )

    def _claim_separate_conn(agent: str):
        with Index(db, timeout=10.0) as conn_index:
            return conn_index.claim_task_card(agent, task_id="task-race-conn")

    conn_results = await asyncio.gather(
        *(asyncio.to_thread(_claim_separate_conn, f"worker-{i}") for i in range(10))
    )
    conn_winners = [r for r in conn_results if r is not None]
    assert len(conn_winners) == 1
    assert conn_winners[0]["status"] == "in_progress"
    with Index(db) as index:
        final_card = index.get_task_card("task-race-conn")
        assert final_card is not None
        assert final_card["owner_agent_id"] == conn_winners[0]["owner_agent_id"]


def test_task_board_dependencies_state_machine_and_operator_override(tmp_path: Path):
    """R34-AC02:依赖门、环检测、状态机约束、跨代理保护与操作员字段覆盖。"""
    with Index(tmp_path / "index.sqlite") as index:
        index.create_task_card("阶段一:端口探测", task_id="t-recon", priority=10)
        index.create_task_card(
            "阶段二:目录爆破",
            task_id="t-dir",
            priority=5,  # 优先级更高但依赖 t-recon
            depends_on=["t-recon"],
        )
        index.create_task_card("阶段零:低优杂项", task_id="t-low", priority=90)

        # 循环依赖拒绝(直接自依赖与传递环)
        with pytest.raises(ValueError, match="依赖"):
            index.create_task_card("自依赖卡", task_id="t-self", depends_on=["t-self"])
        with pytest.raises(ValueError, match="环"):
            index.update_task_card("t-recon", depends_on=["t-dir"])

        # t-dir 存在未完成依赖,不可认领也不进入 ready_only 队列
        assert index.unmet_task_dependencies("t-dir") == ["t-recon"]
        assert index.claim_task_card("sub-1", task_id="t-dir") is None
        with pytest.raises(ValueError, match="依赖"):
            index.update_task_card(
                "t-dir", status="in_progress", actor_agent_id="sub-1"
            )

        # 按优先级自动认领跳过未就绪的 t-dir,命中 t-recon
        claimed = index.claim_task_card("sub-1")
        assert claimed is not None and claimed["id"] == "t-recon"

        # 非法状态迁移拒绝(todo 不可直跳 done;他人持有不可越权改)
        with pytest.raises(ValueError, match="状态迁移"):
            index.update_task_card("t-low", status="done", actor_agent_id="sub-1")
        with pytest.raises(ValueError, match="持有"):
            index.update_task_card("t-recon", status="done", actor_agent_id="sub-2")

        # 正常流转:in_progress -> done,解锁 t-dir
        done_card = index.update_task_card(
            "t-recon",
            status="done",
            actor_agent_id="sub-1",
            add_finding_refs=["vuln:1"],
            add_evidence_refs=["outputs/nmap.xml"],
            note="发现 80/443",
        )
        assert done_card["status"] == "done"
        assert done_card["finding_refs"] == ["vuln:1"]
        assert done_card["evidence_refs"] == ["outputs/nmap.xml"]

        # done 终态正常代理不可重开
        with pytest.raises(ValueError, match="状态迁移"):
            index.update_task_card("t-recon", status="todo", actor_agent_id="sub-1")

        # t-dir 现已解锁可认领
        assert index.unmet_task_dependencies("t-dir") == []
        claimed_dir = index.claim_task_card("sub-2")
        assert claimed_dir is not None and claimed_dir["id"] == "t-dir"

        # 操作员字段覆盖:可改优先级/标题/重派/跨状态直切
        overridden = index.update_task_card(
            "t-dir",
            title="阶段二:人工接管 API 审计",
            asset_ref="192.0.2.10:8443",
            priority=1,
            status="blocked",
            owner_agent_id="sub-3",
            note="操作员要求先等凭证",
            operator_override=True,
        )
        assert overridden["title"] == "阶段二:人工接管 API 审计"
        assert overridden["asset_ref"] == "192.0.2.10:8443"
        assert overridden["priority"] == 1
        assert overridden["status"] == "blocked"
        assert overridden["owner_agent_id"] == "sub-3"

        reopened = index.update_task_card(
            "t-recon",
            status="todo",
            owner_agent_id=None,
            operator_override=True,
        )
        assert reopened["status"] == "todo"
        assert reopened["owner_agent_id"] is None


# ---------------------------------------------------------------------------
# R34-AC03: evidence_attachments 界内路径约束 + sha256 + foam verify 篡改校验
# ---------------------------------------------------------------------------


def test_evidence_attachments_containment_and_verify_tamper_detection(tmp_path: Path):
    """R34-AC03:附件强制界内路径与真实 sha256 校验,并接入 foam verify 篡改检测。"""
    from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
    from foam.evidence import build_manifest, verify_engagement, write_manifest
    from foam.guard.audit import AuditLog
    from foam.state.files import Engagement

    eng = Engagement.create(
        tmp_path / "engagements",
        "TESTONLY R34 attachment verify",
        engagement_id="r34-attach",
    )
    root = eng.paths.root
    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append(KIND_RUN_STARTED, {"run_id": "run-r34", "objective": "TESTONLY"})
    audit.append(
        KIND_RUN_FINISHED,
        {"run_id": "run-r34", "status": "finished", "goal_status": "achieved"},
    )
    audit.close()

    att_dir = root / "evidence" / "attachments"
    att_dir.mkdir(parents=True, exist_ok=True)
    shot = att_dir / "login.png"
    payload = b"\x89PNG\r\n\x1a\nTESTONLY-HEADLESS-SHOT"
    shot.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    outside = tmp_path / "outside.png"
    outside.write_bytes(b"TESTONLY-OUTSIDE")
    escape_link = att_dir / "escape.png"
    escape_link.symlink_to(outside)

    with Index(eng.paths.index_db) as index:
        vid, _ = index.add_vuln("192.0.2.10", "xss", "TESTONLY DOM XSS")

        # 拒绝非法 kind
        with pytest.raises(ValueError, match="kind"):
            index.add_evidence_attachment(
                kind="unknown_kind", path="evidence/attachments/login.png"
            )
        # 拒绝路径穿越 ..
        with pytest.raises(ValueError, match="\\.\\.|越界"):
            index.add_evidence_attachment(
                kind="screenshot_headless", path="../outside.png"
            )
        # 拒绝绝对路径越界
        with pytest.raises(ValueError, match="越界"):
            index.add_evidence_attachment(
                kind="screenshot_headless", path=str(outside)
            )
        # 拒绝符号链接越界
        with pytest.raises(ValueError, match="越界"):
            index.add_evidence_attachment(
                kind="screenshot_headless", path="evidence/attachments/escape.png"
            )
        # 拒绝目录
        with pytest.raises(ValueError, match="常规文件"):
            index.add_evidence_attachment(
                kind="artifact", path="evidence/attachments"
            )
        # 拒绝伪造 sha256
        with pytest.raises(ValueError, match="sha256"):
            index.add_evidence_attachment(
                kind="screenshot_headless",
                path="evidence/attachments/login.png",
                sha256="0" * 64,
            )

        # 合法登记(自动计算 sha256 与 mime_type)
        rec = index.add_evidence_attachment(
            kind="screenshot_headless",
            path="evidence/attachments/login.png",
            finding_kind="vuln",
            finding_id=vid,
            agent_id="sub-web-1",
            redacted=True,
        )
        assert rec["kind"] == "screenshot_headless"
        assert rec["path"] == "evidence/attachments/login.png"
        assert rec["sha256"] == expected_sha
        assert rec["mime_type"] == "image/png"
        assert rec["finding_kind"] == "vuln"
        assert rec["finding_id"] == vid
        assert rec["agent_id"] == "sub-web-1"
        assert rec["redacted"] == 1

        # 5 种枚举类型均被接受(验证 screenshot_gui/http_exchange/poc_replay/artifact)
        for idx, kind in enumerate(
            ("screenshot_gui", "http_exchange", "poc_replay", "artifact"), start=1
        ):
            f = att_dir / f"item-{idx}.txt"
            f.write_text(f"TESTONLY-{kind}", encoding="utf-8")
            att = index.add_evidence_attachment(
                kind=kind, path=f"evidence/attachments/item-{idx}.txt"
            )
            assert att["kind"] == kind

    # 移除越界软链后,manifest 与 foam verify 必须全维 pass
    escape_link.unlink()
    manifest = build_manifest(root, generated_at="2026-12-30T10:00:00+00:00")
    assert manifest is not None
    art_paths = {a["path"]: a for a in manifest["artifacts"]}
    assert "evidence/attachments/login.png" in art_paths
    assert art_paths["evidence/attachments/login.png"]["sha256"] == expected_sha
    assert write_manifest(root, generated_at="2026-12-30T10:00:00+00:00") is not None

    clean_verify = verify_engagement(root)
    assert clean_verify.dimensions["files"].status == "pass"
    assert clean_verify.overall == "pass"

    # 突变对照 1:在 evidence/attachments/ 放入未登记文件 -> files=unknown
    stray = att_dir / "unrecorded.bin"
    stray.write_bytes(b"TESTONLY-STRAY")
    v_stray = verify_engagement(root)
    assert v_stray.dimensions["files"].status == "unknown"
    assert any(
        f.status == "unknown" and "unrecorded.bin" in f.subject
        for f in v_stray.dimensions["files"].findings
    )
    stray.unlink()

    # 突变对照 2:篡改附件 1 字节 -> foam verify files=fail, overall=fail
    shot.write_bytes(payload + b"X")
    v_tampered = verify_engagement(root)
    assert v_tampered.dimensions["files"].status == "fail"
    assert v_tampered.overall == "fail"
    assert any(
        f.status == "fail"
        and "evidence/attachments/login.png" in f.subject
        and "evidence_attachments" in f.detail
        for f in v_tampered.dimensions["files"].findings
    )

    # 突变对照 3:删除已登记附件 -> foam verify files=fail
    shot.unlink()
    v_deleted = verify_engagement(root)
    assert v_deleted.dimensions["files"].status == "fail"
    assert any(
        f.status == "fail" and "文件已删除" in f.detail
        for f in v_deleted.dimensions["files"].findings
    )


# ---------------------------------------------------------------------------
# R34-A: intranet_entities / entity_relations 与 render_fact_anchor 扩展
# ---------------------------------------------------------------------------


def test_intranet_topology_and_fact_anchor_bounded_zero_secret(tmp_path: Path):
    """内网实体/关系去重入库,扩展 render_fact_anchor 且严守 <=1536 B 与零明文。"""
    from foam.agent.loop import FACT_ANCHOR_MAX_BYTES, render_fact_anchor

    secret_val = "TESTONLY-CorpAdminPass99!"
    with Index(tmp_path / "index.sqlite") as index:
        # NULL/空 host_ip 与 domain 下去重稳定
        dom_id_1 = index.upsert_intranet_entity(
            "domain", "corp.example.com", source="bloodhound"
        )
        dom_id_2 = index.upsert_intranet_entity(
            "domain",
            "corp.example.com",
            metadata={"functional_level": "2019"},
            source="netexec",
        )
        assert dom_id_1 == dom_id_2

        dc_id = index.upsert_intranet_entity(
            "host",
            "DC01",
            host_ip="192.0.2.20",
            domain="corp.example.com",
            source="nmap",
        )
        share_id = index.upsert_intranet_entity(
            "smb_share",
            "SYSVOL",
            host_ip="192.0.2.20",
            domain="corp.example.com",
            metadata={"access": "READ"},
            source="netexec",
        )
        rel_1 = index.upsert_entity_relation(
            dc_id, share_id, "has_share", source="netexec"
        )
        rel_2 = index.upsert_entity_relation(
            dc_id,
            share_id,
            "has_share",
            metadata={"verified": False},
            source="manual",
        )
        assert rel_1 == rel_2

        topo = index.list_intranet_topology()
        assert len(topo["entities"]) == 3
        assert len(topo["relations"]) == 1
        assert topo["relations"][0]["relation_type"] == "has_share"
        assert topo["relations"][0]["source_name"] == "DC01"
        assert topo["relations"][0]["target_name"] == "SYSVOL"

        # 仅有内网拓扑时 render_fact_anchor 也非空
        topo_only_anchor = render_fact_anchor(index)
        assert topo_only_anchor is not None
        assert "- 内网拓扑:" in topo_only_anchor
        assert "DC01" in topo_only_anchor and "SYSVOL" in topo_only_anchor
        assert len(topo_only_anchor.encode("utf-8")) <= FACT_ANCHOR_MAX_BYTES

        # 混合大库 + 敏感口令(含故意混入实体名的极端防线测试)仍严守 <=1536 B 与零明文
        index.add_cred("192.0.2.20", "corp\\admin", secret_val, source="netexec")
        index.upsert_intranet_entity(
            "cred_scope",
            f"scope-{secret_val}",
            host_ip="192.0.2.20",
            metadata={"secret": secret_val},
        )
        for i in range(1, 30):
            ip = f"192.0.2.{100 + i}"
            index.upsert_host(ip, f"srv{i}.corp.example.com")
            index.upsert_port(ip, 445, "tcp", service="smb")
            eid = index.upsert_intranet_entity(
                "smb_share", f"SHARE_{i:02d}", host_ip=ip, domain="corp.example.com"
            )
            index.upsert_entity_relation(dc_id, eid, "can_access")
        for i in range(1, 20):
            index.add_vuln(
                "192.0.2.20",
                "ad",
                f"TESTONLY 内网漏洞-{i:02d}",
                severity="high",
            )
        index.add_loot("loot/ntds.txt", kind="dump")

        anchor = render_fact_anchor(index)
        assert anchor is not None
        assert len(anchor.encode("utf-8")) <= FACT_ANCHOR_MAX_BYTES
        assert "- 主机端口:" in anchor
        assert "- 漏洞线索:" in anchor
        assert "- 凭据(掩码):" in anchor
        assert "- 战利品:" in anchor
        assert "- 内网拓扑:" in anchor
        assert secret_val not in anchor

        tight = render_fact_anchor(index, max_bytes=320)
        assert tight is not None
        assert len(tight.encode("utf-8")) <= 320
        assert secret_val not in tight


# ---------------------------------------------------------------------------
# R34-AC01 / AC03: 旧 v1–v4 库全只读路径零写迁移 + v5 findings 过滤 + 反自证突变自检
# ---------------------------------------------------------------------------


def test_legacy_v4_and_v1_readonly_paths_zero_write_and_unknown_fallback(
    tmp_path: Path,
):
    """R34-AC01:旧 v1/v4 库经 open_index_ro / findings / tasks / evidence / replay
    只读打开零写迁移、零 .pre-v*.bak、原库逐字节不动,缺失列显式标 unknown。"""
    from foam.evidence import build_manifest, open_index_ro, verify_engagement
    from foam.findings import FindingsFilter, get_finding_detail_ro, query_findings_ro
    from foam.guard.audit import AuditLog
    from foam.replay import build_report
    from foam.tasks import load_task_result_ro

    root = tmp_path / "legacy-v4-eng"
    for sub in ("outputs", "loot", "notes", "evidence"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    (root / "outputs" / "sqli.log").write_text("TESTONLY sqli log\n", encoding="utf-8")
    (root / "loot" / "v4.txt").write_bytes(b"TESTONLY")
    (root / "ENGAGEMENT.md").write_text("# Legacy v4\n", encoding="utf-8")
    (root / "engagement.json").write_text(
        json.dumps(
            {
                "id": "legacy-v4-eng",
                "objective": "TESTONLY legacy v4 ro check",
                "created_at": "2026-12-01T00:00:00+00:00",
                "closed_at": "2026-12-01T00:10:00+00:00",
                "status": "closed",
                "scope": None,
            }
        ),
        encoding="utf-8",
    )
    audit = AuditLog(root / "audit.jsonl")
    audit.append("run_started", {"run_id": "v4-run", "objective": "TESTONLY"})
    audit.append("run_finished", {"run_id": "v4-run", "status": "finished"})
    audit.close()

    db = root / "index.sqlite"
    _make_v4_db(db)
    before_bytes = db.read_bytes()
    before_files = sorted(p.name for p in root.iterdir())

    # 1. open_index_ro
    conn = open_index_ro(db)
    assert conn is not None
    try:
        assert _meta_version(conn) == "4"
    finally:
        conn.close()

    # 2. Index(..., read_only=True)
    with Index(db, read_only=True) as ro_idx:
        assert ro_idx.list_task_cards() == []
        assert ro_idx.list_evidence_attachments() == []
        assert ro_idx.list_intranet_topology() == {"entities": [], "relations": []}
        assert ro_idx.counts()["task_board"] == 0
        with pytest.raises(sqlite3.OperationalError):
            ro_idx.add_note("forbidden write on ro")

    # 3. findings.py (缺 severity/verified_source 显式标 unknown)
    page = query_findings_ro(root, category="vulns")
    assert page.index_available is True
    assert page.total == 1
    assert page.items[0].severity == "unknown"
    assert page.items[0].verified_source == ""
    high_page = query_findings_ro(
        root, category="vulns", filters=FindingsFilter(severity="high")
    )
    assert high_page.total == 0
    detail = get_finding_detail_ro(root, "vuln:1")
    assert detail is not None and detail.summary.severity == "unknown"

    # 4. tasks.py
    snap = load_task_result_ro(root)
    assert snap.index_available is True
    assert len(snap.vulns) == 1
    assert snap.vulns[0]["severity"] == "unknown"

    # 5. evidence.py
    manifest = build_manifest(root, generated_at="2026-12-30T10:00:00+00:00")
    assert manifest is not None
    ver = verify_engagement(root)
    assert ver.dimensions["chain"].status == "pass"

    # 6. replay.py build_report (严禁写迁移!)
    report = build_report(root, redact=True)
    assert "TESTONLY 旧库 SQLi" in report
    assert "TESTONLY-v4-secret" not in report

    # 硬断言:原库逐字节未动,无任何 .pre-v*.bak 生成,未新建任何文件
    assert db.read_bytes() == before_bytes
    assert sorted(p.name for p in root.iterdir()) == before_files
    assert not list(root.glob("index.sqlite.pre-v*.bak"))


def test_findings_ro_reads_v5_severity_remediation_and_verified_source(tmp_path: Path):
    """v5 新库下 findings.py 投影并过滤 severity,区分 operator/harness_poc_verifier。"""
    from foam.findings import FindingsFilter, get_finding_detail_ro, query_findings_ro
    from foam.state.files import Engagement

    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY v5 findings", engagement_id="v5-findings"
    )
    with Index(eng.paths.index_db) as index:
        v1, _ = index.add_vuln(
            "192.0.2.10",
            "sqli",
            "TESTONLY 高危注入",
            severity="critical",
            remediation="参数化查询",
            poc_spec_json={"method": "GET", "url": "http://192.0.2.10/api"},
        )
        v2, _ = index.add_vuln("192.0.2.10", "info", "TESTONLY 默认未知严重度")
        index.verify_finding(
            "vuln", v1, status="verified", source="harness_poc_verifier"
        )
        index.verify_finding("vuln", v2, status="verified", source="operator")

    crit = query_findings_ro(
        eng.paths.root, category="vulns", filters=FindingsFilter(severity="critical")
    )
    assert crit.total == 1
    assert crit.items[0].severity == "critical"
    assert crit.items[0].remediation == "参数化查询"
    assert crit.items[0].verified_source == "harness_poc_verifier"
    assert json.loads(crit.items[0].poc_spec_json)["method"] == "GET"

    unk = query_findings_ro(
        eng.paths.root, category="vulns", filters=FindingsFilter(severity="unknown")
    )
    assert unk.total == 1
    assert unk.items[0].verified_source == "operator"

    detail = get_finding_detail_ro(eng.paths.root, f"vuln:{v1}")
    assert detail is not None
    assert detail.summary.severity == "critical"
    assert detail.summary.verified_source == "harness_poc_verifier"


async def test_anti_self_verification_mutation_control_all_entry_points(tmp_path: Path):
    """R34-AC03 失败对照突变自检:LLM 工具(StateTool)、解析器(apply_facts)与直接
    Index.add_vuln/add_cred 全部硬拒绝 verified;对照验证仅 operator/harness_poc_verifier
    经 verify_finding 放行。"""
    from foam.state.files import Engagement
    from foam.tools.parse import apply_facts
    from foam.tools.state import StateTool

    eng = Engagement.create(
        tmp_path / "engs", "TESTONLY mutation control", engagement_id="r34-mut"
    )
    with StateTool(eng) as state_tool:
        # 1. LLM 工具路径尝试直标 verified -> 拒绝且库中 0 行
        r_vuln = await state_tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.10",
                "kind": "sqli",
                "title": "TESTONLY LLM forge verified",
                "severity": "critical",
                "verification_status": "verified",
            },
        )
        assert r_vuln.get("added") is False and "error" in r_vuln
        r_cred = await state_tool.dispatch(
            "state_add_cred",
            {
                "host": "192.0.2.10",
                "username": "admin",
                "secret": "TESTONLY-pass",
                "verification_status": "verified",
            },
        )
        assert r_cred.get("added") is False and "error" in r_cred
        assert state_tool.index.counts()["vulns"] == 0
        assert state_tool.index.counts()["creds"] == 0

        # 2. 解析器 apply_facts 路径夹带 verified -> 全部归 skipped,库中 0 行
        stats = apply_facts(
            state_tool.index,
            [
                {
                    "kind": "vuln",
                    "host": "192.0.2.10",
                    "vkind": "xss",
                    "title": "TESTONLY parser forge verified",
                    "severity": "high",
                    "verification_status": "verified",
                },
                {
                    "kind": "cred",
                    "host": "192.0.2.10",
                    "username": "root",
                    "secret": "TESTONLY-root",
                    "verification_status": "verified",
                },
            ],
        )
        assert stats["vulns"] == 0 and stats["creds"] == 0 and stats["skipped"] == 2

        # 3. 合法登记 unverified -> 仅经 verify_finding 授权来源升格
        ok = await state_tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.10",
                "kind": "sqli",
                "title": "TESTONLY 正规登记待复验",
                "severity": "high",
                "remediation": "使用预编译语句",
            },
        )
        assert ok["added"] is True
        vid = int(ok["record_id"].split("/")[1])
        with pytest.raises(ValueError, match="source"):
            state_tool.index.verify_finding(
                "vuln", vid, status="verified", source="llm"
            )
        verified = state_tool.index.verify_finding(
            "vuln", vid, status="verified", source="harness_poc_verifier"
        )
        assert verified["new_status"] == "verified"
        assert verified["verified_source"] == "harness_poc_verifier"


def test_v4_program_writes_v5_db_and_truncated_v5_backup_aborts(tmp_path: Path):
    """反向兼容:v4 旧程序写 v5 库不回退版本、缺列走默认;坏 pre-v5.bak 中止迁移。"""
    from foam.state.index import PRE_V5_BACKUP_SUFFIX

    db = tmp_path / "v5.sqlite"
    with Index(db) as index:
        index.upsert_host("192.0.2.10", "web01")

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    conn.executescript(_LEGACY_V4_DDL)
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '4')"
    )
    conn.execute(
        "INSERT INTO vulns(host_id, kind, title, first_seen, verification_status) "
        "VALUES (1, 'cve', 'TESTONLY v4 程序写入', "
        "'2026-12-20T00:00:00+00:00', 'unverified')"
    )
    conn.commit()
    assert _meta_version(conn) == "5"
    row = conn.execute("SELECT * FROM vulns").fetchone()
    assert row["severity"] == "unknown"
    assert row["verified_source"] is None
    conn.close()

    with Index(db) as index:
        assert index.counts()["vulns"] == 1
        assert not (tmp_path / f"v5.sqlite{PRE_V5_BACKUP_SUFFIX}").exists()

    # 坏 pre-v5.bak 必须中止迁移并保全原 v4 库
    v4_db = tmp_path / "v4_bad_bak.sqlite"
    _make_v4_db(v4_db)
    bad_bak = tmp_path / f"v4_bad_bak.sqlite{PRE_V5_BACKUP_SUFFIX}"
    bad_bak.write_bytes(v4_db.read_bytes()[:512])
    with pytest.raises(sqlite3.Error):
        Index(v4_db)
    chk = sqlite3.connect(v4_db)
    try:
        assert _meta_version(chk) == "4"
        assert "task_board" not in _table_names(chk)
    finally:
        chk.close()


def test_legacy_v1_minimal_db_readonly_paths_zero_write(tmp_path: Path):
    """最老 v1 最小库(仅 meta/hosts)经只读路径零写入、不崩溃且缺失项降级 unknown。"""
    from foam.evidence import verify_engagement
    from foam.findings import query_findings_ro
    from foam.guard.audit import AuditLog
    from foam.replay import build_report
    from foam.tasks import load_task_result_ro

    root = tmp_path / "legacy-v1-eng"
    for sub in ("outputs", "loot", "notes"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    (root / "ENGAGEMENT.md").write_text("# Legacy v1\n", encoding="utf-8")
    (root / "engagement.json").write_text(
        json.dumps({"id": "legacy-v1", "objective": "TESTONLY v1", "status": "closed"}),
        encoding="utf-8",
    )
    audit = AuditLog(root / "audit.jsonl")
    audit.append("run_started", {"run_id": "v1-run", "objective": "TESTONLY"})
    audit.append("run_finished", {"run_id": "v1-run", "status": "finished"})
    audit.close()

    db = root / "index.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE hosts (
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, hostname TEXT,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
        );
        """
    )
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '1')")
    conn.execute(
        "INSERT INTO hosts(ip, hostname, first_seen, last_seen) "
        "VALUES ('192.0.2.50', 'old-v1', "
        "'2026-08-01T00:00:00+00:00', '2026-08-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()
    before_bytes = db.read_bytes()

    page = query_findings_ro(root, category="vulns")
    assert page.index_available is True and page.total == 0
    snap = load_task_result_ro(root)
    assert snap.index_available is True and len(snap.hosts) == 1
    ver = verify_engagement(root)
    assert ver.dimensions["files"].status == "unknown"
    report = build_report(root)
    assert "hosts 1" in report

    assert db.read_bytes() == before_bytes
    assert not list(root.glob("index.sqlite.pre-v*.bak"))
