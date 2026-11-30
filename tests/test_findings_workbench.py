"""R17 统一成果与发现工作台、单一只读分页底座与 operator 核验闭环测试。

覆盖 docs/items/R17.md §4–§5：
- test_findings_filters_across_pages (R17-A / R17-AC01, AC02, AC03, AC05, AC07)
- test_evidence_link_confined (R17-B / R17-AC04, AC06, AC07)
- test_operator_verify_finding_closed_loop (R17-B / R17-AC03)
- test_findings_workbench_keyboard_pilot (R17-C / R17-AC01–AC07 无鼠标键盘闭环)
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from pathlib import Path

import pytest
from textual.widgets import Button, Input, ListView, Static

from foam.agent.backends.base import (
    ConnectionProbeResult,
    LLMBackend,
    TextDelta,
    Usage,
)
from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.evidence import write_manifest
from foam.guard.audit import (
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_TARGET_DECLARED,
    AuditLog,
    verify,
)
from foam.replay import build_report, format_record, read_records
from foam.state.files import Engagement
from foam.tools.state import StateTool, mask_secret
from foam.tui import TuiApp, TUIConfig
from tests.test_tui import SCOPE_TEXT, enter_main, notices_containing, wait_for


class _ForbidLLMBackend(LLMBackend):
    provider = "fake-r17"

    def __init__(
        self, script=(), *, forbid_chat: bool = False, forbid_probe: bool = False
    ):
        self._script = list(script)
        self.forbid_chat = forbid_chat
        self.forbid_probe = forbid_probe
        self.calls = 0
        self.probe_calls = 0
        self.aclose_calls = 0

    async def aclose(self) -> None:
        self.aclose_calls += 1

    async def probe_connection(self) -> ConnectionProbeResult:
        self.probe_calls += 1
        if self.forbid_probe:
            raise AssertionError("TESTONLY 只读浏览不得调用 probe_connection")
        return ConnectionProbeResult(
            status="verified", detail="ok", models=("k3-fake",)
        )

    def chat(self, messages, tools=None):
        if self.forbid_chat:
            raise AssertionError("TESTONLY 只读浏览不得调用 LLM")
        self.calls += 1
        events = (
            self._script.pop(0)
            if self._script
            else [TextDelta("完成检查"), Usage(2, 1)]
        )

        async def _gen():
            for ev in events:
                yield ev

        return _gen()


def _tree_snapshot(root: Path) -> dict[str, dict]:
    snapshot: dict[str, dict] = {}
    for path in [root, *sorted(root.rglob("*"))]:
        rel = "." if path == root else str(path.relative_to(root))
        info = path.lstat()
        kind = (
            "dir"
            if stat.S_ISDIR(info.st_mode)
            else "symlink"
            if stat.S_ISLNK(info.st_mode)
            else "file"
            if stat.S_ISREG(info.st_mode)
            else "other"
        )
        entry = {
            "kind": kind,
            "mode": stat.S_IMODE(info.st_mode),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }
        if kind == "file":
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        elif kind == "symlink":
            entry["link_target"] = os.readlink(path)
        snapshot[rel] = entry
    return snapshot


def _create_large_engagement(parent: Path, *, vuln_count: int = 1001) -> Path:
    eng = Engagement.create(
        parent,
        "TESTONLY 大规模发现与证据回归",
        engagement_id="20261130-r17-large",
        targets=("192.0.2.10", "192.0.2.20", "192.0.2.30"),
        guard_mode="target_only",
    )
    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append(
        KIND_TARGET_DECLARED,
        {
            "targets": ["192.0.2.10", "192.0.2.20", "192.0.2.30"],
            "instruction": "核查多目标暴露面",
            "guard_mode": "target_only",
        },
    )
    audit.append(KIND_RUN_STARTED, {"run_id": "run-r17", "objective": "TESTONLY large"})
    out_log = eng.paths.outputs / "scan.log"
    out_log.write_text("HTTP/1.1 200 OK\nServer: TESTONLY-HTTPD\n", encoding="utf-8")
    out_sha = hashlib.sha256(out_log.read_bytes()).hexdigest()
    audit.append(
        KIND_EXEC_REQUEST,
        {
            "tool": "run_command",
            "command": "curl -i http://192.0.2.10/admin",
            "targets": ["192.0.2.10"],
        },
    )
    audit.append(
        KIND_EXEC_RESULT_META,
        {
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 12,
            "total_bytes": out_log.stat().st_size,
            "sha256": out_sha,
            "output_path": "outputs/scan.log",
        },
    )
    audit.append(
        KIND_RUN_FINISHED,
        {
            "run_id": "run-r17",
            "status": "finished",
            "rounds": 1,
            "goal_status": "unknown",
        },
    )
    audit.close()

    loot_a = eng.paths.loot / "users.txt"
    loot_a.write_text("alice\nbob\n", encoding="utf-8")
    loot_b = eng.paths.loot / "config.json"
    loot_b.write_text('{"env":"TESTONLY"}\n', encoding="utf-8")

    kinds = ("sqli", "xss", "config", "cve")
    sources = ("nmap", "nuclei", "manual")
    confidences = ("high", "medium", "low")
    hosts = ("192.0.2.10", "192.0.2.20", "192.0.2.30")
    with eng.index._transaction():
        for i in range(vuln_count):
            # 192.0.2.10 分配 550 条(超过 500 页限)，其余分散给 .20/.30
            if i < 550:
                host = hosts[0]
            elif i < 900:
                host = hosts[1]
            else:
                host = hosts[2]
            eng.index.add_vuln(
                host,
                kinds[i % len(kinds)],
                f"TESTONLY-Finding-{i:04d}",
                confidence=confidences[i % len(confidences)],
                source=sources[i % len(sources)],
                evidence_refs=["outputs/scan.log"],
                verification_status="unknown" if i % 7 == 0 else "unverified",
                reproduction=f"curl -i http://{host}/vuln/{i}",
            )
        # 5 组合成凭证
        secrets = (
            "TESTONLY-SECRET-ALPHA-1234",
            "TESTONLY-SECRET-BETA-5678",
            "abcd",
            "TESTONLY-SECRET-GAMMA-9999",
            "TESTONLY-SECRET-DELTA-0000",
        )
        for idx, secret in enumerate(secrets):
            eng.index.add_cred(
                hosts[idx % len(hosts)],
                f"user{idx}",
                secret,
                source="manual" if idx % 2 == 0 else "hydra",
                evidence_refs=["outputs/scan.log"],
            )
        eng.index.add_loot(
            "loot/users.txt",
            kind="userlist",
            size_bytes=loot_a.stat().st_size,
            sha256=hashlib.sha256(loot_a.read_bytes()).hexdigest(),
        )
        eng.index.add_loot(
            "loot/config.json",
            kind="config",
            size_bytes=loot_b.stat().st_size,
            sha256=hashlib.sha256(loot_b.read_bytes()).hexdigest(),
        )

    root = eng.paths.root
    eng.close()
    write_manifest(root)
    return root


# ---------------------------------------------------------------------------
# R17-A · test_findings_filters_across_pages
# ---------------------------------------------------------------------------


def test_findings_filters_across_pages(tmp_path: Path) -> None:
    """超过 500 条分页不丢不重;过滤/详情/报告总量一致;缺列标 unknown;脱敏/只读。"""
    from foam.findings import FindingsFilter, get_finding_detail_ro, query_findings_ro
    from foam.tasks import load_task_result_ro

    parent = tmp_path / "engagements"
    parent.mkdir()
    root = _create_large_engagement(parent, vuln_count=1001)

    # 先验证只读权限目录(0o555)下全程零写入
    root.chmod(0o555)
    try:
        before = _tree_snapshot(root)

        # 1) 跨 >500 条稳态分页遍历全部 1001 条漏洞
        seen_ids: list[str] = []
        offset = 0
        while True:
            page = query_findings_ro(root, category="vulns", limit=200, offset=offset)
            assert page.index_available is True
            assert page.total == 1001
            assert page.unfiltered_total == 1001
            assert page.category_totals == {
                "hosts": 3,
                "ports": 0,
                "creds": 5,
                "vulns": 1001,
                "loot": 2,
                "notes": 0,
            }
            for item in page.items:
                assert item.severity == "unknown"
                # R17-AC03: 模型 high confidence 绝不升级为 verified
                assert item.verification_status in {"unverified", "unknown"}
                seen_ids.append(item.record_id)
            if not page.has_next:
                break
            offset += len(page.items)

        assert len(seen_ids) == 1001
        assert len(set(seen_ids)) == 1001

        # 2) 按目标 IP 过滤本身也跨越 500 条(550 条)
        host_seen: list[str] = []
        offset = 0
        while True:
            host_page = query_findings_ro(
                root,
                category="vulns",
                filters=FindingsFilter(host_ip="192.0.2.10"),
                limit=150,
                offset=offset,
            )
            assert host_page.total == 550
            assert host_page.unfiltered_total == 1001
            assert all(it.host == "192.0.2.10" for it in host_page.items)
            host_seen.extend(it.record_id for it in host_page.items)
            if not host_page.has_next:
                break
            offset += len(host_page.items)
        assert len(host_seen) == 550
        assert len(set(host_seen)) == 550

        # 3) verification_status / source / kind / confidence / severity 组合过滤
        unknown_rows = query_findings_ro(
            root,
            category="vulns",
            filters=FindingsFilter(verification_status="unknown"),
            limit=300,
        )
        expected_unknown = len(range(0, 1001, 7))  # 143 条
        assert unknown_rows.total == expected_unknown
        assert (
            unknown_rows.verification_breakdown["unverified"]
            + unknown_rows.verification_breakdown["unknown"]
            + unknown_rows.verification_breakdown["verified"]
            == 1001
        )
        assert unknown_rows.verification_breakdown["verified"] == 0

        # severity 固定为 unknown;按 severity="unknown" 全中,按 high 得 0(不臆造)
        sev_unknown = query_findings_ro(
            root, category="vulns", filters=FindingsFilter(severity="unknown"), limit=50
        )
        assert sev_unknown.total == 1001
        sev_high = query_findings_ro(
            root, category="vulns", filters=FindingsFilter(severity="high"), limit=50
        )
        assert sev_high.total == 0
        assert sev_high.items == ()
        assert sev_high.verification_breakdown["verified"] == 0

        combo = query_findings_ro(
            root,
            category="vulns",
            filters=FindingsFilter(
                host_ip="192.0.2.20", source="nuclei", kind="xss", confidence="medium"
            ),
            limit=200,
        )
        assert combo.total > 0
        assert all(
            it.host == "192.0.2.20"
            and it.source == "nuclei"
            and it.kind == "xss"
            and it.confidence == "medium"
            for it in combo.items
        )
        assert (
            query_findings_ro(
                root,
                category="vulns",
                filters=FindingsFilter(
                    host_ip="192.0.2.20", source="nuclei", kind="xss", confidence="high"
                ),
            ).total
            == 0
        )

        # 4) 详情与 creds 默认 mask_secret 脱敏
        detail = get_finding_detail_ro(root, seen_ids[0])
        assert detail is not None
        assert detail.summary.severity == "unknown"
        assert "curl -i" in detail.summary.reproduction
        assert detail.linked_commands

        creds_page = query_findings_ro(root, category="creds", limit=20)
        assert creds_page.total == 5
        for c_item in creds_page.items:
            assert "secret" not in c_item.raw
            assert c_item.masked_secret in {
                mask_secret("TESTONLY-SECRET-ALPHA-1234"),
                mask_secret("TESTONLY-SECRET-BETA-5678"),
                mask_secret("abcd"),
                mask_secret("TESTONLY-SECRET-GAMMA-9999"),
                mask_secret("TESTONLY-SECRET-DELTA-0000"),
            }
            cred_detail = get_finding_detail_ro(root, c_item.record_id)
            assert cred_detail is not None
            assert "TESTONLY-SECRET" not in cred_detail.reference_text

        # 5) 反向收口的 load_task_result_ro 总量与同一查询底座一致
        snap = load_task_result_ro(root)
        assert snap.category_totals == {
            "hosts": 3,
            "ports": 0,
            "creds": 5,
            "vulns": 1001,
            "loot": 2,
            "notes": 0,
        }
        assert snap.verification_summary["vulns"]["unknown"] == expected_unknown
        assert snap.verification_summary["vulns"]["verified"] == 0
        assert _tree_snapshot(root) == before
    finally:
        root.chmod(0o700)

    # 与 build_report(redact=True) 总量及掩码一致性对照
    report_txt = build_report(root, redact=True)
    assert (
        "- 索引库:hosts 3 / ports 0 / creds 5 / vulns 1001 / loot 2 / notes 0"
        in report_txt
    )
    assert "TESTONLY-SECRET-ALPHA-1234" not in report_txt
    assert mask_secret("TESTONLY-SECRET-ALPHA-1234") in report_txt

    # 6) legacy v2 无证据模型列 SQLite：绝不触发写迁移或生成 .pre-v3.bak，明确标 unknown
    legacy_root = tmp_path / "legacy_v2"
    legacy_root.mkdir()
    conn = sqlite3.connect(legacy_root / "index.sqlite")
    try:
        conn.executescript(
            """
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO meta(key, value) VALUES ('schema_version', '2');
            CREATE TABLE hosts (
                id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT,
                first_seen TEXT, last_seen TEXT
            );
            CREATE TABLE ports (
                id INTEGER PRIMARY KEY, host_id INTEGER, port INTEGER,
                proto TEXT, service TEXT, product TEXT, version TEXT
            );
            CREATE TABLE creds (
                id INTEGER PRIMARY KEY, host_id INTEGER, username TEXT,
                secret TEXT, source TEXT, sensitive INTEGER, first_seen TEXT
            );
            CREATE TABLE vulns (
                id INTEGER PRIMARY KEY, host_id INTEGER, kind TEXT, title TEXT,
                evidence_path TEXT, confidence TEXT, first_seen TEXT
            );
            CREATE TABLE loot (
                id INTEGER PRIMARY KEY, path TEXT, kind TEXT, note TEXT,
                size_bytes INTEGER, ts TEXT
            );
            CREATE TABLE notes (id INTEGER PRIMARY KEY, ts TEXT, text TEXT);
            INSERT INTO hosts VALUES (
                1, '192.0.2.50', 'legacy.example.com',
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
            );
            INSERT INTO vulns VALUES (
                1, 1, 'config', 'legacy config', 'outputs/legacy.log',
                'high', '2026-01-01T00:00:00Z'
            );
            INSERT INTO creds VALUES (
                1, 1, 'olduser', 'TESTONLY-OLD-PASS', NULL,
                1, '2026-01-01T00:00:00Z'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    legacy_before = _tree_snapshot(legacy_root)
    legacy_vulns = query_findings_ro(legacy_root, category="vulns")
    assert legacy_vulns.total == 1
    assert legacy_vulns.items[0].verification_status == "unknown"
    assert legacy_vulns.items[0].severity == "unknown"
    assert legacy_vulns.items[0].source == "unknown"
    assert legacy_vulns.items[0].evidence_refs == ("outputs/legacy.log",)
    legacy_creds = query_findings_ro(legacy_root, category="creds")
    assert legacy_creds.total == 1
    assert legacy_creds.items[0].masked_secret == mask_secret("TESTONLY-OLD-PASS")
    assert _tree_snapshot(legacy_root) == legacy_before
    assert not (legacy_root / "index.sqlite.pre-v3.bak").exists()


# ---------------------------------------------------------------------------
# R17-B · test_evidence_link_confined
# ---------------------------------------------------------------------------


def test_evidence_link_confined(tmp_path: Path) -> None:
    """证据严守界内:阻断 .. / 界外 / 逃逸软链 / 目录;缺失显式诊断;零写入。"""
    from foam.findings import (
        format_finding_reference,
        get_finding_detail_ro,
        inspect_evidence_file_ro,
        query_findings_ro,
    )

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "forbidden.txt"
    outside_file.write_text("OUTSIDE_FORBIDDEN_SECRET_TEXT\n", encoding="utf-8")

    parent = tmp_path / "engagements"
    parent.mkdir()
    eng = Engagement.create(
        parent,
        "TESTONLY evidence confinement",
        engagement_id="20261130-r17-confined",
        targets=("192.0.2.88",),
        guard_mode="target_only",
    )
    valid_log = eng.paths.outputs / "valid.log"
    valid_log.write_text("valid output line\n", encoding="utf-8")
    valid_sha = hashlib.sha256(valid_log.read_bytes()).hexdigest()

    tampered_log = eng.paths.outputs / "tampered.log"
    tampered_log.write_text("original content\n", encoding="utf-8")
    original_tampered_sha = hashlib.sha256(tampered_log.read_bytes()).hexdigest()

    escape_link = eng.paths.outputs / "escape.log"
    escape_link.symlink_to(outside_file)

    dir_link = eng.paths.outputs / "dir_escape"
    dir_link.symlink_to(outside_dir)

    replaced_log = eng.paths.outputs / "replaced.log"
    replaced_log.write_text("before replace\n", encoding="utf-8")

    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append(KIND_RUN_STARTED, {"run_id": "run-conf", "objective": "confinement"})
    audit.append(
        KIND_EXEC_RESULT_META,
        {
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 5,
            "total_bytes": tampered_log.stat().st_size,
            "sha256": original_tampered_sha,
            "output_path": "outputs/tampered.log",
        },
    )
    audit.append(KIND_RUN_FINISHED, {"run_id": "run-conf", "status": "finished"})
    audit.close()

    vuln_id, _ = eng.index.add_vuln(
        "192.0.2.88",
        "sqli",
        "TESTONLY confined evidence test",
        evidence_refs=["outputs/valid.log", "outputs/missing.log"],
        reproduction="curl -s http://192.0.2.88/?id=1",
    )
    root = eng.paths.root
    eng.close()
    write_manifest(root)

    # 写 manifest 后篡改 tampered.log,并将 replaced.log 改为界外软链
    tampered_log.write_text("tampered later\n", encoding="utf-8")
    replaced_log.unlink()
    replaced_log.symlink_to(outside_file)

    before = _tree_snapshot(root)

    ok_prev = inspect_evidence_file_ro(
        root, "outputs/valid.log", expected_sha256=valid_sha
    )
    assert ok_prev.status == "ok"
    assert ok_prev.rel_path == "outputs/valid.log"
    assert "valid output line" in ok_prev.content
    assert ok_prev.manifest_status == "match"

    tampered_prev = inspect_evidence_file_ro(
        root, "outputs/tampered.log", expected_sha256=original_tampered_sha
    )
    assert tampered_prev.status == "ok"
    assert tampered_prev.manifest_status == "diverged"
    assert "不一致" in tampered_prev.diagnostic or "分叉" in tampered_prev.diagnostic

    missing_prev = inspect_evidence_file_ro(root, "outputs/missing.log")
    assert missing_prev.status == "missing"
    assert "缺失" in missing_prev.diagnostic or "不存在" in missing_prev.diagnostic

    for bad_ref in (
        "../../outside/forbidden.txt",
        "../outside/forbidden.txt",
        "outputs/../../outside/forbidden.txt",
        str(outside_file),
        "outputs/escape.log",
        "outputs/dir_escape/forbidden.txt",
        "outputs/replaced.log",
        "outputs",
    ):
        rejected = inspect_evidence_file_ro(root, bad_ref)
        assert rejected.status != "ok", f"应拒绝界外或非常规文件: {bad_ref}"
        assert "OUTSIDE_FORBIDDEN_SECRET_TEXT" not in rejected.content
        assert rejected.diagnostic

    page = query_findings_ro(root, category="vulns")
    assert page.total == 1
    assert page.items[0].record_id == f"vuln:{vuln_id}"
    detail = get_finding_detail_ro(root, f"vuln:{vuln_id}")
    assert detail is not None
    assert [ev.status for ev in detail.evidence_previews] == ["ok", "missing"]
    ref_text = format_finding_reference(detail)
    assert f"vuln:{vuln_id}" in ref_text
    assert "outputs/valid.log" in ref_text
    assert _tree_snapshot(root) == before


# ---------------------------------------------------------------------------
# R17-B · test_operator_verify_finding_closed_loop
# ---------------------------------------------------------------------------


async def test_operator_verify_finding_closed_loop(tmp_path: Path) -> None:
    """模型登记绝不能置 verified;仅活动持锁 /verify-finding 可置 verified 并落链。"""
    from foam.findings import get_finding_detail_ro, query_findings_ro

    # 1) 索引与模型工具层仍然严格拒绝 verified
    parent = tmp_path / "direct_index"
    eng = Engagement.create(parent, "TESTONLY gate check", engagement_id="r17-gate")
    with pytest.raises(ValueError, match="verified"):
        eng.index.add_vuln(
            "192.0.2.1", "xss", "direct verified", verification_status="verified"
        )
    with pytest.raises(ValueError, match="verified"):
        eng.index.add_cred(
            "192.0.2.1", "admin", "TESTONLY-PASS", verification_status="verified"
        )
    state_tool = StateTool(eng)
    try:
        res_v = await state_tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.1",
                "kind": "xss",
                "title": "model xss",
                "verification_status": "verified",
            },
        )
        assert "error" in res_v
        res_c = await state_tool.dispatch(
            "state_add_cred",
            {
                "host": "192.0.2.1",
                "username": "u",
                "secret": "s",
                "verification_status": "verified",
            },
        )
        assert "error" in res_c
    finally:
        state_tool.close()
        eng.close()

    # 2) TUI 活动持锁会话中经 /verify-finding 完成 operator verified 闭环
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    backend = _ForbidLLMBackend(
        [[TextDelta("已完成初步检查，待人工核验。"), Usage(3, 1)]]
    )
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-fake",
            engagements_dir=tmp_path / "tui_engagements",
            config_home=tmp_path / "home",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app.run_test(headless=True, size=(120, 40)) as pilot:
        main = await enter_main(app, pilot)
        # 未开始 run 前不可核验
        app.submit_text("/verify-finding vuln:1 premature")
        await wait_for(
            lambda: bool(
                notices_containing(main, "活动") or notices_containing(main, "尚无")
            )
        )

        app.submit_text("TESTONLY check operator verification")
        await wait_for(
            lambda: (
                app.run_handle is not None
                and app.run_handle.loop._rounds >= 1
                and app.run_handle.loop.status == "idle"
            )
        )
        assert app.engagement is not None
        out_file = app.engagement.paths.outputs / "repro.log"
        out_file.write_text("SQLi confirmed response\n", encoding="utf-8")
        vuln_id, _ = app.engagement.index.add_vuln(
            "127.0.0.1",
            "sqli",
            "TESTONLY Login SQLi",
            confidence="high",
            source="manual",
            evidence_refs=["outputs/repro.log"],
        )
        cred_id, _ = app.engagement.index.add_cred(
            "127.0.0.1",
            "operator_test",
            "TESTONLY-CRED-VERIFY-999",
            source="manual",
        )
        root = app.engagement.paths.root

        # 只读查询绝不自动升级 verified
        ro_before = query_findings_ro(root, category="vulns")
        assert ro_before.items[0].verification_status == "unverified"

        # 活动持锁会话人工确认
        app.submit_text(f"/verify-finding vuln:{vuln_id} 人工 curl 复现确认")
        app.submit_text(f"/verify-finding cred:{cred_id} 登录核验通过")
        await wait_for(lambda: len(notices_containing(main, "已核验")) >= 2)

        ro_after_v = query_findings_ro(root, category="vulns")
        assert ro_after_v.items[0].verification_status == "verified"
        ro_after_c = query_findings_ro(root, category="creds")
        assert ro_after_c.items[0].verification_status == "verified"
        assert ro_after_c.items[0].masked_secret == mask_secret(
            "TESTONLY-CRED-VERIFY-999"
        )

        detail_v = get_finding_detail_ro(root, f"vuln:{vuln_id}")
        assert detail_v is not None
        assert detail_v.verification_history
        assert "人工 curl 复现确认" in detail_v.verification_history[0]

        # /finish 终态后严禁继续修改
        app.submit_text("/finish 结束")
        await wait_for(lambda: app._final_result is not None and app.runtime_closed)
        pre_closed_records = read_records(root / "audit.jsonl")
        app.submit_text(f"/verify-finding vuln:{vuln_id} 已终态不得再写")
        await wait_for(lambda: len(notices_containing(main, "已结束")) >= 1)
        post_closed_records = read_records(root / "audit.jsonl")
        assert len(post_closed_records) == len(pre_closed_records)

        assert verify(root / "audit.jsonl")
        fv_records = [
            r for r in post_closed_records if r.get("kind") == "finding_verified"
        ]
        assert len(fv_records) == 2
        rendered = format_record(fv_records[0])
        assert "操作员核验" in rendered
        assert f"vuln:{vuln_id}" in rendered
        assert app.operator in rendered


# ---------------------------------------------------------------------------
# R17-C · test_findings_workbench_keyboard_pilot
# ---------------------------------------------------------------------------


async def test_findings_workbench_keyboard_pilot(tmp_path: Path) -> None:
    """纯键盘 pilot 闭环:>500 翻页->过滤->详情(confidence!=verified)->预览->返回。"""
    from foam.tui.app import MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

    parent = tmp_path / "engagements"
    parent.mkdir()
    root = _create_large_engagement(parent, vuln_count=560)
    # 额外为 192.0.2.30 注入含缺失与界外证据的测试行（排在末段或独立检索）
    eng = Engagement.open(root)
    extra_id, _ = eng.index.add_vuln(
        "192.0.2.30",
        "rce",
        "TESTONLY-EdgeEvidence",
        confidence="high",
        source="manual",
        evidence_refs=["outputs/scan.log", "outputs/missing.log", "../outside.txt"],
        reproduction="curl -X POST http://192.0.2.30/api/check",
    )
    eng.close()

    # 1) 只读目录(0o555)经 /tasks -> TaskResultScreen 全键盘流
    root.chmod(0o555)
    try:
        before = _tree_snapshot(root)
        ro_backend = _ForbidLLMBackend(forbid_chat=True, forbid_probe=True)
        app = TuiApp(
            TUIConfig(
                scope=None,
                scope_source="",
                backend=ro_backend,
                model_label="k3-fake",
                engagements_dir=parent,
                config_home=tmp_path / "cfg_ro",
                wait_on_finish=False,
                initial_screen="tasks",
            )
        )
        async with app.run_test(headless=True, size=(120, 40)) as pilot:
            await wait_for(
                lambda: (
                    isinstance(app.screen, TasksScreen)
                    and app.screen.mounted_event.is_set()
                )
            )
            await pilot.press("v")
            await wait_for(
                lambda: (
                    isinstance(app.screen, TaskResultScreen)
                    and app.screen.mounted_event.is_set()
                )
            )
            screen = app.screen
            banner = str(screen.query_one("#result-banner", Static).render())
            assert "只读" in banner

            page_info = str(screen.query_one("#findings-page-info", Static).render())
            assert "561" in page_info

            # 按 n / p 翻页
            await pilot.press("n")
            await wait_for(
                lambda: (
                    "51–100"
                    in str(screen.query_one("#findings-page-info", Static).render())
                )
            )
            await pilot.press("p")
            await wait_for(
                lambda: (
                    "1–50"
                    in str(screen.query_one("#findings-page-info", Static).render())
                )
            )

            # 按 f 过滤目标 192.0.2.30
            await pilot.press("f")
            await wait_for(
                lambda: screen.focused is screen.query_one("#filter-host", Input)
            )
            await pilot.press(*"192.0.2.30")
            await pilot.press("enter")
            await wait_for(
                lambda: (
                    "192.0.2.30"
                    in str(screen.query_one("#finding-detail", Static).render())
                )
            )

            # 按 s 过滤为 verified -> 应清晰显示 0 条（不混淆为 unverified）
            await pilot.press("s")  # unverified
            await pilot.press("s")  # verified
            await wait_for(lambda: screen.query_one("#findings-empty").display)
            empty_txt = str(screen.query_one("#findings-empty", Static).render())
            assert "0" in empty_txt

            # 按 x 重置再定位 TESTONLY-EdgeEvidence
            await pilot.press("x")
            await pilot.press("f")
            await pilot.press(*"192.0.2.30")
            await pilot.press("enter")
            await wait_for(
                lambda: len(screen.query_one("#findings-list", ListView).children) > 0
            )

            # 找到含 EdgeEvidence 的列表项
            lv = screen.query_one("#findings-list", ListView)
            edge_idx = next(
                idx
                for idx, it in enumerate(screen._current_items)
                if it.record_id == f"vuln:{extra_id}"
            )
            lv.index = edge_idx
            await wait_for(
                lambda: (
                    "TESTONLY-EdgeEvidence"
                    in str(screen.query_one("#finding-detail", Static).render())
                )
            )
            detail_txt = str(screen.query_one("#finding-detail", Static).render())
            assert "severity: unknown" in detail_txt
            assert "confidence: high" in detail_txt
            assert "verification_status: unverified" in detail_txt
            assert "绝不等同于独立验证结果" in detail_txt
            assert "curl -X POST http://192.0.2.30/api/check" in detail_txt
            assert "curl -i http://192.0.2.10/admin" in detail_txt

            # 按 e 预览首个证据(valid scan.log),按 v 切 missing 再切 ../outside.txt
            await pilot.press("e")
            await wait_for(
                lambda: (
                    "TESTONLY-HTTPD"
                    in str(
                        screen.query_one("#finding-evidence-preview", Static).render()
                    )
                )
            )
            await pilot.press("v")
            await wait_for(
                lambda: (
                    "缺失"
                    in str(
                        screen.query_one("#finding-evidence-preview", Static).render()
                    )
                    or "不存在"
                    in str(
                        screen.query_one("#finding-evidence-preview", Static).render()
                    )
                )
            )
            await pilot.press("v")
            await wait_for(
                lambda: (
                    "拒绝"
                    in str(
                        screen.query_one("#finding-evidence-preview", Static).render()
                    )
                    or "界外"
                    in str(
                        screen.query_one("#finding-evidence-preview", Static).render()
                    )
                )
            )

            # 按 c 复制纯引用
            await pilot.press("c")
            await wait_for(
                lambda: (
                    f"vuln:{extra_id}"
                    in str(screen.query_one("#finding-feedback", Static).render())
                )
            )

            # 按 2 切到凭证视图(先看当前 192.0.2.30 脱敏,再 x 重置确认长 secret)
            await pilot.press("2")
            await wait_for(
                lambda: (
                    "****" in str(screen.query_one("#finding-detail", Static).render())
                )
            )
            await pilot.press("x")
            await wait_for(
                lambda: (
                    mask_secret("TESTONLY-SECRET-ALPHA-1234")
                    in str(screen.query_one("#finding-detail", Static).render())
                )
            )
            cred_detail_txt = str(screen.query_one("#finding-detail", Static).render())
            assert "TESTONLY-SECRET-ALPHA-1234" not in cred_detail_txt
            assert "foam report" in cred_detail_txt

            # Esc 返回 TasksScreen
            await pilot.press("escape")
            await wait_for(lambda: isinstance(app.screen, TasksScreen))

        assert _tree_snapshot(root) == before
        assert ro_backend.probe_calls == 0
    finally:
        root.chmod(0o700)

    # 2) 主界面 /findings 与 R18 TerminalSummaryBar 均直接打开同一升级后工作台
    live_backend = _ForbidLLMBackend(
        [[TextDelta("已完成检查，可浏览 /findings。"), Usage(2, 1)]]
    )
    app2 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=live_backend,
            model_label="k3-fake",
            engagements_dir=tmp_path / "live_eng",
            config_home=tmp_path / "cfg_live",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app2.run_test(headless=True, size=(120, 40)) as pilot:
        main = await enter_main(app2, pilot)
        app2.submit_text("TESTONLY open /findings")
        await wait_for(
            lambda: (
                app2.run_handle is not None
                and app2.run_handle.loop._rounds >= 1
                and app2.run_handle.loop.status == "idle"
            )
        )
        assert app2.engagement is not None
        app2.engagement.index.add_vuln("127.0.0.1", "info", "TESTONLY Live Finding")

        app2.submit_text("/findings")
        await wait_for(
            lambda: (
                isinstance(app2.screen, TaskResultScreen)
                and app2.screen.mounted_event.is_set()
            )
        )
        assert "TESTONLY Live Finding" in str(
            app2.screen.query_one("#finding-detail", Static).render()
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app2.screen, MainScreen))

        # /finish 终态后仍可通过 /findings 与终态摘要按钮打开同一只读工作台
        app2.submit_text("/finish done")
        await wait_for(lambda: app2._final_result is not None and app2.runtime_closed)
        app2.submit_text("/findings")
        await wait_for(
            lambda: (
                isinstance(app2.screen, TaskResultScreen)
                and app2.screen.mounted_event.is_set()
            )
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app2.screen, MainScreen))

        main.query_one("#btn-terminal-result", Button).press()
        await wait_for(
            lambda: (
                isinstance(app2.screen, TaskResultScreen)
                and app2.screen.mounted_event.is_set()
            )
        )
