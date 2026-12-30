"""状态层测试(WP-06 验收 1/2/3/4)。

fixture 约定(契约 §4):凭据一律明显合成——TESTONLY 前缀口令、
RFC 5737 文档保留网段(192.0.2.0/24、198.51.100.0/24)与 example.com。
engagement 目录一律建在 tmp_path,运行时产物不入库。

R02(2026-10-06)追加:engagement.json 全量原子写、单写者锁(engagement.lock)、
scope/objective 修订提交协议与崩溃恢复(AC06/AC08)、状态生命周期迁移。

R08-A(2026-10-11)追加:schema v3 证据模型列迁移(v2 旧库升级/失败回滚
重试/v2 旧程序反向兼容)、证据引用共享校验(符号链接越界/目录/身份替换)、
索引库 0600 权限钉。版本钉更新:R06 三例的 meta 版本断言随 SCHEMA_VERSION
v2→v3 演进(语义不变,目标版本 +1)。
"""

import asyncio
import fcntl
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import stat
from pathlib import Path

import pytest

import foam.state.files as files_module
from foam.agent.prompts import render_engagement_template
from foam.agent.scope_compiler import scope_event_payload
from foam.guard.audit import (
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    AuditLog,
    verify,
)
from foam.guard.scope import parse_scope, scope_payload
from foam.replay import read_records
from foam.state.files import (
    LAYOUT,
    SCOPE_SECTION_BEGIN,
    SCOPE_SECTION_END,
    Engagement,
    EngagementLockedError,
    acquire_engagement_lock,
)
from foam.state.index import Index
from foam.tools.state import TOOL_SCHEMAS, StateTool, mask_secret

TEST_SECRET = "TESTONLY-s3cr3t-P@ssw0rd"  # 合成 fixture 凭据,见契约 §4


@pytest.fixture()
def scope_file(tmp_path):
    path = tmp_path / "lab.scope"
    path.write_text("192.0.2.0/24\n*.example.com\n", encoding="utf-8")
    return path


@pytest.fixture()
def engagement(tmp_path, scope_file):
    return Engagement.create(
        tmp_path / "engagements",
        "测试目标 objective",
        scope_path=scope_file,
        engagement_id="test-eng",
    )


@pytest.fixture()
def state_tool(engagement):
    with StateTool(engagement) as tool:
        yield tool


# ================================================================ 验收 1
# 目录创建 / 校验 / 幂等

def test_create_layout_complete(engagement):
    root = engagement.paths.root
    for name, kind in LAYOUT.items():
        target = root / name
        assert target.is_dir() if kind == "d" else target.is_file(), name
    assert engagement.validate() == []


def test_metadata_records_objective_and_scope_hash(engagement, scope_file):
    meta = engagement.metadata()
    assert meta["id"] == "test-eng"
    assert meta["objective"] == "测试目标 objective"
    assert meta["status"] == "active"
    assert meta["closed_at"] is None
    expected = hashlib.sha256(scope_file.read_bytes()).hexdigest()
    assert meta["scope"] == {"path": str(scope_file), "sha256": expected}


def test_create_idempotent(tmp_path, scope_file):
    kwargs = {
        "objective": "幂等测试",
        "scope_path": scope_file,
        "engagement_id": "idem-eng",
    }
    first = Engagement.create(tmp_path / "engagements", **kwargs)
    # 往已有内容里写标记
    marker = "手工标记,幂等 init 不得抹掉"
    first.paths.progress_md.write_text(marker, encoding="utf-8")
    created_before = first.metadata()["created_at"]

    second = Engagement.create(tmp_path / "engagements", **kwargs)
    assert second.paths.progress_md.read_text(encoding="utf-8") == marker
    assert second.metadata()["created_at"] == created_before
    assert second.validate() == []


def test_create_conflict_raises(tmp_path, scope_file):
    Engagement.create(tmp_path / "engagements", "原始目标", engagement_id="c-eng")
    with pytest.raises(ValueError, match="objective 不一致"):
        Engagement.create(tmp_path / "engagements", "另一个目标", engagement_id="c-eng")

    other_scope = tmp_path / "other.scope"
    other_scope.write_text("198.51.100.0/24\n", encoding="utf-8")
    with pytest.raises(ValueError, match="scope"):
        Engagement.create(
            tmp_path / "engagements",
            "原始目标",
            scope_path=other_scope,
            engagement_id="c-eng",
        )


def test_default_engagement_id_disambiguates_chinese_and_long_objectives(tmp_path):
    """未显式指定 id 时,中文/混排/长英文目标不再同日撞入同一 engagement 目录。"""
    id_fn = files_module._default_engagement_id
    id_hi = id_fn("你好")
    id_net = id_fn("检查一下本机的网络环境")
    assert id_hi != id_net
    assert id_fn("检查 10.0.0.1") != id_fn("扫描 10.0.0.1")
    long_a = "enumerate internal staging cluster services alpha"
    long_b = "enumerate internal staging cluster services beta"
    assert id_fn(long_a) != id_fn(long_b)
    # 纯 ASCII 短目标保持同日可预测 slug,空白归一化一致
    assert id_fn("recon lab") == id_fn("recon   lab")

    base = tmp_path / "engagements"
    e_hi = Engagement.create(base, "你好")
    e_net = Engagement.create(base, "检查一下本机的网络环境")
    assert e_hi.paths.root != e_net.paths.root
    assert e_hi.metadata()["objective"] == "你好"
    assert e_net.metadata()["objective"] == "检查一下本机的网络环境"

    # ASCII 同 slug 异目标("recon lab" vs "recon-lab")自动顺延 -2,同目标仍幂等复用
    e_space = Engagement.create(base, "recon lab")
    e_dash = Engagement.create(base, "recon-lab")
    assert e_dash.paths.root.name == f"{e_space.paths.root.name}-2"
    e_space_reopen = Engagement.create(base, "recon lab")
    assert e_space_reopen.paths.root == e_space.paths.root

    # 显式 engagement_id 仍保持严格 fail-closed 冲突检查
    with pytest.raises(ValueError, match="参数冲突"):
        Engagement.create(base, "其它目标", engagement_id=e_hi.paths.root.name)


def test_create_missing_scope_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError, match="scope 文件不存在"):
        Engagement.create(
            tmp_path / "engagements",
            "x",
            scope_path=tmp_path / "nope.scope",
            engagement_id="s-eng",
        )


def test_validate_detects_missing_and_id_mismatch(engagement):
    loot_dir = engagement.paths.loot
    loot_dir.rmdir()
    problems = engagement.validate()
    assert any("loot" in p for p in problems)

    engagement = Engagement.create(
        engagement.paths.root.parent, "测试目标 objective", engagement_id="test-eng"
    )
    meta = engagement.metadata()
    meta["id"] = "tampered-id"
    engagement.paths.metadata.write_text(
        json.dumps(meta, ensure_ascii=False), encoding="utf-8"
    )
    problems = engagement.validate()
    assert any("目录名不符" in p for p in problems)


def test_open_existing(engagement):
    reopened = Engagement.open(engagement.paths.root)
    assert reopened.validate() == []
    with pytest.raises(FileNotFoundError):
        Engagement.open(engagement.paths.root.parent / "no-such-dir")


def test_mark_closed(engagement):
    meta = engagement.mark_closed()
    assert meta["status"] == "closed"
    assert meta["closed_at"] is not None
    # 幂等:重复关闭 closed_at 不变
    assert engagement.mark_closed()["closed_at"] == meta["closed_at"]


def test_initial_progress_md(engagement):
    text = engagement.read_progress()
    assert "test-eng" in text
    assert "尚未写入进展" in text


# ================================================================ 验收 2
# 索引 upsert 与关系查询

@pytest.fixture()
def index(tmp_path):
    with Index(tmp_path / "index.sqlite") as idx:
        yield idx


def test_upsert_host_dedup_and_hostname_update(index):
    first = index.upsert_host("192.0.2.10")
    second = index.upsert_host("192.0.2.10", "web.example.com")
    assert first == second
    third = index.upsert_host("192.0.2.10")  # 空 hostname 不覆盖已有
    assert third == first
    host = index.query("hosts", {"ip": "192.0.2.10"})["rows"][0]
    assert host["hostname"] == "web.example.com"


def test_upsert_port_dedup_and_enrichment(index):
    index.upsert_port("192.0.2.10", 445, "tcp")
    index.upsert_port("192.0.2.10", 445, "tcp", service="smb", product="Samba")
    index.upsert_port("192.0.2.10", 445, "udp")  # 不同 proto 是另一行
    rows = index.query("ports", {"host_ip": "192.0.2.10"})["rows"]
    assert len(rows) == 2
    tcp = next(r for r in rows if r["proto"] == "tcp")
    assert tcp["service"] == "smb" and tcp["product"] == "Samba"


def test_hosts_with_port_reverse_lookup(index):
    index.upsert_port("192.0.2.10", 445, "tcp", service="smb")
    index.upsert_port("192.0.2.11", 445, "tcp")
    index.upsert_port("192.0.2.12", 22, "tcp", service="ssh")
    rows = index.hosts_with_port(445)
    assert {r["ip"] for r in rows} == {"192.0.2.10", "192.0.2.11"}
    assert index.hosts_with_port(445, proto="udp") == []


def test_attack_surface_aggregates_without_secret(index):
    index.upsert_port("192.0.2.10", 22, "tcp", service="ssh")
    index.upsert_port("192.0.2.10", 445, "tcp", service="smb")
    index.add_cred("192.0.2.10", "admin", TEST_SECRET, source="TESTONLY-smbrelay")
    index.add_vuln(
        "192.0.2.10", "cve", "MS17-010",
        confidence="high", evidence_path="outputs/x.log",
    )
    surface = index.attack_surface("192.0.2.10")
    assert surface["host"]["ip"] == "192.0.2.10"
    assert [p["port"] for p in surface["ports"]] == [22, 445]
    assert surface["creds_count"] == 1
    assert surface["creds"][0]["username"] == "admin"
    # 索引层红线:攻击面汇总不带 secret(连字段都没有)
    assert "secret" not in surface["creds"][0]
    assert TEST_SECRET not in json.dumps(surface, ensure_ascii=False)
    assert surface["vulns"][0]["title"] == "MS17-010"


def test_attack_surface_unknown_host(index):
    assert index.attack_surface("203.0.113.99") is None


def test_add_cred_dedup(index):
    index.add_cred("192.0.2.10", "admin", TEST_SECRET, source="TESTONLY-a")
    index.add_cred("192.0.2.10", "admin", TEST_SECRET, source="TESTONLY-b")
    index.add_cred("192.0.2.10", "guest", "TESTONLY-guest", source="TESTONLY-a")
    assert index.counts()["creds"] == 2
    row = index.query("creds", {"username": "admin"})["rows"][0]
    assert row["source"] == "TESTONLY-b"  # 重复上报更新 source


def test_vuln_loot_note_roundtrip(index):
    index.add_vuln("192.0.2.10", "config", "匿名 FTP 可写", confidence="medium")
    index.add_vuln("192.0.2.10", "config", "匿名 FTP 可写", confidence="high")
    assert index.counts()["vulns"] == 1  # 同 (host,kind,title) 去重
    assert index.query("vulns")["rows"][0]["confidence"] == "high"

    index.add_loot("loot/dump.txt", kind="dump", note="TESTONLY 战利品", size_bytes=3)
    index.add_loot("loot/dump.txt", kind="dump", note="更新备注", size_bytes=3)
    assert index.counts()["loot"] == 1
    assert index.query("loot")["rows"][0]["note"] == "更新备注"

    index.add_note("第一条笔记")
    index.add_note("第二条笔记")
    assert index.counts()["notes"] == 2  # notes 不去重


def test_query_rejects_unknown_kind_and_filter(index):
    with pytest.raises(ValueError, match="未知查询类别"):
        index.query("passwords")
    with pytest.raises(ValueError, match="不支持的过滤字段"):
        index.query("ports", {"secret": "x"})


def test_query_pagination(index):
    for i in range(7):
        index.upsert_host(f"192.0.2.{10 + i}")
    page1 = index.query("hosts", limit=3)
    page2 = index.query("hosts", limit=3, offset=3)
    page3 = index.query("hosts", limit=3, offset=6)
    assert (page1["total"], page1["truncated"]) == (7, True)
    assert (page2["total"], page2["truncated"]) == (7, True)
    assert (page3["count"], page3["truncated"]) == (1, False)
    ips = [r["ip"] for r in page1["rows"] + page2["rows"] + page3["rows"]]
    assert len(set(ips)) == 7


# ================================================================ R04-B
# 一致读快照:并发写者拒绝,读者视角恒定

def test_snapshot_consistent_read_and_writer_refused(index):
    """R04-AC04:snapshot() 内全部 query 看到同一快照;并发写者的 COMMIT
    拿不到 EXCLUSIVE,busy 重试耗尽后被 SQLITE_BUSY 明确拒绝;快照结束后
    写入恢复。writer 模拟生产常驻写者(快照前已建连,如 StateTool);
    timeout 调小只为测试提速——拒绝语义与默认 5.0s 相同(见 R04.md §7)。"""
    writer = Index(index.db_path, timeout=0.2)
    try:
        for i in range(3):
            index.add_note(f"TESTONLY-r04-快照前笔记 {i}")

        with index.snapshot():
            assert index.query("notes", limit=500)["total"] == 3
            # 快照期间写入:读者持 SHARED,写者 COMMIT 升级 EXCLUSIVE 失败
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                writer.add_note("TESTONLY-r04-快照期间新笔记")
            writer._conn.rollback()  # 被拒 COMMIT 后清理事务:瞬时,不碰 db 文件
            # 读者视角不变(一致快照):total 与内容都不含新行
            page = index.query("notes", limit=500)
            assert page["total"] == 3
            assert not any("快照期间" in r["text"] for r in page["rows"])
        # 快照结束后写入恢复可用(拒绝是快照期的,不是持久损坏)
        writer.add_note("TESTONLY-r04-快照后笔记")
        assert index.query("notes", limit=500)["total"] == 4
    finally:
        writer.close()


def test_index_init_refused_during_snapshot_leaves_no_zombie(index):
    """R04-AC04 边界:快照期间新建 Index 的 DDL/元信息 commit 同样被拒;
    __init__ 失败必须关闭连接——否则泄漏的连接持 RESERVED,快照后的写者
    会被无主僵尸阻塞(实施评审实测发现,见 R04.md §7)。"""
    with index.snapshot():
        index.query("notes", limit=500)  # 持 SHARED
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            Index(index.db_path, timeout=0.2)
    # 快照结束后:新建与写入立刻恢复,无 5s 级僵尸阻塞
    with Index(index.db_path, timeout=0.2) as writer:
        writer.add_note("TESTONLY-r04-僵尸检查")
    assert index.query("notes", limit=500)["total"] == 1


def test_snapshot_rollback_on_error(index):
    """snapshot() 内抛错 → ROLLBACK 且不向上吞异常;连接恢复可写。"""
    index.add_note("TESTONLY-r04-回滚前笔记")
    with pytest.raises(RuntimeError, match="故意"), index.snapshot():
        raise RuntimeError("故意")
    # 连接已退出显式事务并恢复默认隔离级别,后续读写正常
    index.add_note("TESTONLY-r04-回滚后笔记")
    assert index.query("notes", limit=500)["total"] == 2


# ================================================================ 验收 3
# 脱敏专项:LLM 视图拿不到完整 secret

async def test_state_query_creds_masked(state_tool):
    state_tool._index.add_cred(
        "192.0.2.10", "admin", TEST_SECRET, source="TESTONLY-smb"
    )
    response = await state_tool.dispatch(
        "state_query", {"kind": "creds", "filters": {"host_ip": "192.0.2.10"}}
    )
    wire = json.dumps(response, ensure_ascii=False)  # 模拟发给 LLM 的序列化全文
    assert TEST_SECRET not in wire, "完整 secret 泄漏进 LLM 视图"
    row = response["rows"][0]
    assert row["secret"] == mask_secret(TEST_SECRET)
    assert row["secret"].startswith("TE") and row["secret"].endswith("rd")
    assert row["secret_masked"] is True
    assert response["masking_note"]


async def test_attack_surface_via_tool_never_contains_secret(state_tool):
    state_tool._index.add_cred("192.0.2.10", "root", TEST_SECRET, source="TESTONLY-x")
    response = await state_tool.dispatch(
        "state_query", {"kind": "attack_surface", "filters": {"host_ip": "192.0.2.10"}}
    )
    assert response["found"] is True
    assert TEST_SECRET not in json.dumps(response, ensure_ascii=False)


def test_index_keeps_full_secret_on_disk(state_tool):
    """脱敏只影响 LLM 视图;落盘(index.sqlite)必须完整,WP-10 报告要取。"""
    state_tool._index.add_cred("192.0.2.10", "admin", TEST_SECRET)
    raw = sqlite3.connect(state_tool._engagement.paths.index_db)
    secret = raw.execute("SELECT secret FROM creds").fetchone()[0]
    assert secret == TEST_SECRET
    raw.close()


def test_mask_secret_rules():
    assert mask_secret("abcd") == "****"  # ≤4 全掩
    assert mask_secret("ab") == "****"
    assert mask_secret("abcde") == "ab********de"
    long_masked = mask_secret("x" * 100)
    assert long_masked == "xx********xx"
    # 掩码符数量固定,不泄露精确长度:长度 5 与 100 的掩码等长
    assert len(mask_secret("abcde")) == len(long_masked)


# ================================================================ 验收 4
# schema 与 WP-01 同构,可被 WP-04 直接注册

def test_tool_schemas_shape():
    # R08-B:新增四个登记工具(host/port/vuln/cred)
    assert {s["name"] for s in TOOL_SCHEMAS} == {
        "state_query",
        "state_add_note",
        "state_add_loot",
        "state_add_host",
        "state_add_port",
        "state_add_vuln",
        "state_add_cred",
    }
    for schema in TOOL_SCHEMAS:
        assert set(schema) == {"name", "description", "parameters"}
        assert schema["parameters"]["type"] == "object"
        assert schema["parameters"]["additionalProperties"] is False
        assert isinstance(schema["description"], str) and schema["description"]
        assert schema["description"].isascii() is False  # 中文描述,与 WP-01 一致
    json.dumps(TOOL_SCHEMAS)  # 必须可 JSON 序列化(provider 中立纯 dict)


async def test_dispatch_roundtrip(state_tool):
    note = await state_tool.dispatch("state_add_note", {"text": "roundtrip 笔记"})
    assert note["added"] is True

    loot_file = state_tool._engagement.paths.loot / "sample.txt"
    loot_file.write_text("TESTONLY loot", encoding="utf-8")
    loot = await state_tool.dispatch(
        "state_add_loot", {"path": "loot/sample.txt", "kind": "dump", "note": "n"}
    )
    assert loot["added"] is True and loot["size_bytes"] == len("TESTONLY loot")

    query = await state_tool.dispatch("state_query", {"kind": "loot"})
    assert query["rows"][0]["path"] == "loot/sample.txt"
    notes = await state_tool.dispatch("state_query", {"kind": "notes"})
    assert notes["rows"][0]["text"] == "roundtrip 笔记"


async def test_dispatch_unknown_tool_raises(state_tool):
    with pytest.raises(KeyError):
        await state_tool.dispatch("not-a-tool", {})


async def test_dispatch_business_error_returns_error_dict(state_tool):
    res = await state_tool.dispatch("state_query", {"kind": "unknown-kind"})
    assert "error" in res
    res = await state_tool.dispatch("state_add_note", {"text": "  "})
    assert "error" in res
    res = await state_tool.dispatch(
        "state_query", {"kind": "attack_surface", "filters": {}}
    )
    assert "error" in res


async def test_add_loot_rejects_outside_and_missing(state_tool):
    res = await state_tool.dispatch(
        "state_add_loot", {"path": "../outside.txt"}
    )
    assert res["added"] is False and "不在 engagement 目录内" in res["error"]
    res = await state_tool.dispatch(
        "state_add_loot", {"path": "loot/not-there.bin"}
    )
    assert res["added"] is False and "不存在" in res["error"]


# ================================================================ ENGAGEMENT.md

def test_update_progress_renders_counts(engagement):
    tool = StateTool(engagement)
    tool._index.upsert_port("192.0.2.10", 445, "tcp")
    tool._index.add_cred("192.0.2.10", "admin", TEST_SECRET)
    tool._index.add_note("进展测试笔记")
    tool.close()

    text = engagement.update_progress(
        phase="枚举", current_objective="摸清 SMB 攻击面", note="下一步试空会话"
    )
    assert "最近阶段:枚举" in text
    assert "当前目标:摸清 SMB 攻击面" in text
    assert "hosts 1" in text and "ports 1" in text
    assert "creds 1" in text and "notes 1" in text
    assert "下一步试空会话" in text
    assert engagement.read_progress() == text
    # ENGAGEMENT.md 走 LLM context,同样不得带完整 secret
    assert TEST_SECRET not in text


def test_update_progress_after_close(engagement):
    engagement.mark_closed()
    text = engagement.update_progress(phase="收尾", current_objective="写报告")
    assert "状态:closed" in text


# ================================================================ WP-14a
# scope 动态段:markers / update_scope_section / update_scope_metadata /
# update_objective(验收 7/4 助手级 + 元数据)


def _scope_block(text: str) -> str:
    """取「## 授权范围」标题到说明引用块末尾的整段(两处初始形态合一比对用)。"""
    start = text.index("## 授权范围")
    tail = "影响执行且会被下次写入覆盖。"
    return text[start : text.index(tail) + len(tail)]


def _section_between_markers(text: str) -> str:
    begin = text.index(SCOPE_SECTION_BEGIN)
    start = text.index("\n", begin) + 1
    end = text.index(SCOPE_SECTION_END, start)
    return text[start : text.rfind("\n", start, end) + 1]


def test_initial_md_has_paired_scope_markers(engagement):
    """验收 7:create 路径 _render_initial_md 产物开箱即含 markers 成对。"""
    text = engagement.read_progress()
    assert text.count(SCOPE_SECTION_BEGIN) == 1
    assert text.count(SCOPE_SECTION_END) == 1
    assert text.index(SCOPE_SECTION_BEGIN) < text.index(SCOPE_SECTION_END)
    # 初始形态:标题 + 占位行 + 「harness 维护,勿手改」说明引用块
    assert "(scope 尚未冻结——确认后由 harness 写入当前生效的范围规则)" in text
    assert "> 以上「授权范围」段由 harness 维护,勿手改" in text


def test_initial_md_scope_block_matches_prompts_template():
    """验收 7:初始形态与 14d _ENGAGEMENT_TEMPLATE 动态段逐字合一
    (14d 一致性请求 2「两处初始形态合一」)。"""
    from_template = render_engagement_template(
        objective="合一比对", started_at="2026-09-18T00:00:00+00:00"
    )
    meta = {
        "id": "cmp-eng",
        "objective": "合一比对",
        "created_at": "2026-09-18T00:00:00+00:00",
        "scope": None,
    }
    from_files = Engagement._render_initial_md(meta)
    assert _scope_block(from_files) == _scope_block(from_template)


def test_update_scope_metadata_idempotent_and_absolute(tmp_path, scope_file):
    engagement = Engagement.create(
        tmp_path / "engagements", "meta 测试", engagement_id="meta-eng"
    )
    assert engagement.metadata()["scope"] is None  # create 无 scope 行为不变

    meta = engagement.update_scope_metadata(scope_file)
    expected = hashlib.sha256(scope_file.read_bytes()).hexdigest()
    assert meta["scope"] == {"path": str(scope_file.resolve()), "sha256": expected}
    assert Path(meta["scope"]["path"]).is_absolute()
    # 幂等:重复调用结果一致
    assert engagement.update_scope_metadata(scope_file)["scope"] == meta["scope"]
    assert engagement.metadata()["scope"] == meta["scope"]

    with pytest.raises(FileNotFoundError, match="scope 文件不存在"):
        engagement.update_scope_metadata(tmp_path / "nope.scope")


def test_update_scope_section_rewrite_preserves_outside_bytes(engagement):
    """验收 4:单形态——markers 间重写,markers 外内容字节不变(含模型手写段)。"""
    path = engagement.paths.progress_md
    before = path.read_text(encoding="utf-8") + "\n## 模型手写笔记\n\n这段要保留\n"
    path.write_text(before, encoding="utf-8")

    section = "- 来源:/x/scope.confirmed\n- 规则(每行一条):\n  192.0.2.0/24"
    engagement.update_scope_section(section)
    after = engagement.read_progress()

    prefix = before[: before.index(SCOPE_SECTION_BEGIN)]
    suffix = before[before.index(SCOPE_SECTION_END) + len(SCOPE_SECTION_END) :]
    assert after.startswith(prefix)
    assert after.endswith(suffix)
    assert _section_between_markers(after) == section + "\n"
    assert "(scope 尚未冻结" not in after  # 占位行被替换
    assert "这段要保留" in after  # markers 外模型手写内容原样保留

    # 连续两次写入幂等(同内容再写,文件不变)
    engagement.update_scope_section(section)
    assert engagement.read_progress() == after


def test_update_scope_section_empty_section_rewrite(engagement):
    """markers 间为空段(BEGIN 行紧邻 END 行)时重写不复制文件(下标边界)。"""
    path = engagement.paths.progress_md
    text = path.read_text(encoding="utf-8")
    empty_md = (
        text[: text.index(SCOPE_SECTION_BEGIN) + len(SCOPE_SECTION_BEGIN)]
        + "\n"
        + text[text.index(SCOPE_SECTION_END) :]
    )
    path.write_text(empty_md, encoding="utf-8")
    engagement.update_scope_section("- 来源:empty")
    after = engagement.read_progress()
    assert _section_between_markers(after) == "- 来源:empty\n"
    assert after.count("# Engagement") == 1  # 文件未被复制
    assert after.count(SCOPE_SECTION_BEGIN) == 1


def test_update_scope_section_same_line_markers_converge(engagement):
    """BEGIN/END 同行(模型手改)也属于 markers 间重写:一次写入即规整,
    幂等收敛,不再每次追加新块导致文件无界增长。"""
    path = engagement.paths.progress_md
    text = path.read_text(encoding="utf-8")
    begin = text.index(SCOPE_SECTION_BEGIN)
    end = text.index(SCOPE_SECTION_END) + len(SCOPE_SECTION_END)
    path.write_text(
        text[:begin] + SCOPE_SECTION_BEGIN + SCOPE_SECTION_END + text[end:],
        encoding="utf-8",
    )

    engagement.update_scope_section("- 来源:a")
    once = engagement.read_progress()
    assert _section_between_markers(once) == "- 来源:a\n"
    assert once.count("## 授权范围") == 1  # 未追加新块

    engagement.update_scope_section("- 来源:a")
    assert engagement.read_progress() == once  # 幂等
    engagement.update_scope_section("- 来源:b")
    thrice = engagement.read_progress()
    assert _section_between_markers(thrice) == "- 来源:b\n"
    assert len(thrice) == len(once)  # 无界增长修复的直接证据
    assert thrice.count("## 授权范围") == 1


def test_update_scope_section_end_line_prefix_replaced(engagement):
    """END 所在行有前置文本时,前缀属 markers 间内容,一并替换不留渣。"""
    path = engagement.paths.progress_md
    text = path.read_text(encoding="utf-8")
    old = (
        SCOPE_SECTION_BEGIN
        + "\n(scope 尚未冻结——确认后由 harness 写入当前生效的范围规则)\n"
        + SCOPE_SECTION_END
    )
    mangled = SCOPE_SECTION_BEGIN + "\n模型乱写的同行残留 " + SCOPE_SECTION_END
    assert old in text
    path.write_text(text.replace(old, mangled), encoding="utf-8")

    engagement.update_scope_section("- 来源:clean")
    after = engagement.read_progress()
    assert _section_between_markers(after) == "- 来源:clean\n"
    assert "模型乱写的同行残留" not in after


def test_update_scope_section_unpaired_begin_recovers(engagement):
    """markers 不成对(只剩 BEGIN,END 被模型删掉)→ 剥离游离 marker 后
    容错附加恢复完整对,并收敛回单形态。"""
    path = engagement.paths.progress_md
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text[: text.index(SCOPE_SECTION_END)] + text[text.index("> 以上") :],
        encoding="utf-8",
    )
    assert SCOPE_SECTION_END not in path.read_text(encoding="utf-8")

    engagement.update_scope_section("- 来源:recovered")
    recovered = engagement.read_progress()
    assert recovered.count(SCOPE_SECTION_BEGIN) == 1  # 游离 BEGIN 已剥离
    assert recovered.count(SCOPE_SECTION_END) == 1
    assert _section_between_markers(recovered) == "- 来源:recovered\n"

    # 恢复后收敛回单形态:再次写入走 markers 间重写
    engagement.update_scope_section("- 来源:final")
    final = engagement.read_progress()
    assert _section_between_markers(final) == "- 来源:final\n"
    assert final.count(SCOPE_SECTION_BEGIN) == 1
    assert final.count(SCOPE_SECTION_END) == 1


def test_update_scope_section_fault_append_restores_markers(engagement):
    """验收 4 容错分支:markers 缺失时完整段附加到末尾一次以恢复 markers。"""
    path = engagement.paths.progress_md
    text = path.read_text(encoding="utf-8")
    # 模型误删整段(markers 缺失,信息面容错场景)
    path.write_text(
        text[: text.index("## 授权范围")] + text[text.index("## 进展") :],
        encoding="utf-8",
    )
    engagement.update_scope_section("- 来源:y")
    recovered = engagement.read_progress()
    assert SCOPE_SECTION_BEGIN in recovered and SCOPE_SECTION_END in recovered
    assert _section_between_markers(recovered) == "- 来源:y\n"

    # 恢复后收敛回单形态:再次写入走 markers 间重写,markers 仍各一处
    engagement.update_scope_section("- 来源:z")
    again = engagement.read_progress()
    assert again.count(SCOPE_SECTION_BEGIN) == 1
    assert again.count(SCOPE_SECTION_END) == 1
    assert _section_between_markers(again) == "- 来源:z\n"


def test_update_objective_replaces_md_line(engagement):
    engagement.update_objective("新目标:复核边界")
    assert engagement.metadata()["objective"] == "新目标:复核边界"
    text = engagement.read_progress()
    assert "- 目标:新目标:复核边界" in text
    assert "- 目标:测试目标 objective" not in text


def test_update_objective_matches_parenthesized_form(engagement):
    """prompts 模板形态 ``- 目标(objective):`` 同样匹配替换。"""
    path = engagement.paths.progress_md
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "- 目标:测试目标 objective", "- 目标(objective):测试目标 objective"
        ),
        encoding="utf-8",
    )
    engagement.update_objective("统一形态")
    text = engagement.read_progress()
    assert "- 目标:统一形态" in text
    assert "目标(objective)" not in text


# ================================================================ R02
# 原子写 / 单写者锁 / 修订提交协议与崩溃恢复(AC06/AC07/AC08)/ 状态生命周期


def _revision_fixture(base: Path, engagement_id: str):
    """带修订史 engagement:A 起步 → B 已提交修订(含 marker)+ 备份。

    链:scope_loaded(A) → scope_confirmed(A) → run_started(旧目标)
    → scope_confirmed(B);commit_revision(scope=B, objective=新目标,
    marker=B 记录)。再备一份 C scope 供注入新修订。审计句柄已关闭。
    """
    base.mkdir(parents=True, exist_ok=True)
    scope_a = base / "a.scope"
    scope_a.write_text("192.0.2.0/24\n", encoding="utf-8")
    scope_b = base / "b.scope"
    scope_b.write_text("192.0.2.7/32\n", encoding="utf-8")
    scope_c = base / "c.scope"
    scope_c.write_text("198.51.100.0/24\n", encoding="utf-8")
    engagement = Engagement.create(
        base / "engagements",
        "旧目标",
        scope_path=scope_a,
        engagement_id=engagement_id,
    )
    digests = {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in (("a", scope_a), ("b", scope_b), ("c", scope_c))
    }
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(
        KIND_SCOPE_LOADED,
        scope_payload(parse_scope(scope_a.read_text(encoding="utf-8")), str(scope_a)),
    )
    audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            parse_scope(scope_a.read_text(encoding="utf-8")),
            source="file",
            path=str(scope_a),
            canonical_sha256=digests["a"],
        ),
    )
    audit.append(
        "run_started",
        {
            "objective": "旧目标",
            "provider": "fake",
            "workdir": str(engagement.paths.root),
        },
    )
    record_b = audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            parse_scope(scope_b.read_text(encoding="utf-8")),
            source="file",
            path=str(scope_b),
            canonical_sha256=digests["b"],
        ),
    )
    audit.close()
    engagement.commit_revision(
        scope={"path": str(scope_b.resolve()), "sha256": digests["b"]},
        objective="新目标",
        marker=record_b,
    )
    return engagement, scope_c, digests


def _append_c_confirm(engagement: Engagement, scope_c: Path, c_digest: str) -> dict:
    """把 C 的 scope_confirmed 落审计链(模拟 resume --scope C 的确认记录)。"""
    audit = AuditLog(engagement.paths.audit_jsonl)
    record = audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            parse_scope(scope_c.read_text(encoding="utf-8")),
            source="file",
            path=str(scope_c),
            canonical_sha256=c_digest,
        ),
    )
    audit.close()
    return record


def test_metadata_write_failure_keeps_original_bytes(tmp_path, scope_file, monkeypatch):
    """R02-A:engagement.json 一律原子写——写中途失败(注入 OSError)时
    原文件字节不变,不留半截 JSON(修复前 _write_metadata 是裸 write_text)。"""
    engagement = Engagement.create(
        tmp_path / "engagements",
        "原子写测试",
        scope_path=scope_file,
        engagement_id="atomic-eng",
    )
    original = engagement.paths.metadata.read_bytes()

    def broken_write(path, text):
        # 模拟崩溃:tmp 写了一半,rename 前进程死亡
        path.with_name(path.name + ".tmp").write_text(text[:10], encoding="utf-8")
        raise OSError("注入:写盘中途失败")

    monkeypatch.setattr(files_module, "_atomic_write_text", broken_write)
    with pytest.raises(OSError, match="注入"):
        engagement.mark_closed()
    assert engagement.paths.metadata.read_bytes() == original
    assert engagement.metadata()["status"] == "active"  # 旧内容仍可解析


def test_create_first_write_failure_leaves_no_torn_json(
    tmp_path, scope_file, monkeypatch
):
    """R02-A:create 首写同样原子——失败时 engagement.json 不存在(无半截文件)。"""

    def broken_write(path, text):
        path.with_name(path.name + ".tmp").write_text(text[:10], encoding="utf-8")
        raise OSError("注入:首写失败")

    monkeypatch.setattr(files_module, "_atomic_write_text", broken_write)
    with pytest.raises(OSError, match="注入"):
        Engagement.create(
            tmp_path / "engagements",
            "x",
            scope_path=scope_file,
            engagement_id="torn-eng",
        )
    assert not (tmp_path / "engagements" / "torn-eng" / "engagement.json").exists()


def test_engagement_lock_single_writer(tmp_path):
    """R02-AC07:同一 engagement 目录同时只允许一个写者;释放后可再取。"""
    engagement = Engagement.create(
        tmp_path / "engagements", "锁测试", engagement_id="lock-eng"
    )
    lock = acquire_engagement_lock(engagement.paths.root)
    with pytest.raises(EngagementLockedError, match="另一个运行中的写者"):
        acquire_engagement_lock(engagement.paths.root)
    lock.release()
    again = acquire_engagement_lock(engagement.paths.root)
    again.release()


def test_engagement_lock_refused_while_externally_held(tmp_path):
    """模拟另一进程持锁(直接 flock 锁文件):持锁期间拒绝、解锁后放行。

    进程死亡(含崩溃)时内核自动回收 flock——本测试的 holder 即「外部写者」。
    """
    engagement = Engagement.create(
        tmp_path / "engagements", "锁测试", engagement_id="lock-eng2"
    )
    lock_path = engagement.paths.root / "engagement.lock"
    holder = open(lock_path, "a+b")  # noqa: SIM115
    fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with pytest.raises(EngagementLockedError):
            acquire_engagement_lock(engagement.paths.root)
    finally:
        fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
        holder.close()
    acquire_engagement_lock(engagement.paths.root).release()


def test_mark_active_reactivates_and_reclose_refreshes(engagement, monkeypatch):
    """R02-A 状态迁移:start/resume 置 active(清 closed_at);re-finish 时
    mark_closed 刷新 closed_at(修复旧 guard 下重复 finish 不刷新的问题)。
    killed/crash 不经 mark_closed,保持 active=中断可恢复(文档化边界)。"""
    times = iter(["2026-10-05T01:00:00+00:00", "2026-10-05T02:00:00+00:00"])
    monkeypatch.setattr(files_module, "_utc_now_iso", lambda: next(times))
    engagement.mark_closed()
    assert engagement.metadata()["closed_at"] == "2026-10-05T01:00:00+00:00"
    # start/resume:重新置 active,closed_at 清空
    engagement.mark_active()
    meta = engagement.metadata()
    assert meta["status"] == "active" and meta["closed_at"] is None
    before = engagement.paths.metadata.read_bytes()
    engagement.mark_active()  # 幂等:已 active 不落盘
    assert engagement.paths.metadata.read_bytes() == before
    # re-finish:closed_at 刷新为新值(旧实现被 status guard 挡住不刷新)
    engagement.mark_closed()
    assert engagement.metadata()["closed_at"] == "2026-10-05T02:00:00+00:00"


def test_commit_revision_backs_up_legacy_meta_once(engagement):
    """R02-A:legacy 目录(无 revision 键)首次提交前,engagement.json 原样
    备份为 engagement.json.pre-r02.bak;后续提交不覆盖备份;audit.jsonl 不动。"""
    original = engagement.paths.metadata.read_bytes()
    audit_before = engagement.paths.audit_jsonl.read_bytes()
    first = {"seq": 7, "hash": "ab" * 32}
    engagement.commit_revision(
        scope={"path": "/abs/b.scope", "sha256": "cd" * 32},
        objective="新目标",
        marker=first,
    )
    bak = engagement.paths.root / "engagement.json.pre-r02.bak"
    assert bak.read_bytes() == original  # 备份 = 升级前原文
    meta = engagement.metadata()
    assert meta["scope"] == {"path": "/abs/b.scope", "sha256": "cd" * 32}
    assert meta["objective"] == "新目标"
    assert meta["revision"] == first
    # ENGAGEMENT.md 目标行同步更新(信息面与 meta 一致)
    assert "- 目标:新目标" in engagement.read_progress()
    # 第二次提交:备份不覆盖,marker 推进,未给的维度不动
    second = {"seq": 9, "hash": "ef" * 32}
    engagement.commit_revision(objective="再改", marker=second)
    assert bak.read_bytes() == original
    meta = engagement.metadata()
    assert meta["objective"] == "再改"
    assert meta["revision"] == second
    assert meta["scope"] == {"path": "/abs/b.scope", "sha256": "cd" * 32}
    assert engagement.paths.audit_jsonl.read_bytes() == audit_before  # 不动链


def test_update_scope_metadata_bytes_binds_given_bytes(tmp_path):
    """R02-A:单次读盘绑定——sha256 取调用方提供字节,不二次读盘(TOCTOU 收口);
    path 按给定串落盘(as-given/absolute 口径由调用方定)。"""
    engagement = Engagement.create(
        tmp_path / "engagements", "bytes 绑定", engagement_id="bytes-eng"
    )
    data = b"192.0.2.0/24\n"
    meta = engagement.update_scope_metadata_bytes("relative/lab.scope", data)
    assert meta["scope"] == {
        "path": "relative/lab.scope",  # 不 resolve:调用方口径原样落盘
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    # 文件不存在也不读盘(与 update_scope_metadata 的 FileNotFoundError 区分)
    engagement.update_scope_metadata_bytes(tmp_path / "nope.scope", data)


def test_scope_revision_crash_recovery(tmp_path, monkeypatch):
    """R02-AC06/AC08:对修订提交各写入阶段注入故障,重开后只接受完整提交的
    修订或明确拒绝;既有审计字节逐字节不动。

    阶段:① 审计追加失败 → 修订未发生,状态原样;② 审计已追加、提交标记
    未写(崩溃窗口)→ 重开从链重建投影;③ metadata 投影写中途失败 → 原文
    不变、重开仍可从链重建;④ 完整提交 → 接受且幂等。
    (file 流无「快照写入」阶段——as-given 裁定不存 scope 字节快照;NL 冻结
    scope.confirmed 的崩溃窗口由 freeze_scope 既有 D13 drift 兜底覆盖,
    在 test_scope_compiler 钉死。)
    """
    # ---- 阶段①:审计追加失败 → 修订未发生
    eng1, scope_c1, digests1 = _revision_fixture(tmp_path / "s1", "s1-eng")
    base_audit = eng1.paths.audit_jsonl.read_bytes()
    base_meta = eng1.paths.metadata.read_bytes()

    def broken_append(self, kind, payload):
        raise OSError("注入:审计落盘失败")

    monkeypatch.setattr(AuditLog, "append", broken_append)
    with pytest.raises(OSError, match="注入"):
        _append_c_confirm(eng1, scope_c1, digests1["c"])
    monkeypatch.undo()
    assert eng1.paths.audit_jsonl.read_bytes() == base_audit  # AC08:链不动
    assert eng1.paths.metadata.read_bytes() == base_meta
    meta = Engagement.open(eng1.paths.root).reconcile_with_chain(
        read_records(eng1.paths.audit_jsonl)
    )
    assert meta["revision"]["seq"] == json.loads(base_meta)["revision"]["seq"]
    assert meta["scope"]["sha256"] == digests1["b"]  # 仍是已提交的 B

    # ---- 阶段②:审计已追加、提交标记未写(崩溃窗口)→ 从链重建
    eng2, scope_c2, digests2 = _revision_fixture(tmp_path / "s2", "s2-eng")
    base2 = eng2.paths.audit_jsonl.read_bytes()
    record_c = _append_c_confirm(eng2, scope_c2, digests2["c"])
    # 模拟崩溃:不写 engagement.json,直接重开对账
    reopened = Engagement.open(eng2.paths.root)
    meta = reopened.reconcile_with_chain(read_records(eng2.paths.audit_jsonl))
    assert meta["scope"] == {"path": str(scope_c2), "sha256": digests2["c"]}
    assert meta["objective"] == "新目标"  # run_started 未更新,目标不动
    assert meta["revision"] == {"seq": record_c["seq"], "hash": record_c["hash"]}
    after2 = eng2.paths.audit_jsonl.read_bytes()
    assert after2[: len(base2)] == base2  # AC08:对账不改链,前缀逐字节不动
    assert verify(eng2.paths.audit_jsonl)
    # 幂等:再对账不再重写
    committed_meta = reopened.paths.metadata.read_bytes()
    assert (
        reopened.reconcile_with_chain(read_records(eng2.paths.audit_jsonl)) == meta
    )
    assert reopened.paths.metadata.read_bytes() == committed_meta

    # ---- 阶段③:metadata 投影写中途失败 → 原文不变,重开仍可重建
    eng3, scope_c3, digests3 = _revision_fixture(tmp_path / "s3", "s3-eng")
    record_c3 = _append_c_confirm(eng3, scope_c3, digests3["c"])
    meta_before3 = eng3.paths.metadata.read_bytes()

    def torn_write(path, text):
        path.with_name(path.name + ".tmp").write_text(text[:5], encoding="utf-8")
        raise OSError("注入:投影写中途失败")

    monkeypatch.setattr(files_module, "_atomic_write_text", torn_write)
    with pytest.raises(OSError, match="注入"):
        eng3.commit_revision(
            scope={"path": str(scope_c3.resolve()), "sha256": digests3["c"]},
            marker={"seq": record_c3["seq"], "hash": record_c3["hash"]},
        )
    monkeypatch.undo()
    assert eng3.paths.metadata.read_bytes() == meta_before3  # 原子写:原文不变
    # 重开对账:从链完整重建崩溃丢失的修订
    meta = Engagement.open(eng3.paths.root).reconcile_with_chain(
        read_records(eng3.paths.audit_jsonl)
    )
    assert meta["scope"]["sha256"] == digests3["c"]
    assert meta["revision"] == {"seq": record_c3["seq"], "hash": record_c3["hash"]}

    # ---- 阶段④:完整提交 → 接受且幂等
    eng4, scope_c4, digests4 = _revision_fixture(tmp_path / "s4", "s4-eng")
    record_c4 = _append_c_confirm(eng4, scope_c4, digests4["c"])
    eng4.commit_revision(
        scope={"path": str(scope_c4.resolve()), "sha256": digests4["c"]},
        objective="再改目标",
        marker={"seq": record_c4["seq"], "hash": record_c4["hash"]},
    )
    committed4 = eng4.paths.metadata.read_bytes()
    meta = Engagement.open(eng4.paths.root).reconcile_with_chain(
        read_records(eng4.paths.audit_jsonl)
    )
    assert meta["scope"]["sha256"] == digests4["c"]
    assert meta["objective"] == "再改目标"
    assert eng4.paths.metadata.read_bytes() == committed4  # 接受且不再重写
    assert "- 目标:再改目标" in eng4.read_progress()  # md 目标行同步


def test_reconcile_rejects_fork_and_truncated_chain(tmp_path):
    """R02-AC06(拒绝面):marker 所指 seq 在链上不存在(截尾/缺条)或同 seq
    异 hash(分叉)→ 明确拒绝(ValueError),绝不猜;修复字节后可再对账。"""
    eng, scope_c, digests = _revision_fixture(tmp_path, "guard-eng")
    record_c = _append_c_confirm(eng, scope_c, digests["c"])
    eng.commit_revision(
        scope={"path": str(scope_c.resolve()), "sha256": digests["c"]},
        marker={"seq": record_c["seq"], "hash": record_c["hash"]},
    )
    good_bytes = eng.paths.audit_jsonl.read_bytes()

    # 分叉:整条链被换成另一条内部自洽的链(同 seq 处 hash 不同)——
    # 链自验发现不了(它确实合法),marker 是唯一的跨文件对账点
    other = tmp_path / "other.jsonl"
    audit = AuditLog(other)
    audit.append(
        KIND_SCOPE_LOADED,
        {
            "source": "fake",
            "cidrs": [],
            "hosts": [],
            "wildcards": [],
            "url_prefixes": [],
        },
    )
    for _ in range(record_c["seq"] - 1):
        audit.append(
            "run_started",
            {"objective": "fake", "provider": "fake", "workdir": "fake"},
        )
    audit.close()
    assert len(read_records(other)) >= record_c["seq"]
    eng.paths.audit_jsonl.write_bytes(other.read_bytes())
    with pytest.raises(ValueError, match="分叉|不符"):
        Engagement.open(eng.paths.root).reconcile_with_chain(
            read_records(eng.paths.audit_jsonl)
        )

    # 截尾:删掉末条(C 记录)→ marker 所指 seq 不存在
    lines = good_bytes.decode("utf-8").splitlines(keepends=True)
    eng.paths.audit_jsonl.write_bytes("".join(lines[:-1]).encode("utf-8"))
    with pytest.raises(ValueError, match="截尾|缺条|不存在"):
        Engagement.open(eng.paths.root).reconcile_with_chain(
            read_records(eng.paths.audit_jsonl)
        )

    # 修复:恢复链字节 → 对账接受(AC08:全程未改链,篡改/截尾都是测试替写)
    eng.paths.audit_jsonl.write_bytes(good_bytes)
    meta = Engagement.open(eng.paths.root).reconcile_with_chain(
        read_records(eng.paths.audit_jsonl)
    )
    assert meta["scope"]["sha256"] == digests["c"]


def test_reconcile_legacy_dir_without_marker_keeps_existing_behavior(tmp_path):
    """R02 边界钉死:无 marker 的 legacy 目录(含 E03 时代 fork:链上有更新的
    scope_confirmed 但 meta 未同步)——对账原样返回 meta,不从链重建、不猜;
    既有 meta-first + drift + 链回退路径不变。"""
    scope_a = tmp_path / "a.scope"
    scope_a.write_text("192.0.2.0/24\n", encoding="utf-8")
    scope_b = tmp_path / "b.scope"
    scope_b.write_text("192.0.2.7/32\n", encoding="utf-8")
    engagement = Engagement.create(
        tmp_path / "engagements",
        "旧目标",
        scope_path=scope_a,
        engagement_id="legacy-eng",
    )
    a_digest = hashlib.sha256(scope_a.read_bytes()).hexdigest()
    b_digest = hashlib.sha256(scope_b.read_bytes()).hexdigest()
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(
        KIND_SCOPE_LOADED,
        scope_payload(parse_scope(scope_a.read_text(encoding="utf-8")), str(scope_a)),
    )
    audit.close()
    # 模拟 E03 时代:resume --scope B 只落了确认记录,meta 未提交(无 marker)
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            parse_scope(scope_b.read_text(encoding="utf-8")),
            source="file",
            path=str(scope_b),
            canonical_sha256=b_digest,
        ),
    )
    audit.close()

    meta_before = engagement.paths.metadata.read_bytes()
    meta = Engagement.open(engagement.paths.root).reconcile_with_chain(
        read_records(engagement.paths.audit_jsonl)
    )
    assert meta.get("revision") is None  # 仍 legacy
    assert meta["scope"]["sha256"] == a_digest  # meta-first 原样,未采纳 B
    assert engagement.paths.metadata.read_bytes() == meta_before  # 未重写


# ================================================================
# R06-B:schema v2(job_events 表)迁移与双向兼容(决策 4)
# ================================================================

#: v0.1.2 时代(schema v1)的 DDL 子集:模拟旧程序打开新库/旧库的行为面。
_LEGACY_V1_DDL = """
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
"""


def _meta_version(conn) -> str:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()
    return row[0]


def test_schema_v2_job_events_table_created(tmp_path):
    """新库直接建最新 schema:meta=当前版本且 job_events 表可用。

    R08 注记:版本钉随 SCHEMA_VERSION 演进(v2→v3 证据模型补列),
    本例语义不变——新库一次成型、job_events 列面冻结。
    R09 注记:版本钉 v3→v4(loot.sha256 登记时快照),语义仍不变。
    R34 注记:版本钉 v4→v5(看板/附件/内网拓扑/vulns 扩展),语义仍不变。
    """
    from foam.state.index import SCHEMA_VERSION

    with Index(tmp_path / "index.sqlite") as index:
        assert SCHEMA_VERSION == 5
        assert _meta_version(index._conn) == "5"
        # job_events 已建表(列面冻结:event_id 主键 + audit_seq 可空)
        cols = {
            row[1] for row in index._conn.execute("PRAGMA table_info(job_events)")
        }
        assert {
            "event_id", "job_id", "run_id", "reason", "status", "exit_code",
            "duration_ms", "ended_at", "command", "output_refs",
            "parse_tool", "parse_stats", "consumed_at", "audit_seq",
        } <= cols
        index._conn.execute("SELECT COUNT(*) FROM job_events").fetchone()


def test_schema_v1_db_upgraded_on_open(tmp_path):
    """旧库(v1)打开自动建表升版本;既有数据不动,六表读写不受影响。

    R08 注记:v1 库直升 v3——v1 DDL 子集只建 meta/hosts,vulns/creds
    由现行 _DDL 一次成型(带证据模型列),不触发补列迁移,故无备份文件。
    """
    db = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript(_LEGACY_V1_DDL)
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '1')")
    conn.execute(
        "INSERT INTO hosts(ip, hostname, first_seen, last_seen) "
        "VALUES ('192.0.2.10', 'legacy-host', '2026-09-01T00:00:00+00:00', "
        "'2026-09-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()

    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # 版本已升(R34:v1 直升 v5)
        index._conn.execute("SELECT COUNT(*) FROM job_events").fetchone()  # 表已建
        rows = index.query("hosts")["rows"]  # 旧数据原样可读
        assert [r["ip"] for r in rows] == ["192.0.2.10"]
        assert rows[0]["hostname"] == "legacy-host"
        host_id = index.upsert_host("192.0.2.11")  # 升级后写入正常
        assert index.upsert_port(host_id, 445, service="microsoft-ds")


def test_v1_program_reads_v2_db_unaffected(tmp_path):
    """反向:v0.1.2 旧程序(模拟其 v1 DDL + meta 写入 + 六表读写)操作新库
    不受影响——SQLite 忽略未知表与未知列,meta 不被回退,job_events 行不动。

    R08 注记:「新库」现为 v3;v1 程序的显式列名 INSERT 对新列可空/有默认
    的表同样安全(同机制在 test_v2_program_writes_v3_db_unaffected 钉死)。
    """
    db = tmp_path / "index.sqlite"
    with Index(db) as index:
        index.upsert_host("192.0.2.10", "new-host")
        index._conn.execute(
            "INSERT INTO job_events(event_id, job_id, status) "
            "VALUES ('job_exit:abc123', 'abc123', 'consumed')"
        )
        index._conn.commit()

    # 旧程序语义:v1 DDL(IF NOT EXISTS 幂等)+ INSERT OR IGNORE meta + 六表读写
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    conn.executescript(_LEGACY_V1_DDL)
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1')"
    )
    conn.commit()
    assert _meta_version(conn) == "5"  # 不回退新版本号(R34:v5 同理)
    rows = conn.execute("SELECT ip, hostname FROM hosts").fetchall()
    assert [(r["ip"], r["hostname"]) for r in rows] == [("192.0.2.10", "new-host")]
    conn.execute(
        "INSERT INTO hosts(ip, first_seen, last_seen) "
        "VALUES ('192.0.2.11', '2026-10-08T00:00:00+00:00', "
        "'2026-10-08T00:00:00+00:00')"
    )
    conn.commit()
    # job_events 行不受旧程序影响
    row = conn.execute(
        "SELECT status FROM job_events WHERE event_id = 'job_exit:abc123'"
    ).fetchone()
    assert row["status"] == "consumed"
    conn.close()

    with Index(db) as index:  # 新程序再打开:两个写入都在
        assert index.counts()["hosts"] == 2


# ================================================================
# R06 评审收口(2026-10-08):busy 毒化修复 + pending 补消费覆盖
# ================================================================


def _make_exit_event(event_id="job_exit:rev01", job_id="rev01"):
    """合成 JobExitEvent(明显合成路径,不依赖真实进程)。"""
    from foam.tools.bash import JobExitEvent

    return JobExitEvent(
        event_id=event_id,
        run_id="run-test",
        job_id=job_id,
        command="nmap -sV 192.0.2.10",
        reason="completed",
        exit_code=0,
        duration_ms=12,
        ended_at="2026-10-08T00:00:00+00:00",
        output_path="TESTONLY-outputs/rev01.log",  # 合成引用,不读真实文件
        sha256="ab" * 32,
        stdout_path=None,
        stdout_sha256=None,
        stderr_path=None,
        stderr_sha256=None,
        total_bytes=100,
        total_lines=4,
    )


def test_consume_job_exit_busy_failure_no_poison(tmp_path):
    """评审收口:COMMIT 被读锁挡(busy)失败后连接不得毒化。

    修复前:BEGIN IMMEDIATE 持 RESERVED,COMMIT 拿不到 EXCLUSIVE 超时
    失败后无 rollback——连接滞留开事务,后续 _transaction 的 BEGIN 报
    "cannot start a transaction within a transaction",直到某个事务外
    upsert 碰巧提交才自愈。修复后:commit 失败即 rollback,读侧释放后
    同一 Index 直接重试成功。
    """
    db = tmp_path / "index.sqlite"
    index = Index(db, timeout=0.2)  # busy 重试上界收窄,测试快速失败
    # 读侧:第二连接 BEGIN + SELECT 持 SHARED(与 R04 snapshot 同机制)
    reader = sqlite3.connect(db)
    reader.isolation_level = None
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM hosts").fetchone()

    event = _make_exit_event()
    facts = [{"kind": "host", "ip": "192.0.2.10"}]
    with pytest.raises(sqlite3.OperationalError):  # busy 如实失败
        index.consume_job_exit(event, facts)

    reader.execute("COMMIT")  # 读侧释放
    reader.close()

    # 同一 Index 直接重试(无任何事务外 upsert 碰巧救场):必须成功
    outcome, stats = index.consume_job_exit(event, facts)
    assert outcome == "consumed"
    assert stats["hosts"] == 1
    row = index.job_event(event.event_id)
    assert row["status"] == "consumed"
    assert index.query("hosts")["rows"][0]["ip"] == "192.0.2.10"
    index.close()


def test_pending_placeholder_completed_by_consume(tmp_path):
    """评审收口:drain 登记的 pending 占位行,迟到补消费升级为 consumed——
    facts 真实入库、终态字段被正式值覆盖;补消费后重复投递仍幂等。"""
    index = Index(tmp_path / "index.sqlite")
    event = _make_exit_event("job_exit:pend01", "pend01")
    assert index.register_job_exit_pending(event) is True
    row = index.job_event(event.event_id)
    assert row["status"] == "pending"
    assert row["audit_seq"] is None
    assert row["parse_tool"] is None

    facts = [
        {"kind": "host", "ip": "192.0.2.10"},
        {
            "kind": "port",
            "host": "192.0.2.10",
            "port": 445,
            "service": "microsoft-ds",
        },
    ]
    outcome, stats = index.consume_job_exit(event, facts, parse_tool="nmap")
    assert outcome == "consumed"
    assert stats["hosts"] == 1 and stats["ports"] == 1
    row = index.job_event(event.event_id)
    assert row["status"] == "consumed"
    assert row["run_id"] == "run-test"  # 正式值覆盖占位
    assert row["reason"] == "completed"
    assert row["parse_tool"] == "nmap"
    assert row["consumed_at"] is not None
    assert index.counts()["hosts"] == 1
    assert index.counts()["ports"] == 1

    # 幂等底色不变:审计回写后再投递同事件 duplicate,facts 零增量
    index.mark_job_event_audited(event.event_id, 1)
    outcome2, stats2 = index.consume_job_exit(event, facts, parse_tool="nmap")
    assert outcome2 == "duplicate"
    assert stats2 is None
    assert index.counts()["hosts"] == 1
    assert index.job_event(event.event_id)["audit_seq"] == 1
    index.close()


# ================================================================
# R08-A:schema v3(证据模型列)迁移、证据引用校验、库权限钉
# ================================================================

#: v2(schema v2,R06 时代)的 DDL 冻结副本:模拟旧库/旧程序的行为面。
#: 手写冻结,不 import 现行 _DDL——否则本条目升级 _DDL 后测试失去
#: 「旧格式」意义(与 :1109 _LEGACY_V1_DDL 同约定)。
_LEGACY_V2_DDL = """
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
    UNIQUE (host_id, kind, title)
);
CREATE TABLE IF NOT EXISTS loot (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    kind TEXT,
    note TEXT,
    size_bytes INTEGER,
    ts TEXT NOT NULL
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


def _make_v2_db(db_path: Path) -> None:
    """造一个 schema v2 旧库:冻结 v2 DDL + 一行旧格式 vuln/cred 事实。"""
    conn = sqlite3.connect(db_path)
    conn.executescript(_LEGACY_V2_DDL)
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '2')")
    conn.execute(
        "INSERT INTO hosts(ip, hostname, first_seen, last_seen) "
        "VALUES ('192.0.2.10', 'legacy-host', '2026-09-01T00:00:00+00:00', "
        "'2026-09-01T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO vulns(host_id, kind, title, evidence_path, confidence, "
        "first_seen) VALUES (1, 'config', '旧库匿名 FTP 可写', "
        "'outputs/legacy.log', 'medium', '2026-09-01T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO creds(host_id, username, secret, source, sensitive, "
        "first_seen) VALUES (1, 'admin', 'TESTONLY-legacy-secret', 'hydra', 1, "
        "'2026-09-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()


def test_schema_v3_fresh_db(tmp_path):
    """新库直接建最新 schema:vulns/creds 证据模型列齐、loot.sha256 在场,
    meta=当前版本,无迁移备份。

    R09 注记:版本钉 v3→v4(loot.sha256),本例语义不变——一次成型。
    R34 注记:版本钉 v4→v5,语义仍不变——一次成型且无迁移备份。
    """
    from foam.state.index import SCHEMA_VERSION

    with Index(tmp_path / "index.sqlite") as index:
        assert SCHEMA_VERSION == 5
        assert _meta_version(index._conn) == "5"
        vuln_cols = {
            row[1] for row in index._conn.execute("PRAGMA table_info(vulns)")
        }
        assert {
            "source", "evidence_refs", "verification_status",
            "observed_at", "reproduction",
        } <= vuln_cols
        cred_cols = {
            row[1] for row in index._conn.execute("PRAGMA table_info(creds)")
        }
        assert {"evidence_refs", "verification_status", "observed_at"} <= cred_cols
        loot_cols = {
            row[1] for row in index._conn.execute("PRAGMA table_info(loot)")
        }
        assert "sha256" in loot_cols  # R09-A:登记时快照列
        # 既有读写不受影响
        host_id = index.upsert_host("192.0.2.10")
        assert index.upsert_port(host_id, 22, service="ssh")
    # 新库一次成型,无迁移发生:不留备份文件
    assert not (tmp_path / "index.sqlite.pre-v3.bak").exists()
    assert not (tmp_path / "index.sqlite.pre-v4.bak").exists()


def test_schema_v2_db_upgraded_on_open(tmp_path):
    """AC06:旧库(v2)打开自动补列升级;旧事实不丢、新列默认 unknown;
    迁移前一次性备份(可读、保持升级前状态、重开不覆盖)。

    R09 注记:v2 库现直升 v4——v3 缺列与 loot.sha256 依次迁移,各留一份
    一次性备份(pre-v3.bak = v2 原样;pre-v4.bak = v3 列已补、loot.sha256
    未补的中间态),meta 只升不降一次到 4。
    """
    db = tmp_path / "index.sqlite"
    _make_v2_db(db)

    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # 版本已升(R34:v2 直升 v5)
        row = index.query("vulns")["rows"][0]  # 旧事实原样可读
        assert row["title"] == "旧库匿名 FTP 可写"
        assert row["evidence_path"] == "outputs/legacy.log"
        assert row["verification_status"] == "unknown"  # 旧记录无从判断
        assert row["source"] is None and row["evidence_refs"] is None
        assert row["observed_at"] is None and row["reproduction"] is None
        crow = index.query("creds")["rows"][0]
        assert crow["secret"] == "TESTONLY-legacy-secret"
        assert crow["verification_status"] == "unknown"
        assert crow["evidence_refs"] is None and crow["observed_at"] is None
        loot_cols = {
            r[1] for r in index._conn.execute("PRAGMA table_info(loot)")
        }
        assert "sha256" in loot_cols  # R09-A:v4 列已补
        index.add_vuln("192.0.2.10", "config", "升级后新发现")  # 写入正常
        assert index.counts()["vulns"] == 2

    backup = tmp_path / "index.sqlite.pre-v3.bak"
    assert backup.is_file()
    bak_bytes = backup.read_bytes()
    conn = sqlite3.connect(backup)  # 备份可读,且保持迁移前(v2)状态
    try:
        assert _meta_version(conn) == "2"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
        assert "verification_status" not in cols
        assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 1
    finally:
        conn.close()

    # R09-A:v4 迁移的一次性备份 = v3 列已补、loot.sha256 未补的中间态
    backup_v4 = tmp_path / "index.sqlite.pre-v4.bak"
    assert backup_v4.is_file()
    bak_v4_bytes = backup_v4.read_bytes()
    conn = sqlite3.connect(backup_v4)
    try:
        assert _meta_version(conn) == "2"  # 备份时 meta 尚未升(版本 UPDATE 在后)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
        assert "verification_status" in cols  # v3 迁移已完成
        loot_cols = {r[1] for r in conn.execute("PRAGMA table_info(loot)")}
        assert "sha256" not in loot_cols  # v4 迁移前
    finally:
        conn.close()

    with Index(db):  # 再打开:两份备份都不被覆盖(保留最初升级前状态)
        pass
    assert backup.read_bytes() == bak_bytes
    assert backup_v4.read_bytes() == bak_v4_bytes


def test_schema_v3_migration_failure_rolls_back_and_recovers(tmp_path, monkeypatch):
    """AC06:迁移中途失败(注入非法列)→ 单事务回滚,原库保持可读 v2,
    备份已留;故障排除后重开自动重试成功,旧事实不丢。"""
    import foam.state.index as index_module

    db = tmp_path / "index.sqlite"
    _make_v2_db(db)

    bad_columns = {
        table: list(cols)
        for table, cols in index_module._MIGRATION_V3_COLUMNS.items()
    }
    # SQLite 拒绝无常量默认的 NOT NULL 新列(语法级拒绝,与表内容无关)
    bad_columns["vulns"].append(("r08_bogus", "TEXT NOT NULL"))
    monkeypatch.setattr(
        index_module,
        "_MIGRATION_V3_COLUMNS",
        {table: tuple(cols) for table, cols in bad_columns.items()},
    )
    with pytest.raises(sqlite3.Error):
        Index(db)

    conn = sqlite3.connect(db)  # 原库仍是可读的 v2:旧事实不丢
    try:
        assert _meta_version(conn) == "2"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
        assert "verification_status" not in cols  # 回滚:半个列都没留下
        row = conn.execute("SELECT title, confidence FROM vulns").fetchone()
        assert tuple(row) == ("旧库匿名 FTP 可写", "medium")
    finally:
        conn.close()
    assert (tmp_path / "index.sqlite.pre-v3.bak").is_file()  # 备份在迁移前已留

    monkeypatch.undo()  # 故障排除:重开自动重试
    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # R34:v2 直升 v5
        row = index.query("vulns")["rows"][0]
        assert row["title"] == "旧库匿名 FTP 可写"
        assert row["verification_status"] == "unknown"


def test_v2_program_writes_v3_db_unaffected(tmp_path):
    """反向:v2 旧程序(模拟其 v2 DDL + INSERT OR IGNORE meta + 显式旧列名
    INSERT)写新库不受影响——新列可空/有默认;版本号不被回退。

    R09 注记:「新库」现为 v4(loot.sha256 可空,v2 显式列名 INSERT 同样
    安全);版本钉 v3→v4,语义不变。
    """
    db = tmp_path / "index.sqlite"
    with Index(db) as index:
        index.upsert_host("192.0.2.10", "new-host")

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    conn.executescript(_LEGACY_V2_DDL)  # IF NOT EXISTS 幂等,不动新 schema
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '2')"
    )
    conn.execute(  # v2 程序显式列名 INSERT:新列走 DDL 默认
        "INSERT INTO vulns(host_id, kind, title, evidence_path, confidence, "
        "first_seen) VALUES (1, 'cve', '旧程序登记 CVE-TESTONLY-0001', "
        "'outputs/old.log', 'low', '2026-10-01T00:00:00+00:00')"
    )
    conn.commit()
    assert _meta_version(conn) == "5"  # 不回退新版本号(R34:v5 同理)
    row = conn.execute("SELECT * FROM vulns").fetchone()
    assert row["verification_status"] == "unknown"  # 旧程序记录:无从判断
    assert row["source"] is None and row["evidence_refs"] is None
    conn.close()

    with Index(db) as index:  # 新程序再打开:写入都在,无二次迁移
        assert index.counts()["vulns"] == 1
        assert index.counts()["hosts"] == 1
        assert not (tmp_path / "index.sqlite.pre-v3.bak").exists()
        assert not (tmp_path / "index.sqlite.pre-v4.bak").exists()


async def test_evidence_ref_symlink_escape_rejected(state_tool, tmp_path):
    """AC04:指向 engagement 外的符号链接拒绝(共享 helper 口径)。"""
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("TESTONLY 外部文件", encoding="utf-8")
    link = state_tool._engagement.paths.loot / "escape-link"
    link.symlink_to(outside)
    res = await state_tool.dispatch("state_add_loot", {"path": "loot/escape-link"})
    assert res["added"] is False and "不在 engagement 目录内" in res["error"]


async def test_evidence_ref_internal_symlink_allowed(state_tool):
    """指向 engagement 内的符号链接允许;入库为解析后的真实相对路径。"""
    real = state_tool._engagement.paths.outputs / "real-evidence.log"
    real.write_text("TESTONLY 证据", encoding="utf-8")
    link = state_tool._engagement.paths.loot / "alias.log"
    link.symlink_to(real)
    res = await state_tool.dispatch("state_add_loot", {"path": "loot/alias.log"})
    assert res["added"] is True
    assert res["path"] == "outputs/real-evidence.log"
    assert res["size_bytes"] == len("TESTONLY 证据".encode())


async def test_evidence_ref_directory_rejected(state_tool):
    """AC03 边界:目录不是有效证据文件,拒绝登记(不是「不存在」口径)。"""
    res = await state_tool.dispatch("state_add_loot", {"path": "loot"})
    assert res["added"] is False and "常规文件" in res["error"]


async def test_evidence_ref_identity_swap_rejected(state_tool, monkeypatch):
    """AC03 防替换:校验与打开之间文件身份被换(fstat 与 stat 的
    (st_dev, st_ino) 不一致)→ 拒绝登记。注入 stat 失真模拟替换窗口。"""
    target = state_tool._engagement.paths.loot / "swap.bin"
    target.write_text("TESTONLY", encoding="utf-8")
    resolved_target = target.resolve()
    real_stat = os.stat

    def lying_stat(path, *args, **kwargs):
        st = real_stat(path, *args, **kwargs)
        if Path(path) == resolved_target:
            fields = list(st)
            fields[1] += 1  # st_ino 失真:打开的 inode ≠ 路径现在的 inode
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(os, "stat", lying_stat)
    res = await state_tool.dispatch("state_add_loot", {"path": "loot/swap.bin"})
    assert res["added"] is False and "替换" in res["error"]


def test_index_db_permissions_owner_only(tmp_path):
    """R08(规格 §1):索引库含完整凭证,钉 0600;既有 0644 库打开同样钉正。"""
    db = tmp_path / "index.sqlite"
    with Index(db):
        pass
    mode = stat.S_IMODE(db.stat().st_mode)
    assert mode == 0o600, f"索引库应为 0o600,实际 {mode:#o}"

    os.chmod(db, 0o644)  # 模拟历史库权限漂移
    with Index(db):
        pass
    mode = stat.S_IMODE(db.stat().st_mode)
    assert mode == 0o600, f"重开应钉正为 0o600,实际 {mode:#o}"


# ================================================================
# R08-B:四个登记工具(state_add_host/port/vuln/cred)与稳定去重
# ================================================================

async def test_manual_finding_registration(state_tool):
    """AC01:未注册解析器的工具产出(合成产物落盘)→ 四个登记工具 →
    state_query 查证(creds 掩码)→ build_report 出现该发现(全值契约)。"""
    from foam.replay import build_report

    # 合成产物:模拟解析层不认的工具(如 wpscan)输出,先落盘再登记
    artifact = state_tool._engagement.paths.outputs / "wpscan-manual.txt"
    artifact.write_text("TESTONLY wpscan 输出:XML-RPC enabled", encoding="utf-8")

    host = await state_tool.dispatch(
        "state_add_host", {"ip": "192.0.2.10", "hostname": "web.example.com"}
    )
    assert host["added"] is True and host["record_id"].startswith("hosts/")
    assert host["deduplicated"] is False
    port = await state_tool.dispatch(
        "state_add_port",
        {"host": "192.0.2.10", "port": 80, "service": "http", "product": "Apache"},
    )
    assert port["added"] is True and port["record_id"].startswith("ports/")
    vuln = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10",
            "kind": "config",
            "title": "XML-RPC 接口暴露",
            "evidence_refs": ["outputs/wpscan-manual.txt"],
            "confidence": "medium",
            "reproduction": "curl http://192.0.2.10/xmlrpc.php",
        },
    )
    assert vuln["added"] is True and vuln["record_id"].startswith("vulns/")
    cred = await state_tool.dispatch(
        "state_add_cred",
        {
            "host": "192.0.2.10",
            "username": "wp-admin",
            "secret": TEST_SECRET,
            "evidence_refs": ["outputs/wpscan-manual.txt"],
        },
    )
    assert cred["added"] is True and cred["record_id"].startswith("creds/")
    # 红线:工具返回不得含 secret 原文(掩码形态可给)
    assert TEST_SECRET not in json.dumps(cred, ensure_ascii=False)
    assert cred["secret"] == mask_secret(TEST_SECRET)

    vulns = await state_tool.dispatch(
        "state_query", {"kind": "vulns", "filters": {"host_ip": "192.0.2.10"}}
    )
    row = vulns["rows"][0]
    assert row["title"] == "XML-RPC 接口暴露"
    assert row["source"] == "manual"  # 手工登记来源
    assert row["verification_status"] == "unverified"  # 默认:已登记未验证
    assert row["observed_at"]  # 默认当前 UTC ISO
    assert json.loads(row["evidence_refs"]) == ["outputs/wpscan-manual.txt"]
    assert row["evidence_path"] == "outputs/wpscan-manual.txt"  # legacy 列回填
    assert row["reproduction"] == "curl http://192.0.2.10/xmlrpc.php"
    creds = await state_tool.dispatch("state_query", {"kind": "creds"})
    wire = json.dumps(creds, ensure_ascii=False)
    assert TEST_SECRET not in wire  # LLM 视图掩码红线
    assert creds["rows"][0]["secret_masked"] is True

    report = build_report(state_tool._engagement.paths.root)
    assert "XML-RPC 接口暴露" in report  # 登记发现进报告
    assert "outputs/wpscan-manual.txt" in report
    assert TEST_SECRET in report  # 报告凭证全值契约不变


async def test_registration_dedup_union_refs(state_tool):
    """AC02:重复登记同一自然键 → 同一 record_id;证据 refs 并集追加不丢;
    既有字段不被 None 覆盖;verified 不被登记路径降级。"""
    outputs = state_tool._engagement.paths.outputs
    (outputs / "scan-a.log").write_text("TESTONLY A", encoding="utf-8")
    (outputs / "scan-b.log").write_text("TESTONLY B", encoding="utf-8")

    first = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10", "kind": "xss", "title": "反射型 XSS",
            "evidence_refs": ["outputs/scan-a.log"], "confidence": "medium",
        },
    )
    second = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10", "kind": "xss", "title": "反射型 XSS",
            "evidence_refs": ["outputs/scan-b.log", "outputs/scan-a.log"],
        },
    )
    assert first["deduplicated"] is False
    assert second["record_id"] == first["record_id"]  # 同一逻辑实体
    assert second["deduplicated"] is True
    rows = (await state_tool.dispatch("state_query", {"kind": "vulns"}))["rows"]
    assert len(rows) == 1  # 稳定去重
    assert json.loads(rows[0]["evidence_refs"]) == [
        "outputs/scan-a.log",
        "outputs/scan-b.log",
    ]  # 并集追加不丢,既有顺序在前
    assert rows[0]["confidence"] == "medium"  # 不被 None 覆盖

    c1 = await state_tool.dispatch(
        "state_add_cred",
        {
            "host": "192.0.2.10", "username": "admin", "secret": TEST_SECRET,
            "evidence_refs": ["outputs/scan-a.log"],
        },
    )
    c2 = await state_tool.dispatch(
        "state_add_cred",
        {
            "host": "192.0.2.10", "username": "admin", "secret": TEST_SECRET,
            "evidence_refs": ["outputs/scan-b.log"],
        },
    )
    assert c2["record_id"] == c1["record_id"] and c2["deduplicated"] is True
    crow = (await state_tool.dispatch("state_query", {"kind": "creds"}))["rows"][0]
    assert json.loads(crow["evidence_refs"]) == [
        "outputs/scan-a.log",
        "outputs/scan-b.log",
    ]

    h1 = await state_tool.dispatch("state_add_host", {"ip": "192.0.2.11"})
    h2 = await state_tool.dispatch(
        "state_add_host", {"ip": "192.0.2.11", "hostname": "web.example.com"}
    )
    assert h2["record_id"] == h1["record_id"] and h2["deduplicated"] is True
    p1 = await state_tool.dispatch(
        "state_add_port", {"host": "192.0.2.11", "port": 80}
    )
    p2 = await state_tool.dispatch(
        "state_add_port", {"host": "192.0.2.11", "port": 80, "service": "http"}
    )
    assert p2["record_id"] == p1["record_id"] and p2["deduplicated"] is True

    # verified 不被降级:模拟独立验证流程直接把行置 verified
    state_tool._index._conn.execute(
        "UPDATE vulns SET verification_status = 'verified' WHERE kind = 'xss'"
    )
    state_tool._index._conn.commit()
    third = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10", "kind": "xss", "title": "反射型 XSS",
            "verification_status": "unverified",
        },
    )
    assert third["deduplicated"] is True
    rows = (await state_tool.dispatch("state_query", {"kind": "vulns"}))["rows"]
    assert rows[0]["verification_status"] == "verified"  # 登记路径不降级


async def test_tools_reject_verified_status(state_tool):
    """决策 2:登记工具不接受 verified——模型自述不升级;索引层纵深同样拒绝。"""
    res = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10", "kind": "x", "title": "t",
            "verification_status": "verified",
        },
    )
    assert "error" in res and "verified" in res["error"]
    res = await state_tool.dispatch(
        "state_add_cred",
        {
            "host": "192.0.2.10", "username": "u", "secret": TEST_SECRET,
            "verification_status": "verified",
        },
    )
    assert "error" in res
    assert state_tool._index.counts()["vulns"] == 0  # 未写入
    assert state_tool._index.counts()["creds"] == 0
    # 索引层纵深防御:add_vuln/add_cred 直接传 verified 抛 ValueError
    with pytest.raises(ValueError, match="verified"):
        state_tool._index.add_vuln(
            "192.0.2.10", "x", "t", verification_status="verified"
        )
    with pytest.raises(ValueError, match="verified"):
        state_tool._index.add_cred(
            "192.0.2.10", "u", "s", verification_status="verified"
        )


async def test_evidence_refs_any_invalid_rejects_whole(state_tool):
    """AC03:evidence_refs 逐条校验,任一失败整体拒绝并在错误中指出哪条。"""
    outputs = state_tool._engagement.paths.outputs
    (outputs / "ok.log").write_text("TESTONLY", encoding="utf-8")
    res = await state_tool.dispatch(
        "state_add_vuln",
        {
            "host": "192.0.2.10", "kind": "x", "title": "t",
            "evidence_refs": ["outputs/ok.log", "../escape.txt"],
        },
    )
    assert "error" in res and "../escape.txt" in res["error"]  # 指出哪条
    assert state_tool._index.counts()["vulns"] == 0  # 整体拒绝:无半截登记

    res = await state_tool.dispatch(
        "state_add_cred",
        {
            "host": "192.0.2.10", "username": "u", "secret": TEST_SECRET,
            "evidence_refs": ["outputs/not-there.log"],
        },
    )
    assert "error" in res and "不存在" in res["error"]
    assert state_tool._index.counts()["creds"] == 0


# ================================================================
# R08-C:凭证掩码与权限钉(目录/库/审计链)
# ================================================================

async def test_credential_masking_and_permissions(state_tool):
    """AC05 + 规格 §1:缺元数据 cred 行掩码不泄漏原文;engagement 目录 0700、
    index.sqlite 0600、audit.jsonl 0600 权限钉(幂等,打开即钉)。"""
    engagement = state_tool._engagement
    mode = stat.S_IMODE(engagement.paths.root.stat().st_mode)
    assert mode == 0o700, f"engagement 目录应 0o700,实际 {mode:#o}"
    mode = stat.S_IMODE(engagement.paths.index_db.stat().st_mode)
    assert mode == 0o600, f"索引库应 0o600,实际 {mode:#o}"
    # AuditLog 打开后钉 0600(create 的空占位文件随 umask,打开才钉)
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.close()
    mode = stat.S_IMODE(engagement.paths.audit_jsonl.stat().st_mode)
    assert mode == 0o600, f"审计链应 0o600,实际 {mode:#o}"

    # 缺元数据(source/evidence_refs/observed_at 皆 NULL)的 cred 行:
    # 掩码行为不变,元数据缺失不导致原文泄漏(AC05)
    state_tool._index.add_cred("192.0.2.10", "legacy", TEST_SECRET)
    response = await state_tool.dispatch("state_query", {"kind": "creds"})
    wire = json.dumps(response, ensure_ascii=False)
    assert TEST_SECRET not in wire
    row = response["rows"][0]
    assert row["secret"] == mask_secret(TEST_SECRET)
    assert row["secret_masked"] is True
    assert row["source"] is None
    assert row["evidence_refs"] is None


# ================================================================
# R08 评审收口(2026-10-11,两路对抗评审,无阻断;应修项逐条先红后绿)
# ================================================================

def test_pre_v3_backup_truncated_aborts_migration(tmp_path):
    """收口 1:既有备份不再「存在即信任」——截断备份(首次 copyfile 中途
    失败形态)重开时经读校验如实拒绝迁移,原库保持可读 v2 不动;清掉
    坏备份后重开自动重建并迁移成功。"""
    db = tmp_path / "index.sqlite"
    _make_v2_db(db)
    backup = tmp_path / "index.sqlite.pre-v3.bak"
    # 不足一个页(默认 4096)的截断:任何 schema/表读都 malformed,确定性失败
    backup.write_bytes(db.read_bytes()[:512])
    with pytest.raises(sqlite3.Error):
        Index(db)

    conn = sqlite3.connect(db)  # 迁移被中止:原库仍是可读 v2,旧事实不丢
    try:
        assert _meta_version(conn) == "2"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
        assert "verification_status" not in cols
        assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 1
    finally:
        conn.close()

    backup.unlink()  # 清掉坏备份:重开自动重建并迁移成功
    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # R34:v2 直升 v5
        assert index.query("vulns")["rows"][0]["title"] == "旧库匿名 FTP 可写"


def test_pre_v3_backup_repinned_and_revalidated(tmp_path):
    """收口 1 姊妹面:copyfile 完成后 chmod 前崩溃留 0644 备份(含完整
    凭证的库副本)——重开补钉 0600;可读备份照常沿用、不覆盖。"""
    db = tmp_path / "index.sqlite"
    _make_v2_db(db)
    backup = tmp_path / "index.sqlite.pre-v3.bak"
    shutil.copyfile(db, backup)  # 有效备份,权限 0644(模拟崩溃窗口)
    os.chmod(backup, 0o644)
    bak_bytes = backup.read_bytes()
    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # R34:v2 直升 v5
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600  # 早退路径补钉
    assert backup.read_bytes() == bak_bytes  # 不覆盖既有备份


async def test_evidence_ref_fifo_rejected_without_blocking(state_tool):
    """收口 2:FIFO 非常规文件——os.open 须 O_NONBLOCK,校验立即拒绝,
    不阻塞事件循环(评审实测 O_RDONLY 对 FIFO 无限阻塞,2s 不返回;
    engagement 内 FIFO 模型可自行 mkfifo 造出)。"""
    fifo = state_tool._engagement.paths.outputs / "pipe-evidence"
    os.mkfifo(fifo)
    res = await asyncio.wait_for(
        state_tool.dispatch("state_add_loot", {"path": "outputs/pipe-evidence"}),
        timeout=5,
    )
    assert res["added"] is False and "常规文件" in res["error"]
    res = await asyncio.wait_for(
        state_tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.10", "kind": "x", "title": "t",
                "evidence_refs": ["outputs/pipe-evidence"],
            },
        ),
        timeout=5,
    )
    assert "error" in res and "常规文件" in res["error"]
    assert state_tool._index.counts()["vulns"] == 0


async def test_evidence_ref_symlink_loop_returns_error(state_tool):
    """收口 3:符号链接环触发 resolve() RuntimeError——helper 转
    ValueError,保持「校验失败=error dict」契约,不逃逸成未处理异常。"""
    loop_a = state_tool._engagement.paths.outputs / "loop-a"
    loop_b = state_tool._engagement.paths.outputs / "loop-b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    res = await state_tool.dispatch("state_add_loot", {"path": "outputs/loop-a"})
    assert res["added"] is False and "loop-a" in res["error"]  # 指出哪条
    # 跨版本路径:3.12 resolve() 抛 RuntimeError 转「无法解析」;3.13 起
    # pathlib resolve() 对链接环放行,os.open 遇 ELOOP 转「不可打开」——
    # 两条路径都保持 error dict 契约(CI py3.13 双平台实证,2026-10-11)
    assert "无法解析" in res["error"] or "不可打开" in res["error"]


async def test_evidence_ref_stat_race_returns_error(state_tool, monkeypatch):
    """收口 3 姊妹面:open 后 stat 竞态(文件消失)抛 FileNotFoundError——
    同样转 ValueError 走 error dict 契约,指出替换/消失语义。"""
    target = state_tool._engagement.paths.outputs / "race.bin"
    target.write_text("TESTONLY", encoding="utf-8")
    resolved_target = target.resolve()
    real_stat = os.stat

    def vanishing_stat(path, *args, **kwargs):
        if Path(path) == resolved_target:
            raise FileNotFoundError("TESTONLY 模拟校验/打开间消失")
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", vanishing_stat)
    res = await state_tool.dispatch("state_add_loot", {"path": "outputs/race.bin"})
    assert res["added"] is False and "被替换" in res["error"]


def test_open_repins_directory_permissions(tmp_path, scope_file):
    """收口 4:Engagement.open 与 create 对称钉 0700(resume 主路径全走
    open;此前只 create 钉,注释/文档名实不符)。"""
    engagement = Engagement.create(
        tmp_path / "engagements",
        "权限对称",
        scope_path=scope_file,
        engagement_id="repin-eng",
    )
    root = engagement.paths.root
    os.chmod(root, 0o755)  # noqa: S103  # 测试故意置漂移权限以验证 open 钉正
    Engagement.open(root)
    mode = stat.S_IMODE(root.stat().st_mode)
    assert mode == 0o700, f"open 应钉正 0700,实际 {mode:#o}"


def test_index_chmod_failure_warns_not_blocks(tmp_path, monkeypatch, caplog):
    """收口 6(决策 9 钉住):索引库 chmod 失败只记 warning,不阻断打开。"""
    db = tmp_path / "index.sqlite"
    real_chmod = os.chmod

    def boom_chmod(path, mode, *args, **kwargs):
        if Path(path) == db:
            raise OSError(1, "TESTONLY 模拟 chmod 失败")
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", boom_chmod)
    with caplog.at_level(logging.WARNING, logger="foam.state.index"):
        with Index(db) as index:  # 不阻断:打开与读写照常
            index.upsert_host("192.0.2.10")
            assert index.counts()["hosts"] == 1
    assert any("0600" in r.message for r in caplog.records)


def test_audit_chmod_failure_warns_not_blocks(tmp_path, monkeypatch, caplog):
    """收口 6(决策 9 钉住):审计链 chmod 失败只记 warning,不阻断打开。"""
    path = tmp_path / "audit.jsonl"
    real_chmod = os.chmod

    def boom_chmod(p, mode, *args, **kwargs):
        if Path(p) == path:
            raise OSError(1, "TESTONLY 模拟 chmod 失败")
        return real_chmod(p, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", boom_chmod)
    with caplog.at_level(logging.WARNING, logger="foam.guard.audit"):
        audit = AuditLog(path)
        audit.append("TESTONLY_r08_chmod", {"note": "x"})  # 写入照常
        audit.close()
    assert any("0600" in r.message for r in caplog.records)
    assert "TESTONLY_r08_chmod" in path.read_text(encoding="utf-8")


def test_engagement_chmod_failure_warns_not_blocks(tmp_path, monkeypatch, caplog):
    """收口 6(决策 9 钉住):engagement 目录 chmod 失败只记 warning,
    不阻断 create/open。"""
    root = tmp_path / "engagements" / "chmod-eng"
    real_chmod = os.chmod

    def boom_chmod(path, mode, *args, **kwargs):
        if Path(path) == root:
            raise OSError(1, "TESTONLY 模拟 chmod 失败")
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", boom_chmod)
    with caplog.at_level(logging.WARNING, logger="foam.state.files"):
        engagement = Engagement.create(
            tmp_path / "engagements", "chmod 测试", engagement_id="chmod-eng"
        )
        assert engagement.paths.root.is_dir()  # 不阻断:目录与布局照常
        assert engagement.validate() == []
        Engagement.open(root)  # open 路径同样不阻断
    assert sum("0700" in r.message for r in caplog.records) == 2  # create+open


# ================================================================
# R09-A:schema v4(loot.sha256 登记时快照)迁移与登记语义
# ================================================================

#: v3(schema v3,R08 时代)的 DDL 冻结副本:模拟旧库/旧程序的行为面。
#: 手写冻结,不 import 现行 _DDL(与 _LEGACY_V1_DDL/_LEGACY_V2_DDL 同约定)。
_LEGACY_V3_DDL = """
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
    ts TEXT NOT NULL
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


def _make_v3_db(db_path: Path) -> None:
    """造一个 schema v3 旧库:冻结 v3 DDL + 一行无 sha256 的 loot 旧行。"""
    conn = sqlite3.connect(db_path)
    conn.executescript(_LEGACY_V3_DDL)
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '3')")
    conn.execute(
        "INSERT INTO loot(path, kind, note, size_bytes, ts) "
        "VALUES ('loot/legacy-dump.txt', 'dump', 'TESTONLY 旧登记', 7, "
        "'2026-10-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()


def test_schema_v4_fresh_db(tmp_path):
    """新库直接建最新 schema:loot 增 sha256 列,meta=当前版本,无迁移备份。

    R34 注记:版本钉 v4→v5,新库一次成型无历史迁移备份。
    """
    from foam.state.index import SCHEMA_VERSION

    with Index(tmp_path / "index.sqlite") as index:
        assert SCHEMA_VERSION == 5
        assert _meta_version(index._conn) == "5"
        loot_cols = {
            row[1] for row in index._conn.execute("PRAGMA table_info(loot)")
        }
        assert "sha256" in loot_cols
        index.add_loot("loot/x.bin", kind="dump", size_bytes=1, sha256="ab" * 32)
    assert not (tmp_path / "index.sqlite.pre-v3.bak").exists()
    assert not (tmp_path / "index.sqlite.pre-v4.bak").exists()


def test_schema_v3_db_upgraded_on_open(tmp_path):
    """AC 迁移:v3 旧库打开自动补 loot.sha256 升 v4;旧行 sha256 为 NULL
    (登记时无快照,无从判断,不臆造);迁移前一次性备份 pre-v4.bak(可读、
    保持 v3、重开不覆盖)。"""
    db = tmp_path / "index.sqlite"
    _make_v3_db(db)

    with Index(db) as index:
        assert _meta_version(index._conn) == "5"  # 版本已升(R34:v3 直升 v5)
        row = index.query("loot")["rows"][0]  # 旧行原样可读,hash 为 NULL
        assert row["path"] == "loot/legacy-dump.txt"
        assert row["sha256"] is None
        assert row["size_bytes"] == 7
        index.add_loot("loot/new.bin", kind="key", size_bytes=2, sha256="cd" * 32)
        assert index.counts()["loot"] == 2

    backup = tmp_path / "index.sqlite.pre-v4.bak"
    assert backup.is_file()
    bak_bytes = backup.read_bytes()
    conn = sqlite3.connect(backup)  # 备份可读,且保持迁移前(v3)状态
    try:
        assert _meta_version(conn) == "3"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(loot)")}
        assert "sha256" not in cols
        assert conn.execute("SELECT COUNT(*) FROM loot").fetchone()[0] == 1
    finally:
        conn.close()

    with Index(db):  # 再打开:备份不被覆盖(保留最初升级前状态)
        pass
    assert backup.read_bytes() == bak_bytes


def test_schema_v4_migration_failure_rolls_back_and_recovers(tmp_path, monkeypatch):
    """v4 迁移中途失败(注入非法列)→ 单事务回滚,原库保持可读 v3,
    备份已留;故障排除后重开自动重试成功,旧行不丢。"""
    import foam.state.index as index_module

    db = tmp_path / "index.sqlite"
    _make_v3_db(db)

    bad_columns = {
        table: list(cols)
        for table, cols in index_module._MIGRATION_V4_COLUMNS.items()
    }
    # SQLite 拒绝无常量默认的 NOT NULL 新列(语法级拒绝,与表内容无关)
    bad_columns["loot"].append(("r09_bogus", "TEXT NOT NULL"))
    monkeypatch.setattr(
        index_module,
        "_MIGRATION_V4_COLUMNS",
        {table: tuple(cols) for table, cols in bad_columns.items()},
    )
    with pytest.raises(sqlite3.Error):
        Index(db)

    conn = sqlite3.connect(db)  # 原库仍是可读的 v3:旧行不丢
    try:
        assert _meta_version(conn) == "3"
        cols = {r[1] for r in conn.execute("PRAGMA table_info(loot)")}
        assert "sha256" not in cols  # 回滚:半个列都没留下
        assert conn.execute("SELECT COUNT(*) FROM loot").fetchone()[0] == 1
    finally:
        conn.close()
    assert (tmp_path / "index.sqlite.pre-v4.bak").is_file()  # 备份在迁移前已留

    monkeypatch.undo()  # 故障排除:重开自动重试
    with Index(db) as index:
        assert _meta_version(index._conn) == "5"
        row = index.query("loot")["rows"][0]
        assert row["path"] == "loot/legacy-dump.txt"
        assert row["sha256"] is None


def test_v3_program_writes_v4_db_unaffected(tmp_path):
    """反向:v3 旧程序(模拟其 v3 DDL + INSERT OR IGNORE meta + 显式旧列名
    INSERT)写 v4 新库不受影响——loot.sha256 可空;版本号不被回退。"""
    db = tmp_path / "index.sqlite"
    with Index(db) as index:
        index.add_loot("loot/new.bin", kind="dump", size_bytes=3, sha256="ef" * 32)

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    conn.executescript(_LEGACY_V3_DDL)  # IF NOT EXISTS 幂等,不动新 schema
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '3')"
    )
    conn.execute(  # v3 程序显式旧列名 INSERT:新列走 NULL
        "INSERT INTO loot(path, kind, note, size_bytes, ts) "
        "VALUES ('loot/old.bin', 'key', 'TESTONLY 旧程序登记', 5, "
        "'2026-10-01T00:00:00+00:00')"
    )
    conn.commit()
    assert _meta_version(conn) == "5"  # 不回退新版本号
    row = conn.execute("SELECT * FROM loot WHERE path = 'loot/old.bin'").fetchone()
    assert row["sha256"] is None  # 旧程序登记:无快照
    conn.close()

    with Index(db) as index:  # 新程序再打开:两行都在,无二次迁移
        assert index.counts()["loot"] == 2
        assert not (tmp_path / "index.sqlite.pre-v4.bak").exists()


async def test_add_loot_registers_first_hash_snapshot(state_tool):
    """R09-A:state_add_loot 登记时快照——校验/哈希同一次打开,sha256 入库
    并随工具返回;登记尺寸语义不变。"""
    loot_file = state_tool._engagement.paths.loot / "snap.bin"
    payload = b"TESTONLY loot payload v1"
    loot_file.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()
    res = await state_tool.dispatch(
        "state_add_loot", {"path": "loot/snap.bin", "kind": "dump", "note": "首版"}
    )
    assert res["added"] is True
    assert res["sha256"] == expected
    assert res["size_bytes"] == len(payload)
    row = state_tool._index.query("loot")["rows"][0]
    assert row["sha256"] == expected


async def test_add_loot_reregister_keeps_first_snapshot(state_tool):
    """R09-A 登记语义钉死:登记后文件增长再登记——登记时快照**不被覆盖**,
    kind/note/size_bytes 既有更新语义不变(这正是快照价值的对照面)。"""
    loot_file = state_tool._engagement.paths.loot / "grow.bin"
    first = b"TESTONLY v1"
    loot_file.write_bytes(first)
    first_hash = hashlib.sha256(first).hexdigest()
    res = await state_tool.dispatch("state_add_loot", {"path": "loot/grow.bin"})
    assert res["sha256"] == first_hash

    grown = first + " 追加的第二段".encode()
    loot_file.write_bytes(grown)
    res = await state_tool.dispatch(
        "state_add_loot", {"path": "loot/grow.bin", "note": "更新备注"}
    )
    assert res["added"] is True
    row = state_tool._index.query("loot")["rows"][0]
    assert row["sha256"] == first_hash  # 首次登记快照不可覆盖
    assert row["note"] == "更新备注"  # 既有更新语义不变
    assert row["size_bytes"] == len(grown)


def test_add_loot_legacy_null_row_upgrades_on_reregister(tmp_path):
    """v3 旧行(sha256 NULL=无快照)重复登记时升级为有快照——NULL 不是
    快照,填入首个真实登记 hash 不算覆盖;此后快照即冻结。"""
    with Index(tmp_path / "index.sqlite") as index:
        index._conn.execute(
            "INSERT INTO loot(path, kind, note, size_bytes, ts) "
            "VALUES ('loot/old.bin', 'dump', NULL, 3, '2026-10-01T00:00:00+00:00')"
        )
        index._conn.commit()
        index.add_loot("loot/old.bin", size_bytes=3, sha256="aa" * 32)
        row = index.query("loot")["rows"][0]
        assert row["sha256"] == "aa" * 32  # NULL → 首个真实快照
        index.add_loot("loot/old.bin", size_bytes=9, sha256="bb" * 32)
        row = index.query("loot")["rows"][0]
        assert row["sha256"] == "aa" * 32  # 已冻结,不覆盖
        assert row["size_bytes"] == 9  # size 更新语义不变


# ================================================================ R33
# scratch/ 隔离临时工作区(兼容 R36 scratch/<agent_id>/ 与旧目录零副作用)


def test_r33_create_provisions_main_scratch_and_layout_remains_compat(tmp_path):
    """新 engagement 幂等建 scratch/main/(0700),兼容 R36 按 agent_id 扩展,
    且 scratch 不列入 LAYOUT(旧目录零破坏)。"""
    import stat

    assert "scratch" not in LAYOUT
    eng = Engagement.create(
        tmp_path / "engagements",
        "R33 scratch test",
        engagement_id="r33-eng",
    )
    scratch_root = eng.paths.scratch
    main_dir = eng.paths.scratch_dir()
    assert scratch_root == eng.paths.root / "scratch"
    assert main_dir == scratch_root / "main"
    assert scratch_root.is_dir() and main_dir.is_dir()
    assert stat.S_IMODE(scratch_root.lstat().st_mode) == 0o700
    assert stat.S_IMODE(main_dir.lstat().st_mode) == 0o700

    # R36 扩展:按 agent_id 幂等建独立临时区,不抹已有文件
    sub_dir = eng.ensure_scratch_dir("recon-1")
    assert sub_dir == (scratch_root / "recon-1").resolve()
    assert stat.S_IMODE(sub_dir.lstat().st_mode) == 0o700
    marker = sub_dir / "probe.txt"
    marker.write_text("TESTONLY-keep", encoding="utf-8")
    assert eng.ensure_scratch_dir("recon-1") == sub_dir
    assert marker.read_text(encoding="utf-8") == "TESTONLY-keep"
    eng.close()


def test_r33_legacy_engagement_without_scratch_opens_and_validates_zero_side_effect(
    tmp_path,
):
    """旧无 scratch/ 的 engagement:open 与 validate 零副作用(不建 scratch/)。"""
    import shutil

    eng = Engagement.create(
        tmp_path / "engagements",
        "legacy without scratch",
        engagement_id="legacy-no-scratch",
    )
    shutil.rmtree(eng.paths.scratch)
    assert not eng.paths.scratch.exists()
    eng.close()

    reopened = Engagement.open(tmp_path / "engagements" / "legacy-no-scratch")
    assert reopened.validate() == []
    assert not reopened.paths.scratch.exists()
    reopened.close()


async def test_r33_scratch_rejects_traversal_and_symlink_escape(tmp_path):
    """scratch/ 严禁 agent_id 路径穿越或符号链接逃逸;界内 scratch 文件可作
    evidence_refs 或 state_add_loot 来源,界外一律拒绝。"""
    import shutil

    eng = Engagement.create(
        tmp_path / "engagements",
        "R33 traversal guard",
        engagement_id="r33-guard",
    )
    for bad in ("", ".", "..", "../escape", "a/b", r"a\b", ".hidden", "sub/../../x"):
        with pytest.raises(ValueError, match="agent_id"):
            eng.paths.scratch_dir(bad)
        with pytest.raises(ValueError, match="agent_id"):
            eng.ensure_scratch_dir(bad)

    outside = tmp_path / "outside-dir"
    outside.mkdir()
    outside_file = outside / "secret.txt"
    outside_file.write_text("TESTONLY-OUTSIDE", encoding="utf-8")

    # scratch/main 界内常规文件可作为 evidence_refs 与 state_add_loot 来源
    poc = eng.paths.scratch_dir("main") / "poc.txt"
    poc.write_text("TESTONLY-POC", encoding="utf-8")
    escape_link = eng.paths.scratch_dir("main") / "escape.txt"
    escape_link.symlink_to(outside_file)
    with StateTool(eng) as tool:
        ok_vuln = await tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.10",
                "kind": "sqli",
                "title": "TESTONLY scratch evidence",
                "evidence_refs": ["scratch/main/poc.txt"],
            },
        )
        assert ok_vuln["added"] is True
        bad_trav = await tool.dispatch(
            "state_add_vuln",
            {
                "host": "192.0.2.10",
                "kind": "sqli",
                "title": "TESTONLY escape",
                "evidence_refs": ["scratch/main/../../../outside-dir/secret.txt"],
            },
        )
        assert bad_trav["added"] is False
        bad_sym = await tool.dispatch(
            "state_add_loot", {"path": "scratch/main/escape.txt"}
        )
        assert bad_sym["added"] is False

    # 将 scratch/ 替换为指向外部的符号链接 -> ensure_scratch_dir 必须拒绝
    shutil.rmtree(eng.paths.scratch)
    eng.paths.scratch.symlink_to(outside)
    with pytest.raises(ValueError, match="符号链接|目录"):
        eng.ensure_scratch_dir("main")
    eng.close()
