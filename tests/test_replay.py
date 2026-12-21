"""WP-10 replay/report 测试。

- 验收 1:篡改 audit.jsonl 任意字节 → replay 报告断链位置(断点 seq),中止回放。
- 验收 2:合成 engagement 目录 → 报告含全部必备节(目标/范围/过程时间线/
  发现清单含证据路径/loot 清单/操作员插话记录),凭证为全值(LLM 视图才掩码)。
- 合成目录全部在 tmp_path;不碰仓库内真实 engagement。
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path

import pytest

from foam.agent.loop import KIND_RUN_FINISHED, KIND_RUN_STARTED
from foam.agent.scope_compiler import scope_event_payload
from foam.cli import main as cli_main
from foam.guard.audit import (
    KIND_EXEC_REQUEST,
    KIND_EXEC_RESULT_META,
    KIND_LLM_EXCHANGE_META,
    KIND_OPERATOR_INTERJECT,
    KIND_REFUSAL_DETECTED,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    KIND_SCOPE_UPDATED,
    KIND_SESSION_OP,
    KIND_SESSION_PROMPT,
    AuditLog,
    llm_meta,
    verify,
)
from foam.guard.scope import load_scope, parse_scope, scope_payload
from foam.replay import (
    ReportGenerationError,
    audit_stats,
    build_report,
    build_resume_briefing,
    find_chain_break,
    format_timeline,
    read_records,
    recover_objective,
    recover_scope_record,
    session_coverage,
    summarize_recent_rounds,
)
from foam.state.files import Engagement
from foam.state.index import Index

OBJECTIVE = "演练:侦察 127.0.0.1 并确认 80 端口"
SECRET_VALUE = "Sup3rSecret!"
MASKED_FORM = "Su********t!"  # mask_secret(SECRET_VALUE) 的形态,报告里不得出现


def make_engagement(tmp_path: Path, *, with_index: bool = True) -> Path:
    """合成一个完整 engagement:WP-06 布局 + 一条合法审计链 + 索引数据。"""
    engagement = Engagement.create(
        base_dir=tmp_path, objective=OBJECTIVE, engagement_id="eng-r"
    )
    scope = parse_scope("127.0.0.0/8\nlocalhost\n")
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "scopes/lab.scope"))
    audit.append(
        KIND_RUN_STARTED,
        {"objective": OBJECTIVE, "provider": "fake", "workdir": str(tmp_path)},
    )
    audit.append(
        KIND_LLM_EXCHANGE_META,
        llm_meta("p1", "r1", prompt_tokens=100, response_tokens=20),
    )
    audit.append(
        KIND_EXEC_REQUEST,
        {
            "command": "nmap -Pn --top-ports 100 127.0.0.1",
            "targets": ["127.0.0.1"],
            "decision": "allowed",
            "warnings": [],
        },
    )
    audit.append(
        KIND_EXEC_RESULT_META,
        {
            "job_id": "j-1",
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 42,
            "sha256": "cd" * 32,
            "output_path": "outputs/scan1.log",
            "total_bytes": 512,
        },
    )
    audit.append(
        KIND_OPERATOR_INTERJECT, {"text": "先看 80 端口的标题", "operator": "op1"}
    )
    audit.append(
        KIND_LLM_EXCHANGE_META,
        llm_meta("p2", "r2", prompt_tokens=200, response_tokens=30),
    )
    audit.append(
        KIND_RUN_FINISHED,
        {
            "status": "finished",
            "rounds": 2,
            "input_tokens": 300,
            "output_tokens": 50,
            "error": None,
            "final_text_sha256": "ab" * 32,
            "final_text_chars": 40,
        },
    )
    audit.close()

    if with_index:
        with Index(engagement.paths.index_db) as index:
            index.upsert_host("127.0.0.1", "localhost")
            index.upsert_port(
                "127.0.0.1", 80, service="http", product="nginx", version="1.25"
            )
            index.add_cred("127.0.0.1", "admin", SECRET_VALUE, source="config 泄漏")
            index.add_vuln(
                "127.0.0.1",
                "cve",
                "示例 CVE-2026-0001",
                evidence_path="outputs/scan1.log",
                confidence="high",
            )
            index.add_loot(
                "loot/flag.txt", kind="flag", note="演示战利品", size_bytes=18
            )
            index.add_note("第一天笔记:80 端口重点看")
    return engagement.paths.root


def tamper_line(root: Path, lineno: int, old: str, new: str) -> None:
    """等长替换审计链第 lineno 行(1 起)里的子串:JSON 仍合法,哈希不符。"""
    audit_path = root / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert old in lines[lineno - 1]
    lines[lineno - 1] = lines[lineno - 1].replace(old, new)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# replay:verify 先行,链断报断点 seq(验收 1)
# ---------------------------------------------------------------------------


def test_replay_clean_chain_prints_timeline(tmp_path, capsys):
    root = make_engagement(tmp_path)
    rc = cli_main(["replay", str(root)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "审计链完整" in out
    assert "nmap -Pn --top-ports 100 127.0.0.1" in out
    assert "[目标: 127.0.0.1]" in out
    assert "操作员插话:先看 80 端口的标题" in out
    assert "run 结束:finished,2 轮" in out


def test_replay_tampered_byte_reports_breakpoint_seq(tmp_path, capsys):
    """验收 1:改掉 seq 4(exec_request)命令的一个字符 → 报断点 seq=4,中止。"""
    root = make_engagement(tmp_path)
    tamper_line(root, 4, "nmap", "Xmap")
    assert not verify(root / "audit.jsonl")

    rc = cli_main(["replay", str(root)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "校验未通过" in captured.err
    assert "seq=4" in captured.err  # 断点位置明确
    assert "篡改" in captured.err
    assert "[replay]" not in captured.out  # 中止:不做时间线回放


def test_replay_deleted_record_reports_breakpoint(tmp_path, capsys):
    """删掉中间一条(seq 4)→ 断点报「应为 seq=4」(缺条)。"""
    root = make_engagement(tmp_path)
    audit_path = root / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    del lines[3]  # seq 4
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc = cli_main(["replay", str(root)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "校验未通过" in err
    assert "seq=4" in err  # 链上应为 seq=4


def test_replay_missing_audit_or_dir(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli_main(["replay", str(empty)]) == 2
    assert "audit.jsonl" in capsys.readouterr().err
    assert cli_main(["replay", str(tmp_path / "nope")]) == 2
    assert "不存在" in capsys.readouterr().err


def test_find_chain_break_stops_at_first(tmp_path):
    """多处篡改只报首个断点;find_chain_break 与 WP-02 verify 同语义。"""
    root = make_engagement(tmp_path)
    tamper_line(root, 4, "nmap", "Xmap")
    tamper_line(root, 6, "先看", "后看")
    brk = find_chain_break(root / "audit.jsonl")
    assert brk is not None
    assert brk.seq == 4
    assert brk.expected_seq == 4
    assert any("篡改" in reason for reason in brk.reasons)


# ---------------------------------------------------------------------------
# report:必备节快照(验收 2)
# ---------------------------------------------------------------------------


def test_report_contains_all_required_sections(tmp_path):
    root = make_engagement(tmp_path)
    text = build_report(root)

    # 头部与必备节
    assert text.startswith("# Engagement 报告:eng-r")
    assert "审计链:完整(8 条记录" in text
    assert "## 目标" in text and OBJECTIVE in text
    assert "## 范围(scope)" in text
    assert "scopes/lab.scope" in text and "127.0.0.0/8" in text
    assert "## 过程时间线" in text
    assert "nmap -Pn --top-ports 100 127.0.0.1" in text
    # 发现清单含证据路径
    assert "## 发现清单(漏洞)" in text
    assert "示例 CVE-2026-0001" in text
    assert "证据:outputs/scan1.log" in text
    # 凭证全值(WP-06 契约:报告导出可见;LLM 视图才掩码)
    assert "## 凭证(全值)" in text
    assert SECRET_VALUE in text
    assert MASKED_FORM not in text
    # loot 清单 / 插话记录 / 统计
    assert "## 战利品(loot)清单" in text
    assert "loot/flag.txt" in text and "演示战利品" in text
    assert "## 操作员插话记录" in text
    assert "先看 80 端口的标题" in text
    assert "## 统计" in text
    assert "命令 1 条" in text
    # 笔记节(有数据时)
    assert "第一天笔记:80 端口重点看" in text


def test_report_cli_writes_file(tmp_path, capsys):
    root = make_engagement(tmp_path)
    out_path = tmp_path / "report.md"
    rc = cli_main(["report", str(root), "--out", str(out_path)])
    assert rc == 0
    assert "已写入" in capsys.readouterr().out
    text = out_path.read_text(encoding="utf-8")
    assert "## 目标" in text and SECRET_VALUE in text


def test_report_legacy_dir_degrades(tmp_path):
    """无 engagement.json / index.sqlite 的 legacy 目录:降级标注,不炸。"""
    root = tmp_path / "legacy"
    root.mkdir()
    audit = AuditLog(root / "audit.jsonl")
    scope = parse_scope("127.0.0.0/8\n")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "scopes/lab.scope"))
    audit.append(
        KIND_RUN_STARTED,
        {"objective": "旧目录目标", "provider": "fake", "workdir": str(root)},
    )
    audit.close()

    text = build_report(root)
    assert "(无 engagement.json)" in text
    assert "旧目录目标" in text  # objective 从审计链恢复
    assert "scopes/lab.scope" in text  # scope 从审计链恢复
    assert "索引库 index.sqlite 缺失" in text
    assert "(全程无操作员插话)" in text


def test_report_broken_chain_marks_integrity(tmp_path):
    root = make_engagement(tmp_path)
    tamper_line(root, 4, "nmap", "Xmap")
    text = build_report(root)
    assert "校验未通过" in text
    assert "无时间线" in text  # 链不可信则时间线略去


# ---------------------------------------------------------------------------
# resume 简报(replay.py 的恢复面单元)
# ---------------------------------------------------------------------------


def test_resume_helpers(tmp_path):
    root = make_engagement(tmp_path)
    records = read_records(root / "audit.jsonl")

    assert recover_objective(records) == OBJECTIVE
    scope_record = recover_scope_record(records)
    assert scope_record["source"] == "scopes/lab.scope"
    assert scope_record["cidrs"] == ["127.0.0.0/8"]

    briefing = build_resume_briefing(records, recent_rounds=2)
    assert "恢复自历史审计链" in briefing
    assert "run 1 次" in briefing and "LLM 交换 2 轮" in briefing
    assert "nmap -Pn --top-ports 100 127.0.0.1" in briefing  # 最近 2 轮窗口含命令
    assert "先看 80 端口的标题" in briefing

    # 最近 1 轮窗口:只有第二条 LLM 交换之后的事件(run_finished)
    briefing_one = build_resume_briefing(records, recent_rounds=1)
    assert "run 结束" in briefing_one
    assert "nmap -Pn" not in briefing_one  # 第一轮的动作在窗口外


# ---------------------------------------------------------------------------
# WP-14a:recover_scope_record 三 kind 归一化(验收 8,T2+)
# ---------------------------------------------------------------------------


def _make_chain(tmp_path: Path, entries: list[tuple[str, dict]]) -> list[dict]:
    audit = AuditLog(tmp_path / "audit.jsonl")
    for kind, payload in entries:
        audit.append(kind, payload)
    audit.close()
    return read_records(tmp_path / "audit.jsonl")


def _nl_payload(scope_text: str, path: str, sha: str, **extra) -> dict:
    return scope_event_payload(
        parse_scope(scope_text),
        source="nl",
        path=path,
        canonical_sha256=sha,
        nl_text="NL 描述",
        compile_attempts=1,
        **extra,
    )


def test_recover_scope_record_normalizes_confirmed_only_chain(tmp_path):
    """仅含 scope_confirmed(无 scope_loaded)的链 → D13 映射输出。"""
    payload = _nl_payload(
        "192.0.2.0/24\nlab.example.com\n", "/eng/demo/scope.confirmed", "ab" * 32
    )
    records = _make_chain(tmp_path, [(KIND_SCOPE_CONFIRMED, payload)])
    record = recover_scope_record(records)
    assert record["source"] == "/eng/demo/scope.confirmed"  # payload path → source
    assert record["origin"] == "nl"  # payload source(file|nl)→ origin
    # 四键摘要逐键相等 + canonical_sha256 透传
    for key in ("cidrs", "hosts", "wildcards", "url_prefixes"):
        assert record[key] == payload[key]
    assert record["canonical_sha256"] == "ab" * 32


def test_recover_scope_record_normalizes_updated_only_chain(tmp_path):
    payload = _nl_payload(
        "198.51.100.0/24\n",
        "/eng/demo/scope.confirmed",
        "cd" * 32,
        old_sha256="ab" * 32,
    )
    records = _make_chain(tmp_path, [(KIND_SCOPE_UPDATED, payload)])
    record = recover_scope_record(records)
    assert record["source"] == "/eng/demo/scope.confirmed"
    assert record["origin"] == "nl"
    assert record["cidrs"] == ["198.51.100.0/24"]
    assert record["canonical_sha256"] == "cd" * 32


def test_recover_scope_record_mixed_chain_takes_last(tmp_path):
    """混合三 kind 链取链上最后一条。"""
    scope = parse_scope("127.0.0.0/8\n")
    loaded = scope_payload(scope, "scopes/lab.scope")
    confirmed = _nl_payload("192.0.2.0/24\n", "/eng/x/scope.confirmed", "ab" * 32)
    updated = _nl_payload(
        "198.51.100.0/24\n", "/eng/x/scope.confirmed", "cd" * 32, old_sha256="ab" * 32
    )
    records = _make_chain(
        tmp_path,
        [
            (KIND_SCOPE_LOADED, loaded),
            (KIND_SCOPE_CONFIRMED, confirmed),
            (KIND_SCOPE_UPDATED, updated),
        ],
    )
    record = recover_scope_record(records)
    assert record["canonical_sha256"] == "cd" * 32  # 最后一条(scope_updated)
    assert record["origin"] == "nl"

    # 反向:scope_loaded 在最后 → payload 原样(既有行为,无 origin 键)
    records = _make_chain(
        tmp_path, [(KIND_SCOPE_CONFIRMED, confirmed), (KIND_SCOPE_LOADED, loaded)]
    )
    record = recover_scope_record(records)
    assert record == loaded
    assert "origin" not in record


def test_recover_scope_record_legacy_loaded_only_unchanged(tmp_path):
    """纯 scope_loaded 旧链行为不变。"""
    root = make_engagement(tmp_path)
    records = read_records(root / "audit.jsonl")
    record = recover_scope_record(records)
    assert record["source"] == "scopes/lab.scope"
    assert record["cidrs"] == ["127.0.0.0/8"]
    assert "origin" not in record


def test_normalized_record_feeds_resolve_scope_logic(tmp_path):
    """验收 8 消费面:归一化记录键集满足 cli.py:739-748——source 可作文件
    路径打开、四键可逐键比对(模拟 _resolve_scope 比对逻辑;纯链 e2e 归 14b)。"""
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    canonical = "192.0.2.0/24\nlab.example.com\n"
    confirmed = eng_dir / "scope.confirmed"
    confirmed.write_text(canonical, encoding="utf-8")
    sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    payload = _nl_payload(canonical, str(confirmed.resolve()), sha)
    records = _make_chain(tmp_path, [(KIND_SCOPE_CONFIRMED, payload)])

    record = recover_scope_record(records)
    # 以下逐行模拟 cli.py:739-748 的比对逻辑(零适配消费断言)
    path = Path(str(record.get("source") or ""))
    assert path.is_file()
    summary = load_scope(path).summary()
    mismatched = [
        key
        for key in ("cidrs", "hosts", "wildcards", "url_prefixes")
        if summary[key] != list(record.get(key) or [])
    ]
    assert mismatched == []


# ---------------------------------------------------------------------------
# WP-14a:audit_stats refusals 计数与报告展示(验收 5)/ interesting 集(验收 6)
# ---------------------------------------------------------------------------


def test_audit_stats_counts_refusals_and_report_shows(tmp_path):
    root = make_engagement(tmp_path)
    audit = AuditLog(root / "audit.jsonl")
    for round_no in (1, 2):
        audit.append(
            KIND_REFUSAL_DETECTED,
            {"round": round_no, "text_sha256": "ab" * 32, "patterns": ["无法协助"]},
        )
    audit.close()
    assert verify(root / "audit.jsonl")

    records = read_records(root / "audit.jsonl")
    stats = audit_stats(records)
    assert stats["refusals"] == 2
    assert "拒答 2 次" in build_report(root)


def test_audit_stats_legacy_chain_refusals_zero(tmp_path):
    """旧链(无新 kind)stats/replay 行为不变:refusals=0,不炸。"""
    root = make_engagement(tmp_path)
    records = read_records(root / "audit.jsonl")
    assert audit_stats(records)["refusals"] == 0
    report = build_report(root)
    assert "拒答 0 次" in report
    assert "审计链:完整(8 条记录" in report  # 旧断言面不变


def test_resume_briefing_shows_scope_updated(tmp_path):
    """验收 6(总纲 15):interesting 集含 scope_updated,简报出现变更行
    (format_record 通用兜底格式,不新设专用格式)。"""
    root = make_engagement(tmp_path)
    audit = AuditLog(root / "audit.jsonl")
    audit.append(
        KIND_LLM_EXCHANGE_META,
        llm_meta("p3", "r3", prompt_tokens=10, response_tokens=5),
    )
    audit.append(
        KIND_SCOPE_UPDATED,
        _nl_payload(
            "198.51.100.0/24\n",
            "/eng/x/scope.confirmed",
            "cd" * 32,
            old_sha256="ab" * 32,
        ),
    )
    audit.close()

    records = read_records(root / "audit.jsonl")
    lines = summarize_recent_rounds(records, 2)
    scope_lines = [line for line in lines if "scope_updated" in line]
    assert len(scope_lines) == 1
    assert scope_lines[0].startswith("- [seq ")  # 通用兜底:kind + payload 摘要
    assert "198.51.100.0/24" in scope_lines[0]

    briefing = build_resume_briefing(records, recent_rounds=2)
    assert "scope_updated" in briefing


def test_resume_briefing_without_scope_updated_unchanged(tmp_path):
    """无 scope_updated 的旧链简报行为不变。"""
    root = make_engagement(tmp_path)
    records = read_records(root / "audit.jsonl")
    briefing = build_resume_briefing(records, recent_rounds=2)
    assert "scope_updated" not in briefing
    assert "nmap -Pn --top-ports 100 127.0.0.1" in briefing  # 原有内容照常


# ---------------------------------------------------------------------------
# R04-A:报告全量分页与真实统计(E05 回归)
# ---------------------------------------------------------------------------

_R04_KINDS = ("hosts", "ports", "creds", "vulns", "loot", "notes")
_R04_TIERS = (0, 1, 500, 501, 1001)
# 文档保留网段(RFC 5737 三个 + RFC 5771 MCAST-TEST-NET),1001 条也够独立。
_R04_DOC_NETS = ("192.0.2", "198.51.100", "203.0.113", "233.252.0")
# 固定同一时间戳:loot/notes 全量 ts 并列,检验分页排序的确定性。
_R04_TS = "2026-10-06T00:00:00+00:00"


def _r04_token(kind: str, i: int) -> str:
    return f"TESTONLY-r04-{kind}-{i:04d}"


def _r04_doc_ip(i: int) -> str:
    return f"{_R04_DOC_NETS[i // 254]}.{i % 254 + 1}"


def bulk_insert_rows(index: Index, kind: str, n: int) -> dict[str, int]:
    """R04 测试专用批量入库:单显式事务直写 index 连接(R04.md §7 记录的
    test-only 例外——1001 行走公共 API 逐行 commit 会拖慢矩阵;生产代码不动)。

    返回六表预期行数(ports/creds/vulns 会带出一个辅助 host)。除
    hosts/ports(报告仅统计行)外,每行在正文可见字段嵌入唯一 token 供断言。
    数据刻意制造排序并列:ports 同端口 tcp/udp 成对、creds 同用户不同
    secret、vulns 同 kind 不同标题、loot/notes 全部同 ts。
    """
    expected = dict.fromkeys(_R04_KINDS, 0)
    expected[kind] = n
    statements: list[tuple[str, list[tuple]]] = []
    if kind == "hosts":
        statements.append((
            "INSERT INTO hosts(ip, hostname, first_seen, last_seen)"
            " VALUES (?, NULL, ?, ?)",
            [(_r04_doc_ip(i), _R04_TS, _R04_TS) for i in range(n)],
        ))
    elif kind == "ports":
        expected["hosts"] = 1
        statements.append((
            "INSERT INTO ports(host_id, port, proto) VALUES (?, ?, ?)",
            [(-1, i // 2 + 1, ("tcp", "udp")[i % 2]) for i in range(n)],
        ))
    elif kind == "creds":
        expected["hosts"] = 1
        statements.append((
            "INSERT INTO creds(host_id, username, secret, source, sensitive,"
            " first_seen) VALUES (?, ?, ?, 'TESTONLY-r04', 1, ?)",
            [(-1, f"user{i % 9}", _r04_token(kind, i), _R04_TS) for i in range(n)],
        ))
    elif kind == "vulns":
        expected["hosts"] = 1
        statements.append((
            "INSERT INTO vulns(host_id, kind, title, confidence, first_seen)"
            " VALUES (?, ?, ?, 'low', ?)",
            [
                (-1, ("cve", "config", "weak")[i % 3], _r04_token(kind, i), _R04_TS)
                for i in range(n)
            ],
        ))
    elif kind == "loot":
        statements.append((
            "INSERT INTO loot(path, kind, note, size_bytes, ts)"
            " VALUES (?, 'flag', NULL, ?, ?)",
            [
                (f"loot/{_r04_token(kind, i)}.txt", i, _R04_TS)
                for i in range(n)
            ],
        ))
    else:  # notes
        statements.append((
            "INSERT INTO notes(ts, text) VALUES (?, ?)",
            [(_R04_TS, f"第 {_r04_token(kind, i)} 条") for i in range(n)],
        ))

    conn = index._conn
    prior = conn.isolation_level
    conn.isolation_level = None  # 显式事务控制(测试专用)
    try:
        conn.execute("BEGIN")
        host_id = -1
        if kind in ("ports", "creds", "vulns"):
            cursor = conn.execute(
                "INSERT INTO hosts(ip, hostname, first_seen, last_seen)"
                " VALUES (?, NULL, ?, ?)",
                (_r04_doc_ip(0), _R04_TS, _R04_TS),
            )
            host_id = int(cursor.lastrowid)
        for sql, rows in statements:
            if host_id != -1:
                rows = [(host_id, *rest) for _, *rest in rows]
            conn.executemany(sql, rows)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.isolation_level = prior
    return expected


@pytest.mark.parametrize("kind", _R04_KINDS)
@pytest.mark.parametrize("n", _R04_TIERS)
def test_report_all_pages(tmp_path, kind, n):
    """R04-AC01/02/03:六类数据各 0/1/500/501/1001 条——报告正文首末齐全、
    唯一 token 数 == 入库数(不重不漏),统计行 == 六表真实行数。

    期望值全部来自 fixture 自身(token 清单与预期计数),不经被测分页逻辑推算。
    """
    root = make_engagement(tmp_path, with_index=False)
    with Index(root / "index.sqlite") as index:
        expected = bulk_insert_rows(index, kind, n)

    text = build_report(root)

    # 统计行:- 索引库:hosts H / ports P / ...(AC03:数值 = 六表真实行数)
    match = re.search(r"^- 索引库:(.+)$", text, re.MULTILINE)
    assert match, "统计行缺失"
    stats = {k: int(v) for k, v in re.findall(r"(\w+) (\d+)", match.group(1))}
    assert stats == expected

    if kind in ("hosts", "ports"):
        return  # hosts/ports 仅统计行,报告结构不变(R04 D6)
    # AC01/02:正文渲染的 token 多重集 == 入库 token 集——不重、不漏,
    # 首条与末条(501/1001 档旧实现静默丢弃处)天然在内,另显式断言。
    rendered = sorted(re.findall(rf"TESTONLY-r04-{kind}-(\d{{4}})", text))
    assert rendered == [f"{i:04d}" for i in range(n)]
    if n:
        assert _r04_token(kind, 0) in text  # 首条
        assert _r04_token(kind, n - 1) in text  # 末条


# ---------------------------------------------------------------------------
# R04-B:一致读快照(并发写入拒绝 / 空页报错)
# ---------------------------------------------------------------------------


def test_report_concurrent_write_during_pagination(tmp_path, monkeypatch):
    """R04-AC04:分页中途并发写入——常驻写者的 COMMIT 被 SQLITE_BUSY 明确
    拒绝,报告仍对应同一个快照(旧行齐全、新行不出现);快照结束写入恢复。"""
    root = make_engagement(tmp_path, with_index=False)
    db_path = root / "index.sqlite"
    with Index(db_path) as index:
        bulk_insert_rows(index, "notes", 600)  # 两页:500 + 100
    # 模拟生产常驻写者:快照前已建连(如 StateTool/Engagement.index);
    # timeout 调小只为测试提速,拒绝语义与默认 5.0s 相同(R04.md §7)。
    writer = Index(db_path, timeout=0.2)

    outcome: dict[str, str | None] = {}

    class MidWriteIndex(Index):
        """测试钩子:notes 首页返回后,经常驻写者连接尝试写入一条新笔记。"""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._fired = False

        def query(self, kind, *args, **kwargs):
            page = super().query(kind, *args, **kwargs)
            if kind == "notes" and not self._fired:
                self._fired = True
                try:
                    writer.add_note("TESTONLY-r04-midwrite 新笔记")
                except sqlite3.OperationalError as exc:
                    outcome["refused"] = str(exc)
                else:
                    outcome["refused"] = None
            return page

    try:
        monkeypatch.setattr("foam.replay.Index", MidWriteIndex)
        text = build_report(root)

        # 写者被明确拒绝:读者快照持 SHARED,写者 COMMIT 的 busy 重试
        # 耗尽(ROLLBACK 瞬时清理,不碰 db 文件)——R04.md §7 行为注记。
        assert outcome["refused"] is not None
        assert "locked" in outcome["refused"]
        writer._conn.rollback()
        # 报告一致:600 条旧笔记不重不漏,快照期间的新笔记不出现
        rendered = sorted(re.findall(r"TESTONLY-r04-notes-(\d{4})", text))
        assert rendered == [f"{i:04d}" for i in range(600)]
        assert "TESTONLY-r04-midwrite" not in text
        # 快照结束后写入恢复可用(拒绝是快照期的,不是持久损坏)
        writer.add_note("TESTONLY-r04-midwrite 新笔记")
        assert writer.counts()["notes"] == 601
    finally:
        writer.close()


def test_report_empty_page_with_unexhausted_total_raises(tmp_path, monkeypatch):
    """R04-B:total 未耗尽却返回空页 → 明确报错,不死循环、不静默截断。
    用违反契约的 query stub(恒空页但 total>0)证明循环立即终止。"""
    root = make_engagement(tmp_path, with_index=False)
    calls = 0

    class EmptyPageIndex:
        def __init__(self, _db_path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def snapshot(self):
            return self  # 复用上面的 __enter__/__exit__

        def query(self, kind, *args, **kwargs):
            nonlocal calls
            calls += 1
            return {
                "kind": kind,
                "total": 100,
                "count": 0,
                "truncated": True,
                "rows": [],
            }

    monkeypatch.setattr("foam.replay.Index", EmptyPageIndex)
    with pytest.raises(ReportGenerationError, match="空页"):
        build_report(root)
    assert calls == 1  # 首页即空且 total 未耗尽 → 立即报错,循环不挂


# ---------------------------------------------------------------------------
# R07-C:回放兼容——session_coverage(legacy/tracked)、时间线与统计
# ---------------------------------------------------------------------------


def test_legacy_session_coverage(tmp_path):
    """R07-AC05:旧链(无 session_* kind)回放不炸、标 legacy 而非「0 会话」。"""
    root = make_engagement(tmp_path)
    records = read_records(root / "audit.jsonl")
    assert verify(root / "audit.jsonl")
    assert session_coverage(records) == "legacy"
    stats = audit_stats(records)
    assert stats["session_ops"] == 0
    assert stats["session_prompts"] == 0
    assert not any(key.startswith("session_op:") for key in stats)
    lines = format_timeline(records)  # 旧链回放不炸
    assert len(lines) == len(records)
    report = build_report(root)
    assert "会话审计:legacy(无会话审计记录)" in report
    assert "审计链:完整(8 条记录" in report  # 旧断言面不变


def test_session_chain_replay_and_stats(tmp_path):
    """R07:含 session_op/session_prompt 的链——时间线可读、统计逐条对应
    (一条=一次操作)、coverage=tracked、报告展示计数与分解。"""
    root = make_engagement(tmp_path)
    audit = AuditLog(root / "audit.jsonl")  # 在真链上续写
    base = {
        "run_id": "r07test00001",
        "session_id": "s-0123456789",
        "ended_at": "2026-10-09T00:00:01+00:00",
    }
    audit.append(
        KIND_SESSION_OP,
        {
            **base,
            "op_id": "op0000000000a1",
            "call_id": "tc-1",
            "op": "session_open",
            "outcome": "ok",
            "duration_ms": 152,
            "command": "cat",
        },
    )
    audit.append(
        KIND_SESSION_PROMPT,
        {
            "run_id": "r07test00001",
            "session_id": "s-0123456789",
            "pattern_kind": "password",
            "transcript_offset": 128,
            "prompt_text": "Password:",
            "hint": "TESTONLY 合成提示",
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            **base,
            "op_id": "op0000000000a2",
            "call_id": "tc-2",
            "op": "session_send",
            "outcome": "ok",
            "duration_ms": 1,
            "bytes": 20,  # AC04:只记字节数
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            **base,
            "op_id": "op0000000000a3",
            "call_id": "tc-3",
            "op": "session_read",
            "outcome": "ok",
            "duration_ms": 3,
            "new_bytes": 64,
            "cursor": 64,
            "has_more": False,
            "matched": None,
            "timed_out": False,
            "events_drained": 1,
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            **base,
            "op_id": "op0000000000a4",
            "call_id": "tc-4",
            "op": "session_read",
            "outcome": "cancelled",
            "duration_ms": 8000,
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            "op_id": "op0000000000a5",
            "run_id": "r07test00001",
            "call_id": "tc-5",
            "op": "session_close",
            "session_id": "s-ffffffff99",
            "outcome": "error",
            "duration_ms": 0,
            "ended_at": "2026-10-09T00:00:09+00:00",
            "error": "未知 session_id: 's-ffffffff99'",
        },
    )
    audit.close()
    assert verify(root / "audit.jsonl")

    records = read_records(root / "audit.jsonl")
    assert session_coverage(records) == "tracked"
    stats = audit_stats(records)
    assert stats["session_ops"] == 5  # 一条记录 = 一次操作
    assert stats["session_prompts"] == 1
    assert stats["session_op:session_open:ok"] == 1
    assert stats["session_op:session_send:ok"] == 1
    assert stats["session_op:session_read:ok"] == 1
    assert stats["session_op:session_read:cancelled"] == 1
    assert stats["session_op:session_close:error"] == 1

    lines = format_timeline(records)
    op_lines = [line for line in lines if "会话操作" in line]
    assert len(op_lines) == 5
    assert any(
        "session_open" in line and "s-0123456789" in line and "ok" in line
        for line in op_lines
    )
    cancelled = [line for line in op_lines if "cancelled" in line]
    assert len(cancelled) == 1 and "session_read" in cancelled[0]
    errored = [line for line in op_lines if "error" in line]
    assert len(errored) == 1 and "未知 session_id" in errored[0]
    prompt_lines = [line for line in lines if "会话提示" in line]
    assert len(prompt_lines) == 1
    assert "password" in prompt_lines[0] and "@offset 128" in prompt_lines[0]

    report = build_report(root)
    assert "会话审计:tracked" in report
    assert "会话操作 5 次" in report
    assert "提示 1 次" in report
    assert "session_read cancelled 1" in report  # 分解行逐条对应


# ---------------------------------------------------------------------------
# R08-C:报告证据模型展示与脱敏分享视图
# ---------------------------------------------------------------------------


def test_report_vuln_evidence_model_display(tmp_path):
    """R08(决策 8):vulns 节增显示来源/验证状态/观测时间/证据 refs 逐条/
    复现步骤;缺字段显示「未标/unknown」不臆造;仅有 legacy
    evidence_path 的行保持旧「证据:」行格式。"""
    root = make_engagement(tmp_path)
    with Index(root / "index.sqlite") as index:
        index.add_vuln(
            "127.0.0.1",
            "config",
            "匿名 FTP 可写",
            evidence_refs=["outputs/ftp-a.log", "outputs/ftp-b.log"],
            source="manual",
            confidence="high",
            observed_at="2026-10-11T01:02:03+00:00",
            reproduction="ftp 192.0.2.10 匿名登录",
        )
        # v2 旧程序形态:显式旧列名 INSERT,新列走 DDL 默认(unknown)
        index._conn.execute(
            "INSERT INTO vulns(host_id, kind, title, first_seen) "
            "VALUES (1, 'cve', '旧程序裸行', '2026-09-01T00:00:00+00:00')"
        )
        index._conn.commit()

    text = build_report(root)
    # 证据模型行:逐条列出 refs,来源/验证状态/观测时间/复现齐全
    assert "匿名 FTP 可写" in text
    assert "来源:manual" in text
    assert "验证状态:unverified" in text
    assert "观测时间:2026-10-11T01:02:03+00:00" in text
    assert "  - 证据:\n    - outputs/ftp-a.log\n    - outputs/ftp-b.log" in text
    assert "复现:ftp 192.0.2.10 匿名登录" in text
    # 旧程序裸行:DDL 默认 unknown/缺失不臆造
    legacy = text.split("旧程序裸行", 1)[1].split("\n- ", 1)[0]
    assert "来源:未标" in legacy and "验证状态:unknown" in legacy
    assert "观测时间:未标" in legacy
    assert "(未登记证据路径)" in legacy
    # 既有 legacy 渲染保持(make_engagement 的 evidence_path 单行)
    assert "  - 证据:outputs/scan1.log" in text


def test_report_redacted_view_masks_creds_only(tmp_path):
    """R08-C(AC05/决策 8):redact=True 脱敏分享视图——凭证节标题与节首
    标识切换为分享口径、secret 全掩;其余章节与默认报告一致;默认全值
    契约不变(另由 test_report_contains_all_required_sections 钉死)。"""
    root = make_engagement(tmp_path)
    text = build_report(root, redact=True)
    assert "## 凭证(脱敏分享视图)" in text
    assert "## 凭证(全值)" not in text
    assert SECRET_VALUE not in text
    assert MASKED_FORM in text
    # 评审收口 5:节首标识须含「其余章节未脱敏」口径,消除「整篇可安全
    # 外发」的误读
    assert "其余章节未脱敏" in text
    # 其余章节不受影响
    assert "示例 CVE-2026-0001" in text
    assert "loot/flag.txt" in text
    assert "第一天笔记:80 端口重点看" in text

    default = build_report(root)  # 默认路径:全值红线契约不变
    assert "## 凭证(全值)" in default
    assert SECRET_VALUE in default
    assert MASKED_FORM not in default


# ---------------------------------------------------------------------------
# R14-D:能力失败与重复阻断统计
# ---------------------------------------------------------------------------


def test_audit_stats_counts_capability_failures_and_blocked():
    records = [
        {
            "kind": "exec_result_meta",
            "payload": {
                "tool": "nmap",
                "failure_category": "raw_socket",
                "failure_count": 1,
            },
        },
        {
            "kind": "exec_result_meta",
            "payload": {
                "tool": "nmap",
                "failure_category": "raw_socket",
                "failure_count": 2,
            },
        },
        {
            "kind": "loop_correction",
            "payload": {
                "reason": "capability_failure_retry_blocked",
                "tool": "nmap",
                "failure_category": "raw_socket",
                "failure_count": 2,
            },
        },
    ]
    stats = audit_stats(records)
    assert stats["capability_failures"] == 2
    assert stats["capability_retry_blocked"] == 1
    assert stats["capability_failure:nmap:raw_socket"] == 2
    assert stats["capability_retry_blocked:nmap:raw_socket"] == 1

    legacy = audit_stats([])
    assert legacy["capability_failures"] == 0
    assert legacy["capability_retry_blocked"] == 0
    assert not any(key.startswith("capability_failure:") for key in legacy)
    assert not any(key.startswith("capability_retry_blocked:") for key in legacy)


def test_format_record_renders_model_changed():
    from foam.guard.audit import KIND_MODEL_CHANGED
    from foam.replay import format_record

    line = format_record(
        {
            "seq": 3,
            "ts": "2026-11-24T00:00:00+00:00",
            "kind": KIND_MODEL_CHANGED,
            "payload": {
                "old_provider": "openai_compat",
                "old_model": "k3",
                "new_provider": "claude",
                "new_model": "claude-sonnet-5",
                "profile": "anthro",
            },
        }
    )
    assert "模型切换:openai_compat/k3 → claude/claude-sonnet-5 (profile=anthro)" in line


def test_r31_session_open_denied_replay_stats_and_verify(tmp_path, capsys):
    """R31-AC05:session_op(op="session_open", outcome="denied") 在 replay
    时间线渲染越界摘要、纳入 audit_stats 分解、报告可见,且 foam verify 正常通过。"""
    from foam.evidence import verify_engagement, write_manifest

    engagement = Engagement.create(
        base_dir=tmp_path, objective="R31 审计兼容", engagement_id="eng-r31"
    )
    root = engagement.paths.root
    scope = parse_scope("127.0.0.0/8\nlocalhost\n")
    audit = AuditLog(engagement.paths.audit_jsonl)
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "scopes/lab.scope"))
    audit.append(
        KIND_RUN_STARTED,
        {
            "objective": "R31 审计兼容",
            "provider": "fake",
            "workdir": str(root),
            "run_id": "r31run000001",
            "guard_mode": "scope_guard",
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            "op_id": "op3100000001",
            "run_id": "r31run000001",
            "call_id": "tc-1",
            "op": "session_open",
            "session_id": None,
            "outcome": "denied",
            "duration_ms": 0,
            "ended_at": "2026-12-17T00:00:01+00:00",
            "command": "ssh root@198.51.100.9",
            "violations": ["198.51.100.9"],
            "error": "denied_by_scope_guard",
        },
    )
    audit.append(
        KIND_SESSION_OP,
        {
            "op_id": "op3100000002",
            "run_id": "r31run000001",
            "call_id": "tc-2",
            "op": "session_open",
            "session_id": None,
            "outcome": "denied",
            "duration_ms": 0,
            "ended_at": "2026-12-17T00:00:02+00:00",
            "command": "ssh 'unclosed",
            "violations": [],
            "error": "denied_by_scope_guard",
        },
    )
    audit.append(
        KIND_RUN_FINISHED,
        {
            "run_id": "r31run000001",
            "status": "finished",
            "rounds": 2,
            "input_tokens": 10,
            "output_tokens": 5,
        },
    )
    audit.close()

    assert verify(engagement.paths.audit_jsonl)
    records = read_records(engagement.paths.audit_jsonl)
    assert session_coverage(records) == "tracked"

    stats = audit_stats(records)
    assert stats["session_ops"] == 2
    assert stats["session_op:session_open:denied"] == 2
    assert stats["commands"] == 0
    assert stats["denied"] == 0  # 不伪造 exec_denied

    lines = format_timeline(records)
    op_lines = [line for line in lines if "会话操作:" in line]
    assert len(op_lines) == 2
    assert "session_open" in op_lines[0]
    assert "denied" in op_lines[0]
    assert "护栏拒绝:ssh root@198.51.100.9" in op_lines[0]
    assert "[越界: 198.51.100.9]" in op_lines[0]
    assert "护栏拒绝:ssh 'unclosed" in op_lines[1]
    assert "[denied_by_scope_guard]" in op_lines[1]

    report = build_report(root)
    assert "会话审计:tracked(会话操作 2 次 / 提示 0 次)" in report
    assert "session_open denied 2" in report
    assert "护栏拒绝:ssh root@198.51.100.9" in report

    write_manifest(root)
    vresult = verify_engagement(root)
    assert vresult.overall == "pass"
    assert cli_main(["replay", str(root)]) == 0
    replay_out = capsys.readouterr().out
    assert "护栏拒绝:ssh root@198.51.100.9  [越界: 198.51.100.9]" in replay_out
    assert cli_main(["verify", str(root)]) == 0
    verify_out = capsys.readouterr().out
    assert "会话审计 tracked" in verify_out


def test_r30a_format_record_renders_callback_ports_authorized(tmp_path):
    from foam.guard.audit import KIND_CALLBACK_PORTS_AUTHORIZED, KNOWN_KINDS
    from foam.replay import format_record

    assert KIND_CALLBACK_PORTS_AUTHORIZED in KNOWN_KINDS
    audit_path = tmp_path / "audit.jsonl"
    with AuditLog(audit_path) as log:
        rec1 = log.append(
            KIND_CALLBACK_PORTS_AUTHORIZED,
            {
                "action": "authorized",
                "execution_mode": "protected",
                "boundary_id": "fb0123456789ab",
                "epoch": 1,
                "protocol": "tcp",
                "ports": [4444, 8000],
                "bound_cidrs": ["192.0.2.0/24"],
                "scope_digest": "ab" * 32,
                "source": "cli_flag",
                "operator": "cli",
            },
        )
        rec2 = log.append(
            KIND_CALLBACK_PORTS_AUTHORIZED,
            {
                "action": "revoked",
                "execution_mode": "protected",
                "boundary_id": "fb0123456789ab",
                "epoch": 2,
                "protocol": "tcp",
                "ports": [],
                "bound_cidrs": [],
                "scope_digest": "cd" * 32,
                "source": "scope_update",
                "operator": "alice",
            },
        )
    assert verify(audit_path)
    line1 = format_record(rec1)
    assert "受控回连端口" in line1
    assert "tcp:4444,8000" in line1
    assert "192.0.2.0/24" in line1
    line2 = format_record(rec2)
    assert "受控回连端口" in line2
    assert "revoked" in line2 or "已撤销" in line2


def test_r30b_replay_and_report_render_host_bindings_confirmed(tmp_path):
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED, KNOWN_KINDS
    from foam.replay import (
        build_report,
        format_record,
        recover_host_bindings_record,
    )

    assert KIND_HOST_BINDINGS_CONFIRMED in KNOWN_KINDS
    eng = Engagement.create(
        base_dir=tmp_path, objective="R30-B 审计回放", engagement_id="eng-r30b"
    )
    with AuditLog(eng.paths.audit_jsonl) as log:
        rec1 = log.append(
            KIND_HOST_BINDINGS_CONFIRMED,
            {
                "action": "confirmed",
                "execution_mode": "protected",
                "boundary_id": "fb0123456789ab",
                "epoch": 1,
                "scope_digest": "ab" * 32,
                "source": "cli_pin",
                "operator": "cli",
                "shared_host_risk_acknowledged": True,
                "bindings": [
                    {
                        "hostname": "app.example.com",
                        "ips": ["198.51.100.10"],
                        "cidrs": ["198.51.100.10/32"],
                        "binding_source": "cli_pin",
                        "resolved_at": "2026-12-21T02:00:00+00:00",
                    }
                ],
                "url_ip_hosts": [],
            },
        )
        rec2 = log.append(
            KIND_HOST_BINDINGS_CONFIRMED,
            {
                "action": "cleared",
                "execution_mode": "protected",
                "boundary_id": "fb0123456789ab",
                "epoch": 2,
                "scope_digest": "cd" * 32,
                "source": "scope_update",
                "operator": "alice",
                "shared_host_risk_acknowledged": True,
                "bindings": [],
                "url_ip_hosts": [],
            },
        )
    assert verify(eng.paths.audit_jsonl)
    line1 = format_record(rec1)
    assert "主机名固定 IP 绑定" in line1
    assert "app.example.com→198.51.100.10" in line1
    line2 = format_record(rec2)
    assert "主机名固定 IP 绑定" in line2
    assert "已清空" in line2 or "cleared" in line2

    recovered = recover_host_bindings_record([rec1])
    assert recovered is not None
    assert recovered["bindings"][0]["hostname"] == "app.example.com"

    eng2 = Engagement.create(
        base_dir=tmp_path, objective="R30-B 报告", engagement_id="eng-r30b-rep"
    )
    with AuditLog(eng2.paths.audit_jsonl) as log:
        log.append(KIND_HOST_BINDINGS_CONFIRMED, rec1["payload"])
    report = build_report(eng2.paths.root)
    assert "app.example.com" in report
    assert "198.51.100.10" in report
