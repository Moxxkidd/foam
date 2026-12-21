"""WP-11 任务一单测:解析层挂进 loop 的 run_command 结果钩子。

- fake 后端脚本化驱动(与 test_loop 同模式,自带一份保持自包含);
  run_command 的 dispatch 用注册表注入缝换成罐头结果(指向 tmp 落盘
  fixture 文件),不真跑 nmap——钩子逻辑与解析效果才是被测对象。
- 验收(任务一第 3 条):命中 → LLM 视图拿到解析 summary、索引
  hosts/ports 可查;未知工具命令零影响。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from collections import deque
from pathlib import Path
from types import SimpleNamespace

from foam.agent.backends.base import LLMBackend, Message, TextDelta, ToolCall, Usage
from foam.agent.loop import AgentLoop, ToolRegistry
from foam.agent.prompts import build_system_prompt
from foam.guard.audit import KIND_SCOPE_LOADED, AuditLog, verify
from foam.guard.scope import parse_scope, scope_payload
from foam.state.index import Index
from foam.tools.bash import TOOL_SCHEMAS, BashTool, JobExitEvent
from foam.tools.parse import maybe_parse

FIXTURES = Path(__file__).parent / "fixtures"
SCOPE_TEXT = "192.0.2.0/24\n"
NMAP_CMD = "nmap -sV 192.0.2.10 192.0.2.11"
CURL_CMD = "curl -s 192.0.2.10"
GENERIC_VIEW = "GENERIC_VIEW_MARKER:head+tail 通用截断视图原文"


class FakeBackend(LLMBackend):
    """脚本化后端:calls 记录每轮 messages。"""

    provider = "fake"

    def __init__(self, script=()):
        self._script = deque(script)
        self.calls: list[list[Message]] = []

    async def aclose(self) -> None:
        pass

    def chat(self, messages, tools=None):
        self.calls.append(list(messages))
        return self._stream()

    async def _stream(self):
        events = self._script.popleft() if self._script else [Usage(1, 1)]
        for event in events:
            yield event


FINISH = [TextDelta("侦察结束,无进一步动作。"), Usage(2, 2)]


def toolcall_script(command: str) -> list:
    return [
        [ToolCall("tc-1", "run_command", {"command": command}), Usage(1, 1)],
        FINISH,
    ]


def audit_records(env) -> list[dict]:
    return [
        json.loads(line)
        for line in env.audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def tool_result_view(env, tool_call_id: str = "tc-1") -> str:
    """主环消息流里该工具调用结果的 output_view(即 LLM 看到的)。"""
    for message in env.loop.messages:
        if message.role == "tool" and message.tool_call_id == tool_call_id:
            return json.loads(message.content)["output_view"]
    raise AssertionError(f"工具结果消息不存在: {tool_call_id}")


def make_env(
    tmp_path: Path,
    canned: dict,
    *,
    with_index: bool = True,
    command: str = NMAP_CMD,
) -> SimpleNamespace:
    """搭 loop 环境:registry 注入缝把 run_command 换成罐头结果。"""
    scope = parse_scope(SCOPE_TEXT)
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "test.scope"))
    bash = BashTool(tmp_path / "outputs")  # 仅 kill 清理面用;dispatch 不进它
    prompt = build_system_prompt(workdir=tmp_path)
    backend = FakeBackend(toolcall_script(command))
    registry = ToolRegistry()

    async def fake_dispatch(name, arguments):
        assert name == "run_command"
        return dict(canned)

    registry.register_module(TOOL_SCHEMAS, fake_dispatch)
    index = Index(tmp_path / "index.sqlite") if with_index else None
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=tmp_path,
        system_prompt=prompt,
        registry=registry,
        index=index,
    )
    return SimpleNamespace(
        loop=loop,
        backend=backend,
        index=index,
        audit_path=tmp_path / "audit.jsonl",
    )


def canned_result(tmp_path: Path, fixture: str, *, status: str = "completed") -> dict:
    """罐头 run_command 终态结果:fixture 全文落盘,视图为通用截断文本。"""
    outputs = tmp_path / "outputs"
    outputs.mkdir(exist_ok=True)
    raw = (FIXTURES / fixture).read_bytes()
    output_path = outputs / "cannedjob12.log"
    output_path.write_bytes(raw)
    return {
        "job_id": "cannedjob12",
        "status": status,
        "exit_code": 0,
        "duration_ms": 12,
        "output_view": GENERIC_VIEW,
        "output_path": str(output_path),
        "sha256": "ab" * 32,
        "stdout_path": None,
        "stdout_sha256": None,
        "stderr_path": None,
        "stderr_sha256": None,
        "total_bytes": len(raw),
        "total_lines": raw.count(b"\n"),
    }


def exec_meta_records(env) -> list[dict]:
    return [r for r in audit_records(env) if r["kind"] == "exec_result_meta"]


# ---------------------------------------------------------------------------
# 命中:LLM 视图换摘要,facts 入库(任务一第 3 条前半)
# ---------------------------------------------------------------------------


async def test_parse_hit_replaces_view_and_applies_facts(tmp_path):
    env = make_env(tmp_path, canned_result(tmp_path, "nmap_table.txt"))
    result = await env.loop.run("侦察 192.0.2.0/24")
    assert result.status == "finished"

    view = tool_result_view(env)
    assert view.startswith("[解析摘要:nmap]")
    assert "2 台存活" in view and "445/microsoft-ds" in view
    assert GENERIC_VIEW not in view  # 通用截断视图被替代
    assert "Starting Nmap" not in view  # 原文不进 LLM 视图(落盘可分页核)

    # facts 进 WP-06 索引:hosts/ports 可查
    assert env.index is not None
    counts = env.index.counts()
    assert counts["hosts"] == 2
    assert counts["ports"] == 4

    # 审计:exec_result_meta 带解析元信息与入库统计,链完整
    exec_meta = exec_meta_records(env)
    assert len(exec_meta) == 1
    parsed = exec_meta[0]["payload"]["parsed"]
    assert parsed["tool"] == "nmap"
    assert parsed["facts"] == 6  # 2 host + 4 port
    assert parsed["facts_applied"]["hosts"] == 2
    assert parsed["facts_applied"]["ports"] == 4
    assert parsed["facts_applied"]["skipped"] == 0
    assert verify(env.audit_path)


# ---------------------------------------------------------------------------
# 未知工具:零影响(任务一第 3 条后半)
# ---------------------------------------------------------------------------


async def test_unknown_tool_keeps_generic_view(tmp_path):
    """curl 无解析器:即使输出长得像 nmap 也不触发任何解析动作。"""
    env = make_env(
        tmp_path, canned_result(tmp_path, "nmap_table.txt"), command=CURL_CMD
    )
    result = await env.loop.run("看一眼 192.0.2.10")
    assert result.status == "finished"

    assert tool_result_view(env) == GENERIC_VIEW  # 原样,未被动过
    records = audit_records(env)
    assert "parsed" not in exec_meta_records(env)[0]["payload"]
    # 注册表未命中是常态:不记 parse_fallback(WP-07 语义)
    assert not [r for r in records if r["kind"] == "parse_fallback"]
    assert env.index is not None
    assert env.index.counts()["hosts"] == 0
    assert verify(env.audit_path)


# ---------------------------------------------------------------------------
# 回退:解析失败静默走通用路径,主环无恙
# ---------------------------------------------------------------------------


async def test_damaged_output_falls_back_with_debug_audit(tmp_path):
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    broken = outputs / "cannedjob12.log"
    broken.write_text("TOTAL GARBAGE {{{ 不是任何工具输出\n", encoding="utf-8")
    canned = {
        "job_id": "cannedjob12",
        "status": "completed",
        "exit_code": 0,
        "duration_ms": 3,
        "output_view": GENERIC_VIEW,
        "output_path": str(broken),
        "sha256": "cd" * 32,
        "stdout_path": None,
        "stdout_sha256": None,
        "stderr_path": None,
        "stderr_sha256": None,
        "total_bytes": broken.stat().st_size,
        "total_lines": 1,
    }
    env = make_env(tmp_path, canned)
    result = await env.loop.run("侦察 192.0.2.0/24")
    assert result.status == "finished"  # 主环不受解析失败影响

    assert tool_result_view(env) == GENERIC_VIEW
    records = audit_records(env)
    fallback = [r for r in records if r["kind"] == "parse_fallback"]
    assert len(fallback) == 1
    assert fallback[0]["payload"]["tool"] == "nmap"
    assert fallback[0]["payload"]["reason"] == "no_match"
    assert "parsed" not in exec_meta_records(env)[0]["payload"]
    assert env.index is not None
    assert env.index.counts()["hosts"] == 0
    assert verify(env.audit_path)


# ---------------------------------------------------------------------------
# 边界:无 index 只换视图;running 态不解析(防 background 噪音审计)
# ---------------------------------------------------------------------------


async def test_parse_without_index_still_swaps_view(tmp_path):
    env = make_env(
        tmp_path, canned_result(tmp_path, "nmap_table.txt"), with_index=False
    )
    result = await env.loop.run("侦察 192.0.2.0/24")
    assert result.status == "finished"
    assert env.index is None

    assert tool_result_view(env).startswith("[解析摘要:nmap]")
    parsed = exec_meta_records(env)[0]["payload"]["parsed"]
    assert parsed["tool"] == "nmap"
    assert "facts_applied" not in parsed  # 无索引:只换视图,不记入库统计


async def test_running_status_not_parsed(tmp_path):
    env = make_env(
        tmp_path,
        canned_result(tmp_path, "nmap_table.txt", status="running"),
    )
    await env.loop.run("后台侦察 192.0.2.0/24")

    assert tool_result_view(env) == GENERIC_VIEW
    records = audit_records(env)
    assert not [r for r in records if r["kind"] == "parse_fallback"]
    assert "parsed" not in exec_meta_records(env)[0]["payload"]


# ---------------------------------------------------------------------------
# R06-B:后台终态事件的幂等解析消费(决策 3/4/5/8,规格 §4 R06-B)
# ---------------------------------------------------------------------------

BG_NMAP_CMD = "nmap -sV 192.0.2.10 192.0.2.11"


class DelayedBackend(FakeBackend):
    """第二轮响应前等待,给后台 job 留完成窗口。

    默认事件驱动:等 bash 侧全部已注册 job 到终态(确定性,替代固定
    sleep——2026-10-08 全量偶发 AssertionError 后根除时序敏感);
    ``wait_jobs=False`` 时退回固定 ``delay`` 秒(R06-C 注入「收割期间才
    到终态」的临界竞态,不能等 job 完成)。
    """

    def __init__(self, script=(), delay=0.6, bash=None, wait_jobs=True):
        super().__init__(script)
        self._delay = delay
        self._bash = bash
        self._wait_jobs = wait_jobs
        self._round = 0

    async def _stream(self):
        self._round += 1
        if self._round > 1:
            if self._wait_jobs and self._bash is not None:
                for job in list(self._bash._jobs.values()):
                    await asyncio.wait_for(job.done.wait(), timeout=10)
            elif self._delay:
                await asyncio.sleep(self._delay)
        async for event in super()._stream():
            yield event


def nmap_shim(tmp_path: Path, monkeypatch, *, sleep_seconds: float = 0.0) -> Path:
    """在 tmp_path 造可执行 shim 脚本命名 nmap(cat 合成 fixture),注入 PATH 前缀。

    sleep_seconds > 0 时 shim 先睡再输出——注入「job 在收割期间才到终态」
    的临界竞态(R06-C)。
    """
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    fixture = (FIXTURES / "nmap_table.txt").resolve()
    shim = shim_dir / "nmap"
    shim.write_text(
        f"#!/bin/sh\nsleep {sleep_seconds}\ncat '{fixture}'\n", encoding="utf-8"
    )
    shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return shim


def make_live_env(
    tmp_path: Path,
    *,
    with_index: bool = True,
    backend_delay: float = 0.6,
    wait_jobs: bool = True,
) -> SimpleNamespace:
    """真实 BashTool 的 loop 环境:run_command 走真进程(后台事件路径)。

    wait_jobs=True(默认):backend 第二轮前等全部 job 到终态(自然完成
    路径);False:固定 backend_delay 后 FINISH(收割期临界竞态用)。
    """
    scope = parse_scope(SCOPE_TEXT)
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "test.scope"))
    bash = BashTool(tmp_path / "outputs")
    prompt = build_system_prompt(workdir=tmp_path)
    backend = DelayedBackend(
        [
            [
                ToolCall(
                    "tc-bg",
                    "run_command",
                    {"command": BG_NMAP_CMD, "background": True},
                ),
                Usage(1, 1),
            ],
            FINISH,
        ],
        delay=backend_delay,
        bash=bash,
        wait_jobs=wait_jobs,
    )
    registry = ToolRegistry()
    registry.register_module(TOOL_SCHEMAS, bash.dispatch)
    index = Index(tmp_path / "index.sqlite") if with_index else None
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=tmp_path,
        system_prompt=prompt,
        registry=registry,
        index=index,
    )
    return SimpleNamespace(
        loop=loop, bash=bash, index=index, audit_path=tmp_path / "audit.jsonl"
    )


async def _wait_job_exit_tasks(loop, within=5.0):
    """等后台终态消费任务清空(测试同步点;产品语义由 R06-C drain 保证)。"""
    deadline = asyncio.get_running_loop().time() + within
    while loop._job_exit_tasks:
        assert asyncio.get_running_loop().time() < deadline, "消费任务未清空"
        await asyncio.sleep(0.02)
        await asyncio.gather(*loop._job_exit_tasks, return_exceptions=True)


def _projection(index, table):
    """facts 行集投影(去 id/时间戳,比对业务字段)。"""
    if table == "hosts":
        sql = "SELECT ip, hostname FROM hosts"
    else:
        sql = (
            "SELECT h.ip, p.port, p.proto, p.service, p.product, p.version "
            "FROM ports p JOIN hosts h ON h.id = p.host_id"
        )
    return {tuple(row) for row in index._conn.execute(sql)}


def _replay_event(env):
    """从 bash 侧 job 重建同 event_id 的事件(模拟重复投递/恢复重放)。"""
    [job] = env.bash._jobs.values()
    manifest = job.manifest
    return JobExitEvent(
        event_id=f"job_exit:{job.job_id}",
        run_id=env.loop._run_id,
        job_id=job.job_id,
        command=job.command,
        reason=job.status,
        exit_code=job.exit_code,
        duration_ms=job.duration_ms,
        ended_at="2026-10-08T00:00:00+00:00",  # 重放时间戳不影响幂等键
        output_path=str(manifest.output_path),
        sha256=manifest.sha256,
        stdout_path=str(manifest.stdout_path),
        stdout_sha256=manifest.stdout_sha256,
        stderr_path=str(manifest.stderr_path),
        stderr_sha256=manifest.stderr_sha256,
        total_bytes=manifest.total_bytes,
        total_lines=manifest.total_lines,
    )


async def test_background_parse_matches_sync(tmp_path, monkeypatch):
    """R06-AC01/02:同一 nmap fixture,后台真实进程路径与同步罐头路径
    产出相同 facts 行集;全程不调用 list_jobs。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"
    await _wait_job_exit_tasks(live.loop)

    canned_dir = tmp_path / "canned"
    canned_dir.mkdir()
    canned_env = make_env(canned_dir, canned_result(canned_dir, "nmap_table.txt"))
    assert (await canned_env.loop.run("侦察 192.0.2.0/24")).status == "finished"

    # AC01:两条路径 facts 行集一致(hosts 2 台、ports 4 个,与同步基线同)
    assert _projection(live.index, "hosts") == _projection(canned_env.index, "hosts")
    assert _projection(live.index, "ports") == _projection(canned_env.index, "ports")
    assert live.index.counts()["hosts"] == 2
    assert live.index.counts()["ports"] == 4

    # 消费登记:job_events 恰一行,consumed、reason=completed、审计已回写
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row is not None
    assert row["status"] == "consumed"
    assert row["reason"] == "completed"
    assert row["event_id"] == f"job_exit:{row['job_id']}"
    assert row["run_id"] == live.loop._run_id
    assert row["audit_seq"] is not None
    assert row["parse_tool"] == "nmap"

    # 审计:job_exit 事件含 event_id 对账,链完整;run_started 携 run_id
    records = audit_records(live)
    job_exits = [r for r in records if r["kind"] == "job_exit"]
    assert len(job_exits) == 1
    assert job_exits[0]["payload"]["event_id"] == row["event_id"]
    assert job_exits[0]["payload"]["run_id"] == live.loop._run_id
    assert job_exits[0]["seq"] == row["audit_seq"]
    started = [r for r in records if r["kind"] == "run_started"]
    assert started[0]["payload"]["run_id"] == live.loop._run_id
    assert verify(live.audit_path)

    # 决策 8:即时返回的 running 记录保留,终态不双写 exec_result_meta
    exec_meta = exec_meta_records(live)
    assert len(exec_meta) == 1
    assert exec_meta[0]["payload"]["status"] == "running"
    assert "parsed" not in exec_meta[0]["payload"]  # running 态不解析


async def test_duplicate_delivery_not_double_applied(tmp_path, monkeypatch):
    """R06-AC04:重复投递同事件不重复 facts,job_events 仍一行,审计不重复。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    await live.loop.run("后台侦察 192.0.2.0/24")
    await _wait_job_exit_tasks(live.loop)
    before = live.index.counts()

    await live.loop._consume_job_exit(_replay_event(live))  # 重复投递

    assert live.index.counts() == before  # facts 零增量
    rows = live.index._conn.execute("SELECT * FROM job_events").fetchall()
    assert len(rows) == 1
    job_exits = [r for r in audit_records(live) if r["kind"] == "job_exit"]
    assert len(job_exits) == 1  # 审计不重复


async def test_crash_before_audit_replay_backfills(tmp_path, monkeypatch):
    """R06-AC04 崩溃窗口:审计落链前失败 → audit_seq NULL → 重放补审计,
    不重复 facts;补写的审计可辨识(replayed 标记),不谎称恰好一次。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    original_append = live.loop._audit.append

    def flaky_append(kind, payload):
        if kind == "job_exit":
            raise RuntimeError("模拟崩溃:审计不可用")
        return original_append(kind, payload)

    live.loop._audit.append = flaky_append  # 实例级打桩,仅挡 job_exit
    await live.loop.run("后台侦察 192.0.2.0/24")
    await _wait_job_exit_tasks(live.loop)

    # 崩溃窗口状态:行已 consumed、facts 已入库、audit_seq 悬空 NULL
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "consumed"
    assert row["audit_seq"] is None
    before = live.index.counts()
    assert before["hosts"] == 2
    assert not [r for r in audit_records(live) if r["kind"] == "job_exit"]

    # 恢复重放:补审计、回写 audit_seq,facts 零增量
    live.loop._audit.append = original_append
    await live.loop._consume_job_exit(_replay_event(live))

    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["audit_seq"] is not None
    assert live.index.counts() == before
    job_exits = [r for r in audit_records(live) if r["kind"] == "job_exit"]
    assert len(job_exits) == 1
    assert job_exits[0]["payload"]["replayed"] is True  # 可辨识
    assert job_exits[0]["seq"] == row["audit_seq"]
    assert verify(live.audit_path)


async def test_replay_after_index_reopen_not_double(tmp_path, monkeypatch):
    """R06-AC04:索引关闭重开后重放同事件仍幂等(持久消费记录,非内存 set)。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    await live.loop.run("后台侦察 192.0.2.0/24")
    await _wait_job_exit_tasks(live.loop)
    before = live.index.counts()
    event = _replay_event(live)
    db_path = live.index.db_path
    live.index.close()

    reopened = Index(db_path)
    facts = maybe_parse(
        event.command,
        Path(event.output_path).read_text(encoding="utf-8", errors="replace"),
        output_path=event.output_path,
    ).facts
    outcome, stats = reopened.consume_job_exit(event, facts, parse_tool="nmap")
    assert outcome == "duplicate"
    assert stats is None
    assert reopened.counts() == before  # 重开重放不重复插入事实
    reopened.close()


# ---------------------------------------------------------------------------
# R06-C:退出前排空(决策 6,规格 §4 R06-C / AC06)
# ---------------------------------------------------------------------------


async def test_shutdown_drains_completions(tmp_path, monkeypatch):
    """R06-AC06(killed-during-reap 路径):shim 睡 0.8s 而 backend 0.3s
    FINISH——SIGKILL 必然先于自然完成,job 在收割期间被杀到终态;
    run_finished 落链前该 killed 事件已消费或明确登记(本例:已消费)。

    评审收口(2026-10-08):原断言 `reason in ("completed","killed")` 把两条
    路径和稀泥——本例时序钉死为 killed;真实 completed 临界由
    test_completed_exit_consumed_before_run_finished 覆盖。
    """
    # shim 睡 0.8s 才输出,backend 0.3s 后 FINISH:job 在收割期间被杀
    nmap_shim(tmp_path, monkeypatch, sleep_seconds=0.8)
    live = make_live_env(tmp_path / "live", backend_delay=0.3, wait_jobs=False)
    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"

    records = audit_records(live)
    job_exits = [r for r in records if r["kind"] == "job_exit"]
    finished = [r for r in records if r["kind"] == "run_finished"]
    assert len(job_exits) == 1
    assert len(finished) == 1
    # 审计顺序钉死:job_exit* < run_finished
    assert job_exits[0]["seq"] < finished[0]["seq"]
    assert job_exits[0]["payload"]["reason"] == "killed"
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "consumed"  # 收割期终态被 drain 接住消费
    assert row["reason"] == "killed"
    assert row["exit_code"] == -9  # SIGKILL(不引入 signal 常量,读性优先)
    assert row["audit_seq"] == job_exits[0]["seq"]
    drain = finished[0]["payload"]["job_exit_drain"]
    assert drain["registered_pending"] == []
    assert drain["errors"] == []
    assert finished[0]["payload"]["run_id"] == live.loop._run_id
    assert verify(live.audit_path)
    live.index.close()


async def test_completed_exit_consumed_before_run_finished(tmp_path, monkeypatch):
    """R06-AC06(真实 completed 临界):shim 即时退出 + wait_jobs 闸门——
    job 在收割开始前自然完成,reason=completed 的 job_exit 在
    run_finished 落链前已消费(审计 seq 顺序钉死)。"""
    nmap_shim(tmp_path, monkeypatch)  # 即时完成
    live = make_live_env(tmp_path / "live")  # wait_jobs=True:FINISH 前 job 已终态
    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"

    records = audit_records(live)
    job_exits = [r for r in records if r["kind"] == "job_exit"]
    finished = [r for r in records if r["kind"] == "run_finished"]
    assert len(job_exits) == 1
    assert job_exits[0]["payload"]["reason"] == "completed"
    assert job_exits[0]["payload"]["exit_code"] == 0
    assert job_exits[0]["seq"] < finished[0]["seq"]  # 顺序钉死
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "consumed"
    assert row["reason"] == "completed"
    assert row["audit_seq"] == job_exits[0]["seq"]
    drain = finished[0]["payload"]["job_exit_drain"]
    assert drain["registered_pending"] == []
    assert drain["errors"] == []
    assert verify(live.audit_path)
    live.index.close()


async def test_drain_timeout_registers_pending(tmp_path, monkeypatch):
    """R06-AC06:消费协程卡死超 drain 上界 → 事件以 status='pending' 明确
    登记进 job_events,run_finished 载荷如实体现;不静默丢、不谎称已消费。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")

    async def stuck_consume(self, event):
        await asyncio.sleep(30)  # 模拟消费协程卡死(极端注入)

    monkeypatch.setattr(AgentLoop, "_consume_job_exit", stuck_consume)
    monkeypatch.setattr("foam.agent.loop.DRAIN_JOB_EXITS_TIMEOUT_SECONDS", 0.2)

    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"  # drain 有界,不卡死收尾

    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "pending"  # 明确登记,未消费
    assert row["audit_seq"] is None
    finished = [r for r in audit_records(live) if r["kind"] == "run_finished"][0]
    drain = finished["payload"]["job_exit_drain"]
    assert row["event_id"] in drain["registered_pending"]
    assert not [r for r in audit_records(live) if r["kind"] == "job_exit"]
    assert verify(live.audit_path)
    assert live.loop._job_exit_tasks == set()  # 卡死任务已被 drain 收割
    live.index.close()


async def test_late_consume_after_index_closed_no_touch(tmp_path, monkeypatch):
    """索引已关后迟到的消费调用捕获已关异常:不碰已关索引、不传播、
    不重写审计(pending 登记责任在 drain,见上例)。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    await live.loop.run("后台侦察 192.0.2.0/24")
    await _wait_job_exit_tasks(live.loop)
    before = live.index.counts()
    live.index.close()

    # 迟到重放(恢复路径误调/竞态尾巴):静默放弃,不传播异常
    await live.loop._consume_job_exit(_replay_event(live))

    reopened = Index(tmp_path / "live" / "index.sqlite")
    assert reopened.counts() == before  # 零写入
    reopened.close()
    job_exits = [r for r in audit_records(live) if r["kind"] == "job_exit"]
    assert len(job_exits) == 1  # 审计不重复


async def test_close_run_drain_catches_race_completion(tmp_path, monkeypatch):
    """close_run(drain=...) 集成:loop 未跑到 _finish(如装配失败/run 未
    启动)时,后台 job 的完成事件由 close_run 的 drain 接住——落库+落链。"""
    from foam.runtime import RunRuntime, close_run

    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    bg = await live.bash.run_command(BG_NMAP_CMD, background=True)
    assert bg["status"] == "running"

    runtime = RunRuntime(bash=live.bash, audit=live.loop._audit, loop=live.loop)
    report = await close_run(
        runtime, run_id="test", reason="竞态集成", drain=live.loop.drain_job_exits
    )
    assert report["errors"] == []
    assert report["cleanup_status"] == "ok"

    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row is not None and row["status"] == "consumed"
    assert row["audit_seq"] is not None
    job_exits = [r for r in audit_records(live) if r["kind"] == "job_exit"]
    assert len(job_exits) == 1
    assert verify(live.audit_path)
    live.index.close()


async def test_close_run_drain_fallback_from_runtime_loop(tmp_path, monkeypatch):
    """close_run 未显式传 drain(CLI/TUI 现状调用点不改)时,从
    runtime.loop 兜底取 drain_job_exits——接口漂移的兼容面(§7 注记)。"""
    from foam.runtime import RunRuntime, close_run

    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")
    await live.bash.run_command(BG_NMAP_CMD, background=True)

    calls = []
    original = live.loop.drain_job_exits

    async def counting_drain():
        calls.append(1)
        return await original()

    live.loop.drain_job_exits = counting_drain  # 实例级打桩观测兜底调用
    runtime = RunRuntime(bash=live.bash, audit=live.loop._audit, loop=live.loop)
    report = await close_run(runtime, run_id="test", reason="兜底")
    assert calls == [1]  # 兜底取到 loop 的 drain 且恰调一次
    assert report["errors"] == []
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row is not None and row["status"] == "consumed"
    live.index.close()


async def test_background_parse_failure_keeps_artifacts(tmp_path, monkeypatch):
    """R06-AC05:后台路径解析失败走 parse_fallback(记原因),原始产物不动
    (output_refs 哈希与落盘复算一致),事件照常消费、facts 为空。"""
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    shim = shim_dir / "nmap"
    shim.write_text("#!/bin/sh\nprintf 'TOTAL GARBAGE {{{ 不是任何工具输出\\n'\n")
    shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    live = make_live_env(tmp_path / "live")
    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"  # 解析失败不影响主环
    await _wait_job_exit_tasks(live.loop)

    records = audit_records(live)
    fallback = [r for r in records if r["kind"] == "parse_fallback"]
    assert len(fallback) == 1
    assert fallback[0]["payload"]["tool"] == "nmap"
    assert fallback[0]["payload"]["reason"] == "no_match"

    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "consumed"  # 事件照常消费
    stats = json.loads(row["parse_stats"])
    assert stats["hosts"] == 0 and stats["ports"] == 0  # facts 空
    assert live.index.counts()["hosts"] == 0

    # 原始产物不动:登记引用与落盘复算一致
    refs = json.loads(row["output_refs"])
    on_disk = Path(refs["output_path"]).read_bytes()
    assert hashlib.sha256(on_disk).hexdigest() == refs["sha256"]
    assert on_disk.startswith(b"TOTAL GARBAGE {{{ ")
    assert on_disk.decode("utf-8").endswith("不是任何工具输出\n")
    job_exits = [r for r in records if r["kind"] == "job_exit"]
    assert len(job_exits) == 1
    assert verify(live.audit_path)
    live.index.close()


async def test_close_run_full_form_drains_before_state_close(tmp_path, monkeypatch):
    """评审收口(2026-10-08):全形态 RunRuntime(state/engagement/audit/
    backend 齐备)——后台 job 竞态完成,close_run 的 drain 在 state.close
    之前消费:若顺序倒挂,consume 撞已关连接,errors 非空或事件 pending。
    断言行 consumed、errors 为空、库内 facts 落账、审计链完整。"""
    import sqlite3

    from foam.runtime import RunRuntime, close_run
    from foam.state.files import Engagement
    from foam.tools.state import StateTool

    nmap_shim(tmp_path, monkeypatch)
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(SCOPE_TEXT, encoding="utf-8")
    engagement = Engagement.create(
        tmp_path / "engagements",
        "评审收口全形态",
        scope_path=scope_file,
        engagement_id="r06-full-form",
    )
    state = StateTool(engagement)
    audit = AuditLog(engagement.paths.audit_jsonl)
    bash = BashTool(tmp_path / "outputs")
    backend = FakeBackend()  # 不跑 run;loop 仅作 drain 源(run 未到 _finish)
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=parse_scope(SCOPE_TEXT),
        audit=audit,
        workdir=tmp_path,
        system_prompt=build_system_prompt(workdir=tmp_path),
        index=state.index,
    )
    bg = await bash.run_command(BG_NMAP_CMD, background=True)
    assert bg["status"] == "running"
    # 等 job 自然完成(输出全量落盘、事件已触发);close_run 的收割幂等空转
    job = bash._jobs[bg["job_id"]]
    await asyncio.wait_for(job.done.wait(), timeout=5)
    # 让消费任务慢半拍:close_run 的 drain 真正承担等待(否则任务抢跑,
    # drain 空转测不出「drain 在 state.close 前」)
    original_consume = AgentLoop._consume_job_exit

    async def slow_consume(self, event):
        await asyncio.sleep(0.1)
        return await original_consume(self, event)

    monkeypatch.setattr(AgentLoop, "_consume_job_exit", slow_consume)

    runtime = RunRuntime(
        bash=bash,
        state=state,
        engagement=engagement,
        audit=audit,
        backend=backend,
        loop=loop,
    )
    report = await close_run(runtime, run_id="test", reason="全形态收口")
    assert report["errors"] == []
    assert report["cleanup_status"] == "ok"

    # state 已关:换干净连接读库核对——行 consumed 即 drain 先于 close 钉住
    conn = sqlite3.connect(engagement.paths.index_db)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "consumed"
    assert row["audit_seq"] is not None
    assert row["reason"] in ("completed", "killed")  # 收割时序两可,均已消费
    assert conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] == 2
    conn.close()

    records = [
        json.loads(line)
        for line in engagement.paths.audit_jsonl.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]
    assert len([r for r in records if r["kind"] == "job_exit"]) == 1
    assert verify(engagement.paths.audit_jsonl)


async def test_consume_task_exception_recorded_not_lost(tmp_path, monkeypatch):
    """评审收口(2026-10-08):消费任务抛非 sqlite 异常时,done_callback
    取回异常入账(_job_exit_errors 错误面)——不产生 "exception was never
    retrieved" 噪音;事件留 pending,drain 兜底登记,run_finished 载荷可见。"""
    nmap_shim(tmp_path, monkeypatch)
    live = make_live_env(tmp_path / "live")

    async def boom(self, event):
        raise RuntimeError("消费面炸了(注入)")

    monkeypatch.setattr(AgentLoop, "_consume_job_exit", boom)
    result = await live.loop.run("后台侦察 192.0.2.0/24")
    assert result.status == "finished"  # 消费面异常不炸主环

    assert any("消费面炸了" in e for e in live.loop._job_exit_errors)
    row = live.index._conn.execute("SELECT * FROM job_events").fetchone()
    assert row["status"] == "pending"  # 事件未消费,drain 兜底登记
    finished = [r for r in audit_records(live) if r["kind"] == "run_finished"][0]
    drain = finished["payload"]["job_exit_drain"]
    assert row["event_id"] in drain["registered_pending"]
    assert any("消费面炸了" in e for e in drain["errors"])  # 错误面进载荷
    assert verify(live.audit_path)
    live.index.close()


# ---------------------------------------------------------------------------
# R32-A:现代高频工具同步 + R06 后台 JobExitEvent 双路径入库与回退回归
# ---------------------------------------------------------------------------


def _write_fixture_shim(
    shim_dir: Path, name: str, fixture_name: str
) -> Path:
    fixture = (FIXTURES / fixture_name).resolve()
    shim = shim_dir / name
    shim.write_text(f"#!/bin/sh\ncat '{fixture}'\n", encoding="utf-8")
    shim.chmod(0o755)
    return shim


def _full_projection(index: Index) -> dict[str, set[tuple]]:
    """对比同步与后台入库事实的完整业务投影(hosts/ports/vulns/creds)。"""
    hosts = {
        tuple(r)
        for r in index._conn.execute("SELECT ip, hostname FROM hosts")
    }
    ports = {
        tuple(r)
        for r in index._conn.execute(
            "SELECT h.ip, p.port, p.proto, p.service FROM ports p "
            "JOIN hosts h ON h.id = p.host_id"
        )
    }
    vulns = {
        tuple(r)
        for r in index._conn.execute(
            "SELECT h.ip, v.kind, v.title, v.source, v.verification_status "
            "FROM vulns v JOIN hosts h ON h.id = v.host_id"
        )
    }
    creds = {
        tuple(r)
        for r in index._conn.execute(
            "SELECT h.ip, c.username, c.secret, c.source, c.verification_status "
            "FROM creds c JOIN hosts h ON h.id = c.host_id"
        )
    }
    return {"hosts": hosts, "ports": ports, "vulns": vulns, "creds": creds}


async def test_r32_modern_tools_sync_and_background_job_exit_parity(
    tmp_path, monkeypatch
):
    """R32-AC01/AC03:ffuf/nuclei/netexec/crackmapexec 在同步与后台 JobExitEvent
    双路径下稳定提取 hosts/ports/vulns/creds,summary ≤500B,口令掩码,
    verification_status 恒 unverified,证据路径绑定且重复执行幂等。"""
    shim_dir = tmp_path / "r32_shims"
    shim_dir.mkdir()
    _write_fixture_shim(shim_dir, "ffuf", "ffuf_json.json")
    _write_fixture_shim(shim_dir, "nuclei", "nuclei_jsonl.jsonl")
    _write_fixture_shim(shim_dir, "netexec", "netexec.txt")
    _write_fixture_shim(shim_dir, "crackmapexec", "netexec.txt")
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    commands = [
        "ffuf -u http://192.0.2.10:8080/FUZZ -of json",
        "nuclei -u http://192.0.2.10:8080 -jsonl",
        "netexec smb 192.0.2.20",
        "crackmapexec smb 192.0.2.20",
        # 重复执行一次验证幂等去重
        "nuclei -u http://192.0.2.10:8080 -jsonl",
        "netexec smb 192.0.2.20",
    ]
    scope = parse_scope("192.0.2.0/24\nhttp://192.0.2.10:8080/\n")

    async def _run_mode(mode_dir: Path, *, background: bool):
        mode_dir.mkdir()
        audit_path = mode_dir / "audit.jsonl"
        audit = AuditLog(audit_path)
        audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "r32.scope"))
        bash = BashTool(mode_dir / "outputs")
        script = [
            [
                ToolCall(
                    f"tc-{idx}",
                    "run_command",
                    {"command": cmd, "background": background},
                ),
                Usage(1, 1),
            ]
            for idx, cmd in enumerate(commands, 1)
        ] + [FINISH]
        backend = DelayedBackend(
            script, delay=0.0, bash=bash, wait_jobs=background
        )
        registry = ToolRegistry()
        registry.register_module(TOOL_SCHEMAS, bash.dispatch)
        index = Index(mode_dir / "index.sqlite")
        loop = AgentLoop(
            backend=backend,
            bash=bash,
            scope=scope,
            audit=audit,
            workdir=mode_dir,
            system_prompt=build_system_prompt(workdir=mode_dir),
            registry=registry,
            index=index,
        )
        res = await loop.run("R32 现代工具双路径测试")
        assert res.status == "finished"
        await _wait_job_exit_tasks(loop)
        return SimpleNamespace(loop=loop, index=index, audit_path=audit_path)

    sync_env = await _run_mode(tmp_path / "sync", background=False)
    bg_env = await _run_mode(tmp_path / "bg", background=True)
    try:
        # 同步与后台四表投影完全一致(除 source 覆盖顺序外的业务字段)
        sync_proj = _full_projection(sync_env.index)
        bg_proj = _full_projection(bg_env.index)
        assert sync_proj["hosts"] == bg_proj["hosts"]
        assert sync_proj["ports"] == bg_proj["ports"]
        assert len(sync_proj["hosts"]) >= 4  # 192.0.2.10 + .20/.21/.22
        assert len(sync_proj["ports"]) >= 5
        assert len(sync_proj["vulns"]) >= 7
        assert len(sync_proj["creds"]) == 3

        # 双路径均为 unverified,且全部绑定真实存在的落盘 outputs/*.log
        for env in (sync_env, bg_env):
            vulns = env.index.query("vulns")["rows"]
            creds = env.index.query("creds")["rows"]
            assert all(v["verification_status"] == "unverified" for v in vulns)
            assert all(c["verification_status"] == "unverified" for c in creds)
            for row in vulns + creds:
                refs = json.loads(row["evidence_refs"])
                assert refs and all(Path(ref).is_file() for ref in refs)
            assert verify(env.audit_path)

        # 同步路径:LLM 工具结果视图摘要 ≤500B 且不含明文口令
        for idx, expected_prefix in (
            (1, "[解析摘要:ffuf]\n"),
            (2, "[解析摘要:nuclei]\n"),
            (3, "[解析摘要:netexec]\n"),
            (4, "[解析摘要:crackmapexec]\n"),
        ):
            view = tool_result_view(sync_env, f"tc-{idx}")
            assert view.startswith(expected_prefix)
            summary_body = view[len(expected_prefix) :]
            assert len(summary_body.encode("utf-8")) <= 500
            for secret in (
                "TESTONLY-AdminPass!",
                "TESTONLY-WebPass2",
                "TESTONLY-SshPass",
            ):
                assert secret not in view

        # 后台路径:每个 job 产生 job_exit 消费记录并含 parse_tool
        job_rows = bg_env.index._conn.execute(
            "SELECT parse_tool, status FROM job_events"
        ).fetchall()
        assert len(job_rows) == len(commands)
        assert all(r["status"] == "consumed" for r in job_rows)
        assert {r["parse_tool"] for r in job_rows} == {
            "ffuf", "nuclei", "netexec", "crackmapexec"
        }
    finally:
        sync_env.index.close()
        bg_env.index.close()


async def test_r32_malformed_modern_tool_keeps_generic_view(tmp_path):
    """R32-AC02:ffuf/nuclei/netexec 畸形输出记 parse_fallback 并回退通用视图。"""
    for tool_cmd, bad_body in (
        ("ffuf -u http://192.0.2.10/FUZZ -of json", '{"results": [{"url":'),
        ("nuclei -u http://192.0.2.10 -jsonl", '{"template-id":"broken"'),
        ("netexec smb 192.0.2.20", "unknown v99 output without markers\n"),
    ):
        sub = tmp_path / tool_cmd.split()[0]
        sub.mkdir()
        outputs = sub / "outputs"
        outputs.mkdir()
        log_file = outputs / "broken.log"
        log_file.write_text(bad_body, encoding="utf-8")
        canned = {
            "job_id": "badjob1",
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 5,
            "output_view": GENERIC_VIEW,
            "output_path": str(log_file),
            "sha256": hashlib.sha256(bad_body.encode("utf-8")).hexdigest(),
            "stdout_path": None,
            "stdout_sha256": None,
            "stderr_path": None,
            "stderr_sha256": None,
            "total_bytes": log_file.stat().st_size,
            "total_lines": bad_body.count("\n"),
        }
        env = make_env(sub, canned, command=tool_cmd)
        try:
            res = await env.loop.run("测试畸形回退")
            assert res.status == "finished"
            assert tool_result_view(env) == GENERIC_VIEW
            fallbacks = [r for r in audit_records(env) if r["kind"] == "parse_fallback"]
            assert len(fallbacks) == 1
            assert fallbacks[0]["payload"]["tool"] == tool_cmd.split()[0]
            assert "parsed" not in exec_meta_records(env)[0]["payload"]
            assert verify(env.audit_path)
        finally:
            if env.index is not None:
                env.index.close()


async def test_r32_unregistered_tools_unaffected(tmp_path):
    """R32-AC05:未注册工具(feroxbuster/自定义脚本)走通用视图、零 parse_fallback。"""
    for cmd in (
        "feroxbuster -u http://192.0.2.10/",
        "python3 -c 'print(192.0.2.10)'",
    ):
        sub = tmp_path / ("case_" + cmd.split()[0])
        sub.mkdir()
        env = make_env(sub, canned_result(sub, "ffuf_stdout.txt"), command=cmd)
        try:
            res = await env.loop.run("测试未注册工具")
            assert res.status == "finished"
            assert tool_result_view(env) == GENERIC_VIEW
            assert not [r for r in audit_records(env) if r["kind"] == "parse_fallback"]
            assert "parsed" not in exec_meta_records(env)[0]["payload"]
            assert env.index.counts()["hosts"] == 0
            assert verify(env.audit_path)
        finally:
            if env.index is not None:
                env.index.close()


# ---------------------------------------------------------------------------
# R32-B:端到端两阶段压缩后,同步与 R06 后台入库事实经免压缩锚点对模型可见
# ---------------------------------------------------------------------------


async def test_r32b_e2e_compressed_sync_and_background_facts_remain_visible(
    tmp_path, monkeypatch
):
    """R32-AC04:旧轮次工具输出被两阶段压缩淘汰后,同步 netexec 与后台 nuclei
    (R06 JobExitEvent)入库的 hosts/ports/vulns/creds/loot 仍经 ≤1536B 免压缩锚点
    对模型可见,且发送给后端的完整消息流零 TESTONLY 口令明文泄漏。"""
    from foam.agent.loop import FACT_ANCHOR_HEADER, FACT_ANCHOR_MAX_BYTES

    shim_dir = tmp_path / "r32b_shims"
    shim_dir.mkdir()
    _write_fixture_shim(shim_dir, "netexec", "netexec.txt")
    _write_fixture_shim(shim_dir, "nuclei", "nuclei_jsonl.jsonl")
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    scope = parse_scope("192.0.2.0/24\nhttp://192.0.2.10:8080/\n")
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(audit_path)
    audit.append(KIND_SCOPE_LOADED, scope_payload(scope, "r32b.scope"))
    bash = BashTool(tmp_path / "outputs")
    index = Index(tmp_path / "index.sqlite")
    index.add_loot("loot/r32b-proof.txt", kind="evidence", note="合成凭证证明")

    big_echo = {
        "command": "python3 -c \"print('Z' * 3200)\"",
        "output_budget_bytes": 4000,
    }
    script = [
        # 轮 1:同步 netexec(hosts/ports/creds/vulns 入库)
        [
            TextDelta("R1 " + "A" * 600),
            ToolCall("tc-nxc", "run_command", {"command": "netexec smb 192.0.2.20"}),
            Usage(10, 10),
        ],
        # 轮 2:后台 nuclei(R06 JobExitEvent 异步入库)
        [
            TextDelta("R2 " + "B" * 600),
            ToolCall(
                "tc-bg-nuclei",
                "run_command",
                {
                    "command": "nuclei -u http://192.0.2.10:8080 -jsonl",
                    "background": True,
                },
            ),
            Usage(10, 10),
        ],
        # 轮 3/4:大输出推高上下文,触发两阶段压缩淘汰轮 1/2 旧消息
        [
            TextDelta("R3 " + "C" * 800),
            ToolCall("tc-pad1", "run_command", big_echo),
            Usage(10, 10),
        ],
        [
            TextDelta("R4 " + "D" * 800),
            ToolCall("tc-pad2", "run_command", big_echo),
            Usage(10, 10),
        ],
        FINISH,
    ]
    backend = DelayedBackend(script, delay=0.0, bash=bash, wait_jobs=True)
    registry = ToolRegistry()
    registry.register_module(TOOL_SCHEMAS, bash.dispatch)
    loop = AgentLoop(
        backend=backend,
        bash=bash,
        scope=scope,
        audit=audit,
        workdir=tmp_path,
        system_prompt="SYSTEM-PROMPT-COMPACT",
        registry=registry,
        index=index,
        max_context_tokens=2200,
        keep_recent_messages=2,
    )
    try:
        res = await loop.run("R32-B 长程压缩事实锚定端到端测试")
        assert res.status == "finished"
        await _wait_job_exit_tasks(loop)

        records = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert any(r["kind"] == "context_compressed" for r in records)
        assert any(r["kind"] == "job_exit" for r in records)

        # 检查最后一轮实际发送给 LLM 后端的消息流
        final_sent = backend.calls[-1]
        # 轮 1 的 netexec 工具结果确实已被压缩为占位符
        nxc_tool_msg = next(
            m for m in final_sent if m.role == "tool" and m.tool_call_id == "tc-nxc"
        )
        assert "[已压缩]" in nxc_tool_msg.content

        # 免压缩区存在唯一一条事实锚点 system 消息,与 ENGAGEMENT.md 并列
        anchor_msgs = [
            m
            for m in final_sent
            if m.role == "system" and m.content.startswith(FACT_ANCHOR_HEADER)
        ]
        assert len(anchor_msgs) == 1
        assert final_sent[0].role == "system"
        assert final_sent[1].role == "system"
        assert final_sent[2] is anchor_msgs[0]

        anchor_text = anchor_msgs[0].content
        assert len(anchor_text.encode("utf-8")) <= FACT_ANCHOR_MAX_BYTES
        # 同步 netexec 与后台 nuclei 的关键事实及 loot 路径全部保留可见
        assert "192.0.2.20" in anchor_text
        assert "445/smb" in anchor_text
        assert "192.0.2.10" in anchor_text
        assert "cve-2021-41773" in anchor_text
        assert r"corp.example.com\admin" in anchor_text
        assert "loot/r32b-proof.txt" in anchor_text

        # 红线:整条发往模型的消息流与锚点全文均零明文口令泄漏
        full_wire = "\n".join(m.content for m in final_sent)
        for secret in (
            "TESTONLY-AdminPass!",
            "TESTONLY-WebPass2",
            "TESTONLY-SshPass",
            "TESTONLY-WrongPass",
        ):
            assert secret not in anchor_text
            assert secret not in full_wire
        assert verify(audit_path)
    finally:
        index.close()
