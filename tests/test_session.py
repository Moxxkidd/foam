"""WP-05 持久 PTY 会话层测试。

验收对照:
1. python -i 多轮 send/read、cat 回显、超时、关闭 → 本文件交互单测全绿;
   提示识别对 fixture 命中/不误报(test_prompt_fixtures_*)。
2. 全量落盘 + 哈希可校验、LLM 视图 ANSI 已清洗 → test_view_stripped_disk_raw
   及各交互用例的 sha256 复算。
3. ssh localhost 集成:环境允许才跑,否则 skip(本机实测记录见开发日志)。
4. msfconsole:非 Kali 环境 skip,待 Kali 实测(见开发日志)。
5. 会话上限与孤儿进程回收:test_max_sessions / test_orphan_grandchild_killed。

pyproject 已设 asyncio_mode = "auto",异步用例无需 marker。
"""

import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import time
from pathlib import Path

import pytest

from foam.tools.session import (
    PROMPT_PATTERNS,
    TOOL_SCHEMAS,
    SessionTool,
    detect_prompt,
    strip_ansi,
)


@pytest.fixture
async def tool(tmp_path):
    t = SessionTool(tmp_path / "sess")
    yield t
    await t.aclose()  # 用例失败也不留孤儿会话


# ---------- 工具 schema 导出契约(与 WP-01 同构,WP-04 直接注册) ----------


def test_tool_schemas_shape():
    assert {s["name"] for s in TOOL_SCHEMAS} == {
        "session_open",
        "session_send",
        "session_read",
        "session_close",
        "session_handoff",
        "session_list",
    }
    for schema in TOOL_SCHEMAS:
        assert set(schema) == {"name", "description", "parameters"}
        assert schema["parameters"]["type"] == "object"
        assert schema["parameters"]["additionalProperties"] is False
    send = next(s for s in TOOL_SCHEMAS if s["name"] == "session_send")
    assert send["parameters"]["required"] == ["session_id", "text"]
    json.dumps(TOOL_SCHEMAS)  # 必须可直接序列化(WP-03 适配层前提)


# ---------- ANSI 清洗(纯函数;落盘原文在交互用例里验证) ----------


def test_strip_ansi_colors_and_csi():
    assert strip_ansi(b"\x1b[1;31mRED\x1b[0m plain") == b"RED plain"
    assert strip_ansi(b"\x1b[2K\x1b[Ghello") == b"hello"  # 清行 + 光标回列
    assert strip_ansi(b"\x1b[?25lshow\x1b[?25h") == b"show"  # 隐私标序列


def test_strip_ansi_osc_title():
    assert strip_ansi(b"\x1b]0;window title\x07rest") == b"rest"
    assert strip_ansi(b"\x1b]0;t\x1b\\rest") == b"rest"  # ST 结尾变体


def test_strip_ansi_cr_overlay():
    assert strip_ansi(b"aaaa\rbb") == b"bbaa"  # 终端覆盖语义:bb 覆写前两列
    assert strip_ansi(b"abc\r") == b"abc"  # 行尾纯回车不清空
    assert strip_ansi(b"10%\r50%\r99%") == b"99%"  # 进度条重绘取最后一帧
    assert strip_ansi(b"line1\r\nline2") == b"line1\nline2"  # CRLF 正常


def test_strip_ansi_backspace():
    assert strip_ansi(b"ab\x08c") == b"ac"
    assert strip_ansi(b"abc\x08\x08X") == b"aX"  # 连续退格


# ---------- 提示识别 fixture:命中(验收 1 后半) ----------

@pytest.mark.parametrize(
    ("text", "ptype"),
    [
        ("msf6 > ", "msf6"),
        ("msf6 exploit(multi/handler) > ", "msf6"),
        ("msf6 auxiliary(scanner/ssh/ssh_login) > ", "msf6"),
        ("msf > ", "msf6"),
        ("meterpreter > ", "meterpreter"),
        ("[sudo] password for an:", "password"),
        ("an@192.168.56.10's password:", "password"),
        ("Enter passphrase for key '/home/an/.ssh/id_rsa':", "password"),
        ("(yes/no)?", "ssh_yes_no"),
        ("Are you sure you want to continue connecting (yes/no/[fingerprint])?",
         "ssh_yes_no"),
        ("do you want to keep testing? [Y/n]", "yn_bracket"),
        ("do you want to quit? [y/N]", "yn_bracket"),
        ("how many threads? [Y/n/q]", "yn_bracket"),
    ],
)
def test_prompt_fixtures_hit(text, ptype):
    hit = detect_prompt(text)
    assert hit is not None, f"未命中: {text!r}"
    assert hit.prompt_type == ptype


@pytest.mark.parametrize(
    "text",
    [
        "the password field is present in the page",  # 正文提及而非询问
        "nmap done: 1 IP address (1 host up)",
        "usage: prog [options] file",
        "msf6 is starting, please wait...",  # 提及 msf6 但非提示符
        "Loaded 2000 exploits\nmsf6 banner printed",
        ">>> ",  # python 提示符不在规格四类库内
        "ratio [3/4] done",  # 方括号但非 y/n
        "answer: yes/no",  # 无括号
        "continue? [Y/n]\nloaded 2000 requests and done",  # 提示不在尾部
        "sqlite> ",  # 未收录的交互提示不误报
    ],
)
def test_prompt_fixtures_no_false_positive(text):
    assert detect_prompt(text) is None


def test_prompt_library_covers_spec_families():
    # 规格点名:sqlmap [Y/n] 系、msf6 系、password 系、(yes/no) 系
    assert {p.prompt_type for p in PROMPT_PATTERNS} >= {
        "msf6",
        "password",
        "ssh_yes_no",
        "yn_bracket",
    }


# ---------- 交互单测:python -i 多轮 / cat 回显 / 超时 / 关闭(验收 1) ----------


async def test_python_interactive_multi_round(tool):
    # R05:py3.13 起默认 PyREPL(重绘/转义序列不同,本用例的稳定回显假设
    # 不成立);PYTHON_BASIC_REPL=1 强制经典 REPL(3.12 无此变量,静默忽略)。
    # harness 提示库本就不收 python REPL(见上方 fixtures 注释),PyREPL 交互
    # 语义属未支持边界,见 R05.md §8。
    s = await tool.session_open("PYTHON_BASIC_REPL=1 python3 -i")
    sid = s["session_id"]
    r = await tool.session_read(sid, wait_pattern=r">>> ", timeout_seconds=10)
    assert r["matched"] is True
    assert "Python" in r["new_output"]  # banner 进了增量视图

    await tool.session_send(sid, "1+1")
    r = await tool.session_read(sid, wait_pattern=r">>> ", timeout_seconds=10)
    assert r["matched"] is True
    assert "2" in r["new_output"]

    await tool.session_send(sid, "x = 40 + 1")
    r = await tool.session_read(sid, wait_pattern=r">>> ", timeout_seconds=10)
    assert r["matched"] is True
    await tool.session_send(sid, "x + 1")
    r = await tool.session_read(sid, wait_pattern=r">>> ", timeout_seconds=10)
    assert "42" in r["new_output"]

    done = await tool.session_close(sid)
    assert done["status"] == "closed"
    assert done["sha256"] is not None
    raw = Path(done["output_path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == done["sha256"]
    assert b"42" in raw  # 原文落盘


async def test_cat_echo(tool):
    s = await tool.session_open("cat")
    sid = s["session_id"]
    await tool.session_send(sid, "hello-pty-456")
    r = await tool.session_read(sid, wait_pattern="hello-pty-456", timeout_seconds=5)
    assert r["matched"] is True
    await tool.session_close(sid)


async def test_send_auto_appends_newline(tool):
    # canonical 模式下 cat 收不到不带换行的输入;tty 回显一份、cat 输出一份,
    # 两处都出现即证明行尾被自动补上(验收 1:send 自动补行尾)。
    s = await tool.session_open("cat")
    sid = s["session_id"]
    sent = await tool.session_send(sid, "probe-no-newline")
    assert sent["bytes_written"] == len(b"probe-no-newline\n")
    r = await tool.session_read(
        sid, wait_pattern=r"probe-no-newline[\s\S]*probe-no-newline",
        timeout_seconds=5,
    )
    assert r["matched"] is True
    await tool.session_close(sid)


async def test_read_wait_timeout(tool):
    s = await tool.session_open("cat")
    start = time.monotonic()
    r = await tool.session_read(
        s["session_id"], wait_pattern="NEVER_MATCH_XYZ", timeout_seconds=0.5
    )
    elapsed = time.monotonic() - start
    assert r["matched"] is False
    assert r["timed_out"] is True
    assert 0.4 <= elapsed < 5
    await tool.session_close(s["session_id"])


async def test_close_kills_process(tool):
    s = await tool.session_open("cat")
    pid = s["pid"]
    done = await tool.session_close(s["session_id"])
    assert done["status"] == "closed"
    assert done["exit_code"] == -signal.SIGKILL
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)  # 进程真死,非仅标记
    # 已关闭会话拒绝写入
    rejected = await tool.session_send(s["session_id"], text="x")
    assert "error" in rejected


async def test_natural_exit_becomes_exited(tool):
    s = await tool.session_open("echo done-marker-xyz")
    sid = s["session_id"]
    output = ""
    for _ in range(50):  # 最多等 5s
        r = await tool.session_read(sid)
        output += r["new_output"]
        if r["status"] != "running":
            break
        await asyncio.sleep(0.1)
    assert r["status"] == "exited"
    assert r["sha256"] is not None  # 自然退出也会定稿哈希
    assert "done-marker-xyz" in output
    listed = {e["session_id"]: e for e in (await tool.session_list())["sessions"]}
    assert listed[sid]["exit_code"] == 0
    rejected = await tool.session_send(sid, text="x")
    assert "error" in rejected
    done = await tool.session_close(sid)  # exited 也可 close(释放配额/fd)
    assert done["status"] == "exited"
    assert done["sha256"] is not None


async def test_unknown_session_errors(tool):
    assert "error" in await tool.session_send("no-such", text="x")
    assert "error" in await tool.session_read("no-such")
    assert "error" in await tool.session_close("no-such")


# ---------- 验收 2:视图清洗 vs 落盘原文 ----------


async def test_view_stripped_disk_raw(tool):
    s = await tool.session_open("printf '\\033[1;32mGREEN-TAG\\033[0m\\n'; cat")
    sid = s["session_id"]
    r = await tool.session_read(sid, wait_pattern="GREEN-TAG", timeout_seconds=5)
    assert r["matched"] is True
    assert "GREEN-TAG" in r["new_output"]
    assert "\x1b" not in r["new_output"]  # LLM 视图无 ANSI
    done = await tool.session_close(sid)
    raw = Path(done["output_path"]).read_bytes()
    assert b"\x1b[1;32m" in raw  # 落盘保留原文
    assert hashlib.sha256(raw).hexdigest() == done["sha256"]


# ---------- 结构化提示事件 E2E(命中 + 去重) ----------

async def test_prompt_event_password_e2e(tool):
    s = await tool.session_open("read -p 'admin password: ' x; echo got:$x")
    sid = s["session_id"]
    await asyncio.sleep(0.5)  # 等提示打印
    r = await tool.session_read(sid)
    hits = [e for e in r["events"] if e["prompt_type"] == "password"]
    assert hits, f"未识别 password 提示: {r['new_output']!r}"
    assert hits[0]["type"] == "waiting_for_input"
    assert "password" in hits[0]["text"]
    # 同一输出位置不重复触发,且事件已被上次 read 取走
    r2 = await tool.session_read(sid)
    assert r2["events"] == []
    await tool.session_send(sid, "hunter2")  # 合成凭据,TESTONLY 语境
    r3 = await tool.session_read(sid, wait_pattern=r"got:hunter2", timeout_seconds=5)
    assert r3["matched"] is True
    await tool.session_close(sid)


async def test_prompt_event_sqlmap_yn_e2e(tool):
    s = await tool.session_open(
        "printf 'do you want to continue? [Y/n] '; read a; echo ans:$a"
    )
    sid = s["session_id"]
    await asyncio.sleep(0.5)
    r = await tool.session_read(sid)
    assert any(e["prompt_type"] == "yn_bracket" for e in r["events"])
    await tool.session_send(sid, "Y")
    r = await tool.session_read(sid, wait_pattern="ans:Y", timeout_seconds=5)
    assert r["matched"] is True
    await tool.session_close(sid)


async def test_prompt_event_msf6_like_e2e(tool):
    s = await tool.session_open(
        "printf 'msf6 exploit(multi/handler) > '; read c; echo ran:$c"
    )
    sid = s["session_id"]
    await asyncio.sleep(0.5)
    r = await tool.session_read(sid)
    hits = [e for e in r["events"] if e["prompt_type"] == "msf6"]
    assert hits
    assert hits[0]["text"] == "msf6 exploit(multi/handler) >"
    await tool.session_send(sid, "help")
    r = await tool.session_read(sid, wait_pattern="ran:help", timeout_seconds=5)
    assert r["matched"] is True
    await tool.session_close(sid)


# ---------- 验收 5:会话上限与孤儿回收 ----------

async def test_max_sessions(tmp_path):
    t = SessionTool(tmp_path / "s", max_sessions=2)
    try:
        a = await t.session_open("cat")
        b = await t.session_open("cat")
        assert a["status"] == b["status"] == "running"
        c = await t.session_open("cat")
        assert "error" in c and "上限" in c["error"]
        await t.session_close(a["session_id"])
        d = await t.session_open("cat")  # 释放后可再开
        assert d["status"] == "running"
    finally:
        await t.aclose()


async def test_orphan_grandchild_killed(tool):
    # bash -c 起孙进程 sleep;整组 SIGKILL 后孙进程必须同死(防孤儿)
    s = await tool.session_open("sleep 60 & echo BGPID:$!; exec cat")
    sid = s["session_id"]
    r = await tool.session_read(sid, wait_pattern=r"BGPID:\d+", timeout_seconds=5)
    assert r["matched"] is True
    grandchild = int(re.search(r"BGPID:(\d+)", r["new_output"]).group(1))
    done = await tool.session_close(sid)
    assert done["status"] == "closed"
    await asyncio.sleep(0.1)  # SIGKILL 落地
    with pytest.raises(ProcessLookupError):
        os.kill(grandchild, 0)


# ---------- 增量读取预算 / has_more ----------

async def test_read_budget_and_has_more(tmp_path):
    t = SessionTool(tmp_path / "s", read_budget_bytes=1000)
    try:
        s = await t.session_open("python3 -c 'print(\"A\" * 50000, end=\"\")'; cat")
        sid = s["session_id"]
        await asyncio.sleep(0.6)  # 50KB 一次写不完 pty 缓冲,给足产出时间
        total = 0
        for _ in range(200):
            r = await t.session_read(sid)
            assert r["new_bytes"] <= 1000  # 单次视图受预算约束
            total += r["new_bytes"]
            if not r["has_more"]:
                break
            await asyncio.sleep(0.02)
        assert total == 50000
        assert r["total_bytes"] == 50000
    finally:
        await t.aclose()


# ---------- session_list / dispatch / aclose ----------

async def test_session_list_fields(tool):
    s = await tool.session_open("cat")
    sid = s["session_id"]
    listed = await tool.session_list()
    assert listed["count"] == 1
    entry = listed["sessions"][0]
    assert entry["session_id"] == sid
    assert entry["status"] == "running"
    assert entry["pid"] == s["pid"]
    assert entry["pending_events"] == 0
    assert entry["output_path"].endswith(".log")
    await tool.session_close(sid)
    listed = await tool.session_list()
    assert listed["sessions"][0]["status"] == "closed"


async def test_dispatch_roundtrip_and_unknown(tool):
    s = await tool.dispatch("session_open", {"command": "cat"})
    assert s["status"] == "running"
    listed = await tool.dispatch("session_list", {})
    assert listed["count"] == 1
    done = await tool.dispatch("session_close", {"session_id": s["session_id"]})
    assert done["status"] == "closed"
    with pytest.raises(KeyError):
        await tool.dispatch("not-a-tool", {})


async def test_aclose_all(tmp_path):
    t = SessionTool(tmp_path / "s")
    a = await t.session_open("cat")
    b = await t.session_open("cat")
    await t.aclose()
    for pid in (a["pid"], b["pid"]):
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    listed = await t.session_list()
    assert {e["status"] for e in listed["sessions"]} == {"closed"}


# ---------- 验收 3:ssh localhost 集成(环境允许才跑) ----------


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _stderr_offers_password_auth(stderr: str) -> bool:
    """检查 OpenSSH BatchMode 拒绝消息中服务端是否宣告支持 password 认证。"""
    m = re.search(r"Permission denied \(([^)]+)\)", stderr)
    if not m:
        return False
    methods = {tok.strip().lower() for tok in m.group(1).split(",")}
    return "password" in methods


async def _ssh_would_prompt_password() -> bool:
    """BatchMode + 仅密码探测:非 0 且服务端确含 password 认证才走交互提示测试。"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "ssh", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=3",
            "localhost", "true",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, "LC_ALL": "C"},
        )
        try:
            _, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=10)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return False
    except OSError:
        return False
    if proc.returncode == 0:
        return False
    return _stderr_offers_password_auth(stderr_bytes.decode("utf-8", errors="replace"))


async def test_ssh_localhost_password_prompt(tool):
    if shutil.which("ssh") is None:
        pytest.skip("无 ssh 客户端")
    if not _port_open(22):
        pytest.skip("本机 sshd 未运行(集成项按规格 skip)")
    if not await _ssh_would_prompt_password():
        pytest.skip("本机 ssh 免密/拒口令登录,触发不了 password 提示")
    s = await tool.session_open(
        "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o PreferredAuthentications=password -o PubkeyAuthentication=no "
        "-o ConnectTimeout=5 localhost true"
    )
    r = await tool.session_read(
        s["session_id"], wait_pattern=r"(?i)password\s*:", timeout_seconds=20
    )
    assert r["matched"] is True
    assert any(e["prompt_type"] == "password" for e in r["events"])
    await tool.session_close(s["session_id"])


def test_ssh_password_auth_probe_parser():
    """防止 AWS 等禁用口令仅回 Permission denied (publickey) 误触发提示测试。"""
    assert _stderr_offers_password_auth(
        "runner@localhost: Permission denied (publickey,password).\n"
    )
    assert _stderr_offers_password_auth("Permission denied (password).\n")
    assert _stderr_offers_password_auth(
        "runner@localhost: Permission denied "
        "(publickey,keyboard-interactive,password).\n"
    )
    assert not _stderr_offers_password_auth(
        "runner@localhost: Permission denied (publickey).\n"
    )
    assert not _stderr_offers_password_auth(
        "ssh: connect to host localhost port 22: Connection refused\n"
    )
    assert not _stderr_offers_password_auth("")


# ---------- 验收 4:msfconsole(非 Kali skip,待 Kali 实测补跑) ----------

_MSFCONSOLE = shutil.which("msfconsole")


@pytest.mark.skipif(
    _MSFCONSOLE is None,
    reason="非 Kali 环境无 msfconsole——验收 4 待 Kali 实测补跑(见开发日志)",
)
async def test_msfconsole_full_flow(tool):
    # wait_pattern 必须两代提示符通吃:6.x 早期是 "msf6 > ",6.4.84 起实测改回
    # "msf > "(Kali 补测落盘原文实证,见 docs/dev-logs/WP-05.md「补测」)。
    # harness 的 PROMPT_PATTERNS 用 msf[56]? 本就兼容,是这里原先写死了旧字面量。
    s = await tool.session_open("msfconsole -q")  # -q 抑制启动 banner
    sid = s["session_id"]
    r = await tool.session_read(sid, wait_pattern=r"msf[56]? >", timeout_seconds=180)
    assert r["matched"] is True
    assert any(e["prompt_type"] == "msf6" for e in r["events"])

    await tool.session_send(sid, "use exploit/multi/handler")
    r = await tool.session_read(
        sid, wait_pattern=r"msf[56]? exploit\(multi/handler\) >", timeout_seconds=60
    )
    assert r["matched"] is True
    assert any(e["prompt_type"] == "msf6" for e in r["events"])

    await tool.session_send(sid, "info")
    r = await tool.session_read(
        sid, wait_pattern=r"msf[56]? exploit", timeout_seconds=60
    )
    assert "Payload options" in r["new_output"] or "Name:" in r["new_output"]

    await tool.session_send(sid, "exit")
    done = await tool.session_close(sid)
    assert done["sha256"] is not None


async def test_detached_slave_fd_does_not_block_session_eof(tool, monkeypatch):
    """leader 退出后,detached 后代持有 PTY slave 不得让会话永久等待 EOF。"""
    monkeypatch.setattr(
        "foam.tools.session.OUTPUT_DRAIN_TIMEOUT_SECONDS", 0.2, raising=False
    )
    real_reader_loop = SessionTool._reader_loop

    async def hold_eof_beyond_drain_timeout(self, session, reader):
        class HeldOpenReader:
            async def read(self, size):
                chunk = await reader.read(size)
                if chunk:
                    return chunk
                # macOS 会在 leader 退出时提前报 EOF;显式把 EOF 延到排空
                # 上界之后,在所有平台覆盖后代持 FD 的同一阻塞路径。
                await asyncio.sleep(0.5)
                return b""

        await real_reader_loop(self, session, HeldOpenReader())

    monkeypatch.setattr(SessionTool, "_reader_loop", hold_eof_beyond_drain_timeout)
    pid_path = tool.output_dir / "detached.pid"
    code = (
        "import os,pathlib,time;os.setsid();"
        f"pathlib.Path({str(pid_path)!r}).write_text(str(os.getpid()));"
        "time.sleep(300)"
    )
    opened = await tool.session_open(
        f"python3 -c {json.dumps(code)} & "
        f"while [ ! -e {json.dumps(str(pid_path))} ]; do sleep 0.01; done; "
        "printf 'leader-done'"
    )
    sid = opened["session_id"]
    session = tool._sessions[sid]
    pid = None
    try:
        await asyncio.wait_for(session.done.wait(), timeout=2)
        pid = int(pid_path.read_text())
        assert session.proc.returncode == 0
        result = await tool.session_close(sid)
        assert result["status"] == "exited"
        assert result["exit_code"] == 0
        assert Path(result["output_path"]).read_bytes() == b"leader-done"
        assert "输出可能未收尽" in result["error"]
        os.kill(pid, 0)  # 组外后代仍持有 FD,关闭 master 不等于杀死该后代
    finally:
        if pid is not None:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        await asyncio.wait_for(session.done.wait(), timeout=3)


async def test_fresh_process_output_is_drained_before_finalize(tool, monkeypatch):
    """即使读循环启动时 leader 已退出,已到 PTY 的正常输出仍须全量落盘。"""
    real_reader_loop = SessionTool._reader_loop

    async def delayed_reader_loop(self, session, reader):
        await session.proc.wait()
        assert session.proc.returncode == 0
        await real_reader_loop(self, session, reader)

    monkeypatch.setattr(SessionTool, "_reader_loop", delayed_reader_loop)
    opened = await tool.session_open("printf 'fresh-proc-output'")
    session = tool._sessions[opened["session_id"]]
    await asyncio.wait_for(session.done.wait(), timeout=2)
    result = await tool.session_close(opened["session_id"])
    assert result["status"] == "exited"
    assert "error" not in result
    assert Path(result["output_path"]).read_bytes() == b"fresh-proc-output"


# ---------- R03-A:统一关闭原语(aclose 诚实上报 / 有界收割 / 幂等) ----------


async def test_close_is_idempotent(tool):
    """R03-AC04:重复 close 无副作用——二次 aclose 短路返回同一结果对象。"""
    running = await tool.session_open("cat")
    exited = await tool.session_open("true")  # 立即自然退出
    for _ in range(50):  # 等 exited 终态(最多 5s)
        r = await tool.session_read(exited["session_id"])
        if r["status"] != "running":
            break
        await asyncio.sleep(0.1)
    assert r["status"] == "exited"

    first = await tool.aclose()
    assert first["cleanup_status"] == "ok"
    assert first["remaining_resources"] == []
    with pytest.raises(ProcessLookupError):
        os.kill(running["pid"], 0)  # 进程真死
    listed = {e["session_id"]: e for e in (await tool.session_list())["sessions"]}
    assert listed[running["session_id"]]["status"] == "closed"
    assert listed[exited["session_id"]]["status"] == "exited"  # 自然退出不被改写

    second = await tool.aclose()
    assert second is first  # 短路:同一结果,零副作用


async def test_session_open_refused_after_close(tool):
    """R03:aclose 后 session_open 拒绝新会话(与幂等短路配对,防开了没人收)。"""
    await tool.aclose()
    res = await tool.session_open("cat")
    assert "error" in res
    assert (await tool.session_list())["sessions"] == []


async def test_cancel_pending_read_then_close_reaps(tool):
    """R03-AC02 会话侧:挂起的 session_read 等待被取消,aclose 仍完整收割。"""
    s = await tool.session_open("cat")
    task = asyncio.create_task(
        tool.session_read(
            s["session_id"], wait_pattern="NEVER_MATCH_R03", timeout_seconds=60
        )
    )
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    result = await tool.aclose()
    assert result["cleanup_status"] == "ok"
    with pytest.raises(ProcessLookupError):
        os.kill(s["pid"], 0)
    listed = {e["session_id"]: e for e in (await tool.session_list())["sessions"]}
    assert listed[s["session_id"]]["status"] == "closed"


async def test_aclose_reap_failure_stays_honest(tool, monkeypatch):
    """R03-AC06:收割超时不再强标 closed——如实 partial + remaining_resources。

    AC05 同测:收割等待有总时间上界(打桩 kill 落空,断言上界+裕量内返回)。
    """
    s = await tool.session_open("cat")
    monkeypatch.setattr("foam.tools.session._kill_process_group", lambda _proc: None)
    monkeypatch.setattr("foam.tools.session.CLOSE_REAP_TIMEOUT_SECONDS", 0.3)
    start = time.monotonic()
    try:
        result = await tool.aclose()
        elapsed = time.monotonic() - start
        assert elapsed < 3  # AC05:有界(0.3s 等待上限 + 调度裕量)
        assert result["cleanup_status"] == "partial"
        [entry] = result["remaining_resources"]
        assert entry["session_id"] == s["session_id"]
        # 诚实:未收割的会话不被强标 closed(修复前 :634-635 的粉饰)
        listed = {e["session_id"]: e for e in (await tool.session_list())["sessions"]}
        assert listed[s["session_id"]]["status"] == "running"
    finally:
        # 打桩让工具杀不掉,测试自己收拾残局
        monkeypatch.undo()
        session = tool._sessions[s["session_id"]]
        os.killpg(os.getpgid(session.proc.pid), signal.SIGKILL)
        await asyncio.wait_for(session.done.wait(), timeout=5)


# ---------- R03 对抗评审收口:pid/pgid 复用守卫(会话层对称) ----------


def test_kill_process_group_skips_when_leader_reaped(monkeypatch):
    """pid/pgid 复用守卫:leader 已收割(returncode 非 None)时不 killpg——
    pgid 可能已被回收给陌生进程组(与 bash 层 _kill_group 同守卫)。"""
    from foam.tools.session import _kill_process_group

    calls = []
    monkeypatch.setattr(os, "getpgid", lambda _pid: 555)  # 证明跳过非因异常
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))

    class _Proc:
        pid = 424242
        returncode = 0  # 已被收割

        def kill(self):
            calls.append("proc.kill")

    _kill_process_group(_Proc())
    assert calls == []


def test_kill_process_group_kills_live_leader_group(monkeypatch):
    """对照组:leader 存活(returncode None)时行为不变——整组 SIGKILL。"""
    from foam.tools.session import _kill_process_group

    calls = []
    monkeypatch.setattr(os, "getpgid", lambda _pid: 555)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))

    class _Proc:
        pid = 424242
        returncode = None

        def kill(self):
            calls.append("proc.kill")

    _kill_process_group(_Proc())
    assert calls == [(555, signal.SIGKILL)]


# ---------------------------------------------------------------------------
# R07-B:提示事件回调(on_prompt)与敏感保护(转录 0600)
# ---------------------------------------------------------------------------


async def _wait_for(cond, *, wait_seconds=10.0, interval=0.05):
    """轮询等待条件成真(读循环事件异步到达);超时返回 False。"""
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(interval)
    return False


async def test_prompt_offset_dedup(tmp_path):
    """R07 AC02/AC03:同 offset 不重报;新 offset 相同提示产独立事件。

    检测时即触发(不依赖 session_read);read 排空事件不重复触发。
    """
    tool = SessionTool(tmp_path / "sess")
    fired: list[tuple[str, dict]] = []
    tool.on_prompt = lambda sid, event: fired.append((sid, event))
    try:
        s = await tool.session_open(
            "read -p 'password: ' a; read -p 'password: ' b; echo done:$a,$b"
        )
        sid = s["session_id"]
        # 检测时即触发:尚未发起任何 read,回调已到达
        assert await _wait_for(lambda: len(fired) >= 1)
        assert fired[0][0] == sid
        assert fired[0][1]["prompt_type"] == "password"
        assert fired[0][1]["type"] == "waiting_for_input"
        offset1 = fired[0][1]["offset"]
        # read 排空 LLM 面事件;同 offset(bytes_total 不变)不重报(AC02)
        r = await tool.session_read(sid)
        assert any(e["prompt_type"] == "password" for e in r["events"])
        r2 = await tool.session_read(sid)
        assert r2["events"] == []
        await asyncio.sleep(0.3)
        assert len(fired) == 1
        # 新 offset 上的相同提示产独立事件,不丢(AC03)
        await tool.session_send(sid, "TESTONLY-a")
        assert await _wait_for(lambda: len(fired) >= 2)
        assert fired[1][1]["prompt_type"] == "password"
        assert fired[1][1]["offset"] > offset1
        # 流程仍可走完(回调不影响会话行为)
        await tool.session_send(sid, "TESTONLY-b")
        r3 = await tool.session_read(
            sid, wait_pattern=r"done:TESTONLY-a,TESTONLY-b", timeout_seconds=5
        )
        assert r3["matched"] is True
    finally:
        await tool.aclose()


async def test_on_prompt_callback_exception_safe(tool):
    """R07:回调异常被捕获——读循环不死,LLM 面事件照常投递。"""
    calls = []

    def _boom(_sid, _event):
        calls.append(1)
        raise RuntimeError("TESTONLY 回调爆炸")

    tool.on_prompt = _boom
    s = await tool.session_open("read -p 'password: ' x; echo got:$x")
    sid = s["session_id"]
    assert await _wait_for(lambda: len(calls) >= 1)
    r = await tool.session_read(sid)
    assert any(e["prompt_type"] == "password" for e in r["events"])
    # 读循环未死:后续交互正常
    await tool.session_send(sid, "x1")
    r2 = await tool.session_read(sid, wait_pattern="got:x1", timeout_seconds=5)
    assert r2["matched"] is True
    await tool.session_close(sid)


async def test_transcript_file_mode_600(tool):
    """R07 AC04:会话转录是敏感产物(可能含口令回显),权限钉 0600。"""
    s = await tool.session_open("cat")
    path = s["output_path"]
    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o600, oct(mode)
    done = await tool.session_close(s["session_id"])
    assert done["status"] == "closed"
    # 关闭定稿后权限保持
    assert (os.stat(path).st_mode & 0o777) == 0o600


# ---------------------------------------------------------------------------
# R07 评审收口:session_open 的 chmod 失败路径(与 spawn/connect 失败同形态)
# ---------------------------------------------------------------------------


async def test_open_chmod_failure_cleans_up(tmp_path, monkeypatch):
    """chmod 失败:清理已建资源(杀进程组+收割+关 transport/recorder 句柄)
    后上抛——不留未注册孤儿,aclose 无残留,open 仍以 raise 形态失败。"""
    from foam.tools import session as session_mod

    procs: list = []
    recorders: list = []
    real_spawn = asyncio.create_subprocess_exec
    real_recorder = session_mod.OutputRecorder

    async def _spawn_spy(*args, **kwargs):
        proc = await real_spawn(*args, **kwargs)
        procs.append(proc)
        return proc

    def _recorder_spy(*args, **kwargs):
        recorder = real_recorder(*args, **kwargs)
        recorders.append(recorder)
        return recorder

    def _chmod_boom(_path, _mode):
        raise OSError("TESTONLY 注入 chmod 失败")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_spy)
    monkeypatch.setattr(session_mod, "OutputRecorder", _recorder_spy)
    monkeypatch.setattr(os, "chmod", _chmod_boom)

    tool = SessionTool(tmp_path / "sess")
    try:
        with pytest.raises(OSError, match="TESTONLY"):
            await tool.session_open("sleep 30")
        assert len(procs) == 1
        proc = procs[0]
        assert proc.returncode is not None  # 已杀并收割(kill 进程组 + wait)
        with pytest.raises(ProcessLookupError):
            os.kill(proc.pid, 0)  # 进程真死,非仅标记
        assert recorders[0].finalized  # 转录文件句柄已关
        assert tool._sessions == {}  # 未注册:open 失败即无会话产生
        report = await tool.aclose()
        assert report["cleanup_status"] == "ok"
        assert report["remaining_resources"] == []
    finally:
        # 红基线/断言失败路径兜底:不留孤儿 sleep(评审要求实测无残留)
        for proc in procs:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        await tool.aclose()
