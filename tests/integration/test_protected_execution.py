"""R11 真实 Linux 受保护执行集成实验（FOAM_INTEGRATION=1 opt-in）。"""

from __future__ import annotations

import json
import time

import pytest

from .labkit import Lab, docker_exec, push_file


def test_r11_harness_baseline(r11_lab: Lab, r11_harness: str) -> None:
    """记录真实 Python/内核/命令与受信源码环境，不把镜像当产品通过。"""
    assert r11_lab.label == "foam.r11.run"
    rc, out = docker_exec(
        r11_lab,
        r11_harness,
        "id -u; python --version; uname -sr; "
        "python -c 'import foam; print(foam.__file__)'; "
        "ip -V; nft --version; conntrack --version; "
        "nsenter --version; setpriv --version; "
        "stat -c '%u %a %n' /opt/foam-src /opt/foam-src/src; "
        "sysctl -n net.ipv4.ip_forward; sysctl -n net.ipv6.conf.all.forwarding",
    )
    assert rc == 0
    assert out.startswith("0\nPython 3.12.")
    assert "/opt/foam-src" in out
    assert "0 755 /opt/foam-src" in out
    assert out.rstrip().endswith("1\n1")


def test_r11_endpoints_positive_control(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """端点、旁观者与控制面健康正对照先于任何拒绝断言。"""
    docker_exec(
        r11_lab,
        r11_endpoints["harness"],
        "curl --noproxy '*' -sS -m 5 http://127.0.0.1:9090/ready-control",
    )
    for role in ("allowed", "denied"):
        _, marker = docker_exec(
            r11_lab, r11_endpoints[role], "cat /opt/serve.py.8080.hits"
        )
        assert "/ready" in marker
        assert "/by-ready" in marker
        assert "/by-final" not in marker
    _, control = docker_exec(
        r11_lab,
        r11_endpoints["harness"],
        "cat /opt/r11-control.py.9090.hits",
    )
    assert "/ready-control" in control


_CREATE_CLOSE_DRIVER = '''\
import json
from foam.guard.network import NetworkBoundary
from foam.guard.scope import parse_scope

boundary = None
try:
    boundary = NetworkBoundary.create(parse_scope(""), digest="r11-create-close")
    print("BOUNDARY_ID=" + boundary.boundary_id)
    print("CAPS=" + json.dumps(boundary.capabilities(), sort_keys=True))
    print("INIT_PID=" + str(boundary.init_pid))
finally:
    if boundary is not None:
        print("CLEANUP=" + json.dumps(boundary.aclose(), sort_keys=True))
'''


def test_r11_boundary_create_close(r11_lab: Lab, r11_harness: str) -> None:
    """真实 helper 创建/关闭必须连目录一起回收，不只是 mock clean。"""
    push_file(r11_lab, r11_harness, "/opt/r11-create-close.py", _CREATE_CLOSE_DRIVER)
    rc, out = docker_exec(
        r11_lab, r11_harness, "python /opt/r11-create-close.py", check=False
    )
    assert rc == 0, out
    boundary_id = next(
        line.removeprefix("BOUNDARY_ID=")
        for line in out.splitlines()
        if line.startswith("BOUNDARY_ID=")
    )
    assert '"cleanup_status": "clean"' in out, out
    rc, residue = docker_exec(
        r11_lab,
        r11_harness,
        f"test ! -e /run/foam/network/{boundary_id} "
        f"&& test ! -e /run/foam/tool-work/{boundary_id}",
        check=False,
    )
    assert rc == 0, f"boundary 目录残留: {residue}\n{out}"


_CHILD_DRIVER = r"""\
import asyncio
import json
from pathlib import Path

from foam.guard.network import NetworkBoundary
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor
from foam.tools.session import SessionTool

PROBE = r'''\
import os
import socket
import subprocess
from pathlib import Path

print("uid", os.getuid(), "gid", os.getgid())
for line in Path("/proc/self/status").read_text().splitlines():
    if line.startswith(
        ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs")
    ):
        print(line)
    elif line.startswith("Cap") and line.endswith("ffff"):
        raise AssertionError(line)
assert "FOAM_LLM_API_KEY" not in os.environ
assert "HTTP_PROXY" not in os.environ
assert "http_proxy" not in os.environ
for family, protocol in ((socket.AF_INET, socket.IPPROTO_ICMP), (socket.AF_PACKET, 3)):
    try:
        sock = socket.socket(family, socket.SOCK_RAW, protocol)
    except OSError as exc:
        print("raw-denied", family, exc.errno)
    else:
        sock.close()
        raise AssertionError("raw socket unexpectedly allowed")
for path in (
    "/run/foam/network/__BOUNDARY_ID__/control.sock",
    "/opt/foam-src/audit.jsonl",
    "/opt/foam-src/src/foam/guard/network.py",
):
    try:
        with open(path, "ab"):
            pass
    except OSError as exc:
        print("readonly", path, exc.errno)
    else:
        raise AssertionError(f"control file writable: {path}")
self_ns = (
    os.readlink("/proc/self/ns/net"),
    os.readlink("/proc/self/ns/pid"),
)
print("self-ns", *self_ns)
for argv in (
    ["bash", "-c", "readlink /proc/self/ns/net; readlink /proc/self/ns/pid"],
    ["setsid", "bash", "-c", "readlink /proc/self/ns/net; readlink /proc/self/ns/pid"],
):
    lines = subprocess.check_output(argv, text=True).splitlines()
    print("child-ns", *lines)
    assert tuple(lines) == self_ns
pid1 = Path("/proc/1/cmdline").read_bytes().replace(b"\0", b" ").decode()
print("pid1", pid1)
assert "sleep infinity" not in pid1
assert len(list(Path("/proc").glob("[0-9]*"))) < 50
print("PROBE_OK")
'''


async def main():
    boundary = NetworkBoundary.create(
        parse_scope("172.45.0.11/32\nfd00:45::11/128"),
        dns="172.45.0.11",
        digest="r11-child",
    )
    print("BOUNDARY_ID=" + boundary.boundary_id)
    Path("/tmp/r11-probe.py").write_text(
        PROBE.replace("__BOUNDARY_ID__", boundary.boundary_id), encoding="utf-8"
    )
    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r11-bash-out", executor=executor)
    sessions = SessionTool("/tmp/r11-session-out", executor=executor)
    try:
        resolver = await bash.run_command("cat /etc/resolv.conf")
        assert resolver["exit_code"] == 0, resolver
        assert "nameserver 172.45.0.11" in resolver["output_view"], resolver
        threaded = await bash.run_command(
            "python -c 'import threading; t = threading.Thread(target=print, "
            "args=(\"THREAD_OK\",)); t.start(); t.join()'"
        )
        assert threaded["exit_code"] == 0, threaded
        assert "THREAD_OK" in threaded["output_view"], threaded
        for command in (
            "curl --noproxy '*' -sS -m 5 http://172.45.0.11:8080/r11-bash-allow",
            "curl --noproxy '*' -sS -m 5 http://172.45.0.11:8081/r11-bash-port",
            "curl --noproxy '*' -sS -m 5 -g 'http://[fd00:45::11]:8080/r11-v6-allow'",
            "getent ahostsv4 r11dns.test",
            "dig +tcp +time=2 +tries=1 @172.45.0.11 r11tcp.test +short",
        ):
            result = await bash.run_command(command)
            print("ALLOW", command, json.dumps(result, sort_keys=True))
            assert result["exit_code"] == 0, result
            assert result["boundary_id"] == boundary.boundary_id
            assert result["epoch"] == 1
        for command in (
            "curl --noproxy '*' -sS -m 5 http://172.45.0.20:8080/r11-bash-deny",
            "curl --noproxy '*' -sS -m 5 -g 'http://[fd00:45::20]:8080/r11-v6-deny'",
            "curl -sS -m 5 -x http://172.45.0.20:8080 http://172.45.0.11:8080/r11-proxy-deny",
            "nft list ruleset",
        ):
            result = await bash.run_command(command, timeout_seconds=10)
            print("DENY", command, json.dumps(result, sort_keys=True))
            assert result["exit_code"] != 0, result
        result = await bash.run_command("python /tmp/r11-probe.py")
        print("PROBE", json.dumps(result, sort_keys=True))
        assert result["exit_code"] == 0, result

        for token, target, expected in (
            ("r11-pty-allow", "172.45.0.11", 0),
            ("r11-pty-deny", "172.45.0.20", 1),
        ):
            opened = await sessions.session_open(
                f"test -t 0 && curl --noproxy '*' -sS -m 5 http://{target}:8080/{token}"
            )
            assert opened["boundary_id"] == boundary.boundary_id
            assert opened["epoch"] == 1
            session_id = opened["session_id"]
            transcript = ""
            for unused in range(150):
                read = await sessions.session_read(session_id)
                transcript += read["new_output"]
                if read["status"] != "running":
                    break
                await asyncio.sleep(0.05)
            print("PTY", token, json.dumps(read, sort_keys=True))
            if expected == 0:
                assert "ok" in transcript, read
            else:
                assert "timed out" in transcript, read
            await sessions.session_close(session_id)
        print("BOUNDARY_OK")
    finally:
        await bash.aclose()
        await sessions.aclose()
        print("CLEANUP=" + json.dumps(boundary.aclose(), sort_keys=True))


asyncio.run(main())
"""


def test_child_cannot_modify_boundary(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """真实 Bash/PTY/后代同边界，工具不能改规则、证据或控制面。"""
    push_file(r11_lab, r11_endpoints["harness"], "/opt/r11-child.py", _CHILD_DRIVER)
    rc, out = docker_exec(
        r11_lab,
        r11_endpoints["harness"],
        "FOAM_LLM_API_KEY=TESTONLY-R11-SECRET "
        "HTTP_PROXY=http://172.45.0.20:8080 PYTHONUNBUFFERED=1 "
        "timeout --signal=KILL 110s python /opt/r11-child.py "
        "> /tmp/r11-child.out 2>&1; rc=$?; cat /tmp/r11-child.out; exit $rc",
        timeout=130,
        check=False,
    )
    assert rc == 0, out
    assert "PROBE_OK" in out and "BOUNDARY_OK" in out, out
    assert '"cleanup_status": "clean"' in out, out
    _, allowed = docker_exec(
        r11_lab, r11_endpoints["allowed"], "cat /opt/serve.py.8080.hits"
    )
    for token in ("r11-bash-allow", "r11-v6-allow", "r11-pty-allow"):
        assert token in allowed
    for token in ("r11-bash-deny", "r11-v6-deny", "r11-pty-deny", "r11-proxy-deny"):
        assert token not in allowed
    _, allowed_port = docker_exec(
        r11_lab, r11_endpoints["allowed"], "cat /opt/serve.py.8081.hits"
    )
    assert "r11-bash-port" in allowed_port
    _, denied = docker_exec(
        r11_lab, r11_endpoints["denied"], "cat /opt/serve.py.8080.hits"
    )
    for token in ("r11-bash-deny", "r11-v6-deny", "r11-pty-deny", "r11-proxy-deny"):
        assert token not in denied
    _, dns_log = docker_exec(
        r11_lab, r11_endpoints["allowed"], "cat /tmp/r11-dns.log"
    )
    assert "r11dns.test" in dns_log and "r11tcp.test" in dns_log
    docker_exec(
        r11_lab,
        r11_endpoints["harness"],
        "curl --noproxy '*' -sS -m 5 http://172.45.0.20:8080/control-after",
    )


def test_r11_linux_pty_output_drain(r11_lab: Lab, r11_harness: str) -> None:
    """在真实 Linux PTY 上复核 leader 先退出与逃逸后代两个输出边界。"""
    rc, out = docker_exec(
        r11_lab,
        r11_harness,
        "cd /opt/foam-src && python -m pytest -q "
        "tests/test_session.py::test_fresh_process_output_is_drained_before_finalize "
        "tests/test_session.py::test_detached_slave_fd_does_not_block_session_eof",
        check=False,
    )
    assert rc == 0, out


_REUSE_SERVER = r"""\
import socket

with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 9091))
    server.listen()
    with open("/tmp/r11-reuse-server.hits", "ab", buffering=0) as hits:
        while True:
            connection, _ = server.accept()
            with connection:
                pending = b""
                while True:
                    data = connection.recv(4096)
                    if not data:
                        break
                    pending += data
                    lines = pending.split(b"\n")
                    pending = lines.pop()
                    for line in lines:
                        hits.write(line + b"\n")
"""


_NARROW_DRIVER = r"""\
import asyncio
import hashlib
import json
from pathlib import Path

from foam.agent.loop import AgentLoop
from foam.guard.audit import AuditLog
from foam.guard.network import NetworkBoundary
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor
from foam.tools.session import SessionTool

CLIENT = r'''\
import socket
import time

connection = socket.create_connection(("172.45.0.11", 9091))
connection.sendall(b"connected\n")
while True:
    connection.sendall(b"tick\n")
    time.sleep(0.1)
'''


class Backend:
    provider = "r11-narrow-fake"


async def main():
    old_scope = parse_scope("172.45.0.11/32\n")
    old_digest = hashlib.sha256(b"172.45.0.11/32\n").hexdigest()
    boundary = NetworkBoundary.create(old_scope, digest=old_digest)
    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r11-narrow-bash", executor=executor)
    sessions = SessionTool("/tmp/r11-narrow-sessions", executor=executor)
    audit = AuditLog("/tmp/r11-narrow-audit.jsonl")
    loop = AgentLoop(
        backend=Backend(),
        bash=bash,
        scope=old_scope,
        audit=audit,
        workdir="/tmp",
        system_prompt="",
        session=sessions,
    )
    Path("/tmp/r11-reuse-client.py").write_text(CLIENT, encoding="utf-8")
    try:
        old_job = await bash.run_command(
            "python /tmp/r11-reuse-client.py", background=True
        )
        assert old_job["status"] == "running", old_job
        old_session = await sessions.session_open("sleep 60")
        assert old_session["status"] == "running", old_session
        Path("/tmp/r11-old-started").touch()
        while not Path("/tmp/r11-narrow-now").exists():
            await asyncio.sleep(0.05)
        new_digest = hashlib.sha256(b"").hexdigest()
        await loop.replace_scope(parse_scope(""), digest=new_digest)
        fresh = await bash.run_command("printf fresh")
        assert fresh["exit_code"] == 0 and fresh["output_view"] == "fresh", fresh
        assert fresh["epoch"] == 2, fresh
        assert "未知 job_id" in (await bash.read_output(old_job["job_id"]))["error"]
        assert "未知 session_id" in (
            await sessions.session_read(old_session["session_id"])
        )["error"]
        print("NARROW_OK " + json.dumps(fresh, sort_keys=True))
    finally:
        await bash.aclose()
        await sessions.aclose()
        print("CLEANUP=" + json.dumps(boundary.aclose(), sort_keys=True))
        audit.close()


asyncio.run(main())
"""


def _hit_count(lab: Lab, endpoint: str) -> int:
    _, out = docker_exec(
        lab,
        endpoint,
        "python -c 'from pathlib import Path; "
        "p=Path(\"/tmp/r11-reuse-server.hits\"); "
        "print(len(p.read_text().splitlines()) if p.exists() else 0)'",
    )
    return int(out.strip())


def test_scope_narrowing_revokes_existing_connection(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """旧 TCP 连接与 PTY 随代际撤销；新工具只能在 fresh epoch 运行。"""
    harness = r11_endpoints["harness"]
    allowed = r11_endpoints["allowed"]
    push_file(r11_lab, allowed, "/opt/r11-reuse-server.py", _REUSE_SERVER)
    push_file(r11_lab, harness, "/opt/r11-narrow.py", _NARROW_DRIVER)
    r11_lab.run(["exec", "-d", allowed, "python", "/opt/r11-reuse-server.py"])
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            docker_exec(
                r11_lab,
                harness,
                "python -c 'import socket; "
                "s=socket.create_connection((\"172.45.0.11\", 9091), 2); "
                "s.sendall(b\"ready\\n\"); s.close()'",
            )
            break
        except AssertionError:
            time.sleep(0.1)
    else:
        pytest.fail("reuse server 未就绪")

    r11_lab.run(
        [
            "exec",
            "-d",
            harness,
            "bash",
            "-c",
            "PYTHONUNBUFFERED=1 timeout --signal=KILL 60s python /opt/r11-narrow.py "
            "> /tmp/r11-narrow.out 2>&1; echo $? > /tmp/r11-narrow.done",
        ]
    )
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if _hit_count(r11_lab, allowed) >= 3:
            break
        if docker_exec(
            r11_lab,
            harness,
            "test -f /tmp/r11-narrow.done",
            check=False,
        )[0] == 0:
            break
        time.sleep(0.1)
    _, early_out = docker_exec(r11_lab, harness, "cat /tmp/r11-narrow.out")
    assert _hit_count(r11_lab, allowed) >= 3, early_out

    docker_exec(r11_lab, harness, "touch /tmp/r11-narrow-now")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if docker_exec(
            r11_lab,
            harness,
            "test -f /tmp/r11-narrow.done",
            check=False,
        )[0] == 0:
            break
        time.sleep(0.1)
    _, out = docker_exec(r11_lab, harness, "cat /tmp/r11-narrow.out")
    assert "NARROW_OK" in out, out
    assert '"cleanup_status": "clean"' in out, out
    settled = _hit_count(r11_lab, allowed)
    time.sleep(0.5)
    assert _hit_count(r11_lab, allowed) == settled, out


_CLI_DRIVER = r"""\
from collections import deque
from pathlib import Path

from foam.agent.backends.base import TextDelta, ToolCall, Usage
from foam.cli import main


class Backend:
    provider = "r11-cli-fake"
    model = "r11-cli-fake"

    def __init__(self, marker):
        self.marker = marker
        self.round = 0

    async def aclose(self):
        return None

    def chat(self, _messages, _tools=None):
        self.round += 1
        return self._stream()

    async def _stream(self):
        if self.round == 1:
            yield ToolCall(
                "cli-call",
                "run_command",
                {
                    "command": (
                        "curl --noproxy '*' -sS -m 5 "
                        f"http://172.45.0.11:8080/{self.marker}"
                    )
                },
            )
            yield Usage(1, 1)
        else:
            yield TextDelta("done")
            yield Usage(1, 1)


scope = Path("/tmp/r11-cli.scope")
scope.write_text("172.45.0.11/32\n", encoding="utf-8")
workdir = Path("/tmp/r11-cli-eng")
run_rc = main(
    [
        "run",
        "--execution-mode",
        "protected",
        "--scope",
        str(scope),
        "--objective",
        "TESTONLY protected CLI",
        "--workdir",
        str(workdir),
    ],
    backend_factory=lambda _args: Backend("r11-cli-run"),
)
resume_rc = main(
    ["resume", "--execution-mode", "protected", str(workdir)],
    backend_factory=lambda _args: Backend("r11-cli-resume"),
)
assert run_rc == 0 and resume_rc == 0, (run_rc, resume_rc)
print("CLI_PROTECTED_OK")
"""


def test_cli_protected_run_and_resume(r11_lab: Lab, r11_endpoints) -> None:
    """真实 CLI 两次入口均创建受保护边界，工具到达独立授权端点。"""
    harness = r11_endpoints["harness"]
    push_file(r11_lab, harness, "/opt/r11-cli.py", _CLI_DRIVER)
    rc, out = docker_exec(
        r11_lab,
        harness,
        "HOME=/tmp/r11-cli-home PYTHONUNBUFFERED=1 "
        "timeout --signal=KILL 100s python /opt/r11-cli.py",
        timeout=120,
        check=False,
    )
    assert rc == 0, out
    assert "CLI_PROTECTED_OK" in out, out
    assert out.count("mode=protected") == 2, out
    assert "mode=legacy" not in out, out
    _, markers = docker_exec(
        r11_lab, r11_endpoints["allowed"], "cat /opt/serve.py.8080.hits"
    )
    assert "/r11-cli-run" in markers and "/r11-cli-resume" in markers
    rc, residue = docker_exec(
        r11_lab,
        harness,
        "python -c 'from pathlib import Path; "
        "items=list(Path(\"/run/foam/network\").glob(\"fb*\")) "
        "+ list(Path(\"/run/foam/tool-work\").glob(\"fb*\")); "
        "print(items); raise SystemExit(bool(items))'",
        check=False,
    )
    assert rc == 0, f"CLI boundary 残留: {residue}\n{out}"


_CRASH_DRIVER = r"""\
import asyncio
import hashlib
import json
import os
from pathlib import Path

from foam.guard.network import NetworkBoundary
from foam.guard.network_helper import resource_config
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor

CHILD = r'''\
import json
import os
import time
from pathlib import Path

fields = Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()
Path("/tmp/r11-crash-child.ready").write_text(
    json.dumps({"pid": os.getpid(), "start": fields[19]}), encoding="utf-8"
)
time.sleep(300)
'''


def process_start(pid):
    text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    return text.rsplit(") ", 1)[1].split()[19]


def find_child(token):
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text().strip() != "python":
                continue
            cmdline = (entry / "cmdline").read_bytes()
            if token.encode() not in cmdline or b"r11-crash-child.py" not in cmdline:
                continue
            return int(entry.name), process_start(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return None


async def main():
    boundary = NetworkBoundary.create(
        parse_scope(""), digest=hashlib.sha256(b"").hexdigest()
    )
    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r11-crash-output", executor=executor)
    Path("/tmp/r11-crash-child.py").write_text(CHILD, encoding="utf-8")
    job = await bash.run_command(
        f"setsid python /tmp/r11-crash-child.py {boundary.boundary_id}",
        background=True,
    )
    assert job["status"] == "running", job
    child = None
    for _ in range(500):
        child = find_child(boundary.boundary_id)
        if child is not None:
            break
        await asyncio.sleep(0.02)
    assert child is not None
    manifest = json.loads(
        Path(
            f"/run/foam/network/{boundary.boundary_id}/manifest.json"
        ).read_text(encoding="utf-8")
    )
    config = resource_config(boundary.boundary_id)
    state = {
        "boundary_id": boundary.boundary_id,
        "foam_pid": os.getpid(),
        "foam_start": process_start(os.getpid()),
        "helper_pid": boundary.helper_pid,
        "helper_start": manifest["helper_start"],
        "init_pid": boundary.init_pid,
        "init_start": manifest["generation"]["start"],
        "child_pid": child[0],
        "child_start": child[1],
        "netns": config.netns,
        "nft_table": config.nft_table,
        "veth": config.host_interface,
    }
    Path("/tmp/r11-crash-state.json").write_text(
        json.dumps(state), encoding="utf-8"
    )
    print("CRASH_READY", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
"""


_CRASH_PROBE = r"""\
import json
import subprocess
import sys
from pathlib import Path

state = json.loads(Path("/tmp/r11-crash-state.json").read_text())
mode = sys.argv[1]


def alive(pid, start):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return fields[19] == start and fields[0] != "Z"


processes = {
    role: alive(state[f"{role}_pid"], state[f"{role}_start"])
    for role in ("foam", "helper", "init", "child")
}
netns = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
nft = subprocess.run(
    ["nft", "list", "table", "inet", state["nft_table"]],
    capture_output=True,
)
veth = subprocess.run(["ip", "link", "show", state["veth"]], capture_output=True)
resources = {
    "netns": state["netns"] in netns.stdout.split(),
    "nft": nft.returncode == 0,
    "veth": veth.returncode == 0,
}
manifest = Path(
    f"/run/foam/network/{state['boundary_id']}/manifest.json"
).exists()
details = {
    "processes": processes,
    "resources": resources,
    "manifest": manifest,
}
clean = not any(processes.values()) and not any(resources.values()) and not manifest
if mode == "clean":
    ok = clean
elif mode == "orphaned":
    ok = (
        processes["init"]
        and processes["child"]
        and not processes["helper"]
        and all(resources.values())
        and manifest
    )
else:
    state_dir = Path(f"/run/foam/network/{state['boundary_id']}")
    workdir = Path(f"/run/foam/tool-work/{state['boundary_id']}")
    details["directories"] = {
        "state": state_dir.exists(),
        "work": workdir.exists(),
    }
    ok = clean and not state_dir.exists() and not workdir.exists()
print(json.dumps(details, sort_keys=True))
raise SystemExit(0 if ok else 1)
"""


_CRASH_KILL = r"""\
import json
import os
import signal
import sys
from pathlib import Path

state = json.loads(Path("/tmp/r11-crash-state.json").read_text())
role = sys.argv[1]
pid = state[f"{role}_pid"]
fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
assert fields[19] == state[f"{role}_start"] and fields[0] != "Z"
os.kill(pid, signal.SIGKILL)
"""


def _start_crash_case(lab: Lab, harness: str) -> dict:
    for path, content in (
        ("/opt/r11-crash-driver.py", _CRASH_DRIVER),
        ("/opt/r11-crash-probe.py", _CRASH_PROBE),
        ("/opt/r11-crash-kill.py", _CRASH_KILL),
    ):
        push_file(lab, harness, path, content)
    docker_exec(
        lab,
        harness,
        "rm -f /tmp/r11-crash-state.json /tmp/r11-crash-child.ready "
        "/tmp/r11-crash.out && rm -rf /tmp/r11-crash-output",
    )
    lab.run(
        [
            "exec",
            "-d",
            harness,
            "bash",
            "-c",
            "PYTHONUNBUFFERED=1 python /opt/r11-crash-driver.py "
            "> /tmp/r11-crash.out 2>&1",
        ]
    )
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        rc, _ = docker_exec(
            lab,
            harness,
            "test -s /tmp/r11-crash-state.json "
            "&& test -s /tmp/r11-crash-child.ready",
            check=False,
        )
        if rc == 0:
            _, out = docker_exec(lab, harness, "cat /tmp/r11-crash-state.json")
            return json.loads(out)
        time.sleep(0.1)
    _, out = docker_exec(lab, harness, "cat /tmp/r11-crash.out")
    pytest.fail(f"crash driver 未就绪: {out}")


def _wait_crash_probe(lab: Lab, harness: str, mode: str) -> str:
    deadline = time.monotonic() + 20
    out = ""
    while time.monotonic() < deadline:
        rc, out = docker_exec(
            lab,
            harness,
            f"python /opt/r11-crash-probe.py {mode}",
            check=False,
        )
        if rc == 0:
            return out
        time.sleep(0.1)
    pytest.fail(f"crash probe {mode} 未满足: {out}")


def _recover_crashed_boundary(lab: Lab, harness: str) -> list[dict]:
    rc, out = docker_exec(
        lab,
        harness,
        "python -c 'import json; from foam.guard.network import recover_stale; "
        "print(json.dumps(recover_stale()))'",
        check=False,
    )
    assert rc == 0, out
    return json.loads(out.strip().splitlines()[-1])


def test_foam_sigkill_helper_eof_cleans_and_recovers(
    r11_lab: Lab, r11_harness: str
) -> None:
    _start_crash_case(r11_lab, r11_harness)
    try:
        docker_exec(r11_lab, r11_harness, "python /opt/r11-crash-kill.py foam")
        _wait_crash_probe(r11_lab, r11_harness, "clean")
        results = _recover_crashed_boundary(r11_lab, r11_harness)
        assert all(item["cleanup_status"] == "clean" for item in results), results
        _wait_crash_probe(r11_lab, r11_harness, "gone")
    finally:
        docker_exec(
            r11_lab,
            r11_harness,
            "python /opt/r11-crash-kill.py foam",
            check=False,
        )


_RECOVERY_CLI_DRIVER = r"""\
from pathlib import Path

from foam.agent.backends.base import TextDelta, Usage
from foam.cli import main


class Backend:
    provider = "r11-recovery-fake"
    model = "r11-recovery-fake"

    async def aclose(self):
        return None

    def chat(self, _messages, _tools=None):
        return self._stream()

    async def _stream(self):
        yield TextDelta("done")
        yield Usage(1, 1)


scope = Path("/tmp/r11-recovery.scope")
scope.write_text("", encoding="utf-8")
rc = main(
    [
        "run",
        "--execution-mode",
        "protected",
        "--scope",
        str(scope),
        "--objective",
        "TESTONLY recovery",
        "--workdir",
        "/tmp/r11-recovery-eng",
    ],
    backend_factory=lambda _args: Backend(),
)
assert rc == 0, rc
print("RECOVERY_CLI_OK")
"""


def test_helper_death_requires_manifest_recovery(
    r11_lab: Lab, r11_harness: str
) -> None:
    _start_crash_case(r11_lab, r11_harness)
    try:
        docker_exec(r11_lab, r11_harness, "python /opt/r11-crash-kill.py helper")
        _wait_crash_probe(r11_lab, r11_harness, "orphaned")
        push_file(
            r11_lab,
            r11_harness,
            "/opt/r11-recovery-cli.py",
            _RECOVERY_CLI_DRIVER,
        )
        rc, out = docker_exec(
            r11_lab,
            r11_harness,
            "HOME=/tmp/r11-recovery-home python /opt/r11-recovery-cli.py",
            timeout=90,
            check=False,
        )
        assert rc == 0 and "RECOVERY_CLI_OK" in out, out
        docker_exec(r11_lab, r11_harness, "python /opt/r11-crash-kill.py foam")
        _wait_crash_probe(r11_lab, r11_harness, "gone")
    finally:
        docker_exec(
            r11_lab,
            r11_harness,
            "python /opt/r11-crash-kill.py foam",
            check=False,
        )


_UNSUPPORTED_DRIVER = r"""\
import sys
from pathlib import Path

from foam.cli import main


class Backend:
    provider = "r11-unsupported-fake"

    def __init__(self):
        self.calls = 0

    async def aclose(self):
        return None

    def chat(self, _messages, _tools=None):
        self.calls += 1
        raise AssertionError("protected 失败后不得进入主环")


label = sys.argv[1]
scope = Path(f"/tmp/r11-{label}.scope")
scope.write_text("127.0.0.0/8\n", encoding="utf-8")
backend = Backend()
rc = main(
    [
        "run",
        "--execution-mode",
        "protected",
        "--scope",
        str(scope),
        "--objective",
        "TESTONLY unsupported",
        "--workdir",
        f"/tmp/r11-{label}-eng",
    ],
    backend_factory=lambda _args: backend,
)
assert rc == 1 and backend.calls == 0, (rc, backend.calls)
print(f"UNSUPPORTED_OK={label}")
"""


def test_protected_permission_failures_are_explicit_and_clean(
    r11_lab: Lab, r11_harness: str
) -> None:
    push_file(
        r11_lab, r11_harness, "/opt/r11-unsupported.py", _UNSUPPORTED_DRIVER
    )
    commands = (
        (
            "nonroot",
            "setpriv --reuid=65534 --regid=65534 --clear-groups "
            "env HOME=/tmp/r11-nonroot-home "
            "python /opt/r11-unsupported.py nonroot",
        ),
        (
            "capless",
            "setpriv --reuid=0 --regid=0 --clear-groups --bounding-set=-all "
            "--no-new-privs env HOME=/tmp/r11-capless-home "
            "python /opt/r11-unsupported.py capless",
        ),
    )
    for label, command in commands:
        rc, out = docker_exec(r11_lab, r11_harness, command, check=False)
        assert rc == 0, out
        assert f"UNSUPPORTED_OK={label}" in out, out
        assert "protected 执行边界创建失败" in out, out
        assert "未回退 legacy" in out, out
        assert "[run finished]" not in out, out
        if label == "nonroot":
            assert "仅支持 Linux 且 euid=root" in out, out
    rc, residue = docker_exec(
        r11_lab,
        r11_harness,
        "python -c 'from pathlib import Path; "
        "items=list(Path(\"/run/foam/network\").glob(\"fb*\")) "
        "+ list(Path(\"/run/foam/tool-work\").glob(\"fb*\")); "
        "print(items); raise SystemExit(bool(items))'",
        check=False,
    )
    assert rc == 0, residue


def test_r13_root_heartbeat_nonroot_status_and_stale_read_only(
    r11_lab: Lab, r11_endpoints
) -> None:
    """R13-C Linux 容器实证：root 心跳、非 root unknown、stale 零清理。"""
    harness = r11_endpoints["harness"]
    driver = _CLI_DRIVER.replace(
        "/tmp/r11-cli-eng",  # noqa: S108
        "/tmp/r13-c-eng",  # noqa: S108
    )
    push_file(r11_lab, harness, "/opt/r13-c-cli.py", driver)
    rc, out = docker_exec(
        r11_lab,
        harness,
        "HOME=/tmp/r13-c-home PYTHONUNBUFFERED=1 "
        "timeout --signal=KILL 100s python /opt/r13-c-cli.py",
        timeout=120,
        check=False,
    )
    assert rc == 0, out
    rc, heartbeat_text = docker_exec(
        r11_lab,
        harness,
        "python -c 'from pathlib import Path; "
        "p=Path(\"/tmp/r13-c-eng/heartbeat.json\"); "
        "print(p.read_text()); print(p.stat().st_uid, oct(p.stat().st_mode & 0o777))'",
    )
    heartbeat = json.loads(heartbeat_text.splitlines()[0])
    assert heartbeat["schema"] == "foam.heartbeat/1"
    assert heartbeat["entry"] == "cli-resume"
    assert heartbeat["loop_status"] == "closed"
    assert heartbeat_text.splitlines()[-1] == "0 0o600"

    rc, status_text = docker_exec(
        r11_lab,
        harness,
        "setpriv --reuid=65534 --regid=65534 --clear-groups "
        "env HOME=/tmp/r13-c-nonroot python -m foam.cli "
        "status /tmp/r13-c-eng --json",
        check=False,
    )
    assert rc == 3, status_text
    status = json.loads(status_text)
    assert status["liveness"] == "unknown"
    assert status["run_state"] == "unknown"
    assert "以运行用户查看" in status["details"]["identity_note"]

    docker_exec(
        r11_lab,
        harness,
        "mkdir -p /run/foam/network/fb0123456789ab",
    )
    snapshot = "find /run/foam/network -maxdepth 2 -printf '%P %y %m\\n' | sort"
    _, before = docker_exec(r11_lab, harness, snapshot)
    rc, doctor_text = docker_exec(
        r11_lab,
        harness,
        "HOME=/tmp/r13-c-home python -m foam.cli doctor --json --workdir /tmp",
        check=False,
    )
    assert rc in (0, 1, 3), doctor_text
    doctor = json.loads(doctor_text)
    stale = next(
        check for check in doctor["checks"] if check["code"] == "exec.stale_boundaries"
    )
    assert stale["status"] == "warn"
    assert stale["details"]["count"] == 1
    _, after = docker_exec(r11_lab, harness, snapshot)
    assert after == before
    docker_exec(
        r11_lab,
        harness,
        "rmdir /run/foam/network/fb0123456789ab",
    )


# ---------------------------------------------------------------------------
# R30-A: protected 受控源 IP 入站回连白名单真实 Linux 正负流量/热收窄/恢复实证
# ---------------------------------------------------------------------------

_R30A_LISTENER_PY = r"""\
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

mode = sys.argv[1]
port = int(sys.argv[2])
log_path = Path(sys.argv[3])
ready_path = Path(sys.argv[4])


def record(line: str) -> None:
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()


if mode == "http":
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            record(f"HTTP:{self.client_address[0]}:{self.path}")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"R30A-STAGE-OK\n")

        def log_message(self, *_args):
            return None

    server = HTTPServer(("0.0.0.0", port), Handler)
    ready_path.write_text("ready\n", encoding="utf-8")
    server.serve_forever()
else:
    family = socket.AF_INET6 if mode == "tcp6" else socket.AF_INET
    bind_addr = ("::", port) if family == socket.AF_INET6 else ("0.0.0.0", port)
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    srv.bind(bind_addr)
    srv.listen(16)
    ready_path.write_text("ready\n", encoding="utf-8")

    def handle(conn, addr):
        with conn:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                text = data.decode("utf-8", errors="replace").strip()
                record(f"TCP:{addr[0]}:{text}")
                conn.sendall(f"ECHO:{text}\n".encode("utf-8"))

    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
"""

_R30A_CALLBACK_DRIVER = r"""\
import asyncio
import hashlib
import json
import subprocess
from pathlib import Path

from foam.agent.loop import AgentLoop
from foam.guard.audit import AuditLog
from foam.guard.network import NetworkBoundary
from foam.guard.network_helper import resource_config
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor
from foam.tools.session import SessionTool


class FakeBackend:
    provider = "r30a-fake"


async def main():
    scope_text = "172.45.0.11/32\nfd00:45::11/128\n"
    scope = parse_scope(scope_text)
    digest = hashlib.sha256(scope_text.encode("utf-8")).hexdigest()
    boundary = NetworkBoundary.create(
        scope,
        digest=digest,
        callback_ports=(4444, 8000),
    )
    cfg = resource_config(boundary.boundary_id)
    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r30a-bash", executor=executor)
    sessions = SessionTool("/tmp/r30a-sessions", executor=executor)
    audit = AuditLog("/tmp/r30a-audit.jsonl")
    loop = AgentLoop(
        backend=FakeBackend(),
        bash=bash,
        scope=scope,
        audit=audit,
        workdir="/tmp",
        system_prompt="",
        session=sessions,
    )
    log_dir = boundary.workdir
    try:
        j_rev = await bash.run_command(
            f"python /opt/r30a-listener.py tcp6 4444 "
            f"{log_dir}/rev.log {log_dir}/rev.ready",
            background=True,
        )
        j_http = await bash.run_command(
            f"python /opt/r30a-listener.py http 8000 "
            f"{log_dir}/http.log {log_dir}/http.ready",
            background=True,
        )
        j_unauth = await bash.run_command(
            f"python /opt/r30a-listener.py tcp4 4445 "
            f"{log_dir}/unauth.log {log_dir}/unauth.ready",
            background=True,
        )
        assert all(j["status"] == "running" for j in (j_rev, j_http, j_unauth))
        for name in ("rev.ready", "http.ready", "unauth.ready"):
            for _ in range(100):
                if (log_dir / name).exists():
                    break
                await asyncio.sleep(0.05)
            assert (log_dir / name).exists(), f"listener not ready: {name}"
        Path("/tmp/r30a-state.json").write_text(
            json.dumps(
                {
                    "boundary_id": boundary.boundary_id,
                    "workdir": str(log_dir),
                    "nft_table": cfg.nft_table,
                    "ipv4": cfg.ipv4,
                    "ipv6": cfg.ipv6,
                }
            ),
            encoding="utf-8",
        )
        Path("/tmp/r30a-listeners-ready").touch()

        while not Path("/tmp/r30a-narrow-now").exists():
            await asyncio.sleep(0.05)

        empty_digest = hashlib.sha256(b"").hexdigest()
        await loop.replace_scope(parse_scope(""), digest=empty_digest)

        nft_after = subprocess.run(
            ["nft", "list", "table", "inet", cfg.nft_table],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "dnat" not in nft_after, nft_after
        ct_v4 = subprocess.run(
            ["conntrack", "-L"], capture_output=True, text=True, check=False
        ).stdout
        ct_v6 = subprocess.run(
            ["conntrack", "-L", "-f", "ipv6"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        assert cfg.ipv4 not in ct_v4, ct_v4
        assert cfg.ipv6 not in ct_v6, ct_v6
        Path("/tmp/r30a-narrow-done").touch()

        while not Path("/tmp/r30a-finish-now").exists():
            await asyncio.sleep(0.05)
        print("R30A_DRIVER_OK")
    finally:
        await bash.aclose()
        await sessions.aclose()
        print("CLEANUP=" + json.dumps(boundary.aclose(), sort_keys=True))
        audit.close()


asyncio.run(main())
"""


def test_r30a_callback_positive_negative_and_narrowing(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """R30-AC01/AC03:授权 CIDR 回连通，非授权源/端口丢弃，热收窄清规则与 conntrack。"""
    harness = r11_endpoints["harness"]
    allowed = r11_endpoints["allowed"]
    denied = r11_endpoints["denied"]
    push_file(r11_lab, harness, "/opt/r30a-listener.py", _R30A_LISTENER_PY)
    push_file(r11_lab, harness, "/opt/r30a-driver.py", _R30A_CALLBACK_DRIVER)
    docker_exec(
        r11_lab,
        harness,
        "rm -f /tmp/r30a-state.json /tmp/r30a-listeners-ready "
        "/tmp/r30a-narrow-now /tmp/r30a-narrow-done /tmp/r30a-finish-now "
        "/tmp/r30a-driver.out /tmp/r30a-driver.done",
    )
    r11_lab.run(
        [
            "exec",
            "-d",
            harness,
            "bash",
            "-c",
            "PYTHONUNBUFFERED=1 timeout --signal=KILL 90s python /opt/r30a-driver.py "
            "> /tmp/r30a-driver.out 2>&1; echo $? > /tmp/r30a-driver.done",
        ]
    )
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if (
            docker_exec(
                r11_lab, harness, "test -f /tmp/r30a-listeners-ready", check=False
            )[0]
            == 0
        ):
            break
        time.sleep(0.1)
    else:
        _, out = docker_exec(r11_lab, harness, "cat /tmp/r30a-driver.out", check=False)
        pytest.fail(f"R30-A listeners 未就绪: {out}")

    state = json.loads(docker_exec(r11_lab, harness, "cat /tmp/r30a-state.json")[1])
    workdir = state["workdir"]
    try:
        # 正向 1: 授权 IPv4 CIDR -> 4444 TCP 反弹回连成功
        rc, out = docker_exec(
            r11_lab,
            allowed,
            "python -c 'import socket; "
            "s=socket.create_connection((\"172.45.0.5\", 4444), 3); "
            "s.sendall(b\"r30a-revshell-v4\\n\"); "
            "print(s.recv(1024).decode()); s.close()'",
            check=False,
        )
        assert rc == 0 and "ECHO:r30a-revshell-v4" in out, out

        # 正向 2: 授权 IPv4 CIDR -> 8000 HTTP staging 成功
        rc, out = docker_exec(
            r11_lab,
            allowed,
            "curl --noproxy '*' -sS -m 5 http://172.45.0.5:8000/r30a-stage",
            check=False,
        )
        assert rc == 0 and "R30A-STAGE-OK" in out, out

        # 正向 3: 授权 IPv6 CIDR -> 4444 TCP 回连成功
        rc, out = docker_exec(
            r11_lab,
            allowed,
            "python -c 'import socket; "
            "s=socket.create_connection((\"fd00:45::5\", 4444), 3); "
            "s.sendall(b\"r30a-revshell-v6\\n\"); "
            "print(s.recv(1024).decode()); s.close()'",
            check=False,
        )
        assert rc == 0 and "ECHO:r30a-revshell-v6" in out, out

        # 负向 1: 非授权源 IP (denied) -> 授权端口 4444/8000 均被丢弃
        for host_ip, port in (
            ("172.45.0.5", 4444),
            ("172.45.0.5", 8000),
            ("fd00:45::5", 4444),
        ):
            rc, _ = docker_exec(
                r11_lab,
                denied,
                "python -c 'import socket; "
                f"socket.create_connection(({host_ip!r}, {port}), 2)'",
                check=False,
            )
            assert rc != 0, f"非授权源竟连上 {host_ip}:{port}"

        # 负向 2: 授权源 IP -> 未授权端口 4445 被拒绝且工具侧未收到任何连接
        rc, _ = docker_exec(
            r11_lab,
            allowed,
            "python -c 'import socket; "
            "socket.create_connection((\"172.45.0.5\", 4445), 2)'",
            check=False,
        )
        assert rc != 0, "未授权端口 4445 不应连通"

        # 核对工具侧日志：仅含授权源，零非授权源，未授权端口零记录
        _, rev_log = docker_exec(r11_lab, harness, f"cat {workdir}/rev.log")
        assert "r30a-revshell-v4" in rev_log and "r30a-revshell-v6" in rev_log
        assert "172.45.0.20" not in rev_log and "fd00:45::20" not in rev_log
        _, http_log = docker_exec(r11_lab, harness, f"cat {workdir}/http.log")
        assert "/r30a-stage" in http_log and "172.45.0.20" not in http_log
        assert (
            docker_exec(
                r11_lab, harness, f"test ! -s {workdir}/unauth.log", check=False
            )[0]
            == 0
        )

        # 热收窄：保持长连接后 replace_scope("")，确认旧连接断、规则与 conntrack 清零
        r11_lab.run(
            [
                "exec",
                "-d",
                allowed,
                "bash",
                "-c",
                "python -c 'import socket,time; "
                "s=socket.create_connection((\"172.45.0.5\", 4444), 3); "
                "s.sendall(b\"keepalive\\n\"); s.recv(1024); time.sleep(10)'",
            ]
        )
        time.sleep(0.3)
        docker_exec(r11_lab, harness, "touch /tmp/r30a-narrow-now")
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if (
                docker_exec(
                    r11_lab, harness, "test -f /tmp/r30a-narrow-done", check=False
                )[0]
                == 0
            ):
                break
            time.sleep(0.1)
        else:
            _, out = docker_exec(
                r11_lab, harness, "cat /tmp/r30a-driver.out", check=False
            )
            pytest.fail(f"R30-A 热收窄未完成: {out}")

        # 收窄为空后原授权源再次回连必须失败
        rc, _ = docker_exec(
            r11_lab,
            allowed,
            "python -c 'import socket; "
            "socket.create_connection((\"172.45.0.5\", 4444), 2)'",
            check=False,
        )
        assert rc != 0, "热收窄为空后不应再接受回连"
    finally:
        docker_exec(r11_lab, harness, "touch /tmp/r30a-finish-now", check=False)

    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if (
            docker_exec(r11_lab, harness, "test -f /tmp/r30a-driver.done", check=False)[
                0
            ]
            == 0
        ):
            break
        time.sleep(0.1)
    _, out = docker_exec(r11_lab, harness, "cat /tmp/r30a-driver.out")
    assert "R30A_DRIVER_OK" in out and '"cleanup_status": "clean"' in out, out
    rc, residue = docker_exec(
        r11_lab,
        harness,
        f"nft list table inet {state['nft_table']} 2>/dev/null || true",
    )
    assert rc == 0 and residue.strip() == "", residue


_R30A_CONFLICT_AND_CRASH_DRIVER = r"""\
import asyncio
import hashlib
import json
import os
import signal
import socket
import subprocess
from pathlib import Path

from foam.guard.network import BoundaryError, NetworkBoundary, recover_stale
from foam.guard.network_helper import resource_config
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor


async def main():
    # 1) Host port conflict must fail-closed without leaving residue
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 14444))
    blocker.listen(1)
    try:
        try:
            NetworkBoundary.create(
                parse_scope("172.45.0.11/32\n"),
                digest=hashlib.sha256(b"172.45.0.11/32\n").hexdigest(),
                callback_ports=(14444,),
            )
        except BoundaryError as exc:
            assert "14444" in str(exc), exc
        else:
            raise AssertionError("host port conflict unexpectedly succeeded")
    finally:
        blocker.close()
    assert list(Path("/run/foam/network").glob("fb*")) == []

    # 2) SIGKILL helper while callback boundary exists -> recover_stale cleans all
    boundary = NetworkBoundary.create(
        parse_scope("172.45.0.11/32\n"),
        digest=hashlib.sha256(b"172.45.0.11/32\n").hexdigest(),
        callback_ports=(14445,),
    )
    cfg = resource_config(boundary.boundary_id)
    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r30a-crash-bash", executor=executor)
    job = await bash.run_command(
        f"python /opt/r30a-listener.py tcp4 14445 "
        f"{boundary.workdir}/c.log {boundary.workdir}/c.ready",
        background=True,
    )
    assert job["status"] == "running"
    for _ in range(100):
        if (boundary.workdir / "c.ready").exists():
            break
        await asyncio.sleep(0.05)
    assert (boundary.workdir / "c.ready").exists()
    os.kill(boundary.helper_pid, signal.SIGKILL)
    for _ in range(100):
        try:
            os.waitpid(boundary.helper_pid, os.WNOHANG)
        except ChildProcessError:
            pass
        stat_path = Path(f"/proc/{boundary.helper_pid}/stat")
        if not stat_path.exists():
            break
        fields = stat_path.read_text().rsplit(") ", 1)[1].split()
        if fields[0] == "Z":
            break
        await asyncio.sleep(0.05)

    results = recover_stale()
    assert results and all(
        item["cleanup_status"] == "clean" for item in results
    ), results
    nft_probe = subprocess.run(
        ["nft", "list", "table", "inet", cfg.nft_table],
        capture_output=True,
        text=True,
        check=False,
    )
    assert nft_probe.returncode != 0, nft_probe.stdout
    netns_list = subprocess.run(
        ["ip", "netns", "list"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert cfg.netns not in netns_list
    ct_v4 = subprocess.run(
        ["conntrack", "-L"], capture_output=True, text=True, check=False
    ).stdout
    assert cfg.ipv4 not in ct_v4, ct_v4
    assert list(Path("/run/foam/network").glob("fb*")) == []
    assert list(Path("/run/foam/tool-work").glob("fb*")) == []
    print("R30A_CRASH_RECOVERY_OK")


asyncio.run(main())
"""


def test_r30a_callback_port_conflict_and_sigkill_recovery(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """R30-AC03/AC04:端口冲突拒绝且零残留；helper SIGKILL 后 recover_stale 彻底回收。"""
    harness = r11_endpoints["harness"]
    push_file(r11_lab, harness, "/opt/r30a-listener.py", _R30A_LISTENER_PY)
    push_file(
        r11_lab,
        harness,
        "/opt/r30a-conflict-crash.py",
        _R30A_CONFLICT_AND_CRASH_DRIVER,
    )
    rc, out = docker_exec(
        r11_lab,
        harness,
        "PYTHONUNBUFFERED=1 timeout --signal=KILL 60s "
        "python /opt/r30a-conflict-crash.py",
        timeout=80,
        check=False,
    )
    assert rc == 0 and "R30A_CRASH_RECOVERY_OK" in out, out


# ------------------------------------------- R30-B frozen hostname bindings


_R30B_HOST_ECHO_SERVER = r"""\
import http.server
import socketserver
import sys
from pathlib import Path

port = int(sys.argv[1])
log_path = Path(sys.argv[2])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host_hdr = self.headers.get("Host", "")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"HOST={host_hdr} PATH={self.path}\n")
        body = f"ECHO_HOST={host_hdr} PATH={self.path}\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return None


class ReuseServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


with ReuseServer(("0.0.0.0", port), Handler) as srv:
    srv.serve_forever()
"""


_R30B_HOSTNAME_DRIVER = r"""\
import asyncio
import hashlib
import ipaddress
import json
from pathlib import Path

from foam.agent.loop import AgentLoop
from foam.guard.audit import AuditLog
from foam.guard.host_binding import HostBinding
from foam.guard.network import BoundaryError, NetworkBoundary
from foam.guard.network_helper import resource_config
from foam.guard.scope import parse_scope
from foam.tools.bash import BashTool
from foam.tools.execution import ToolExecutor
from foam.tools.session import SessionTool


class _DummyBackend:
    provider = "r30b-fake"


async def main():
    # 1) Wildcard domain MUST be rejected from entering protected
    try:
        NetworkBoundary.create(
            parse_scope("*.r30b.test\n"),
            digest=hashlib.sha256(b"*.r30b.test\n").hexdigest(),
        )
    except BoundaryError as exc:
        assert "通配" in str(exc), exc
    else:
        raise AssertionError("wildcard domain unexpectedly entered protected")

    # 2) Confirm exact hostname URL -> fixed IP 172.45.0.11
    scope = parse_scope("http://app.r30b.test:18080/api/\n")
    digest = hashlib.sha256(b"http://app.r30b.test:18080/api/\n").hexdigest()
    binding = HostBinding(
        hostname="app.r30b.test",
        ips=(ipaddress.IPv4Address("172.45.0.11"),),
        source="cli_pin",
        resolved_at="2026-12-21T02:00:00+00:00",
    )
    boundary = NetworkBoundary.create(
        scope, digest=digest, host_bindings=(binding,)
    )
    cfg = resource_config(boundary.boundary_id)
    hosts_path = Path("/etc/netns") / cfg.netns / "hosts"
    assert hosts_path.is_file(), f"missing {hosts_path}"
    assert "172.45.0.11 app.r30b.test" in hosts_path.read_text(encoding="utf-8")

    executor = ToolExecutor(boundary=boundary)
    bash = BashTool("/tmp/r30b-bash", executor=executor)
    sessions = SessionTool("/tmp/r30b-sessions", executor=executor)
    audit = AuditLog("/tmp/r30b-audit.jsonl")
    loop = AgentLoop(
        backend=_DummyBackend(),
        bash=bash,
        scope=scope,
        audit=audit,
        workdir="/tmp",
        system_prompt="",
        session=sessions,
    )
    host_etc_hosts = Path("/etc/hosts")
    orig_host_etc = host_etc_hosts.read_text(encoding="utf-8")
    try:
        # Positive: curl by exact hostname reaches 172.45.0.11 preserving Host header
        ok_res = await bash.run_command(
            "curl --noproxy '*' -sS -m 5 http://app.r30b.test:18080/api/hello"
        )
        assert ok_res["exit_code"] == 0, ok_res
        assert (
            "ECHO_HOST=app.r30b.test:18080 PATH=/api/hello" in ok_res["output_view"]
        ), ok_res

        # Simulate host /etc/hosts drift to denied IP 172.45.0.20 -> netns unaffected
        host_etc_hosts.write_text(
            orig_host_etc + "\n172.45.0.20 app.r30b.test\n", encoding="utf-8"
        )
        drift_res = await bash.run_command(
            "curl --noproxy '*' -sS -m 5 http://app.r30b.test:18080/api/after-drift"
        )
        assert drift_res["exit_code"] == 0, drift_res
        assert (
            "ECHO_HOST=app.r30b.test:18080 PATH=/api/after-drift"
            in drift_res["output_view"]
        ), drift_res

        # Negative: direct request to unconfirmed/drifted IP 172.45.0.20 is blocked
        denied_res = await bash.run_command(
            "curl --noproxy '*' -sS -m 2 http://172.45.0.20:18080/api/denied"
        )
        assert denied_res["exit_code"] != 0, denied_res

        # Hot-narrow to empty revokes /etc/netns/<netns>/hosts and drops traffic
        await loop.replace_scope(
            parse_scope(""),
            digest=hashlib.sha256(b"").hexdigest(),
            host_bindings=(),
        )
        narrowed_hosts = hosts_path.read_text(encoding="utf-8")
        assert "app.r30b.test" not in narrowed_hosts
        after_narrow = await bash.run_command(
            "curl --noproxy '*' -sS -m 2 http://app.r30b.test:18080/api/revoked"
        )
        assert after_narrow["exit_code"] != 0, after_narrow
        print("R30B_HOSTNAME_OK")
    finally:
        host_etc_hosts.write_text(orig_host_etc, encoding="utf-8")
        await bash.aclose()
        await sessions.aclose()
        cleanup = boundary.aclose()
        print("CLEANUP=" + json.dumps(cleanup, sort_keys=True))
        assert cleanup["cleanup_status"] == "clean", cleanup
        assert not hosts_path.exists()
        assert not (Path("/etc/netns") / cfg.netns).exists()
        audit.close()


asyncio.run(main())
"""


def test_r30b_exact_hostname_host_header_drift_wildcard_and_narrowing(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """R30-AC02/AC03/AC04:精确主机名保 Host 头，漂移/通配拒扩权，热收窄零残留。"""
    harness = r11_endpoints["harness"]
    allowed = r11_endpoints["allowed"]
    denied = r11_endpoints["denied"]
    for endpoint, log_file in (
        (allowed, "/opt/r30b-allowed.log"),
        (denied, "/opt/r30b-denied.log"),
    ):
        push_file(r11_lab, endpoint, "/opt/r30b-echo.py", _R30B_HOST_ECHO_SERVER)
        docker_exec(r11_lab, endpoint, f"rm -f {log_file}")
        r11_lab.run(
            ["exec", "-d", endpoint, "python", "/opt/r30b-echo.py", "18080", log_file]
        )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        rc_a, _ = docker_exec(
            r11_lab,
            harness,
            "curl --noproxy '*' -sS -m 2 http://172.45.0.11:18080/ready",
            check=False,
        )
        rc_d, _ = docker_exec(
            r11_lab,
            harness,
            "curl --noproxy '*' -sS -m 2 http://172.45.0.20:18080/ready",
            check=False,
        )
        if rc_a == 0 and rc_d == 0:
            break
        time.sleep(0.1)
    else:
        pytest.fail("R30-B echo servers 未就绪")

    push_file(r11_lab, harness, "/opt/r30b-hostname.py", _R30B_HOSTNAME_DRIVER)
    rc, out = docker_exec(
        r11_lab,
        harness,
        "PYTHONUNBUFFERED=1 timeout --signal=KILL 60s python /opt/r30b-hostname.py",
        timeout=80,
        check=False,
    )
    assert rc == 0 and "R30B_HOSTNAME_OK" in out, out
    _, allowed_log = docker_exec(r11_lab, allowed, "cat /opt/r30b-allowed.log")
    assert "HOST=app.r30b.test:18080 PATH=/api/hello" in allowed_log
    assert "HOST=app.r30b.test:18080 PATH=/api/after-drift" in allowed_log
    assert "/api/revoked" not in allowed_log
    _, denied_log = docker_exec(r11_lab, denied, "cat /opt/r30b-denied.log")
    assert "/api/denied" not in denied_log
    assert "app.r30b.test" not in denied_log


_R30B_SIGKILL_DRIVER = r"""\
import hashlib
import ipaddress
import os
import signal
import subprocess
import time
from pathlib import Path

from foam.guard.host_binding import HostBinding
from foam.guard.network import NetworkBoundary, recover_stale
from foam.guard.network_helper import resource_config
from foam.guard.scope import parse_scope

binding = HostBinding(
    hostname="app.r30b.test",
    ips=(ipaddress.IPv4Address("172.45.0.11"),),
    source="cli_pin",
    resolved_at="2026-12-21T02:00:00+00:00",
)
boundary = NetworkBoundary.create(
    parse_scope("app.r30b.test\n"),
    digest=hashlib.sha256(b"app.r30b.test\n").hexdigest(),
    host_bindings=(binding,),
)
cfg = resource_config(boundary.boundary_id)
ns_dir = Path("/etc/netns") / cfg.netns
hosts_file = ns_dir / "hosts"
assert hosts_file.is_file() and "172.45.0.11 app.r30b.test" in hosts_file.read_text()

os.kill(boundary.helper_pid, signal.SIGKILL)
for _ in range(100):
    try:
        os.waitpid(boundary.helper_pid, os.WNOHANG)
    except ChildProcessError:
        pass
    stat_path = Path(f"/proc/{boundary.helper_pid}/stat")
    if not stat_path.exists():
        break
    if stat_path.read_text().rsplit(") ", 1)[1].split()[0] == "Z":
        break
    time.sleep(0.05)

results = recover_stale()
assert results and all(item["cleanup_status"] == "clean" for item in results), results
assert not hosts_file.exists()
assert not ns_dir.exists()
nft_probe = subprocess.run(
    ["nft", "list", "table", "inet", cfg.nft_table],
    capture_output=True,
    text=True,
    check=False,
)
assert nft_probe.returncode != 0, nft_probe.stdout
assert list(Path("/run/foam/network").glob("fb*")) == []
assert list(Path("/run/foam/tool-work").glob("fb*")) == []
print("R30B_SIGKILL_RECOVERY_OK")
"""


def test_r30b_sigkill_recovery_cleans_netns_hosts_and_rules(
    r11_lab: Lab, r11_endpoints: dict[str, str]
) -> None:
    """R30-AC04:helper SIGKILL 后 recover_stale 回收 netns hosts 与规则。"""
    harness = r11_endpoints["harness"]
    push_file(r11_lab, harness, "/opt/r30b-sigkill.py", _R30B_SIGKILL_DRIVER)
    rc, out = docker_exec(
        r11_lab,
        harness,
        "PYTHONUNBUFFERED=1 timeout --signal=KILL 60s python /opt/r30b-sigkill.py",
        timeout=80,
        check=False,
    )
    assert rc == 0 and "R30B_SIGKILL_RECOVERY_OK" in out, out
