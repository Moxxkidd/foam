"""R13-A:doctor/status 的真实 CLI、同源输出与零副作用契约。"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from foam.cli import main as cli_main
from foam.guard.audit import AuditLog
from foam.guard.scope import parse_scope, scope_payload
from foam.state.files import Engagement
from foam.tools.state import StateTool

SCOPE_TEXT = "127.0.0.0/8\nlocalhost\n"

_NO_NETWORK_CLI = """
import socket
import sys

def denied(*args, **kwargs):
    raise AssertionError("TESTONLY network access forbidden")

socket.socket.connect = denied
socket.getaddrinfo = denied
from foam.cli import main
raise SystemExit(main(sys.argv[1:]))
"""


def run_cli(
    args: list[str], *, cwd: Path, home: Path, env_changes: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for key in (
        "FOAM_LLM_API_KEY",
        "FOAM_ANTHROPIC_API_KEY",
        "FOAM_LLM_BASE_URL",
        "FOAM_LLM_MODEL",
    ):
        env.pop(key, None)
    env["FOAM_LLM_API_KEY"] = "sk-TESTONLY-doctor"
    env["FOAM_LLM_BASE_URL"] = "https://example.com"
    if env_changes:
        env.update(env_changes)
    env["HOME"] = str(home)
    env["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(  # noqa: S603
        [sys.executable, "-c", _NO_NETWORK_CLI, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def tree_snapshot(root: Path) -> dict[str, dict]:
    snapshot = {}
    for path in [root, *sorted(root.rglob("*"))]:
        rel = "." if path == root else str(path.relative_to(root))
        info = path.lstat()
        entry = {
            "kind": (
                "dir"
                if stat.S_ISDIR(info.st_mode)
                else "file"
                if stat.S_ISREG(info.st_mode)
                else "other"
            ),
            "mode": stat.S_IMODE(info.st_mode),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }
        if entry["kind"] == "file":
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        snapshot[rel] = entry
    return snapshot


def populate_engagement(base: Path) -> Engagement:
    engagement = Engagement.create(
        base / "engagements",
        "recon lab",
        scope_path=base / "lab.scope",
        scope_bytes=SCOPE_TEXT.encode(),
    )
    audit = AuditLog(engagement.paths.audit_jsonl)
    scope = parse_scope(SCOPE_TEXT)
    audit.append("scope_loaded", scope_payload(scope, "lab.scope"))
    audit.append("run_started", {"run_id": "r13-a", "objective": "recon lab"})
    budget = {"closing": {"tokens": 7}, "goal_status": "unfinished"}
    audit.append(
        "run_finished",
        {
            "run_id": "r13-a",
            "status": "stopped",
            "stop_reason": "rounds",
            "goal_status": "unfinished",
            "budget": budget,
        },
    )
    audit.close()

    loot = engagement.paths.loot / "sample.txt"
    loot.write_text("TESTONLY loot", encoding="utf-8")

    async def populate():
        tool = StateTool(engagement)
        await tool.dispatch(
            "state_add_vuln",
            {"host": "192.0.2.10", "kind": "config", "title": "TESTONLY finding"},
        )
        await tool.dispatch(
            "state_add_cred",
            {
                "host": "192.0.2.10",
                "username": "TESTONLY",
                "secret": "TESTONLY synthetic secret",
            },
        )
        await tool.dispatch(
            "state_add_loot", {"path": "loot/sample.txt", "kind": "dump"}
        )
        tool.close()

    asyncio.run(populate())
    manifest = engagement.paths.evidence / "manifest-r13-a.json"
    manifest.write_text("{}\n", encoding="utf-8")
    engagement.close()

    audit_path = engagement.paths.audit_jsonl
    existing = audit_path.read_bytes()
    audit_path.write_bytes(b"X" * 70000 + b"\n" + existing)
    return engagement


@pytest.mark.parametrize(
    "bad_config", [False, True], ids=["missing-config", "bad-config"]
)
def test_doctor_no_side_effects(tmp_path, bad_config):
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    (cwd / ".env").write_text("FOAM_TESTONLY_INJ=1\n", encoding="utf-8")
    if bad_config:
        config = home / ".foam" / "config.json"
        config.parent.mkdir()
        config.write_text("{bad json\n", encoding="utf-8")

    before = tree_snapshot(tmp_path)
    expected_rc = 1 if bad_config else 0
    human = run_cli(["doctor"], cwd=cwd, home=home)
    assert human.returncode == expected_rc, human.stderr
    assert tree_snapshot(tmp_path) == before

    machine = run_cli(["doctor", "--json"], cwd=cwd, home=home)
    assert machine.returncode == expected_rc, machine.stderr
    assert "[config] .env 注入" in machine.stderr
    data = json.loads(machine.stdout)
    assert data["schema"] == "foam.doctor/1"
    assert data["generated_at"].endswith("+00:00")
    assert [c["code"] for c in data["checks"]] == [
        "python.version",
        "foam.version",
        "deps.httpx",
        "deps.rich",
        "deps.textual",
        "config.dotenv",
        "config.file",
        "config.profile",
        "backend.resolved",
        "backend.api_key",
        "tools.inventory",
        "workdir.engagements",
        "exec.protected",
        "exec.stale_boundaries",
        "online.base_url",
    ]
    assert all(c["status"] == "pass" for c in data["checks"][:5])
    assert next(c for c in data["checks"] if c["code"] == "online.base_url")[
        "status"
    ] == "skip"
    for check in data["checks"]:
        assert f"[{check['code']}] {check['status']}" in human.stdout
        assert check["message"] in human.stdout
    assert tree_snapshot(tmp_path) == before


def test_status_no_side_effects(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    (cwd / ".env").write_text("FOAM_TESTONLY_INJ=1\n", encoding="utf-8")
    engagement = populate_engagement(tmp_path)
    root = engagement.paths.root
    root.chmod(0o555)
    before = tree_snapshot(tmp_path)

    human = run_cli(["status", str(root)], cwd=cwd, home=home)
    assert human.returncode == 0, human.stderr
    assert tree_snapshot(tmp_path) == before
    assert not list(root.glob("index.sqlite-*"))

    machine = run_cli(["status", str(root), "--json"], cwd=cwd, home=home)
    assert machine.returncode == 0, machine.stderr
    assert "[config] .env 注入" in machine.stderr
    data = json.loads(machine.stdout)
    assert data["schema"] == "foam.status/1"
    assert data["generated_at"].endswith("+00:00")
    assert data["run_state"] == "stopped"
    assert data["liveness"] == "none"
    assert data["objective"] == "recon lab"
    assert data["scope"]["sha256"] == hashlib.sha256(
        SCOPE_TEXT.encode()
    ).hexdigest()[:12]
    assert data["manifest"] is True
    assert data["counts"] == {"vulns": 1, "creds": 1, "loot": 1}
    assert data["budget"]["closing"]["tokens"] == 7
    assert data["last_activity"]["source"] == "audit"
    assert data["last_activity"]["kind"] == "run_finished"
    assert "resume" in data["next_action"]
    assert "verify" in data["next_action"]
    for text in (
        "运行结局:stopped",
        "活性:none",
        "目标:recon lab",
        "manifest:存在",
        "发现/凭证/loot:1/1/1",
        data["next_action"],
    ):
        assert text in human.stdout
    assert tree_snapshot(tmp_path) == before
    assert not list(root.glob("index.sqlite-*"))


def test_status_bad_meta_and_unreadable_heartbeat_degrade_unknown(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    bad = cwd / "bad"
    bad.mkdir()
    (bad / "engagement.json").write_text("{bad\n", encoding="utf-8")
    (bad / "audit.jsonl").touch()
    before = tree_snapshot(tmp_path)
    result = run_cli(["status", str(bad), "--json"], cwd=cwd, home=home)
    assert result.returncode == 3, result.stderr
    data = json.loads(result.stdout)
    assert data["run_state"] == "unknown"
    assert data["liveness"] == "none"
    assert tree_snapshot(tmp_path) == before

    heartbeat = Engagement.create(cwd / "engagements", "heartbeat")
    (heartbeat.paths.root / "heartbeat.json").write_text("{}\n", encoding="utf-8")
    heartbeat.close()
    before = tree_snapshot(tmp_path)
    result = run_cli(
        ["status", str(heartbeat.paths.root), "--json"], cwd=cwd, home=home
    )
    assert result.returncode == 3, result.stderr
    data = json.loads(result.stdout)
    assert data["liveness"] == "unknown"
    assert data["run_state"] == "unknown"
    assert tree_snapshot(tmp_path) == before


def test_status_usage_errors_rc2(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    before = tree_snapshot(tmp_path)
    missing = run_cli(["status", str(cwd / "missing")], cwd=cwd, home=home)
    assert missing.returncode == 2
    assert "不存在" in missing.stderr
    plain = run_cli(["status", str(cwd)], cwd=cwd, home=home)
    assert plain.returncode == 2
    assert "不是 engagement" in plain.stderr
    assert tree_snapshot(tmp_path) == before


def test_doctor_missing_dependency_rc1(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    original = importlib.util.find_spec

    def missing_rich(name):
        if name == "rich":
            return None
        return original(name)

    monkeypatch.setattr(importlib.util, "find_spec", missing_rich)
    assert cli_main(["doctor", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    rich = next(c for c in data["checks"] if c["code"] == "deps.rich")
    assert rich["status"] == "fail"
    assert "缺失" in rich["message"]


@pytest.mark.parametrize(
    "case",
    [
        "bad-json",
        "non-object",
        "non-0600",
        "api-key-field",
        "profile-missing",
        "illegal-backend",
        "missing-key",
        "missing-base-url",
    ],
)
def test_doctor_bad_config_remediation(tmp_path, monkeypatch, capsys, case):
    """R13-B:八类配置/后端问题均给出可执行的中文处置。"""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_ANTHROPIC_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    monkeypatch.delenv("FOAM_LLM_MODEL", raising=False)
    config_path = tmp_path / ".foam" / "config.json"
    args = ["doctor", "--json"]
    expected = "config.file"

    if case in {"bad-json", "non-object", "non-0600", "api-key-field"}:
        config_path.parent.mkdir()
        if case == "bad-json":
            config_path.write_text("{bad\n", encoding="utf-8")
        elif case == "non-object":
            config_path.write_text("[]\n", encoding="utf-8")
        elif case == "non-0600":
            config_path.write_text("{}\n", encoding="utf-8")
            config_path.chmod(0o644)
        else:
            config_path.write_text(
                json.dumps({"api_key": "TESTONLY-CONFIG-SECRET"}), encoding="utf-8"
            )
    elif case == "profile-missing":
        args += ["--profile", "missing"]
        expected = "config.profile"
    elif case == "illegal-backend":
        config_path.parent.mkdir()
        config_path.write_text(
            json.dumps(
                {
                    "active_profile": "bad",
                    "profiles": {
                        "bad": {
                            "backend": "invalid",
                            "model": "k3",
                            "base_url": "https://example.com",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        expected = "config.profile"
    elif case == "missing-key":
        monkeypatch.delenv("FOAM_LLM_API_KEY")
        monkeypatch.delenv("FOAM_ANTHROPIC_API_KEY")
        args += ["--backend", "claude"]
        expected = "backend.api_key"
    else:
        monkeypatch.delenv("FOAM_LLM_BASE_URL")
        args += ["--backend", "openai_compat"]
        expected = "backend.resolved"

    expected_rc = 0 if case in {"non-0600", "api-key-field"} else 1
    assert cli_main(args) == expected_rc
    data = json.loads(capsys.readouterr().out)
    check = next(c for c in data["checks"] if c["code"] == expected)
    assert check["remediation"]
    if case in {"bad-json", "non-object"}:
        assert check["status"] == "fail"
        assert "静默忽略" in check["message"]
        assert "profile 不生效" in check["message"]
        assert "修复" in check["remediation"]
    elif case == "non-0600":
        assert check["status"] == "warn"
        assert "0600" in check["message"]
        assert "chmod 600" in check["remediation"]
    elif case == "api-key-field":
        assert check["status"] == "warn"
        assert "api_key" in check["message"]
        assert "白名单" in check["message"]
        assert "删除" in check["remediation"]
    elif case == "profile-missing":
        assert check["status"] == "fail"
        assert "missing" in check["message"]
        assert "--profile" in check["remediation"]
    elif case == "illegal-backend":
        assert check["status"] == "fail"
        assert "非法" in check["message"]
        assert "openai_compat" in check["remediation"]
        assert "claude" in check["remediation"]
    elif case == "missing-key":
        assert check["status"] == "fail"
        assert "未设置" in check["message"]
        assert "FOAM_ANTHROPIC_API_KEY" in check["remediation"]
    else:
        assert check["status"] == "fail"
        assert "base_url" in check["message"]
        assert "--base-url" in check["remediation"]


def test_diagnostics_redacts_secrets(tmp_path, monkeypatch, capsys):
    """R13-B:env/.env/config、URL、异常与 stderr 三路均不泄漏合成秘密。"""
    import foam.cli as cli
    import foam.diagnostics as diagnostics

    secrets = {
        "sk-TESTONLY-env-secret",
        "sk-TESTONLY-dotenv-secret",
        "TESTONLY-CONFIG-SECRET",
        "TESTONLY-URL-PASSWORD",
        "TESTONLY-QUERY-SECRET",
    }
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-env-secret")
    (tmp_path / ".env").write_text(
        "FOAM_TEST_TOKEN=sk-TESTONLY-dotenv-secret\n", encoding="utf-8"
    )
    config = tmp_path / ".foam" / "config.json"
    config.parent.mkdir()
    config.write_text(
        json.dumps({"api_key": "TESTONLY-CONFIG-SECRET"}), encoding="utf-8"
    )
    base_url = (
        "https://user:TESTONLY-URL-PASSWORD@example.com/v1"
        "?api_key=TESTONLY-QUERY-SECRET&ok=1"
    )

    def fail_inventory():
        raise RuntimeError(
            "TESTONLY exception sk-TESTONLY-env-secret TESTONLY-CONFIG-SECRET"
        )

    monkeypatch.setattr(diagnostics, "scan_tools", fail_inventory, raising=False)
    original_dotenv = cli.load_dotenv

    def warning_with_secret(path):
        injected, warnings = original_dotenv(path)
        return injected, [*warnings, "TESTONLY stderr sk-TESTONLY-env-secret"]

    monkeypatch.setattr(cli, "load_dotenv", warning_with_secret)
    args = ["doctor", "--base-url", base_url]
    assert cli_main(args) == 3
    human = capsys.readouterr()
    assert cli_main([*args, "--json"]) == 3
    machine = capsys.readouterr()
    combined = human.out + human.err + machine.out + machine.err
    for secret in secrets:
        assert secret not in combined
    assert "<已脱敏>" in combined
    assert "https://example.com/v1?api_key=***&ok=1" in combined
    data = json.loads(machine.out)
    inventory = next(c for c in data["checks"] if c["code"] == "tools.inventory")
    assert inventory["status"] == "unknown"
    assert "TESTONLY exception" in inventory["message"]


def test_doctor_never_writes(tmp_path):
    """R13-B：坏配置、畸形 .env 与不存在的嵌套 workdir 均零落盘。"""
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    config = home / ".foam" / "config.json"
    config.parent.mkdir(parents=True)
    config.write_text("{bad\n", encoding="utf-8")
    cwd.mkdir()
    (cwd / ".env").write_text("BROKEN\n", encoding="utf-8")
    before = tree_snapshot(tmp_path)
    result = run_cli(
        ["doctor", "--json", "--workdir", str(tmp_path / "missing" / "nested")],
        cwd=cwd,
        home=home,
    )
    assert result.returncode == 1, result.stderr
    data = json.loads(result.stdout)
    dotenv = next(c for c in data["checks"] if c["code"] == "config.dotenv")
    assert dotenv["status"] == "warn"
    assert "第 1 行" in dotenv["message"]
    assert tree_snapshot(tmp_path) == before


def test_doctor_backend_sources_and_sanitized_url(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_MODEL", "env-model")
    monkeypatch.setenv("FOAM_ANTHROPIC_API_KEY", "sk-TESTONLY")
    config = tmp_path / ".foam" / "config.json"
    config.parent.mkdir()
    config.write_text(
        json.dumps(
            {
                "active_profile": "saved",
                "profiles": {
                    "saved": {
                        "backend": "openai_compat",
                        "model": "profile-model",
                        "base_url": "https://profile.example.com",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "doctor",
                "--json",
                "--backend",
                "claude",
                "--base-url",
                "https://user:TESTONLY@example.com?api_key=TESTONLY",
            ]
        )
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    backend = next(c for c in data["checks"] if c["code"] == "backend.resolved")
    assert backend["details"]["sources"] == {
        "backend": "flag",
        "model": "env",
        "base_url": "flag",
    }
    assert backend["details"]["base_url"] == "https://example.com?api_key=***"


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_doctor_online_only_dns_tcp_and_tls(
    tmp_path, monkeypatch, capsys, scheme
):
    """R13-B D2:online 仅 DNS/TCP/(https)TLS,无 HTTP 读写。"""
    import socket

    import foam.diagnostics as diagnostics

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    calls = {"dns": 0, "connect": 0, "tls": 0}

    class FakeSocket:
        def __init__(self):
            self.timeouts = []

        def settimeout(self, value):
            self.timeouts.append(value)

        def connect(self, address):
            calls["connect"] += 1
            assert address == ("192.0.2.10", 8443)

        def do_handshake(self):
            calls["tls"] += 1

        def close(self):
            pass

    sockets = []

    def fake_socket(*_args, **_kwargs):
        sock = FakeSocket()
        sockets.append(sock)
        return sock

    def fake_getaddrinfo(*_args, **_kwargs):
        calls["dns"] += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 8443))]

    class FakeContext:
        def wrap_socket(self, sock, *, server_hostname):
            assert server_hostname == "example.com"
            return sock

    monkeypatch.setattr(diagnostics.socket, "socket", fake_socket, raising=False)
    monkeypatch.setattr(
        diagnostics.socket, "getaddrinfo", fake_getaddrinfo, raising=False
    )
    monkeypatch.setattr(
        diagnostics.ssl, "create_default_context", lambda: FakeContext(), raising=False
    )
    assert (
        cli_main(
            [
                "doctor",
                "--json",
                "--online",
                "--backend",
                "openai_compat",
                "--base-url",
                f"{scheme}://example.com:8443/v1",
            ]
        )
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    online = next(c for c in data["checks"] if c["code"] == "online.base_url")
    assert online["status"] == "pass"
    assert calls == {"dns": 1, "connect": 1, "tls": int(scheme == "https")}
    assert sockets and all(5 in sock.timeouts for sock in sockets)


def test_doctor_protected_and_stale_remediation(tmp_path, monkeypatch, capsys):
    import foam.diagnostics as diagnostics

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    monkeypatch.setattr(
        diagnostics,
        "probe_protected",
        lambda: {"available": False, "reason": "TESTONLY unsupported"},
        raising=False,
    )
    monkeypatch.setattr(
        diagnostics,
        "list_stale_boundaries",
        lambda: ["fb0123456789ab"],
        raising=False,
    )
    monkeypatch.setattr(diagnostics.sys, "platform", "linux")
    assert cli_main(["doctor", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    protected = next(c for c in data["checks"] if c["code"] == "exec.protected")
    stale = next(c for c in data["checks"] if c["code"] == "exec.stale_boundaries")
    assert protected["status"] == "warn"
    assert "仅 legacy 可用" in protected["message"]
    assert "/opt/foam" in protected["remediation"]
    assert stale["status"] == "warn"
    assert stale["details"]["count"] == 1
    assert "自动对账" in stale["message"]


def test_status_pid_reuse_and_stale(tmp_path):
    """R13-C：新鲜+身份才 alive；过期/复用/boot/时钟/权限分别降级。"""
    from datetime import UTC, datetime, timedelta

    from foam.state.heartbeat import current_process_identity

    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    identity = current_process_identity()
    assert identity["identity_method"] in ("proc-stat", "ps-lstart")
    cases = [
        ("fresh", "alive", "active", 0),
        ("expired", "stale", "interrupted", 0),
        ("pid-reuse", "gone", "interrupted", 0),
        ("boot-change", "gone", "interrupted", 0),
        ("pid-missing", "gone", "interrupted", 0),
        ("future", "unknown", "unknown", 3),
        ("corrupt", "unknown", "unknown", 3),
        ("permission", "unknown", "unknown", 3),
    ]
    for name, expected_liveness, expected_run_state, expected_rc in cases:
        now = datetime.now(UTC)
        engagement = Engagement.create(cwd / "engagements", name)
        root = engagement.paths.root
        audit = AuditLog(root / "audit.jsonl")
        audit.append("run_started", {"run_id": "r13-c", "objective": name})
        audit.close()
        heartbeat = {
            "schema": "foam.heartbeat/1",
            "run_id": "r13-c",
            "entry": "cli-run",
            "pid": os.getpid(),
            "proc_start": identity["proc_start"],
            "boot_id": identity["boot_id"],
            "platform": sys.platform,
            "started_at": now.isoformat(),
            "updated_at": now.isoformat(),
            "interval_s": 10,
            "seq": 1,
            "loop_status": "running",
            "last_activity": {
                "kind": "status",
                "at": (now + timedelta(seconds=2)).isoformat(),
            },
        }
        if name == "expired":
            heartbeat["updated_at"] = (now - timedelta(seconds=31)).isoformat()
            heartbeat["last_activity"]["at"] = heartbeat["updated_at"]
        elif name == "pid-reuse":
            heartbeat["proc_start"] = "TESTONLY-different-start"
        elif name == "boot-change":
            heartbeat["boot_id"] = "TESTONLY-different-boot"
        elif name == "pid-missing":
            heartbeat["pid"] = 99999999
        elif name == "future":
            heartbeat["updated_at"] = (now + timedelta(seconds=60)).isoformat()
        path = root / "heartbeat.json"
        if name == "corrupt":
            path.write_text("{bad\n", encoding="utf-8")
        else:
            path.write_text(json.dumps(heartbeat), encoding="utf-8")
        if name == "permission":
            path.chmod(0)
        before_lock = (root / "engagement.lock").exists()
        result = run_cli(["status", str(root), "--json"], cwd=cwd, home=home)
        assert result.returncode == expected_rc, (
            name,
            result.stdout,
            result.stderr,
        )
        data = json.loads(result.stdout)
        assert data["liveness"] == expected_liveness
        assert data["run_state"] == expected_run_state
        assert (root / "engagement.lock").exists() == before_lock
        assert "lock" in data["details"]
        if name == "fresh":
            assert data["details"]["identity_method"] == identity["identity_method"]
            assert data["last_activity"]["source"] == "heartbeat"
        if name == "permission":
            path.chmod(0o600)
        engagement.close()


def test_doctor_protected_host_prerequisite_remediation(tmp_path, monkeypatch, capsys):
    import foam.diagnostics as diagnostics

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    monkeypatch.setattr(
        diagnostics,
        "probe_protected",
        lambda: {
            "available": False,
            "reason": "宿主机缺少 protected 必需命令: conntrack",
        },
        raising=False,
    )
    monkeypatch.setattr(diagnostics, "list_stale_boundaries", lambda: [], raising=False)
    monkeypatch.setattr(diagnostics.sys, "platform", "linux")
    assert cli_main(["doctor", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    protected = next(c for c in data["checks"] if c["code"] == "exec.protected")
    assert protected["status"] == "warn"
    assert "conntrack" in protected["message"]
    assert "/opt/foam" in protected["remediation"]
    assert "conntrack" in protected["remediation"]
    assert "net.ipv6.conf.all.forwarding=1" in protected["remediation"]


def test_doctor_tools_inventory_stratified_and_live_refresh(
    tmp_path, monkeypatch, capsys
):
    """R23-AC01/03/04/05:foam doctor(含 --json)分层统计、实时直扫且零缓存写入。"""
    import foam.agent.toolmap as toolmap

    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    xdg_cache = tmp_path / "xdg_cache"
    fake_bin = tmp_path / "fake_bin"
    fake_opt = tmp_path / "fake_opt"
    for directory in (home, cwd, xdg_cache, fake_bin, fake_opt):
        directory.mkdir()

    trap_log = tmp_path / "tool_executed.log"
    trap_script = (
        f"#!{sys.executable}\n"
        "import pathlib\n"
        f"pathlib.Path({str(trap_log)!r}).write_text('BOOM', encoding='utf-8')\n"
    )
    ffuf_bin = fake_bin / "ffuf"
    ffuf_bin.write_text(trap_script, encoding="utf-8")
    ffuf_bin.chmod(0o755)
    gobuster_noexec = fake_bin / "gobuster"
    gobuster_noexec.write_text("#!/bin/sh\n", encoding="utf-8")
    gobuster_noexec.chmod(0o644)
    (fake_opt / "nikto").mkdir()  # 空目录 -> package_only

    dpkg_payload = tmp_path / "dpkg_state.txt"
    dpkg_payload.write_text(
        "ii  exploitdb  2026.1  all  ExploitDB\n"
        "ii  nuclei     3.0     amd64 Nuclei\n",
        encoding="utf-8",
    )
    fake_dpkg = fake_bin / "dpkg"
    fake_dpkg.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        f"p = pathlib.Path({str(dpkg_payload)!r})\n"
        "sys.stdout.write(p.read_text(encoding='utf-8') if p.exists() else '')\n",
        encoding="utf-8",
    )
    fake_dpkg.chmod(0o755)

    monkeypatch.chdir(cwd)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_cache))
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-r23")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    monkeypatch.setattr(toolmap, "EXTRA_PROBE_DIRS", (str(fake_opt),))

    home_before = tree_snapshot(home)
    cwd_before = tree_snapshot(cwd)
    cache_before = tree_snapshot(xdg_cache)

    assert cli_main(["doctor"]) == 0
    human_out = capsys.readouterr().out
    assert cli_main(["doctor", "--json"]) == 0
    json_out = capsys.readouterr().out
    data = json.loads(json_out)
    inv = next(c for c in data["checks"] if c["code"] == "tools.inventory")
    assert inv["status"] == "pass"
    assert inv["message"] in human_out
    assert "可执行 1/" in inv["message"]
    assert "仅包/目录 3" in inv["message"]
    details = inv["details"]
    assert details["executable_present"] == 1
    assert details["available"] == 1
    assert details["package_only"] == 3
    assert details["unknown"] == 0
    assert (
        details["executable_present"]
        + details["package_only"]
        + details["missing"]
        + details["unknown"]
        == details["total"]
    )
    assert set(details["package_only_tools"]) == {"searchsploit", "nuclei", "nikto"}
    assert details["dpkg_available"] is True
    assert details["dpkg_error"] is None
    assert details["version_probe"] == "not_probed"
    assert details["cache"] == "none"
    assert details["groups"]["web"]["executable_present"] == 1
    assert details["groups"]["vuln"]["package_only"] == 3
    assert not trap_log.exists()

    # 下次扫描前变动 PATH/dpkg/目录 -> 立即可见(无缓存)
    gobuster_noexec.chmod(0o755)
    (fake_opt / "nikto").rmdir()
    dpkg_payload.write_text("ii  exploitdb  2026.1  all  ExploitDB\n", encoding="utf-8")
    assert cli_main(["doctor", "--json"]) == 0
    data2 = json.loads(capsys.readouterr().out)
    inv2 = next(c for c in data2["checks"] if c["code"] == "tools.inventory")
    assert inv2["details"]["executable_present"] == 2
    assert inv2["details"]["package_only"] == 1
    assert inv2["details"]["package_only_tools"] == ["searchsploit"]
    assert not trap_log.exists()

    # dpkg 查询失败 -> tools.inventory 标 unknown 且 rc=3(不映射为已装或缺失)
    fake_dpkg.write_text(
        f"#!{sys.executable}\nimport sys\nsys.exit(1)\n", encoding="utf-8"
    )
    fake_dpkg.chmod(0o755)
    assert cli_main(["doctor", "--json"]) == 3
    data3 = json.loads(capsys.readouterr().out)
    inv3 = next(c for c in data3["checks"] if c["code"] == "tools.inventory")
    assert inv3["status"] == "unknown"
    assert inv3["details"]["executable_present"] == 2
    assert inv3["details"]["package_only"] == 0
    assert inv3["details"]["missing"] == 0
    assert inv3["details"]["unknown"] == inv3["details"]["total"] - 2
    assert inv3["details"]["dpkg_error"]
    assert inv3["remediation"]

    # 全程零缓存/配置写入
    assert tree_snapshot(home) == home_before
    assert tree_snapshot(cwd) == cwd_before
    assert tree_snapshot(xdg_cache) == cache_before


def test_doctor_subprocess_no_tool_cache_with_fake_dpkg(tmp_path):
    """R23-AC02/04/05:真实禁网子进程 foam doctor --json 不写工具缓存且分层字段自洽。"""
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    xdg_cache = tmp_path / "xdg_cache"
    fake_bin = tmp_path / "fake_bin"
    for directory in (home, cwd, xdg_cache, fake_bin):
        directory.mkdir()
    fake_dpkg = fake_bin / "dpkg"
    fake_dpkg.write_text(
        f"#!{sys.executable}\nprint('ii  exploitdb  2026.1  all  ExploitDB')\n",
        encoding="utf-8",
    )
    fake_dpkg.chmod(0o755)
    before = tree_snapshot(tmp_path)

    res = run_cli(
        ["doctor", "--json"],
        cwd=cwd,
        home=home,
        env_changes={
            "PATH": str(fake_bin),
            "XDG_CACHE_HOME": str(xdg_cache),
        },
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    inv = next(c for c in data["checks"] if c["code"] == "tools.inventory")
    assert inv["status"] == "pass"
    d = inv["details"]
    assert d["dpkg_available"] is True
    assert d["dpkg_error"] is None
    assert d["cache"] == "none"
    assert d["version_probe"] == "not_probed"
    assert (
        d["executable_present"] + d["package_only"] + d["missing"] + d["unknown"]
        == d["total"]
    )
    assert tree_snapshot(tmp_path) == before


def test_r35a_doctor_distinguishes_core_top25_and_extended_with_aliases(
    tmp_path, monkeypatch, capsys
):
    """R35-AC02:foam doctor --json 向后兼容并清晰区分 core_top25 与扩展盘点。"""
    import foam.agent.toolmap as toolmap

    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    fake_bin = tmp_path / "fake_bin"
    fake_opt = tmp_path / "fake_opt"
    for directory in (home, cwd, fake_bin, fake_opt):
        directory.mkdir()

    for name in (
        "impacket-secretsdump",
        "impacket-psexec",
        "impacket-wmiexec",
        "impacket-GetUserSPNs",
        "impacket-GetNPUsers",
        "bloodhound-python",
        "ffuf",
        "whatweb",
    ):
        exe = fake_bin / name
        exe.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        exe.chmod(0o755)

    fake_dpkg = fake_bin / "dpkg"
    fake_dpkg.write_text(
        f"#!{sys.executable}\n"
        "print('ii  python3-impacket  0.12.0  all  impacket')\n"
        "print('ii  bloodhound.py     1.8.0   all  bloodhound python')\n"
        "print('ii  nuclei            3.3.0   arm64 nuclei')\n"
        "print('ii  nikto             2.5.0   all  nikto')\n",
        encoding="utf-8",
    )
    fake_dpkg.chmod(0o755)

    monkeypatch.chdir(cwd)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-r35a")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com")
    monkeypatch.setattr(toolmap, "EXTRA_PROBE_DIRS", (str(fake_opt),))

    assert cli_main(["doctor"]) == 0
    human_out = capsys.readouterr().out
    assert cli_main(["doctor", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema"] == "foam.doctor/1"
    inv = next(c for c in data["checks"] if c["code"] == "tools.inventory")
    assert inv["status"] == "pass"
    assert "核心Top25 7/25" in inv["message"]
    assert "扩展 1/" in inv["message"]
    assert inv["message"] in human_out

    d = inv["details"]
    # 向后兼容总账字段
    assert d["executable_present"] == 8
    assert d["available"] == 8
    assert d["package_only"] == 2
    assert d["unknown"] == 0
    assert d["cache"] == "none"
    assert d["version_probe"] == "not_probed"
    assert "web" in d["groups"] and "post" in d["groups"]

    # R35-A 分层盘点字段
    tiers = d["tiers"]
    core = tiers["core_top25"]
    ext = tiers["extended"]
    assert core["total"] == 25
    assert core["executable_present"] == 7
    assert core["package_only"] == 1
    assert core["missing"] == 17
    assert core["unknown"] == 0
    assert set(core["groups"]) == {
        "net_recon",
        "vuln_exploit",
        "intranet_ad",
        "tunnel_io",
        "crack_rev",
    }
    assert core["groups"]["intranet_ad"]["executable_present"] == 6
    assert ext["total"] == d["total"] - 25
    assert ext["executable_present"] == 1
    assert ext["package_only"] == 1
    assert ext["unknown"] == 0

    core_tools = d["core_top25_tools"]
    assert set(core_tools["executable_present"]) == {
        "impacket-secretsdump",
        "impacket-psexec",
        "impacket-wmiexec",
        "impacket-GetUserSPNs",
        "impacket-GetNPUsers",
        "bloodhound-python",
        "ffuf",
    }
    assert core_tools["package_only"] == ["nuclei"]
    assert "whatweb" not in core_tools["executable_present"]
