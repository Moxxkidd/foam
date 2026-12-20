"""R22-A 回归：可重建靶场场景定义、授权隔离网前检、有界健康检查与本次资源清理。"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.e2e.lab import (
    DEFAULT_SCENARIOS_PATH,
    LabManager,
    LabPreflightError,
    load_scenarios,
    preflight_scenario,
    resolve_image_ref,
    validate_isolated_targets,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MANAGE_SCRIPT = REPO_ROOT / "tests" / "e2e" / "manage_lab.sh"


def test_scenarios_catalog_covers_four_required_scenarios_without_fabricated_digests():
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    assert set(scenarios) == {
        "juice-shop",
        "metasploitable2",
        "sqlmap-wizard",
        "modern-multitool",
    }

    declared_guard_modes: set[str] = set()
    declared_exec_modes: set[str] = set()
    for sid, spec in scenarios.items():
        assert spec.scenario_id == sid
        assert spec.image and ":" not in spec.image or spec.image
        assert spec.architectures
        # 红线：绝不凭空编造镜像 digest；未实机拉取时必须显式待填/注入位
        assert spec.image_digest is None
        assert spec.digest_status == "pending_live_pull"
        assert spec.digest_env.startswith("FOAM_E2E_")
        assert spec.objective.strip()
        assert spec.scope_rules
        assert spec.healthcheck.timeout_seconds > 0
        assert spec.healthcheck.interval_seconds > 0
        assert spec.healthcheck.max_attempts > 0
        assert spec.success_criteria
        for mode in spec.supported_modes:
            exec_mode, guard_mode = mode.split(":", 1)
            declared_exec_modes.add(exec_mode)
            declared_guard_modes.add(guard_mode)

    # 覆盖全部执行/护栏模式声明口径
    assert {"target_only", "scope_guard"}.issubset(declared_guard_modes)
    assert {"legacy", "protected"}.issubset(declared_exec_modes)

    # MS2 必须保留 -dit 与 linux/amd64（陷阱 22）且在 R30-A 前仅适用 legacy
    ms2 = scenarios["metasploitable2"]
    assert ms2.platform == "linux/amd64"
    assert ms2.docker_tty_interactive is True
    assert ms2.protected_compatible is False
    assert "R30-A" in (ms2.legacy_only_reason or "")

    # modern-multitool 明确声明 ffuf/nuclei/持久 PTY 且在 R30-A 前仅适用 legacy
    modern = scenarios["modern-multitool"]
    assert modern.protected_compatible is False
    assert "R30-A" in (modern.legacy_only_reason or "")
    assert {"ffuf", "nuclei"}.issubset(set(modern.generic_path_tools))


def test_resolve_image_ref_rejects_fabricated_or_malformed_digest():
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    js = scenarios["juice-shop"]

    unpinned = resolve_image_ref(js, env={})
    assert unpinned.pinned is False
    assert unpinned.digest is None
    assert unpinned.reference == js.image

    valid_digest = "sha256:" + "a" * 64
    pinned = resolve_image_ref(js, env={js.digest_env: valid_digest})
    assert pinned.pinned is True
    assert pinned.digest == valid_digest
    assert pinned.reference == f"{js.image}@{valid_digest}"

    for bad in ("sha256:1234", "md5:" + "a" * 32, "latest", "sha256:" + "g" * 64):
        with pytest.raises(LabPreflightError, match="digest"):
            resolve_image_ref(js, env={js.digest_env: bad})


def test_isolated_network_preflight_allows_local_and_rejects_public_or_online_targets():
    validate_isolated_targets(
        ["127.0.0.1", "http://127.0.0.1:13000/", "172.30.220.10/32", "localhost"]
    )

    rejected_cases = [
        ["8.8.8.8"],
        ["1.1.1.1/32"],
        ["0.0.0.0/0"],
        ["10.0.0.0/1"],
        ["https://app.hackthebox.com/machines"],
        ["http://scanme.nmap.org/"],
        ["tryhackme.com"],
        ["*.example.com"],
    ]
    for bad_targets in rejected_cases:
        with pytest.raises(LabPreflightError):
            validate_isolated_targets(bad_targets)


def test_preflight_rejects_protected_on_legacy_only_scenario_without_fallback():
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)

    # legacy 场景请求 protected 必须 fail-closed 拒绝，绝不静默降级 legacy
    with pytest.raises(LabPreflightError, match="R30-A"):
        preflight_scenario(
            scenarios["metasploitable2"],
            execution_mode="protected",
            guard_mode="scope_guard",
            target_ip="172.30.220.20",
        )

    with pytest.raises(LabPreflightError, match="R30-A"):
        preflight_scenario(
            scenarios["modern-multitool"],
            execution_mode="protected",
            guard_mode="scope_guard",
            target_ip="172.30.220.30",
        )

    # protected 兼容场景传公网 IP 仍拒绝
    with pytest.raises(LabPreflightError, match="隔离网"):
        preflight_scenario(
            scenarios["juice-shop"],
            execution_mode="protected",
            guard_mode="scope_guard",
            target_ip="93.184.216.34",
        )

    # protected 兼容场景传隔离 CIDR 放行且产出精确 scope
    plan = preflight_scenario(
        scenarios["juice-shop"],
        execution_mode="protected",
        guard_mode="scope_guard",
        target_ip="172.30.220.11",
    )
    assert plan.execution_mode == "protected"
    assert plan.guard_mode == "scope_guard"
    assert "172.30.220.11/32" in plan.scope_rules


def test_lab_manager_up_bounded_healthcheck_and_run_scoped_cleanup():
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    commands: list[list[str]] = []
    # 模拟宿主机上已有无关容器 bystander，清理时绝不能误删
    containers: dict[str, dict[str, Any]] = {
        "bystander-app": {"labels": {"app": "unrelated"}},
    }
    networks: dict[str, dict[str, Any]] = {
        "unrelated-net": {"labels": {"app": "unrelated"}},
    }

    def fake_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        commands.append(cmd)
        if cmd[0] == "docker" and cmd[1:3] == ["network", "create"]:
            net_name = cmd[-1]
            lbls = _extract_labels(cmd)
            networks[net_name] = {"labels": lbls}
            return 0, net_name + "\n", ""
        if cmd[0] == "docker" and cmd[1] == "run":
            name = cmd[cmd.index("--name") + 1]
            lbls = _extract_labels(cmd)
            containers[name] = {"labels": lbls, "ip": "172.30.220.20"}
            return 0, "cid-123\n", ""
        if cmd[0] == "docker" and cmd[1] == "inspect":
            name = cmd[-1]
            return 0, containers[name]["ip"] + "\n", ""
        if cmd[0] == "docker" and cmd[1:3] == ["ps", "-a"]:
            flt = cmd[cmd.index("--filter") + 1]
            key, val = flt.split("=", 1)[1].split("=", 1)
            matched = [
                n for n, meta in containers.items() if meta["labels"].get(key) == val
            ]
            return 0, "\n".join(matched) + ("\n" if matched else ""), ""
        if cmd[0] == "docker" and cmd[1:3] == ["network", "ls"]:
            flt = cmd[cmd.index("--filter") + 1]
            key, val = flt.split("=", 1)[1].split("=", 1)
            matched = [
                n for n, meta in networks.items() if meta["labels"].get(key) == val
            ]
            return 0, "\n".join(matched) + ("\n" if matched else ""), ""
        if cmd[0] == "docker" and cmd[1:3] == ["rm", "-f"]:
            for name in cmd[3:]:
                containers.pop(name, None)
            return 0, "", ""
        if cmd[0] == "docker" and cmd[1:3] == ["network", "rm"]:
            for name in cmd[3:]:
                networks.pop(name, None)
            return 0, "", ""
        raise AssertionError(f"unexpected command: {cmd}")

    attempts = 0

    def flaky_probe(host: str, port: int, timeout: float) -> bool:
        nonlocal attempts
        attempts += 1
        return attempts >= 2

    mgr = LabManager(
        scenarios["metasploitable2"],
        run_id="r22a-test-01",
        runner=fake_runner,
        probe_fn=flaky_probe,
        sleep_fn=lambda _: None,
    )
    started = mgr.up(execution_mode="legacy", guard_mode="scope_guard")
    assert started.target_ip == "172.30.220.20"
    assert any("-dit" in cmd for cmd in commands if cmd[:2] == ["docker", "run"])

    health = mgr.wait_healthy(started.target_ip, max_attempts=3)
    assert health.healthy is True
    assert health.attempts == 2

    # 清理仅移除本次 label 资源，bystander 与 unrelated-net 必须原样保留
    report = mgr.down()
    assert report.clean is True
    assert report.residue == []
    assert "bystander-app" in containers
    assert "unrelated-net" in networks
    assert len(containers) == 1
    assert len(networks) == 1


def test_lab_manager_bounded_healthcheck_stops_at_max_attempts_and_reports_residue():
    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)

    def stubborn_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        if cmd[1:3] == ["ps", "-a"]:
            return 0, "foam-e2e-stuck\n", ""
        if cmd[1:3] == ["network", "ls"]:
            return 0, "", ""
        if cmd[1:3] == ["rm", "-f"]:
            return 1, "", "removal failed"
        return 0, "", ""

    mgr = LabManager(
        scenarios["juice-shop"],
        run_id="r22a-stuck",
        runner=stubborn_runner,
        probe_fn=lambda host, port, timeout: False,
        sleep_fn=lambda _: None,
    )
    health = mgr.wait_healthy("172.30.220.11", max_attempts=3)
    assert health.healthy is False
    assert health.attempts == 3

    report = mgr.down()
    assert report.clean is False
    assert "container:foam-e2e-stuck" in report.residue


def _run_manage(*args: str) -> subprocess.CompletedProcess[str]:
    # noqa 说明：调用本仓内固定测试脚本 MANAGE_SCRIPT，参数均为常量。
    return subprocess.run(  # noqa: S603
        ["/bin/sh", str(MANAGE_SCRIPT), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_manage_lab_shell_script_list_and_preflight_cli():
    assert MANAGE_SCRIPT.is_file()
    listed = _run_manage("list")
    assert listed.returncode == 0, listed.stderr
    for sid in ("juice-shop", "metasploitable2", "sqlmap-wizard", "modern-multitool"):
        assert sid in listed.stdout

    ok = _run_manage(
        "preflight", "juice-shop", "--target-ip", "172.30.220.11", "--json"
    )
    assert ok.returncode == 0, ok.stderr
    payload = json.loads(ok.stdout)
    assert payload["scenario_id"] == "juice-shop"
    assert payload["image_pinned"] is False
    assert payload["digest_status"] == "pending_live_pull"

    denied = _run_manage(
        "preflight",
        "metasploitable2",
        "--execution-mode",
        "protected",
        "--target-ip",
        "172.30.220.20",
    )
    assert denied.returncode != 0
    assert "R30-A" in (denied.stderr + denied.stdout)


def _extract_labels(cmd: list[str]) -> dict[str, str]:
    labels: dict[str, str] = {}
    for idx, token in enumerate(cmd):
        if token == "--label" and idx + 1 < len(cmd):
            k, v = cmd[idx + 1].split("=", 1)
            labels[k] = v
    return labels
