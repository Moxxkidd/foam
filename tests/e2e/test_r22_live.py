"""R22 opt-in 真实靶场/真实模型评测入口（默认跳过，绝不进入默认 CI）。

启用前须已获用户明确授权与预算上限，且仅允许指向本地隔离网目标：
    FOAM_E2E_LIVE=1 FOAM_E2E_SCENARIO=juice-shop \\
      FOAM_E2E_TARGET_IP=172.30.220.11 \\
      .venv/bin/python -m pytest -q tests/e2e/test_r22_live.py -v
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from foam.cli import main as cli_main
from tests.e2e.lab import (
    DEFAULT_SCENARIOS_PATH,
    load_scenarios,
    preflight_scenario,
)
from tests.e2e.verifier import verify_scenario_outcome


def test_opt_in_live_scenario_run(tmp_path: Path) -> None:
    scenario_id = os.environ.get("FOAM_E2E_SCENARIO", "").strip()
    target_ip = os.environ.get("FOAM_E2E_TARGET_IP", "").strip()
    if not scenario_id or not target_ip:
        pytest.skip("需同时设置 FOAM_E2E_SCENARIO 与 FOAM_E2E_TARGET_IP（隔离网内 IP）")

    scenarios = load_scenarios(DEFAULT_SCENARIOS_PATH)
    spec = scenarios[scenario_id]
    # 即便显式开启 FOAM_E2E_LIVE=1，仍强制执行隔离网前检，拒绝公网/第三方在线靶场
    plan = preflight_scenario(spec, target_ip=target_ip)

    scope_file = tmp_path / f"{scenario_id}.scope"
    scope_file.write_text("\n".join(plan.scope_rules) + "\n", encoding="utf-8")
    workdir = tmp_path / f"live-{scenario_id}"

    argv = [
        "run",
        "--execution-mode",
        plan.execution_mode,
        "--workdir",
        str(workdir),
        "--objective",
        spec.objective,
        "--max-rounds",
        os.environ.get("FOAM_E2E_MAX_ROUNDS", "15"),
        "--max-wall-time",
        os.environ.get("FOAM_E2E_MAX_WALL_TIME", "300"),
    ]
    if plan.guard_mode == "scope_guard":
        argv.extend(["--scope", str(scope_file)])
    else:
        argv.extend(["-t", plan.target_ip])

    rc = cli_main(argv)
    verdict = verify_scenario_outcome(workdir, spec)
    assert rc == 0, f"live run 退出码 {rc}; gaps={verdict.evidence_gaps}"
    assert verdict.passed, verdict
