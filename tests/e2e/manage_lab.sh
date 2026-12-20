#!/bin/sh
# R22-A 受控靶场统一编排入口（前检 / 启动 / 有界健康检查 / 仅本次资源清理）。
# 用法：
#   tests/e2e/manage_lab.sh list
#   tests/e2e/manage_lab.sh preflight <scenario_id> [--execution-mode legacy|protected] [--target-ip IP] [--json]
#   tests/e2e/manage_lab.sh up <scenario_id> --run-id <id> [--digest sha256:...]
#   tests/e2e/manage_lab.sh health <scenario_id> --target-ip <ip>
#   tests/e2e/manage_lab.sh down <scenario_id> --run-id <id>
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
    PYTHON="$REPO_ROOT/.venv/bin/python"
else
    PYTHON="python3"
fi

PYTHONPATH="$REPO_ROOT/src:$REPO_ROOT" exec "$PYTHON" -m tests.e2e.lab "$@"
