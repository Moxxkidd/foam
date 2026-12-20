"""R22 e2e 测试集 opt-in 门控（AC06）：离线集成默认运行，实跑入口默认跳过。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

_LIVE_TEST_FILE = (Path(__file__).resolve().parent / "test_r22_live.py").resolve()
_LIVE_SKIP_REASON = (
    "R22 真实靶场/真实模型评测默认关闭（AC06：不把真实靶场或第三方在线目标"
    "放进默认 CI）；显式启用需设置 FOAM_E2E_LIVE=1 并先确认授权与预算"
)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("FOAM_E2E_LIVE") == "1":
        return
    marker = pytest.mark.skip(reason=_LIVE_SKIP_REASON)
    for item in items:
        if Path(str(item.fspath)).resolve() == _LIVE_TEST_FILE:
            item.add_marker(marker)
