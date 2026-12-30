"""WP-10 CLI 闭环测试:run 收尾接线 / resume / tui 占位 / --help 全覆盖。

- fake 后端脚本化驱动(与 test_loop 同模式,本文件自带一份保持自包含);
  engagement 全部落在 tmp_path,不碰仓库内真实 engagement。
- autouse fixture 把 HOME 隔离到 tmp_path(2026-09-12 第三轮):消除真实
  ~/.foam/config.json 串扰(active_profile 会往 stdout 混入 [config] 行)。
- 验收 3:resume 后 system 消息含 ENGAGEMENT.md 内容;缺 audit.jsonl 报错明确。
- 验收 4:全子命令 --help 可用;品牌名只经 __app_name__ 常量,源码无硬编码。

WP-14b(2026-09-18)追加:run --scope/--scope-text 互斥组;--scope-text
一次性编译+自动冻结(成功 canonical 上屏+审计链序/空 rules Q9/失败 rc 2
无重试/同目录已冻结拒绝 W14b-1);file 流装配后补 scope_confirmed
(source="file",Q8/W14b-2 payload 语义,既有 kinds 断言按例外条款补位);
resume 双来源零适配(NL engagement meta 路径/纯链 scope_confirmed 回退
D13/纯链恢复逐键相等);tui --scope 改可选(过 argparse 关);cli.py 两写入点
(file 流装配时、resume 对账完成时)动态段落盘。
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import re
import signal
import stat
import subprocess  # noqa: S403  # 仅用于 pgrep 固定参数探针(R03 测试)
import sys
import threading
import time
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import pytest

from foam import __app_name__
from foam.agent.backends.base import (
    AuthError,
    IncompleteResponseError,
    InvalidRequestError,
    LLMBackend,
    ModerationError,
    NetworkError,
    RateLimitError,
    ServerError,
    TextDelta,
    ToolCall,
    Usage,
)
from foam.agent.loop import KIND_RUN_STARTED, AgentLoop
from foam.agent.prompts import render_scope_section
from foam.agent.scope_compiler import scope_event_payload
from foam.cli import _CliObserver
from foam.cli import main as cli_main
from foam.config import put_profile
from foam.evidence import verify_engagement
from foam.guard.audit import (
    KIND_MODEL_CHANGED,
    KIND_SCOPE_CONFIRMED,
    KIND_TARGET_DECLARED,
    AuditLog,
    verify,
)
from foam.guard.scope import load_scope, parse_scope
from foam.replay import (
    ReportGenerationError,
    build_report,
    format_timeline,
    read_records,
    recover_scope_record,
)
from foam.state.files import (
    SCOPE_SECTION_BEGIN,
    SCOPE_SECTION_END,
    Engagement,
    acquire_engagement_lock,
)
from foam.tools.bash import BashTool

SCOPE_TEXT = "127.0.0.0/8\nlocalhost\n"
LEGACY = ("--execution-mode", "legacy")


@pytest.fixture(autouse=True)
def _isolate_home(tmp_path, monkeypatch):
    """HOME 隔离到 tmp_path(2026-09-12 第三轮,autouse)。

    消除真实 ~/.foam/config.json 串扰隐患:在配了 active_profile 的机器上,
    resolve_backend_args 会把 [config] profile 行混进 stdout,污染本文件
    多处 stdout 断言;隔离后每个测试都是干净 HOME。
    """
    monkeypatch.setenv("HOME", str(tmp_path))


class FakeBackend(LLMBackend):
    """脚本化后端:calls 记录每轮 messages,tools_seen 记录工具 specs。

    R03 增量:条目可为 callable(messages)(可挂起,Ctrl-C/取消时序用)或
    Exception(整轮直抛);aclose 计数(统一关闭断言用)。
    """

    provider = "fake"

    def __init__(self, script=()):
        self._script = deque(script)
        self.calls: list[list] = []
        self.tools_seen = None
        self.aclose_calls = 0

    async def aclose(self) -> None:
        self.aclose_calls += 1

    def chat(self, messages, tools=None):
        self.calls.append(list(messages))
        self.tools_seen = tools
        return self._stream()

    async def _stream(self):
        entry = self._script.popleft() if self._script else [Usage(1, 1)]
        if callable(entry):
            entry = await entry(self.calls[-1])
        if isinstance(entry, BaseException):
            raise entry
        for event in entry:
            yield event


def write_scope(tmp_path: Path, text: str = SCOPE_TEXT) -> Path:
    scope_file = tmp_path / "lab.scope"
    scope_file.write_text(text, encoding="utf-8")
    return scope_file


def audit_kinds(root: Path) -> list[str]:
    return [
        json.loads(line)["kind"]
        for line in (root / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def audit_records(root: Path) -> list[dict]:
    return read_records(root / "audit.jsonl")


def extract_scope_section(md: str) -> str:
    """取出 markers 之间的动态段内容(含首尾换行),与 14a 测试同口径。"""
    begin = md.index(SCOPE_SECTION_BEGIN)
    content_start = md.index("\n", begin) + 1
    end = md.index(SCOPE_SECTION_END, content_start)
    end_line_start = md.rfind("\n", content_start, end) + 1
    return md[content_start:end_line_start]


def section_frozen_at(section: str) -> str:
    match = re.search(r"^- 冻结时间:(.+)$", section, re.MULTILINE)
    assert match is not None
    return match.group(1)


def run_once(tmp_path: Path, backend: FakeBackend, *, objective: str = "侦察本机"):
    """跑一次 run(fake 后端),返回 (rc, engagement 目录)。"""
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope_file),
            "--objective",
            objective,
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _args: backend,
    )
    return rc, workdir


FINISH = [TextDelta("侦察结束,无进一步动作。"), Usage(2, 2)]


# ---------------------------------------------------------------------------
# run 收尾(WP-10 接线点①③):WP-06 布局 + 三组工具注册
# ---------------------------------------------------------------------------


def test_run_creates_wp06_layout_and_registers_all_tools(tmp_path):
    backend = FakeBackend(
        [
            [ToolCall("tc-1", "run_command", {"command": "echo cli-ok"}), Usage(1, 1)],
            FINISH,
        ]
    )
    rc, workdir = run_once(tmp_path, backend)
    assert rc == 0

    # ① WP-06 布局:engagement.json / ENGAGEMENT.md / index.sqlite / 子目录
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["objective"] == "侦察本机"
    assert meta["status"] == "closed"  # finished 后 mark_closed
    assert meta["scope"]["sha256"]
    engagement_md = (workdir / "ENGAGEMENT.md").read_text(encoding="utf-8")
    assert engagement_md.startswith("# Engagement eng")  # WP-06 初始文件
    assert (workdir / "index.sqlite").is_file()
    assert (workdir / "loot").is_dir() and (workdir / "notes").is_dir()
    assert (workdir / "outputs" / "sessions").is_dir()  # 会话输出子目录

    # ③ 三组工具全部注册进主环(WP-01 exec + WP-05 会话 + WP-06 状态)
    names = [spec.name for spec in backend.tools_seen]
    for expected in (
        "run_command",
        "read_output",
        "list_jobs",
        "kill_job",
        "session_open",
        "session_send",
        "session_read",
        "session_close",
        "session_list",
        "state_query",
        "state_add_note",
        "state_add_loot",
    ):
        assert expected in names, f"工具未注册: {expected}"

    # system prompt 与工具面一致(占位句已换真实说明;WP-08 工具地图已注入)
    system_prompt = backend.calls[0][0].content
    assert "session_open" in system_prompt
    assert "state_query" in system_prompt
    assert "占位" not in system_prompt.split("# 工具地图")[0]  # 纪律段无占位句
    from foam.agent.prompts import TOOL_MAP_PLACEHOLDER

    assert TOOL_MAP_PLACEHOLDER not in system_prompt  # 注入真实盘点,占位被替换
    assert "# 工具地图" in system_prompt

    kinds = audit_kinds(workdir)
    assert kinds[0] == "scope_loaded"
    # Q8(WP-14b 例外条款,有意行为变化):file 流装配后补确认记录,位次与
    # scope_loaded 相邻、run_started 之前
    assert kinds[1] == "scope_confirmed"
    assert "run_started" in kinds and kinds[-1] == "run_finished"
    assert verify(workdir / "audit.jsonl")


def test_run_idempotent_reopen_and_conflict(tmp_path, capsys):
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    argv = [
        "run", *LEGACY,
        "--scope",
        str(scope_file),
        "--objective",
        "侦察本机",
        "--workdir",
        str(workdir),
    ]
    assert cli_main(argv, backend_factory=lambda _a: FakeBackend([FINISH])) == 0
    # 同参数复跑:幂等复开,审计链续写(run_started 两条,链仍完整)
    assert cli_main(argv, backend_factory=lambda _a: FakeBackend([FINISH])) == 0
    assert audit_kinds(workdir).count("run_started") == 2
    assert verify(workdir / "audit.jsonl")
    # 参数冲突(同目录不同 objective):明确报错
    conflict = [
        "run", *LEGACY,
        "--scope",
        str(scope_file),
        "--objective",
        "另一个目标",
        "--workdir",
        str(workdir),
    ]
    rc = cli_main(conflict, backend_factory=lambda _a: FakeBackend([FINISH]))
    assert rc == 2
    assert "参数冲突" in capsys.readouterr().err


def test_run_missing_scope_file(tmp_path, capsys):
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(tmp_path / "nope.scope"),
            "--objective",
            "x",
            "--workdir",
            str(tmp_path / "eng"),
        ],
        backend_factory=lambda _args: FakeBackend([]),
    )
    assert rc == 2
    assert "scope 加载失败" in capsys.readouterr().err


def test_run_missing_api_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("FOAM_ANTHROPIC_API_KEY", raising=False)
    scope_file = write_scope(tmp_path)
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope_file),
            "--objective",
            "x",
            "--workdir",
            str(tmp_path / "eng"),
            "--backend",
            "claude",
        ]
    )
    assert rc == 2
    assert "FOAM_ANTHROPIC_API_KEY" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# resume(验收 3)
# ---------------------------------------------------------------------------


def test_resume_rebuilds_context(tmp_path, capsys):
    """验收 3 前半:resume 后 system 消息含 ENGAGEMENT.md 当前内容;简报注入。"""
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    # 模拟模型历史笔记:resume 必须把它重新载进上下文
    with open(workdir / "ENGAGEMENT.md", "a", encoding="utf-8") as fh:
        fh.write("\n## 发现\n- 端口 23 曾开放(历史)\n")

    resumed = FakeBackend([FINISH])
    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _args: resumed,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "[resume]" in out and "链完整" in out

    first_call = resumed.calls[0]
    assert first_call[0].role == "system"
    assert "授权声明" in first_call[0].content  # system prompt 重建
    assert first_call[1].role == "system"
    assert "端口 23 曾开放(历史)" in first_call[1].content  # ENGAGEMENT.md 必载
    user_texts = [m.content for m in first_call if m.role == "user"]
    assert any(m == "侦察本机" for m in user_texts)  # objective 从 engagement.json 恢复
    briefing = [m for m in user_texts if "resume 简报" in m]
    assert len(briefing) == 1
    assert "恢复自历史审计链" in briefing[0]
    assert "run 1 次" in briefing[0]

    kinds = audit_kinds(workdir)
    assert kinds.count("run_started") == 2  # 续跑在同一链上
    # W14b-3:plain resume 不补确认记录(计数保持 run 时的 1 条)
    assert kinds.count("scope_confirmed") == 1
    assert verify(workdir / "audit.jsonl")


def test_resume_missing_audit_jsonl(tmp_path, capsys):
    """验收 3 后半:目录缺 audit.jsonl 时报错明确。"""
    empty = tmp_path / "empty-eng"
    empty.mkdir()
    rc = cli_main(
        ["resume", *LEGACY, str(empty)],
        backend_factory=lambda _args: FakeBackend([]),
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "audit.jsonl" in err
    assert "无法恢复" in err


def test_resume_broken_chain_refused(tmp_path, capsys):
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    # 篡改:把审计链中间一条的命令改一个字(等长替换,JSON 仍合法,哈希不符)
    audit_path = workdir / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    target = next(i for i, line in enumerate(lines) if '"run_started"' in line)
    lines[target] = lines[target].replace("侦察本机", "侦察他机")
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)], backend_factory=lambda _args: FakeBackend([])
    )
    assert rc == 1
    err = capsys.readouterr().err
    assert "校验未通过" in err
    assert "seq=" in err  # 报断点位置


def test_resume_scope_drift_detected(tmp_path, capsys):
    """scope 文件在 engagement 之后被改动 → sha256 对账不符,拒绝并提示。"""
    scope_file = write_scope(tmp_path)
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    scope_file.write_text(SCOPE_TEXT + "10.0.0.0/8\n", encoding="utf-8")

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)], backend_factory=lambda _args: FakeBackend([])
    )
    assert rc == 2
    assert "sha256 不符" in capsys.readouterr().err

    # 显式 --scope 覆盖 = 操作员重新授权,放行并续链
    resumed = FakeBackend([FINISH])
    rc = cli_main(
        ["resume", *LEGACY, str(workdir), "--scope", str(scope_file)],
        backend_factory=lambda _args: resumed,
    )
    assert rc == 0
    # W14b-3(WP-14b 例外条款):--scope 覆盖 resume 补写确认记录,计数 +1,
    # canonical_sha256 = 新文件字节 sha256,path = as-given 原串
    confirms = [r for r in audit_records(workdir) if r["kind"] == "scope_confirmed"]
    assert len(confirms) == 2
    payload = confirms[-1]["payload"]
    assert payload["source"] == "file"
    assert payload["path"] == str(scope_file)
    assert payload["canonical_sha256"] == hashlib.sha256(
        scope_file.read_bytes()
    ).hexdigest()
    assert "10.0.0.0/8" in payload["cidrs"]  # 新文件内容生效
    assert verify(workdir / "audit.jsonl")


def test_resume_missing_dir(tmp_path, capsys):
    rc = cli_main(
        ["resume", *LEGACY, str(tmp_path / "nope")],
        backend_factory=lambda _args: FakeBackend([]),
    )
    assert rc == 2
    assert "不存在" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# tui 入口(WP-09 已接线)/ --help(验收 4)
# ---------------------------------------------------------------------------


def test_tui_entry_wired_config_error(tmp_path, capsys, monkeypatch):
    """WP-09 已提供 foam.tui.app:main;缺 base_url 时 rc 2 + 明确报错。

    (原为 tui 占位报错测试;WP-09 关闭时按入口约定更新——monkeypatch 清
    env 防开发机 FOAM_LLM_BASE_URL 泄漏导致真拉起 TUI。)
    """
    monkeypatch.delenv("FOAM_LLM_BASE_URL", raising=False)
    scope_file = write_scope(tmp_path)
    rc = cli_main(["tui", *LEGACY, "--scope", str(scope_file)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "FOAM_LLM_BASE_URL" in err  # 到达 main():scope 通过、后端装配报错


def test_help_all_subcommands(capsys):
    """验收 4:--help 全子命令可用(argparse SystemExit(0))。"""
    for argv in (
        ["--help"],
        ["run", *LEGACY, "--help"],
        ["resume", *LEGACY, "--help"],
        ["replay", "--help"],
        ["report", "--help"],
        ["verify", "--help"],  # R09-B:verify 子命令
        ["tui", *LEGACY, "--help"],
    ):
        with pytest.raises(SystemExit) as excinfo:
            cli_main(argv)
        assert excinfo.value.code == 0
        assert "usage" in capsys.readouterr().out.lower()
    # 顶层 help 经 __app_name__ 渲染品牌与版本(常量接线有效)
    with pytest.raises(SystemExit):
        cli_main(["--help"])
    assert f"{__app_name__} " in capsys.readouterr().out
    # WP-14b 验收 1:run --help 含 --scope-text(互斥组上屏)
    with pytest.raises(SystemExit):
        cli_main(["run", *LEGACY, "--help"])
    assert "--scope-text" in capsys.readouterr().out


def test_no_hardcoded_brand_in_sources():
    """品牌纪律:cli.py / replay.py 源码不出现品牌字面量,只走 __app_name__。"""
    import foam.cli
    import foam.replay

    for module in (foam.cli, foam.replay):
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert __app_name__ not in source, f"{module.__name__} 硬编码品牌名"
    cli_source = Path(foam.cli.__file__).read_text(encoding="utf-8")
    assert "__app_name__" in cli_source  # 证明走的是常量


def test_cli_no_subcommand_launches_tui_and_help_works(monkeypatch, capsys):
    """Strix 对齐:直接运行 cli_main([]) 进入 TUI;--help 输出帮助。"""
    import foam.tui.app as tui_app

    seen = []
    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com/v1")
    monkeypatch.setattr(tui_app, "main", lambda args: seen.append(args) or 0)
    assert cli_main([]) == 0
    assert len(seen) == 1
    assert seen[0].execution_mode == "legacy"

    with pytest.raises(SystemExit) as excinfo:
        cli_main(["--help"])
    assert excinfo.value.code == 0
    assert "run" in capsys.readouterr().out


def test_execution_mode_defaults_legacy_and_protected_conflicts_legacy(
    tmp_path, monkeypatch, capsys
):
    """默认 legacy;--protected 等价 protected;二者与 legacy 并用报冲突 exit 2。"""
    import foam.tui.app as tui_app

    seen = []
    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com/v1")
    monkeypatch.setattr(tui_app, "main", lambda args: seen.append(args) or 0)

    assert cli_main(["tui"]) == 0
    assert seen[-1].execution_mode == "legacy"

    # --protected 与 --execution-mode legacy 冲突
    rc = cli_main(
        ["run", "--protected", "--execution-mode", "legacy", "-t", "127.0.0.1"]
    )
    assert rc == 2
    assert "冲突" in capsys.readouterr().err

    rc_tui = cli_main(["tui", "--protected", "--execution-mode", "legacy"])
    assert rc_tui == 2
    assert "冲突" in capsys.readouterr().err


def test_protected_run_creation_failure_never_falls_back(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.network import ExecutionUnsupportedError, NetworkBoundary

    calls = []

    def fail_create(scope, **kwargs):
        calls.append((scope, kwargs))
        raise ExecutionUnsupportedError("TESTONLY protected unsupported")

    monkeypatch.setattr(NetworkBoundary, "create", fail_create)
    scope_file = write_scope(tmp_path, "127.0.0.0/8\n")
    backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--execution-mode",
            "protected",
            "--scope",
            str(scope_file),
            "--objective",
            "x",
            "--workdir",
            str(tmp_path / "eng"),
        ],
        backend_factory=lambda _args: backend,
    )
    assert rc == 1
    assert backend.calls == []
    assert len(calls) == 1
    assert calls[0][1]["digest"] == hashlib.sha256(scope_file.read_bytes()).hexdigest()
    assert "TESTONLY protected unsupported" in capsys.readouterr().err


@pytest.mark.parametrize(
    "reason",
    [
        "protected 执行仅支持 Linux 且 euid=root",
        "helper 启动路径不可信: /home/TESTONLY/.local/share/pipx/venvs/foam",
    ],
)
def test_protected_run_and_resume_unsupported_show_supported_remediation(
    tmp_path, monkeypatch, capsys, reason
):
    """R29-AC02:run/resume 拒绝 protected 时与 doctor 一致给出 /opt/foam 处置。"""
    from foam.guard.network import ExecutionUnsupportedError, NetworkBoundary
    from foam.state.files import Engagement

    scope_file = write_scope(tmp_path, "127.0.0.0/8\n")

    def fail_create(scope, **kwargs):
        raise ExecutionUnsupportedError(reason)

    monkeypatch.setattr(NetworkBoundary, "create", fail_create)

    rc_run = cli_main(
        [
            "run",
            "--execution-mode",
            "protected",
            "--scope",
            str(scope_file),
            "--objective",
            "x",
            "--workdir",
            str(tmp_path / "eng-run"),
        ],
        backend_factory=lambda _args: FakeBackend([FINISH]),
    )
    err_run = capsys.readouterr().err
    assert rc_run == 1
    assert "未回退 legacy" in err_run
    assert "/opt/foam" in err_run
    assert "处置:" in err_run

    eng = Engagement.create(
        tmp_path / "eng-resume",
        "x",
        scope_path=str(scope_file),
        engagement_id="r29-res",
    )
    from foam.guard.audit import AuditLog

    audit = AuditLog(eng.paths.audit_jsonl)
    audit.append("run_started", {"run_id": "r1", "objective": "x"})
    audit.close()
    eng.close()

    rc_resume = cli_main(
        [
            "resume",
            str(eng.paths.root),
            "--execution-mode",
            "protected",
        ],
        backend_factory=lambda _args: FakeBackend([FINISH]),
    )
    err_resume = capsys.readouterr().err
    assert rc_resume == 1
    assert "未回退 legacy" in err_resume
    assert "/opt/foam" in err_resume
    assert "处置:" in err_resume


def test_protected_run_nl_unsupported_shows_supported_remediation(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.network import ExecutionUnsupportedError, NetworkBoundary

    monkeypatch.setattr(
        NetworkBoundary,
        "create",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            ExecutionUnsupportedError("helper 启动路径不可信: /tmp/TESTONLY")
        ),
    )
    backend = FakeBackend([[TextDelta('{"rules": ["127.0.0.0/8"]}'), Usage(5, 3)]])
    rc = cli_main(
        [
            "run",
            "--execution-mode",
            "protected",
            "--scope-text",
            "仅限 127.0.0.0/8",
            "--objective",
            "x",
            "--workdir",
            str(tmp_path / "eng-nl"),
        ],
        backend_factory=lambda _args: backend,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "未回退 legacy" in err
    assert "/opt/foam" in err
    assert "处置:" in err


def test_cli_protected_prompt_contains_execution_boundaries(tmp_path, monkeypatch):
    from foam.guard.network import NetworkBoundary

    class Boundary:
        boundary_id = "b-cli-prompt"
        epoch = 1

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(NetworkBoundary, "create", lambda *_args, **_kwargs: Boundary())
    backend = FakeBackend([FINISH])
    scope_file = write_scope(tmp_path, "127.0.0.0/8\n")
    rc = cli_main(
        [
            "run",
            "--execution-mode",
            "protected",
            "--scope",
            str(scope_file),
            "--objective",
            "检查 prompt",
            "--workdir",
            str(tmp_path / "eng"),
        ],
        backend_factory=lambda _args: backend,
    )
    assert rc == 0
    prompt = backend.calls[0][0].content
    assert "execution_mode=protected" in prompt
    assert "raw socket/AF_PACKET" in prompt
    assert "入站监听" in prompt
    assert "scope 仅支持 CIDR" in prompt


@pytest.mark.skipif(
    sys.platform == "linux" and os.geteuid() == 0,
    reason="真实 unsupported 验收只在 macOS 或非 root Linux 运行",
)
def test_protected_run_actual_platform_is_unsupported(tmp_path, capsys):
    scope_file = write_scope(tmp_path, "127.0.0.0/8\n")
    backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--execution-mode",
            "protected",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY unsupported",
            "--workdir",
            str(tmp_path / "eng"),
        ],
        backend_factory=lambda _args: backend,
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert backend.calls == []
    assert "仅支持 Linux 且 euid=root" in captured.err
    assert "未回退 legacy" in captured.err
    assert "mode=legacy" not in captured.out
    assert "[run finished]" not in captured.out


# ---------------------------------------------------------------------------
# WP-14b:headless 双通道(--scope / --scope-text)与 resume 对账
# ---------------------------------------------------------------------------

COMPILE_OK = [TextDelta('{"rules": ["127.0.0.0/8", "localhost"]}'), Usage(5, 3)]
NL_TEXT = "对本机 127.0.0.0/8 与 localhost 做侦察"


def run_nl_once(
    tmp_path: Path,
    backend: FakeBackend,
    *,
    nl: str = NL_TEXT,
    objective: str = "侦察本机",
    workdir: Path | None = None,
):
    """跑一次 run --scope-text(fake 后端,脚本=编译应答+主环应答)。"""
    workdir = workdir or tmp_path / "eng"
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope-text",
            nl,
            "--objective",
            objective,
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _args: backend,
    )
    return rc, workdir


def test_run_scope_mutex_group(tmp_path, capsys):
    """--scope 与 --scope-text 互斥;无 scope 有 objective 走 Target-only;全空报 2。"""
    scope_file = write_scope(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli_main(
            [
                "run",
                "--scope",
                str(scope_file),
                "--scope-text",
                "侦察",
                "--objective",
                "x",
            ]
        )
    assert excinfo.value.code == 2
    # argparse 互斥组专属报错形态(旧 parser 的 unrecognized arguments 不含此句)
    assert "not allowed with argument" in capsys.readouterr().err

    # 无 --target/-t、--instruction、--objective 时返回 2
    rc_empty = cli_main(["run"], backend_factory=lambda _a: FakeBackend([FINISH]))
    assert rc_empty == 2
    assert "至少需要" in capsys.readouterr().err

    # 有 --objective 无 --scope 时放行 Target-only 模式
    workdir = tmp_path / "target-only-eng"
    rc_ok = cli_main(
        ["run", "--objective", "x", "--workdir", str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_ok == 0
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"] is None
    assert meta["guard_mode"] == "target_only"


def test_run_scope_text_success(tmp_path, capsys):
    """验收 2:--scope-text 一次性编译+自动冻结,canonical 上屏+审计链序。"""
    backend = FakeBackend([COMPILE_OK, FINISH])
    rc, workdir = run_nl_once(tmp_path, backend)
    assert rc == 0

    # canonical 全文上屏([scope] 行 + 规则逐行)
    out = capsys.readouterr().out
    assert "[scope]" in out
    assert "  127.0.0.0/8" in out and "  localhost" in out

    # scope.confirmed 落盘;meta/payload 路径与 sha 三方一致(绝对路径)
    confirmed = workdir / "scope.confirmed"
    assert confirmed.is_file()
    expected_path = str(confirmed.resolve())
    sha = hashlib.sha256(confirmed.read_bytes()).hexdigest()
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"] == {"path": expected_path, "sha256": sha}
    assert Path(meta["scope"]["path"]).is_absolute()

    # 链序(D9 同构):llm_exchange_meta → scope_confirmed → scope_loaded
    records = audit_records(workdir)
    kinds = [r["kind"] for r in records]
    assert kinds[0] == "llm_exchange_meta"  # D7:编译先于冻结
    assert kinds[1] == "scope_confirmed"
    assert kinds[2] == "scope_loaded"
    payload = records[1]["payload"]
    assert payload["source"] == "nl"
    assert payload["path"] == expected_path
    assert payload["canonical_sha256"] == sha
    assert payload["cidrs"] == ["127.0.0.0/8"]
    assert payload["hosts"] == ["localhost"]
    assert payload["wildcards"] == [] and payload["url_prefixes"] == []
    assert payload["nl_sha256"] == hashlib.sha256(NL_TEXT.encode()).hexdigest()
    assert payload["nl_chars"] == len(NL_TEXT)
    assert payload["compile_attempts"] == 1
    # 一致性请求 4:meta path / scope_confirmed payload path / 装配 scope_source
    # (scope_loaded.source)三处同串
    assert records[2]["payload"]["source"] == expected_path
    assert verify(workdir / "audit.jsonl")
    assert len(backend.calls) == 2  # 编译一次 + 主环一次,无多轮仪式


def test_run_scope_text_empty_rules(tmp_path, capsys):
    """验收 3(Q9):空 rules 合法冻结,stdout 醒目行,payload 四键皆空。"""
    backend = FakeBackend([[TextDelta('{"rules": []}'), Usage(1, 1)], FINISH])
    rc, workdir = run_nl_once(tmp_path, backend, nl="只是聊聊")
    assert rc == 0
    out = capsys.readouterr().out
    assert "(空——任何网络目标都会被拒)" in out

    payload = [
        r for r in audit_records(workdir) if r["kind"] == "scope_confirmed"
    ][0]["payload"]
    assert payload["cidrs"] == [] and payload["hosts"] == []
    assert payload["wildcards"] == [] and payload["url_prefixes"] == []
    assert (workdir / "scope.confirmed").read_bytes() == b""
    assert payload["canonical_sha256"] == hashlib.sha256(b"").hexdigest()


def test_run_scope_text_compile_failure_no_retry(tmp_path, capsys):
    """验收 4:编译失败 → rc 2 中文报错、无进程内重试(Q6)、无半冻结态。"""
    backend = FakeBackend([[TextDelta("好的,这不是 JSON"), Usage(1, 1)]])
    rc, workdir = run_nl_once(tmp_path, backend)
    assert rc == 2
    assert "scope 编译失败" in capsys.readouterr().err
    assert len(backend.calls) == 1  # 无进程内重试

    kinds = audit_kinds(workdir)
    assert "llm_exchange_meta" in kinds  # D7:失败路径仍由编译器现场落审计
    assert "scope_confirmed" not in kinds and "run_started" not in kinds
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"] is None  # 未冻结
    assert not (workdir / "scope.confirmed").exists()


def test_run_scope_text_refuses_already_frozen(tmp_path, capsys):
    """验收 5(W14b-1):同目录已有冻结 scope → NL 流拒绝,fail-closed。"""
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))  # file 流先冻结
    assert rc == 0

    backend = FakeBackend([COMPILE_OK, FINISH])
    rc, _ = run_nl_once(tmp_path, backend, workdir=workdir)
    assert rc == 2
    err = capsys.readouterr().err
    assert "已有冻结 scope" in err
    assert "--workdir" in err  # 可行动指引
    assert backend.calls == []  # 未发起编译(拒绝在 LLM 调用之前)
    kinds = audit_kinds(workdir)
    assert "scope_updated" not in kinds
    assert kinds.count("scope_confirmed") == 1  # 仅 file 流那一条
    assert not (workdir / "scope.confirmed").exists()


def test_run_file_flow_appends_scope_confirmed(tmp_path):
    """验收 6(W14b-2):file 流补确认,payload=as-given 路径+文件字节 sha。"""
    scope_file = write_scope(tmp_path)
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0

    records = audit_records(workdir)
    kinds = [r["kind"] for r in records]
    assert kinds[0] == "scope_loaded"
    assert kinds[1] == "scope_confirmed"  # 相邻、run_started 之前
    assert kinds[2] == "run_started"
    payload = records[1]["payload"]
    expected_sha = hashlib.sha256(scope_file.read_bytes()).hexdigest()
    assert payload == {
        "path": str(scope_file),  # as-given 原串(与 scope_loaded.source 同串)
        "cidrs": ["127.0.0.0/8"],
        "hosts": ["localhost"],
        "wildcards": [],
        "url_prefixes": [],
        "canonical_sha256": expected_sha,
        "source": "file",
    }
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert payload["canonical_sha256"] == meta["scope"]["sha256"]
    assert records[0]["payload"]["source"] == payload["path"]


def test_resume_nl_engagement_via_metadata(tmp_path):
    """验收 7a:NL engagement plain resume 走 meta 路径,四键与冻结时相等。"""
    backend = FakeBackend([COMPILE_OK, FINISH])
    rc, workdir = run_nl_once(tmp_path, backend)
    assert rc == 0

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    records = audit_records(workdir)
    frozen = [r for r in records if r["kind"] == "scope_confirmed"][0]["payload"]
    loaded = [r for r in records if r["kind"] == "scope_loaded"]
    assert loaded[-1]["payload"]["source"] == frozen["path"]
    for key in ("cidrs", "hosts", "wildcards", "url_prefixes"):
        assert loaded[-1]["payload"][key] == frozen[key]
    assert verify(workdir / "audit.jsonl")


def test_resume_chain_only_scope_confirmed(tmp_path):
    """验收 7b:链上仅 scope_confirmed(无 scope_loaded)→ 归一化零适配恢复。"""
    engagement = Engagement.create(
        tmp_path / "engagements", "链上确认恢复", engagement_id="eng-c"
    )
    root = engagement.paths.root
    canonical = "127.0.0.0/8\nlocalhost\n"
    confirmed = root / "scope.confirmed"
    confirmed.write_text(canonical, encoding="utf-8")
    scope = parse_scope(canonical)
    sha = hashlib.sha256(canonical.encode()).hexdigest()
    audit = AuditLog(root / "audit.jsonl")
    audit.append(
        KIND_SCOPE_CONFIRMED,
        scope_event_payload(
            scope,
            source="nl",
            path=str(confirmed.resolve()),
            canonical_sha256=sha,
            nl_text="侦察本机网段",
            compile_attempts=1,
        ),
    )
    audit.append(
        KIND_RUN_STARTED,
        {"objective": "链上确认恢复", "provider": "fake", "workdir": str(root)},
    )
    audit.close()
    engagement.close()
    (root / "engagement.json").unlink()

    # 归一化记录(D13 映射):source=scope.confirmed 绝对路径、origin="nl"
    record = recover_scope_record(read_records(root / "audit.jsonl"))
    assert record["source"] == str(confirmed.resolve())
    assert record["origin"] == "nl"

    rc = cli_main(
        ["resume", *LEGACY, str(root)], backend_factory=lambda _a: FakeBackend([FINISH])
    )
    assert rc == 0  # _resolve_scope 链上回退零适配消费,无新分支
    loaded = [
        r for r in audit_records(root) if r["kind"] == "scope_loaded"
    ]
    assert loaded[-1]["payload"]["source"] == str(confirmed.resolve())
    for key in ("cidrs", "hosts", "wildcards", "url_prefixes"):
        assert loaded[-1]["payload"][key] == scope.summary()[key]
    assert verify(root / "audit.jsonl")


def test_resume_pure_chain_recovery_scope_equal(tmp_path):
    """验收 8:删 engagement.json 纯链恢复,恢复出的 Scope 与冻结时逐键相等。"""
    backend = FakeBackend([COMPILE_OK, FINISH])
    rc, workdir = run_nl_once(tmp_path, backend)
    assert rc == 0
    frozen = [
        r for r in audit_records(workdir) if r["kind"] == "scope_confirmed"
    ][0]["payload"]
    # 归一化记录(D13 映射,对链上真实 scope_confirmed 记录):source=绝对路径、
    # origin="nl"(8 的场景末条 scope 记录为 scope_loaded 无 origin 键;映射
    # 断言落在 7b 与本例的 confirmed 记录上)
    normalized = recover_scope_record(
        [r for r in audit_records(workdir) if r["kind"] == "scope_confirmed"]
    )
    assert normalized["source"] == frozen["path"]
    assert normalized["origin"] == "nl"
    (workdir / "engagement.json").unlink()

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    records = audit_records(workdir)
    new_loaded = [r for r in records if r["kind"] == "scope_loaded"][-1]["payload"]
    assert new_loaded["source"] == frozen["path"]  # scope.confirmed 绝对路径
    # 以 resume 新落 scope_loaded 的 source 重载,与冻结时逐键相等
    recovered = load_scope(new_loaded["source"])
    for key in ("cidrs", "hosts", "wildcards", "url_prefixes"):
        assert recovered.summary()[key] == frozen[key]
    assert recovered.rules == ("127.0.0.0/8", "localhost")
    assert verify(workdir / "audit.jsonl")


def test_tui_without_scope_passes_argparse(tmp_path, capsys, monkeypatch):
    """验收 9:tui 不给 --scope 过 argparse 关,到达后端预检才报配置错。"""
    monkeypatch.delenv("FOAM_LLM_BASE_URL", raising=False)
    rc = cli_main(["tui", *LEGACY])
    assert rc == 2
    # 报的是后端配置错(而非 argparse usage 错)即证明 --scope 已可选
    assert "FOAM_LLM_BASE_URL" in capsys.readouterr().err


def test_file_flow_run_writes_scope_section(tmp_path):
    """验收 10 前半(D6 写入点①):file 流装配时动态段落盘,markers 外字节不变。"""
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    # 预建目录拿写前快照(幂等复开不动 ENGAGEMENT.md),对照 14a 同措辞
    # 「markers 外字节不变」的 prefix/suffix 全字节比对
    Engagement.create(
        tmp_path, "侦察本机", scope_path=str(scope_file), engagement_id="eng"
    ).close()
    md_before = (workdir / "ENGAGEMENT.md").read_text(encoding="utf-8")
    prefix = md_before[: md_before.index(SCOPE_SECTION_BEGIN)]
    suffix = md_before[
        md_before.index(SCOPE_SECTION_END) + len(SCOPE_SECTION_END) :
    ]

    rc, _ = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0

    md = (workdir / "ENGAGEMENT.md").read_text(encoding="utf-8")
    section = extract_scope_section(md)
    expected = render_scope_section(
        ("127.0.0.0/8", "localhost"),
        source=str(scope_file),  # as-given 原串(与 meta/审计同串)
        sha256=hashlib.sha256(scope_file.read_bytes()).hexdigest(),
        frozen_at=section_frozen_at(section),
    )
    assert section == expected + "\n"
    # markers 外字节逐字节不变(引用块/meta 行/进展标题全覆盖,非抽样锚)
    assert md.startswith(prefix)
    assert md.endswith(suffix)


def test_resume_rewrites_scope_section(tmp_path):
    """验收 10 后半(D6 写入点②):resume 对账完成时幂等重写动态段。"""
    scope_file = write_scope(tmp_path)
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    # 模拟段内容过期(模型手改),resume 对账后应重写回当前 scope 渲染
    engagement = Engagement.open(workdir)
    engagement.update_scope_section("过期内容")
    engagement.close()
    assert "过期内容" in (workdir / "ENGAGEMENT.md").read_text(encoding="utf-8")

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    md = (workdir / "ENGAGEMENT.md").read_text(encoding="utf-8")
    section = extract_scope_section(md)
    assert "过期内容" not in md
    expected = render_scope_section(
        ("127.0.0.0/8", "localhost"),
        source=str(scope_file),  # plain resume:meta 路径 = 建目录时 as-given 串
        sha256=hashlib.sha256(scope_file.read_bytes()).hexdigest(),
        frozen_at=section_frozen_at(section),
    )
    assert section == expected + "\n"


# ---------------------------------------------------------------------------
# R02-B:resume 覆盖持久化 / 单次读盘 / 单写者锁(AC01/02/03/07/08)
# ---------------------------------------------------------------------------


def test_resume_narrowing_persists(tmp_path):
    """R02-AC01/AC02(E03 收口):A=/24 启动 → resume --scope B=/32
    --objective 新目标 → 再无覆盖 resume 两次,均保持 B/新目标。"""
    scope_a = tmp_path / "a.scope"
    scope_a.write_text("192.0.2.0/24\n", encoding="utf-8")
    scope_b = tmp_path / "b.scope"
    scope_b.write_text("192.0.2.7/32\n", encoding="utf-8")
    workdir = tmp_path / "eng"
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope_a),
            "--objective",
            "旧目标",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0

    # 收窄 + 改目标(显式重新授权)
    rc = cli_main(
        [
            "resume", *LEGACY,
            str(workdir),
            "--scope",
            str(scope_b),
            "--objective",
            "新目标",
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    b_sha = hashlib.sha256(scope_b.read_bytes()).hexdigest()
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"]["sha256"] == b_sha
    assert meta["objective"] == "新目标"
    assert meta["revision"]["seq"] > 0  # 提交标记已落(新格式)

    # 两次无覆盖恢复:始终 B/新目标(修复前 meta-first 恢复 A/旧目标)
    for _ in range(2):
        resumed = FakeBackend([FINISH])
        rc = cli_main(
            ["resume", *LEGACY, str(workdir)], backend_factory=lambda _a, b=resumed: b
        )
        assert rc == 0
        meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
        assert meta["scope"]["sha256"] == b_sha
        assert meta["objective"] == "新目标"
        started = [
            r for r in audit_records(workdir) if r["kind"] == "run_started"
        ]
        assert started[-1]["payload"]["objective"] == "新目标"
        # 模型上下文(ENGAGEMENT.md 必载消息)呈现 B 规则、不再见 A 网段
        context_msg = resumed.calls[0][1].content
        assert "192.0.2.7/32" in context_msg
        assert "192.0.2.0/24" not in context_msg
    assert verify(workdir / "audit.jsonl")


def test_resume_from_different_cwd(tmp_path, monkeypatch, capsys):
    """R02-AC03:run 用相对路径 --scope,engagement.json 落绝对路径 →
    换 cwd 后 resume 照常(修复前 meta 记 as-given 相对串,换 cwd 即报缺文件)。"""
    monkeypatch.chdir(tmp_path)
    Path("lab.scope").write_text(SCOPE_TEXT, encoding="utf-8")
    workdir = tmp_path / "eng"
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            "lab.scope",  # as-given 相对串:审计展示口径照旧
            "--objective",
            "侦察本机",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"]["path"] == str((tmp_path / "lab.scope").resolve())
    assert Path(meta["scope"]["path"]).is_absolute()
    # 审计口径不变:scope_loaded.source 仍是 as-given 原串
    loaded = [r for r in audit_records(workdir) if r["kind"] == "scope_loaded"]
    assert loaded[0]["payload"]["source"] == "lab.scope"

    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    resumed = FakeBackend([FINISH])
    rc = cli_main(["resume", *LEGACY, str(workdir)], backend_factory=lambda _a: resumed)
    assert rc == 0, capsys.readouterr().err
    loaded = [r for r in audit_records(workdir) if r["kind"] == "scope_loaded"]
    assert loaded[-1]["payload"]["source"] == str((tmp_path / "lab.scope").resolve())
    assert verify(workdir / "audit.jsonl")


def test_second_writer_lock_refused(tmp_path, capsys):
    """R02-AC07:engagement.lock 被持有时,run/resume 拒绝(中文报错 + rc 2);
    只读命令(replay/report)不取锁照常;锁释放后 resume 恢复。"""
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    lock = acquire_engagement_lock(workdir)
    try:
        rc = cli_main(
            ["resume", *LEGACY, str(workdir)],
            backend_factory=lambda _a: FakeBackend([FINISH]),
        )
        assert rc == 2
        err = capsys.readouterr().err
        assert "另一个运行中的写者" in err and "engagement.lock" in err
        rc = cli_main(
            [
                "run", *LEGACY,
                "--scope",
                str(tmp_path / "lab.scope"),
                "--objective",
                "侦察本机",
                "--workdir",
                str(workdir),
            ],
            backend_factory=lambda _a: FakeBackend([FINISH]),
        )
        assert rc == 2
        assert "另一个运行中的写者" in capsys.readouterr().err
        # 只读命令不取锁
        assert cli_main(["replay", str(workdir)]) == 0
        assert cli_main(["report", str(workdir)]) == 0
    finally:
        lock.release()
    # 释放后 resume 恢复(锁不是残留态)
    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0


def test_resume_override_commits_with_backup_and_chain_prefix_intact(tmp_path):
    """R02-B 迁移与 AC08:legacy 目录首次提交自动备份 engagement.json
    (.pre-r02.bak = 升级前原文);marker = 确认记录 seq/hash;旧审计字节
    逐字节不动(链只追加,不重写)。"""
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    meta_before = (workdir / "engagement.json").read_bytes()
    audit_before = (workdir / "audit.jsonl").read_bytes()

    scope_b = tmp_path / "b.scope"
    scope_b.write_text("192.0.2.7/32\n", encoding="utf-8")
    rc = cli_main(
        [
            "resume",
            *LEGACY,
            str(workdir),
            "--scope",
            str(scope_b),
            "--objective",
            "新目标",
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0

    bak = workdir / "engagement.json.pre-r02.bak"
    assert bak.read_bytes() == meta_before  # 升级前原样备份
    audit_after = (workdir / "audit.jsonl").read_bytes()
    assert audit_after[: len(audit_before)] == audit_before  # AC08:前缀不动
    assert verify(workdir / "audit.jsonl")
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    confirms = [r for r in audit_records(workdir) if r["kind"] == "scope_confirmed"]
    assert meta["revision"] == {
        "seq": confirms[-1]["seq"],
        "hash": confirms[-1]["hash"],
    }
    # 第二次提交不覆盖备份
    rc = cli_main(
        ["resume", *LEGACY, str(workdir), "--objective", "再改目标"],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    assert bak.read_bytes() == meta_before
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["objective"] == "再改目标"


def test_resume_missing_scope_file_requires_reconfirm(tmp_path, capsys):
    """R02-C 旧格式迁移边界钉死:原 scope 文件缺失 → 拒绝并要求 --scope
    重新确认;不产生备份、不改 meta(失败不自动退回更宽历史授权)。"""
    scope_file = write_scope(tmp_path)
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    meta_before = (workdir / "engagement.json").read_bytes()
    scope_file.unlink()

    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "scope 文件不存在" in err
    assert "请用 --scope 显式指定" in err
    assert not (workdir / "engagement.json.pre-r02.bak").exists()
    assert (workdir / "engagement.json").read_bytes() == meta_before


def test_run_reopens_legacy_dir_with_relative_scope_path(tmp_path, monkeypatch, capsys):
    """R02 收口(对抗评审 Gap A):pre-R02 engagement(meta 记相对 scope
    路径)以同 workdir/objective/scope/cwd 复跑 run —— 规范化对账后幂等
    复开,不再误报「参数冲突」(该流程 pre-R02 本可用);sha256 不符仍
    冲突(既有 drift 语义不变)。"""
    monkeypatch.chdir(tmp_path)
    Path("lab.scope").write_text(SCOPE_TEXT, encoding="utf-8")
    workdir = tmp_path / "eng"
    # 手工布置 pre-R02 形态:meta["scope"]["path"] 为 as-given 相对串
    Engagement.create(
        tmp_path, "侦察本机", scope_path="lab.scope", engagement_id="eng"
    ).close()
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"]["path"] == "lab.scope"  # pre-R02 as-given 相对形态

    argv = [
        "run", *LEGACY,
        "--scope",
        "lab.scope",
        "--objective",
        "侦察本机",
        "--workdir",
        str(workdir),
    ]
    rc = cli_main(argv, backend_factory=lambda _a: FakeBackend([FINISH]))
    assert rc == 0, capsys.readouterr().err  # 修复前:「参数冲突」rc 2
    assert verify(workdir / "audit.jsonl")

    # sha256 不符仍冲突(drift 语义不变:内容不同即不同授权物)
    Path("lab.scope").write_text(SCOPE_TEXT + "10.0.0.0/8\n", encoding="utf-8")
    rc = cli_main(argv, backend_factory=lambda _a: FakeBackend([FINISH]))
    assert rc == 2
    assert "参数冲突" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# R03-C:跨入口生命周期(CLI 面)——E04 回归 / Ctrl-C / 装配异常 / D2
# ---------------------------------------------------------------------------


def _test_sleeps_alive() -> list[int]:
    """本机 R03 测试用 sleep 进程(唯一时长 3133x,防误配);无则空表。"""
    probe = subprocess.run(
        ["pgrep", "-f", "sleep 3133"],  # noqa: S603,S607  # 固定参数,无外部输入
        capture_output=True,
        text=True,
    )
    return [int(line) for line in probe.stdout.split() if line.strip()]


async def _hang_round(_messages):
    """挂起的 LLM 轮(Ctrl-C 时序用);kill/cancel 打断,永不自然返回。"""
    await asyncio.sleep(60)
    return [TextDelta("不应到达"), Usage(1, 1)]  # pragma: no cover


def test_run_finished_reaps_leftover_background_job(tmp_path):
    """R03-AC01(E04 回归·finished 面):正常结束也收割残留后台 job。"""
    backend = FakeBackend(
        [
            [
                ToolCall(
                    "tc-bg",
                    "run_command",
                    {"command": "sleep 31337", "background": True},
                ),
                Usage(1, 1),
            ],
            FINISH,
        ]
    )
    rc, workdir = run_once(tmp_path, backend)
    assert rc == 0
    assert _test_sleeps_alive() == []  # 进程不随 run 结束存活(E04 原位)
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["status"] == "closed"
    records = audit_records(workdir)
    finished = [r for r in records if r["kind"] == "run_finished"]
    assert finished[0]["payload"]["cleanup"]["cleanup_status"] == "ok"
    assert verify(workdir / "audit.jsonl")


def test_run_max_rounds_reaps_background_job_e04(tmp_path):
    """R03 清理在 R12 预算 stopped 终态下仍完整执行，退出码保持 1。"""
    backend = FakeBackend(
        [
            [
                ToolCall(
                    "tc-bg",
                    "run_command",
                    {"command": "sleep 31339", "background": True},
                ),
                Usage(1, 1),
            ],
            [
                ToolCall("tc-blocked", "run_command", {"command": "echo NO"}),
                Usage(1, 1),
            ],
        ]
    )
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope_file),
            "--objective",
            "侦察本机",
            "--workdir",
            str(workdir),
            "--max-rounds",
            "2",
        ],
        backend_factory=lambda _args: backend,
    )
    assert rc == 1  # stopped 沿用既有非零退出码
    assert _test_sleeps_alive() == []
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["status"] == "active"  # stopped 保持可恢复，不冒充 closed
    records = audit_records(workdir)
    finished = [r for r in records if r["kind"] == "run_finished"]
    assert finished[0]["payload"]["status"] == "stopped"
    assert finished[0]["payload"]["cleanup"]["cleanup_status"] == "ok"
    assert verify(workdir / "audit.jsonl")


def test_ctrl_c_first_press_kills_and_reaps(tmp_path):
    """R03-C:第一次 Ctrl-C = kill switch——rc 130、后台 job 收割、
    kill_switch 先于 run_finished(钉死顺序)、链完整。"""
    backend = FakeBackend(
        [
            [
                ToolCall(
                    "tc-bg",
                    "run_command",
                    {"command": "sleep 31337", "background": True},
                ),
                Usage(1, 1),
            ],
            _hang_round,
        ]
    )

    def fire_sigint_when_running() -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if len(backend.calls) >= 2:  # 第二轮已挂起,SIGINT handler 已装配
                os.kill(os.getpid(), signal.SIGINT)  # 第一次 Ctrl-C
                return
            time.sleep(0.02)

    thread = threading.Thread(target=fire_sigint_when_running, daemon=True)
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    thread.start()
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope_file),
            "--objective",
            "侦察本机",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _args: backend,
    )
    assert rc == 130
    assert _test_sleeps_alive() == []
    records = audit_records(workdir)
    kinds = [r["kind"] for r in records]
    assert kinds[-1] == "run_finished"
    assert records[-1]["payload"]["status"] == "killed"
    assert records[-1]["payload"]["cleanup"]["cleanup_status"] == "ok"
    assert "kill_switch" in kinds
    assert kinds.index("kill_switch") < kinds.index("run_finished")
    assert verify(workdir / "audit.jsonl")


def test_assembly_failure_closes_everything(tmp_path, monkeypatch, capsys):
    """R03-C:装配中途异常——已建句柄(audit/engagement/backend/锁)统一收口。

    修复前:异常路径审计句柄、后端、索引连接、写者锁全部泄漏。
    """

    def boom_scan(*_a, **_kw):
        raise RuntimeError("合成装配故障 TESTONLY")

    monkeypatch.setattr("foam.cli.scan_tools", boom_scan)
    backend = FakeBackend([FINISH])
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    with pytest.raises(RuntimeError, match="合成装配故障"):
        cli_main(
            [
                "run", *LEGACY,
                "--scope",
                str(scope_file),
                "--objective",
                "侦察本机",
                "--workdir",
                str(workdir),
            ],
            backend_factory=lambda _args: backend,
        )
    assert backend.aclose_calls == 1  # 后端已关(旧路径泄漏点)
    lock = acquire_engagement_lock(workdir)  # 锁已释放:可再次获取
    lock.release()
    assert audit_kinds(workdir) == ["scope_loaded"]  # 审计已关,链完整可读
    assert verify(workdir / "audit.jsonl")
    assert "cleanup_pending" not in capsys.readouterr().err  # 无残留,不虚报


def test_cleanup_failure_shows_cleanup_pending_on_stderr(
    tmp_path, monkeypatch, capsys
):
    """R03-AC06/D2:清理失败上 stderr(cleanup_pending),不呈现「全部完成」;
    退出码契约不变。"""

    async def fake_aclose(self):
        return {
            "cleanup_status": "partial",
            "remaining_resources": [
                {"kind": "bash_job", "job_id": "jTESTONLY", "pid": 999999}
            ],
            "errors": ["合成收割失败 TESTONLY"],
        }

    monkeypatch.setattr(BashTool, "aclose", fake_aclose)
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0  # 退出码契约不变(D2)
    err = capsys.readouterr().err
    assert "cleanup_pending" in err
    assert "jTESTONLY" in err
    assert "999999" in err
    assert verify(workdir / "audit.jsonl")


# ---------------------------------------------------------------------------
# R04-C:报告导出原子性(失败不留半成品、无成功假提示)
# ---------------------------------------------------------------------------


def _make_report_target(tmp_path):
    """跑一个 fake run 造 engagement 并先成功导出一份好报告;
    返回 (workdir, out_path, 原报告字节)。"""
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    out_path = tmp_path / "report.md"
    assert cli_main(["report", str(workdir), "--out", str(out_path)]) == 0
    return workdir, out_path, out_path.read_bytes()


def test_report_write_failure_preserves_previous_file(
    tmp_path, capsys, monkeypatch
):
    """R04-AC05:os.replace 模拟磁盘故障——旧报告逐字节不动、无残留临时
    文件、stderr 报错、非零退出、无「已写入」成功假提示。"""
    workdir, out_path, original = _make_report_target(tmp_path)
    capsys.readouterr()  # 排空成功路径输出

    def boom_replace(_src, _dst):
        raise OSError(28, "No space left on device (TESTONLY 模拟)")

    monkeypatch.setattr(os, "replace", boom_replace)
    listing_before = sorted(p.name for p in tmp_path.iterdir())
    rc = cli_main(["report", str(workdir), "--out", str(out_path)])
    captured = capsys.readouterr()

    assert rc == 2
    assert out_path.read_bytes() == original  # 旧报告逐字节不动
    assert "报告写入失败" in captured.err
    assert "已写入" not in captured.out  # 无成功假提示
    # 无残留临时文件:目录清单与失败前一致
    assert sorted(p.name for p in tmp_path.iterdir()) == listing_before


def test_report_write_temp_creation_failure_preserves_previous_file(
    tmp_path, capsys, monkeypatch
):
    """R04-AC05 姊妹场景:临时文件创建即失败(权限/磁盘)——旧报告不动、
    rc 2、无成功假提示。"""
    workdir, out_path, original = _make_report_target(tmp_path)
    capsys.readouterr()

    def boom_mkstemp(*_args, **_kwargs):
        raise OSError(13, "Permission denied (TESTONLY 模拟)")

    monkeypatch.setattr("foam.cli.tempfile.mkstemp", boom_mkstemp)
    rc = cli_main(["report", str(workdir), "--out", str(out_path)])
    captured = capsys.readouterr()

    assert rc == 2
    assert out_path.read_bytes() == original
    assert "报告写入失败" in captured.err
    assert "已写入" not in captured.out


def test_report_build_failure_exit_error_target_untouched(
    tmp_path, capsys, monkeypatch
):
    """R04(D4):报告生成失败 → rc 1 + stderr,目标文件逐字节不动,
    无成功提示(此前 build_report 异常未捕获,直接抛栈)。"""
    workdir, out_path, original = _make_report_target(tmp_path)
    capsys.readouterr()

    def boom_build(_root):
        raise ReportGenerationError("TESTONLY 模拟分页空页")

    monkeypatch.setattr("foam.cli.build_report", boom_build)
    rc = cli_main(["report", str(workdir), "--out", str(out_path)])
    captured = capsys.readouterr()

    assert rc == 1
    assert out_path.read_bytes() == original
    assert "报告生成失败" in captured.err
    assert "已写入" not in captured.out


def test_report_success_message_only_after_replace(tmp_path, capsys, monkeypatch):
    """R04(D4/D5):「已写入」只在原子替换成功之后打印;替换发生前旧报告
    内容仍在目标路径上。"""
    workdir, out_path, original = _make_report_target(tmp_path)
    capsys.readouterr()

    observed: dict[str, object] = {}
    real_replace = os.replace

    def spy_replace(src, dst):
        observed["stdout_before"] = capsys.readouterr().out
        observed["dst_bytes_before"] = Path(dst).read_bytes()
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy_replace)
    rc = cli_main(["report", str(workdir), "--out", str(out_path)])
    captured = capsys.readouterr()

    assert rc == 0
    assert observed["dst_bytes_before"] == original  # 替换前旧文件仍在
    assert "已写入" not in observed["stdout_before"]  # 替换完成前无成功提示
    assert "已写入" in captured.out  # 替换完成后才提示


def test_report_export_file_mode_is_owner_only(tmp_path):
    """R04 收口跟进(2026-10-06):钉住导出报告文件权限为 0o600(POSIX)。

    mkstemp 默认 0600,os.replace 保留该权限——含全值凭证的报告不再以
    umask 默认(典型 0o644,全局可读)落盘。此行为已随 R04-C 原子导出
    上线,本测试为事后补钉(pin):对当前实现应立即通过,防未来重构临时
    文件创建路径时静默回归(决策与 fsync 边界见 R04.md §7 D5 补记)。
    """
    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    out_path = tmp_path / "report.md"
    assert cli_main(["report", str(workdir), "--out", str(out_path)]) == 0
    mode = stat.S_IMODE(out_path.stat().st_mode)
    assert mode == 0o600, f"报告含全值凭证,导出权限应为 0o600,实际 {mode:#o}"


# ---------------------------------------------------------------------------
# R07 评审收口(AC04):headless CLI 渲染面屏蔽 session_send 明文口令
# ---------------------------------------------------------------------------


def test_cli_observer_masks_session_send_text():
    """_CliObserver.on_tool_call 对 session_send 的 text 只露字节数
    (与 TUI 卡头/审计 bytes 同口径);其他工具参数照常渲染。"""
    out = io.StringIO()
    observer = _CliObserver(out=out)
    password = "TESTONLY-cli-pw-4d2b"
    observer.on_tool_call(
        ToolCall(
            "tc-1",
            "session_send",
            {"session_id": "s-abc1234567", "text": password},
        )
    )
    rendered = out.getvalue()
    assert password not in rendered  # 口令明文不上屏
    assert "***（20字节）" in rendered  # 字节数标记(utf-8,与审计口径一致)
    assert "s-abc1234567" in rendered  # 其他参数照常
    # 对照:session_open 的 command 与 exec_request 明文同暴露级,不屏蔽
    observer.on_tool_call(ToolCall("tc-2", "session_open", {"command": "cat"}))
    assert '"command": "cat"' in out.getvalue()


def test_cli_observer_masks_state_add_cred_secret():
    """R08(AC05 评审收口):state_add_cred 是本条目新引入的明文 secret 调用
    路径——卡头/CLI 渲染面与 session_send.text 同口径屏蔽,只露字节数。"""
    out = io.StringIO()
    observer = _CliObserver(out=out)
    observer.on_tool_call(
        ToolCall(
            "tc-3",
            "state_add_cred",
            {
                "host": "192.0.2.10",
                "username": "admin",
                "secret": "TESTONLY-addcred-pw",
            },
        )
    )
    rendered = out.getvalue()
    assert "TESTONLY-addcred-pw" not in rendered  # 凭证明文不上屏
    assert "***（19字节）" in rendered
    assert "192.0.2.10" in rendered and "admin" in rendered  # 其他参数照常


# ---------------------------------------------------------------------------
# R08-C:foam report --redact 脱敏分享视图(AC05 导出面)
# ---------------------------------------------------------------------------


def test_report_redact_flag_masks_secrets(tmp_path, capsys):
    """R08-C(AC05):--redact 导出脱敏分享视图(凭证全掩、标题切换、导出
    文件仍 0600);默认路径(不带 flag)全值契约不变。"""
    from foam.state.index import Index
    from foam.tools.state import mask_secret

    engagement = Engagement.create(
        tmp_path / "engagements", "脱敏视图测试", engagement_id="redact-eng"
    )
    with Index(engagement.paths.index_db) as index:
        index.add_cred("192.0.2.10", "admin", "TESTONLY-RedactSecret")

    out_path = tmp_path / "redacted.md"
    rc = cli_main(
        ["report", str(engagement.paths.root), "--redact", "--out", str(out_path)]
    )
    assert rc == 0
    assert "已写入" in capsys.readouterr().out
    text = out_path.read_text(encoding="utf-8")
    assert "## 凭证(脱敏分享视图)" in text
    assert "TESTONLY-RedactSecret" not in text  # 脱敏:原文不出现
    assert mask_secret("TESTONLY-RedactSecret") in text
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600  # 导出权限不变

    out_full = tmp_path / "full.md"  # 默认路径:全值红线契约不变
    rc = cli_main(["report", str(engagement.paths.root), "--out", str(out_full)])
    assert rc == 0
    assert "TESTONLY-RedactSecret" in out_full.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# R09-C:verify 退出码输入面 + evidence/ 布局兼容(偏差 1 钉死)
# ---------------------------------------------------------------------------


def test_verify_usage_errors_rc2(tmp_path, capsys):
    """verify 输入错误归 rc 2:目录不存在 / 目录非 engagement。"""
    rc = cli_main(["verify", str(tmp_path / "nope")])
    assert rc == 2
    assert "不存在" in capsys.readouterr().err

    plain = tmp_path / "plain"
    plain.mkdir()  # 空目录:非 engagement(无 engagement.json/audit.jsonl)
    rc = cli_main(["verify", str(plain)])
    assert rc == 2
    assert "不是 engagement 目录" in capsys.readouterr().err


def test_resume_legacy_engagement_without_evidence_dir(tmp_path):
    """R09 偏差 1 钉死:evidence/ 不入 LAYOUT——pre-R09 旧目录(无
    evidence/)的 resume 不被 validate「缺失目录」误拒。"""
    import shutil

    rc, workdir = run_once(tmp_path, FakeBackend([FINISH]))
    assert rc == 0
    shutil.rmtree(workdir / "evidence")  # 模拟 pre-R09 旧目录形态
    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    assert verify(workdir / "audit.jsonl")


def test_r12_cli_budget_includes_nl_compile(tmp_path, capsys):
    workdir = tmp_path / "eng"
    backend = FakeBackend(
        [
            [TextDelta('{"rules": ["127.0.0.1"]}'), Usage(3, 1)],
            FINISH,
        ]
    )
    rc = cli_main(
        [
            "run",
            *LEGACY,
            "--scope-text",
            "只授权 127.0.0.1",
            "--objective",
            "核对编译预算",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: backend,
    )
    assert rc == 0
    records = audit_records(workdir)
    exchanges = [r["payload"] for r in records if r["kind"] == "llm_exchange_meta"]
    assert [p["phase"] for p in exchanges] == ["scope_compile", "main"]
    started = next(r["payload"] for r in records if r["kind"] == "run_started")
    finished = next(r["payload"] for r in records if r["kind"] == "run_finished")
    assert started["budget_opening"]["measured_total_tokens"] == 4
    assert finished["budget"]["measured_total_tokens"] == 8
    assert "tokens 8/不限" in capsys.readouterr().out
    assert verify(workdir / "audit.jsonl")


def test_r12_budget_stop_resume_expand_and_evidence(tmp_path, capsys):
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "eng"
    rc = cli_main(
        [
            "run",
            *LEGACY,
            "--scope",
            str(scope_file),
            "--objective",
            "预算停止恢复",
            "--workdir",
            str(workdir),
            "--max-total-tokens",
            "10",
        ],
        backend_factory=lambda _a: FakeBackend(
            [
                [
                    ToolCall("tc-stop", "run_command", {"command": "echo NO"}),
                    Usage(6, 4),
                ]
            ]
        ),
    )
    assert rc == 1
    assert "run stopped" in capsys.readouterr().out
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["status"] == "active"
    records = audit_records(workdir)
    finished = records[-1]["payload"]
    assert finished["status"] == "stopped"
    assert finished["goal_status"] == "unfinished"
    assert finished["stop_reason"] == "total_tokens"
    assert finished["cleanup"]["cleanup_status"] == "ok"
    assert not any(r["kind"] == "exec_request" for r in records)
    manifests = sorted((workdir / "evidence").glob("manifest-*.json"))
    assert len(manifests) == 1
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    assert manifest["end_reason"]["goal_status"] == "unfinished"
    assert manifest["end_reason"]["stop_reason"] == "total_tokens"
    assert manifest["budget"]["total_tokens"] == 10
    summary_path = manifests[0].with_name(
        manifests[0].name.replace("manifest-", "summary-")
    ).with_suffix(".md")
    summary = summary_path.read_text(encoding="utf-8")
    assert "目标状态:unfinished" in summary
    assert "停止原因:total_tokens" in summary

    resumed = FakeBackend([FINISH])
    rc = cli_main(
        ["resume", *LEGACY, str(workdir)],
        backend_factory=lambda _a: resumed,
    )
    assert rc == 1
    assert resumed.calls == []
    assert audit_records(workdir)[-1]["payload"]["status"] == "stopped"

    expanded = FakeBackend([FINISH])
    rc = cli_main(
        [
            "resume",
            *LEGACY,
            str(workdir),
            "--max-total-tokens",
            "20",
        ],
        backend_factory=lambda _a: expanded,
    )
    assert rc == 0
    records = audit_records(workdir)
    change = next(
        r["payload"] for r in records if r["kind"] == "budget_limit_changed"
    )
    assert change["old_limit"] == 10
    assert change["new_limit"] == 20
    assert change["operator"] == "cli"
    assert records[-1]["payload"]["budget"]["total_tokens"] == 14
    assert json.loads((workdir / "engagement.json").read_text())["status"] == "closed"
    assert verify(workdir / "audit.jsonl")


def test_resolve_backend_args_output_and_values_regression(
    tmp_path, monkeypatch, capsys
):
    """R13-B:纯解析抽取前后,wrapper 的回填、可见性行和非法 backend 警告不变。"""
    from foam.cli import resolve_backend_args

    monkeypatch.delenv("FOAM_LLM_MODEL", raising=False)
    monkeypatch.delenv("FOAM_LLM_BASE_URL", raising=False)
    config = tmp_path / ".foam" / "config.json"
    config.parent.mkdir()
    config.write_text(
        json.dumps(
            {
                "active_profile": "saved",
                "profiles": {
                    "saved": {
                        "backend": "openai_compat",
                        "model": "k3-profile",
                        "base_url": "https://example.com/v1",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    args = SimpleNamespace(backend=None, model=None, base_url=None, profile=None)
    resolve_backend_args(args)
    assert (args.backend, args.model, args.base_url) == (
        "openai_compat",
        "k3-profile",
        "https://example.com/v1",
    )
    captured = capsys.readouterr()
    assert captured.out == (
        "[config] profile 'saved':backend=openai_compat model=k3-profile "
        "base_url=https://example.com/v1\n"
    )
    assert captured.err == ""

    data = json.loads(config.read_text())
    data["profiles"]["saved"]["backend"] = "invalid"
    config.write_text(json.dumps(data), encoding="utf-8")
    args = SimpleNamespace(backend=None, model=None, base_url=None, profile=None)
    resolve_backend_args(args)
    assert args.backend == "openai_compat"
    captured = capsys.readouterr()
    assert captured.out == (
        "[config] profile 'saved':model=k3-profile base_url=https://example.com/v1\n"
    )
    assert captured.err == (
        "[config] 警告:profile 'saved' 的 backend 值「invalid」非法"
        "(仅支持 openai_compat/claude,已忽略该键)\n"
    )


# ---------------------------------------------------------------------------
# R14-C:后台运行与终态可见性
# ---------------------------------------------------------------------------


def test_cli_observer_shows_running_quiet_guidance():
    out = io.StringIO()
    observer = _CliObserver(out=out)
    observer.on_tool_result(
        "run_command",
        {
            "job_id": "quiet01",
            "status": "running",
            "output_view": (
                "静默不等于挂死;无全局 idle timeout。"
                "可等待,read_output 读取,kill_job 终止。"
            ),
        },
    )
    rendered = out.getvalue()
    assert "静默不等于挂死" in rendered
    assert "无全局 idle timeout" in rendered
    assert "read_output" in rendered
    assert "kill_job" in rendered


def test_cli_observer_shows_background_terminal_reason_and_actions():
    from foam.tools.bash import JobExitEvent

    out = io.StringIO()
    observer = _CliObserver(out=out)
    for reason, timeout_reason, _expected in (
        ("completed", None, "已完成"),
        ("timeout", "wall_clock_deadline", "超时"),
        ("killed", None, "终止"),
    ):
        observer.on_job_exit(
            JobExitEvent(
                event_id=f"job_exit:{reason}",
                run_id="run-c",
                job_id=reason,
                command="sleep 30",
                reason=reason,
                exit_code=0 if reason == "completed" else -9,
                duration_ms=1234,
                ended_at="2026-11-13T00:00:00+00:00",
                output_path=f"outputs/{reason}.log",
                sha256=None,
                stdout_path=None,
                stdout_sha256=None,
                stderr_path=None,
                stderr_sha256=None,
                total_bytes=0,
                total_lines=0,
                background=True,
                timeout_seconds=0.3 if reason == "timeout" else None,
                timeout_reason=timeout_reason,
                quiet_seconds=1.2,
            )
        )
    rendered = out.getvalue()
    for expected in ("已完成", "超时", "终止", "1234", "read_output"):
        assert expected in rendered
    assert "wall_clock_deadline" in rendered


# ---------------------------------------------------------------------------
# 2026-11-24 UX 整改:Strix 对齐入口、-t/--instruction、-n、--protected CIDR
# ---------------------------------------------------------------------------


def test_strix_root_target_instruction_launches_tui(monkeypatch):
    import foam.tui.app as tui_app

    seen = []
    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://example.com/v1")
    monkeypatch.setattr(tui_app, "main", lambda args: seen.append(args) or 0)

    rc = cli_main(["-t", "10.0.0.1", "-t", "example.com", "--instruction", "只测 web"])
    assert rc == 0
    assert seen[0].targets == ["10.0.0.1", "example.com"]
    assert seen[0].instruction == "只测 web"
    assert seen[0].execution_mode == "legacy"


def test_strix_non_interactive_target_instruction_e2e(tmp_path):
    workdir = tmp_path / "strix-eng"
    backend = FakeBackend(
        [
            [ToolCall("c1", "run_command", {"command": "echo 8.8.8.8"}), Usage(2, 1)],
            [TextDelta("完成测试"), Usage(3, 2)],
        ]
    )
    rc = cli_main(
        [
            "-n",
            "-t",
            "10.0.0.1",
            "--instruction",
            "重点检查 HTTP 服务",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: backend,
    )
    assert rc == 0
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"] is None
    assert meta["targets"] == ["10.0.0.1"]
    assert meta["instruction"] == "重点检查 HTTP 服务"
    assert meta["guard_mode"] == "target_only"

    records = read_records(workdir / "audit.jsonl")
    assert verify(workdir / "audit.jsonl")
    assert any(r["kind"] == KIND_TARGET_DECLARED for r in records)
    assert verify_engagement(workdir).overall == "pass"

    report = build_report(workdir)
    assert "10.0.0.1" in report
    assert "重点检查 HTTP 服务" in report
    timeline = "\n".join(format_timeline(records))
    assert "目标声明" in timeline

    # Target-only engagement 支持无 --scope 直接 resume
    backend2 = FakeBackend([[TextDelta("继续完成"), Usage(2, 1)]])
    rc_resume = cli_main(
        ["resume", str(workdir)],
        backend_factory=lambda _a: backend2,
    )
    assert rc_resume == 0


def test_target_list_and_instruction_file_and_conflict(tmp_path, capsys):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(
        "# comment\n10.0.0.1\n\nhttps://app.example.com # note\n", encoding="utf-8"
    )
    inst_file = tmp_path / "inst.txt"
    inst_file.write_text("仅做只读枚举", encoding="utf-8")
    workdir = tmp_path / "list-eng"
    rc = cli_main(
        [
            "-n",
            "--target-list",
            str(targets_file),
            "--instruction-file",
            str(inst_file),
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc == 0
    meta = json.loads((workdir / "engagement.json").read_text(encoding="utf-8"))
    assert meta["targets"] == ["10.0.0.1", "https://app.example.com"]
    assert meta["instruction"] == "仅做只读枚举"

    # --instruction 与 --instruction-file 冲突 -> exit 2
    rc_conflict = cli_main(
        [
            "-n",
            "-t",
            "10.0.0.1",
            "--instruction",
            "a",
            "--instruction-file",
            str(inst_file),
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_conflict == 2
    assert "不能同时指定" in capsys.readouterr().err


def test_protected_cidr_targets_and_fail_closed(tmp_path, monkeypatch, capsys):
    from foam.guard.network import ExecutionUnsupportedError, NetworkBoundary

    calls = []

    def capture_create(scope, **kwargs):
        calls.append((scope.rules, kwargs))
        raise ExecutionUnsupportedError("TESTONLY unsupported on macOS")

    monkeypatch.setattr(NetworkBoundary, "create", capture_create)
    # 纯 CIDR -t 可自动编译为 protected 网络边界
    rc_cidr = cli_main(
        ["-n", "--protected", "-t", "10.0.0.0/24", "--workdir", str(tmp_path / "p1")],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_cidr == 1
    assert calls and calls[0][0] == ("10.0.0.0/24",)
    assert "未回退 legacy" in capsys.readouterr().err

    # 非 CIDR 目标在 --protected 下直接 fail-closed 退出码 2
    rc_host = cli_main(
        ["-n", "--protected", "-t", "example.com"],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_host == 2
    assert "不回退 legacy" in capsys.readouterr().err

    # --protected 无 scope 且无 -t 在 -n 下直接 fail-closed 退出码 2
    rc_none = cli_main(
        ["-n", "--protected", "--objective", "recon"],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_none == 2
    assert "不回退 legacy" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# R21-C: CLI/headless 显式预授权 --fallback-profile
# ---------------------------------------------------------------------------


class _TypedFakeBackend(FakeBackend):
    """支持自定义 provider/model 与失败前先产 Usage 的测试后端。"""

    def __init__(self, *, provider: str, model: str, script=()):
        super().__init__(script)
        self.provider = provider
        self._model = model

    @property
    def model(self) -> str:
        return self._model

    async def _stream(self):
        entry = self._script.popleft() if self._script else [Usage(1, 1)]
        if callable(entry):
            entry = await entry(self.calls[-1])
        if isinstance(entry, tuple):
            events, exc = entry
            for event in events:
                yield event
            raise exc
        if isinstance(entry, BaseException):
            raise entry
        for event in entry:
            yield event


def test_unconfigured_fallback_never_sends_context(tmp_path, monkeypatch, capsys):
    """R21-AC05:未配置 --fallback-profile 时，绝不向其他 profile 后端发上下文。"""

    monkeypatch.setattr(AgentLoop, "_retry_delay", staticmethod(lambda _a, _e: 0.0))
    put_profile(
        tmp_path,
        "backup-claude",
        {
            "backend": "claude",
            "model": "claude-sonnet-5",
            "base_url": "https://backup.example.com",
        },
    )
    put_profile(
        tmp_path,
        "primary-oai",
        {
            "backend": "openai_compat",
            "model": "k3",
            "base_url": "https://primary.example.com/v1",
        },
    )

    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "no-fallback"
    primary = _TypedFakeBackend(
        provider="openai_compat",
        model="k3",
        script=[
            ServerError("503 down", provider="openai_compat", status_code=503)
            for _ in range(4)
        ],
    )
    unauthorized = _TypedFakeBackend(
        provider="claude",
        model="claude-sonnet-5",
        script=[[TextDelta("绝不应收到上下文"), Usage(1, 1)]],
    )
    factory_calls: list[tuple[str | None, str | None]] = []

    def factory(ns):
        factory_calls.append((ns.backend, getattr(ns, "profile", None)))
        if ns.backend == "claude":
            return unauthorized
        return primary

    rc = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "敏感目标上下文不应外发未授权后端",
            "--workdir",
            str(workdir),
            *LEGACY,
        ],
        backend_factory=factory,
    )
    assert rc == 1
    assert len(factory_calls) == 1
    assert len(primary.calls) == 4  # 1 初始 + 3 重试
    assert unauthorized.calls == []  # 未授权后端零上下文接收
    assert primary.aclose_calls == 1
    assert unauthorized.aclose_calls == 0
    records = read_records(workdir / "audit.jsonl")
    assert not any(r["kind"] == KIND_MODEL_CHANGED for r in records)
    assert verify(workdir / "audit.jsonl")

    # 未知 --fallback-profile 启动期即 fail-closed 退出码 2，绝不发请求
    capsys.readouterr()
    rc_missing = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "缺失备用 profile",
            "--fallback-profile",
            "nonexistent-profile",
            "--workdir",
            str(tmp_path / "missing-fb"),
            *LEGACY,
        ],
        backend_factory=factory,
    )
    assert rc_missing == 2
    assert "不存在或为空" in capsys.readouterr().err
    assert len(factory_calls) == 1  # 未构造任何新后端

    # TUI 入口不接受 --fallback-profile（复用 /model @<profile>）
    capsys.readouterr()
    rc_tui_root = cli_main(["--fallback-profile", "backup-claude"])
    assert rc_tui_root == 2
    assert "/model @<profile>" in capsys.readouterr().err
    with pytest.raises(SystemExit) as excinfo:
        cli_main(["tui", "--fallback-profile", "backup-claude"])
    assert excinfo.value.code == 2


def test_fallback_profile_switches_after_retryable_exhaustion_preserves_state(
    tmp_path, monkeypatch, capsys
):
    """R21-AC05/AC06: 可重试耗尽切预授权 profile，明示目标并保持 scope/budget/证据。"""

    monkeypatch.setattr(AgentLoop, "_retry_delay", staticmethod(lambda _a, _e: 0.0))
    put_profile(
        tmp_path,
        "backup-claude",
        {
            "backend": "claude",
            "model": "claude-sonnet-5",
            "base_url": "https://backup.example.com",
        },
    )
    put_profile(
        tmp_path,
        "primary-oai",
        {
            "backend": "openai_compat",
            "model": "k3",
            "base_url": "https://primary.example.com/v1",
        },
    )

    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "with-fallback"
    primary = _TypedFakeBackend(
        provider="openai_compat",
        model="k3",
        script=[
            ([Usage(5, 2)], NetworkError("net-1", provider="openai_compat")),
            (
                [Usage(5, 2)],
                RateLimitError("429-2", provider="openai_compat", retry_after=1.0),
            ),
            (
                [Usage(5, 2)],
                ServerError("503-3", provider="openai_compat", status_code=503),
            ),
            (
                [Usage(5, 2)],
                ServerError("503-4", provider="openai_compat", status_code=503),
            ),
        ],
    )
    fallback = _TypedFakeBackend(
        provider="claude",
        model="claude-sonnet-5",
        script=[
            [
                ToolCall(
                    "tc-oob",
                    "run_command",
                    {"command": "echo probe 198.51.100.99"},
                ),
                ToolCall(
                    "tc-ok",
                    "run_command",
                    {"command": "echo fallback_ok 127.0.0.1"},
                ),
                Usage(6, 4),
            ],
            [TextDelta("备用后端完成授权评估。"), Usage(4, 3)],
        ],
    )
    seen_fallback_ns: list = []

    def factory(ns):
        if getattr(ns, "is_fallback", False):
            seen_fallback_ns.append(ns)
            return fallback
        return primary

    rc = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "验证预授权 fallback 与状态连续性",
            "--fallback-profile",
            "backup-claude",
            "--workdir",
            str(workdir),
            *LEGACY,
        ],
        backend_factory=factory,
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert len(seen_fallback_ns) == 1
    assert seen_fallback_ns[0].backend == "claude"
    assert seen_fallback_ns[0].model == "claude-sonnet-5"
    assert seen_fallback_ns[0].base_url == "https://backup.example.com"
    assert len(primary.calls) == 4
    assert len(fallback.calls) == 2
    assert primary.aclose_calls == 1
    assert fallback.aclose_calls == 1

    # AC05: 预授权与切换前明示将向哪个后端/profile 发送上下文
    assert "已预授权备用 profile '@backup-claude'" in out
    assert "即将切换至已预授权 profile '@backup-claude'" in out
    assert "claude/claude-sonnet-5" in out
    assert "https://backup.example.com" in out
    assert "发送当前会话上下文" in out

    # AC06: 同一 run_id / scope / budget / 证据链完整
    records = read_records(workdir / "audit.jsonl")
    assert verify(workdir / "audit.jsonl")
    started = [r["payload"] for r in records if r["kind"] == KIND_RUN_STARTED]
    finished = [r["payload"] for r in records if r["kind"] == "run_finished"]
    assert len(started) == 1
    assert len(finished) == 1
    run_id = started[0]["run_id"]
    assert finished[0]["run_id"] == run_id

    model_changed_indices = [
        i for i, r in enumerate(records) if r["kind"] == KIND_MODEL_CHANGED
    ]
    assert len(model_changed_indices) == 1
    mc_idx = model_changed_indices[0]
    mc_payload = records[mc_idx]["payload"]
    assert mc_payload["old_provider"] == "openai_compat"
    assert mc_payload["old_model"] == "k3"
    assert mc_payload["new_provider"] == "claude"
    assert mc_payload["new_model"] == "claude-sonnet-5"
    assert mc_payload["profile"] == "backup-claude"
    assert mc_payload["reason"] == "fallback_retry_exhausted"
    assert mc_payload["run_id"] == run_id

    claude_exchange_indices = [
        i
        for i, r in enumerate(records)
        if r["kind"] == "llm_exchange_meta"
        and r["payload"].get("provider") == "claude"
    ]
    assert len(claude_exchange_indices) == 2
    assert mc_idx < claude_exchange_indices[0]  # 切换审计先于新后端首次调用

    # Scope 护栏不随后端切换放松：越界被拒、界内放行
    denied = [r["payload"] for r in records if r["kind"] == "exec_denied"]
    results = [r["payload"] for r in records if r["kind"] == "exec_result_meta"]
    assert len(denied) == 1
    assert "198.51.100.99" in denied[0]["violations"]
    assert len(results) == 1
    assert results[0]["exit_code"] == 0

    # Budget 保留主后端 4 次失败尝试(4*7=28) + 备用后端 2 轮(10+7=17) = 45
    budget = finished[0]["budget"]
    assert budget["measured_total_tokens"] == 45
    assert budget["request_count"] == 6
    assert budget["rounds"] == 2

    # 证据核验与 replay 全通过
    verdict = verify_engagement(workdir)
    assert verdict.overall == "pass"
    timeline = "\n".join(format_timeline(records))
    assert "模型切换:openai_compat/k3 → claude/claude-sonnet-5" in timeline
    assert "backup-claude" in timeline


@pytest.mark.parametrize(
    "exc",
    [
        AuthError(
            "[openai_compat] HTTP 401 鉴权失败",
            provider="openai_compat",
            status_code=401,
        ),
        ModerationError(
            "[openai_compat] provider 审核拦截",
            provider="openai_compat",
            status_code=400,
        ),
        InvalidRequestError(
            "[openai_compat] HTTP 400 请求非法",
            provider="openai_compat",
            status_code=400,
        ),
        IncompleteResponseError(
            "[openai_compat] finish_reason=length",
            provider="openai_compat",
        ),
    ],
)
def test_fallback_profile_never_triggers_on_provider_refusal(
    tmp_path, monkeypatch, exc
):
    """红线:AuthError/ModerationError 等拒绝绝不触发 --fallback-profile 切换。"""

    monkeypatch.setattr(AgentLoop, "_retry_delay", staticmethod(lambda _a, _e: 0.0))
    put_profile(
        tmp_path,
        "backup-claude",
        {
            "backend": "claude",
            "model": "claude-sonnet-5",
            "base_url": "https://backup.example.com",
        },
    )
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / f"refusal-{type(exc).__name__}"
    primary = _TypedFakeBackend(
        provider="openai_compat", model="k3", script=[exc]
    )
    fallback_builds = 0

    def factory(ns):
        nonlocal fallback_builds
        if getattr(ns, "is_fallback", False):
            fallback_builds += 1
            return _TypedFakeBackend(
                provider="claude",
                model="claude-sonnet-5",
                script=[[TextDelta("绝不应被调用"), Usage(1, 1)]],
            )
        return primary

    rc = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "拒绝不自动切换",
            "--fallback-profile",
            "backup-claude",
            "--workdir",
            str(workdir),
            *LEGACY,
        ],
        backend_factory=factory,
    )
    assert rc == 1
    assert len(primary.calls) == 1
    assert fallback_builds == 0
    records = read_records(workdir / "audit.jsonl")
    assert not any(r["kind"] == KIND_MODEL_CHANGED for r in records)
    assert verify(workdir / "audit.jsonl")


def test_fallback_profile_resume_and_secret_redaction_and_missing_key(
    tmp_path, monkeypatch, capsys
):
    """验证 resume 支持 --fallback-profile、凭证 URL 脱敏与缺 env key 拒绝。"""

    monkeypatch.setattr(AgentLoop, "_retry_delay", staticmethod(lambda _a, _e: 0.0))
    # 模拟用户手工编辑 config.json，塞入带凭证 URL 和非法 api_key 字段
    cfg_dir = tmp_path / ".foam"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    secret_pw = "TESTONLY_SECRET_PW_991"
    secret_q = "TESTONLY_QUERY_KEY_992"
    secret_cfg_key = "sk-TESTONLY-MUST-NOT-READ-FROM-CONFIG"
    (cfg_dir / "config.json").write_text(
        json.dumps(
            {
                "profiles": {
                    "backup-oai": {
                        "backend": "openai_compat",
                        "model": "deepseek-chat",
                        "base_url": (
                            f"https://user:{secret_pw}@backup.example.com/v1"
                            f"?api_key={secret_q}"
                        ),
                        "api_key": secret_cfg_key,
                    },
                    "backup-claude": {
                        "backend": "claude",
                        "model": "claude-sonnet-5",
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    # 先跑一次初始 run，生成可恢复目录
    scope_file = write_scope(tmp_path)
    workdir = tmp_path / "resume-fb"
    rc_init = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "首轮执行",
            "--workdir",
            str(workdir),
            *LEGACY,
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    assert rc_init == 0
    capsys.readouterr()

    # resume 带 --fallback-profile backup-oai：主后端 503 耗尽后切至 backup-oai
    primary = _TypedFakeBackend(
        provider="openai_compat",
        model="k3",
        script=[
            ServerError("503", provider="openai_compat", status_code=503)
            for _ in range(4)
        ],
    )
    fallback = _TypedFakeBackend(
        provider="openai_compat",
        model="deepseek-chat",
        script=[[TextDelta("resume 备用完成。"), Usage(3, 2)]],
    )

    def factory(ns):
        if getattr(ns, "is_fallback", False):
            return fallback
        return primary

    rc_res = cli_main(
        [
            "resume",
            str(workdir),
            "--fallback-profile",
            "backup-oai",
            *LEGACY,
        ],
        backend_factory=factory,
    )
    captured = capsys.readouterr()
    assert rc_res == 0
    assert len(fallback.calls) == 1
    assert primary.aclose_calls == 1
    assert fallback.aclose_calls == 1
    # 凭证与 config.json 非法 api_key 绝不上屏、绝不落审计
    raw_audit = (workdir / "audit.jsonl").read_text(encoding="utf-8")
    for leaked in (secret_pw, secret_q, secret_cfg_key):
        assert leaked not in captured.out
        assert leaked not in captured.err
        assert leaked not in raw_audit
    assert "backup.example.com" in captured.out
    assert verify(workdir / "audit.jsonl")

    # 真实 _build_backend 下缺 FOAM_ANTHROPIC_API_KEY 时启动期即报 ConfigError(rc=2)
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-primary")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "https://primary.example.com/v1")
    monkeypatch.delenv("FOAM_ANTHROPIC_API_KEY", raising=False)
    capsys.readouterr()
    rc_no_key = cli_main(
        [
            "run",
            "--scope",
            str(scope_file),
            "--objective",
            "缺备用密钥",
            "--fallback-profile",
            "backup-claude",
            "--workdir",
            str(tmp_path / "no-key-fb"),
            *LEGACY,
        ]
    )
    assert rc_no_key == 2
    assert "FOAM_ANTHROPIC_API_KEY" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# R30-A: protected 受控入站回连端口 CLI 入口与 fail-closed 契约
# ---------------------------------------------------------------------------


def test_r30a_cli_callback_port_rejected_in_legacy_and_invalid_specs(
    tmp_path, capsys
):
    scope_file = write_scope(tmp_path, "192.0.2.0/24\n")
    backend = FakeBackend([FINISH])
    # 1) legacy (default & explicit) rejects --allow-callback-port with EXIT_USAGE=2
    for argv in (
        ["run", "--allow-callback-port", "4444", "-t", "192.0.2.1"],
        [
            "run",
            "--execution-mode",
            "legacy",
            "--scope",
            str(scope_file),
            "--objective",
            "legacy reject",
            "--allow-callback-port",
            "4444",
        ],
        ["tui", "--allow-callback-port", "4444"],
        ["-n", "--allow-callback-port", "4444", "-t", "192.0.2.1"],
    ):
        capsys.readouterr()
        rc = cli_main(argv, backend_factory=lambda _a: backend)
        err = capsys.readouterr().err
        assert rc == 2, (argv, err)
        assert "protected" in err
        assert backend.calls == []

    # 2) protected rejects privileged port (<1024), >16 ports, and bad syntax
    for bad_spec in ("80", "443", "1023", "8000-8020", "udp:4444", "4444-4440"):
        capsys.readouterr()
        rc = cli_main(
            [
                "-n",
                "--protected",
                "-t",
                "192.0.2.0/24",
                "--allow-callback-port",
                bad_spec,
            ],
            backend_factory=lambda _a: backend,
        )
        assert rc == 2, bad_spec
        assert backend.calls == []


def test_r30a_cli_protected_run_and_resume_callback_ports_explicit(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.audit import KIND_CALLBACK_PORTS_AUTHORIZED
    from foam.guard.network import NetworkBoundary

    seen_ports: list[tuple[int, ...]] = []

    class Boundary:
        boundary_id = "fb0123456789ab"
        epoch = 1

        def __init__(self, ports):
            self.callback_ports = tuple(ports)

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "callback_ports": list(self.callback_ports),
                "callback_protocol": "tcp",
            }

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(_scope, *, callback_ports=(), **_kwargs):
        seen_ports.append(tuple(callback_ports))
        return Boundary(callback_ports)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    scope_file = write_scope(tmp_path, "192.0.2.0/24\n")
    workdir = tmp_path / "eng-r30a"

    backend1 = FakeBackend([FINISH])
    rc1 = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY R30-A callback",
            "--allow-callback-port",
            "4444",
            "--allow-callback-port",
            "8000-8001",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: backend1,
    )
    out1 = capsys.readouterr().out
    assert rc1 == 0
    assert seen_ports == [(4444, 8000, 8001)]
    assert "callback_ports=tcp:4444,8000,8001" in out1
    assert "TCP 4444, 8000, 8001" in backend1.calls[0][0].content
    records1 = [
        json.loads(line)
        for line in (workdir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    cb1 = [
        r["payload"]
        for r in records1
        if r["kind"] == KIND_CALLBACK_PORTS_AUTHORIZED
    ]
    assert len(cb1) == 1
    assert cb1[0]["ports"] == [4444, 8000, 8001]
    assert cb1[0]["bound_cidrs"] == ["192.0.2.0/24"]
    assert cb1[0]["action"] == "authorized"
    assert cb1[0]["source"] == "cli_flag"
    assert verify(workdir / "audit.jsonl")

    # Plain resume WITHOUT --allow-callback-port must NOT auto-inherit ports
    backend2 = FakeBackend([FINISH])
    rc2 = cli_main(
        ["resume", "--protected", str(workdir)],
        backend_factory=lambda _a: backend2,
    )
    assert rc2 == 0
    assert seen_ports[-1] == ()
    assert "不支持入站监听(反弹 shell、handler 等)" in backend2.calls[0][0].content

    # Explicit resume WITH --allow-callback-port re-authorizes cleanly
    backend3 = FakeBackend([FINISH])
    rc3 = cli_main(
        ["resume", "--protected", "--allow-callback-port", "4444", str(workdir)],
        backend_factory=lambda _a: backend3,
    )
    assert rc3 == 0
    assert seen_ports[-1] == (4444,)
    assert verify(workdir / "audit.jsonl")


def test_r30a_cli_callback_port_conflict_never_falls_back_to_legacy(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.network import BoundaryError, NetworkBoundary

    def fail_conflict(*_args, **_kwargs):
        raise BoundaryError("受控回连端口 4444 已被宿主机进程占用")

    monkeypatch.setattr(NetworkBoundary, "create", fail_conflict)
    scope_file = write_scope(tmp_path, "192.0.2.0/24\n")
    backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY conflict",
            "--allow-callback-port",
            "4444",
            "--workdir",
            str(tmp_path / "eng-conflict"),
        ],
        backend_factory=lambda _a: backend,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert backend.calls == []
    assert "4444" in err
    assert "未回退 legacy" in err


def test_r30a_cli_nl_and_root_launch_protected_callback_ports(
    tmp_path, monkeypatch
):
    from foam.guard.audit import KIND_CALLBACK_PORTS_AUTHORIZED
    from foam.guard.network import NetworkBoundary

    seen: list[tuple[int, ...]] = []

    class Boundary:
        boundary_id = "fb112233445566"
        epoch = 1

        def __init__(self, ports):
            self.callback_ports = tuple(ports)

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "callback_ports": list(self.callback_ports),
                "callback_protocol": "tcp",
            }

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(
        NetworkBoundary,
        "create",
        lambda _scope, *, callback_ports=(), **_kw: (
            seen.append(tuple(callback_ports)) or Boundary(callback_ports)
        ),
    )

    # 1) run --protected --scope-text ... --allow-callback-port 4444
    nl_dir = tmp_path / "nl-cb"
    nl_backend = FakeBackend(
        [
            [TextDelta('{"rules": ["192.0.2.0/24"]}'), Usage(1, 1)],
            FINISH,
        ]
    )
    rc_nl = cli_main(
        [
            "run",
            "--protected",
            "--scope-text",
            "仅允许 192.0.2.0/24",
            "--objective",
            "TESTONLY NL callback",
            "--allow-callback-port",
            "4444",
            "--workdir",
            str(nl_dir),
        ],
        backend_factory=lambda _a: nl_backend,
    )
    assert rc_nl == 0
    assert seen[-1] == (4444,)
    nl_recs = [
        json.loads(line)
        for line in (nl_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert any(
        r["kind"] == KIND_CALLBACK_PORTS_AUTHORIZED and r["payload"]["ports"] == [4444]
        for r in nl_recs
    )
    assert verify(nl_dir / "audit.jsonl")

    # 2) root launch -n --protected -t 192.0.2.0/24 --allow-callback-port 8000-8002
    root_dir = tmp_path / "root-cb"
    root_backend = FakeBackend([FINISH])
    rc_root = cli_main(
        [
            "-n",
            "--protected",
            "-t",
            "192.0.2.0/24",
            "--allow-callback-port",
            "8000-8002",
            "--workdir",
            str(root_dir),
        ],
        backend_factory=lambda _a: root_backend,
    )
    assert rc_root == 0
    assert seen[-1] == (8000, 8001, 8002)
    assert verify(root_dir / "audit.jsonl")


# ---------------------------------------------------------------------------
# R30-B: protected 冻结期精确主机名/URL host → 固定 IP 绑定与确认流
# ---------------------------------------------------------------------------


def test_r30b_cli_pin_host_rejected_in_legacy_and_invalid_or_out_of_scope(
    tmp_path, capsys
):
    scope_file = write_scope(tmp_path, "app.example.com\n")
    backend = FakeBackend([FINISH])
    # 1) legacy rejects --pin-host with EXIT_USAGE=2
    for argv in (
        ["run", "--pin-host", "app.example.com=198.51.100.10", "-t", "app.example.com"],
        [
            "run",
            "--execution-mode",
            "legacy",
            "--scope",
            str(scope_file),
            "--objective",
            "legacy pin",
            "--pin-host",
            "app.example.com=198.51.100.10",
        ],
        ["tui", "--pin-host", "app.example.com=198.51.100.10"],
        ["-n", "--pin-host", "app.example.com=198.51.100.10", "-t", "app.example.com"],
    ):
        capsys.readouterr()
        rc = cli_main(argv, backend_factory=lambda _a: backend)
        err = capsys.readouterr().err
        assert rc == 2, (argv, err)
        assert "protected" in err
        assert backend.calls == []

    # 2) protected rejects wildcard, forbidden IP, and out-of-scope --pin-host
    for argv in (
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "bad pin",
            "--pin-host",
            "*.example.com=198.51.100.10",
        ],
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "bad pin",
            "--pin-host",
            "app.example.com=127.0.0.1",
        ],
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "extra pin",
            "--pin-host",
            "app.example.com=198.51.100.10",
            "--pin-host",
            "other.example.com=198.51.100.99",
        ],
    ):
        capsys.readouterr()
        rc = cli_main(argv, backend_factory=lambda _a: backend)
        assert rc == 2, argv
        assert backend.calls == []


def test_r30b_cli_non_tty_rejects_unpinned_hostname_and_scope_text_without_blind_sign(
    tmp_path, monkeypatch, capsys
):
    import socket

    dns_called = []
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **kw: dns_called.append(a) or []
    )
    scope_file = tmp_path / "host.scope"
    scope_file.write_text("app.example.com\n", encoding="utf-8")
    wild_file = tmp_path / "wild.scope"
    wild_file.write_text("*.example.com\n", encoding="utf-8")
    backend = FakeBackend(
        [
            [TextDelta('{"rules": ["app.example.com"]}'), Usage(1, 1)],
            FINISH,
        ]
    )

    # 1) Non-TTY --scope with hostname and no --pin-host -> exit 2, zero DNS leak
    rc1 = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "non-tty host",
            "--workdir",
            str(tmp_path / "eng1"),
        ],
        backend_factory=lambda _a: backend,
    )
    err1 = capsys.readouterr().err
    assert rc1 == 2
    assert "--pin-host" in err1
    assert "app.example.com" in err1
    assert dns_called == []
    assert backend.calls == []

    # 2) Wildcard scope rejected even in protected
    rc2 = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(wild_file),
            "--objective",
            "wildcard",
            "--workdir",
            str(tmp_path / "eng2"),
        ],
        backend_factory=lambda _a: backend,
    )
    err2 = capsys.readouterr().err
    assert rc2 == 2
    assert "通配" in err2

    # 3) Non-TTY --scope-text compiling to hostname MUST NOT blind-sign or freeze
    nl_dir = tmp_path / "eng-nl"
    rc3 = cli_main(
        [
            "run",
            "--protected",
            "--scope-text",
            "仅测试 app.example.com",
            "--objective",
            "nl non-tty",
            "--workdir",
            str(nl_dir),
        ],
        backend_factory=lambda _a: backend,
    )
    err3 = capsys.readouterr().err
    assert rc3 == 2
    assert "--pin-host" in err3
    assert not (nl_dir / "scope.confirmed").exists()
    assert dns_called == []


def test_r30b_cli_protected_run_pin_host_and_url_host_audits_and_binds_callbacks(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.audit import (
        KIND_CALLBACK_PORTS_AUTHORIZED,
        KIND_HOST_BINDINGS_CONFIRMED,
    )
    from foam.guard.network import NetworkBoundary, NetworkPolicy

    captured = []

    class Boundary:
        boundary_id = "fb0123456789ab"
        epoch = 1

        def __init__(self, policy):
            self._policy = policy
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "callback_ports": list(self.callback_ports),
                "callback_protocol": "tcp",
                "bound_hosts": [b.as_helper_dict() for b in self.host_bindings],
            }

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(scope, **kwargs):
        policy = NetworkPolicy.from_scope(scope, **kwargs)
        captured.append(policy)
        return Boundary(policy)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    scope_file = write_scope(tmp_path, "http://app.example.com:8080/api/\n")
    workdir = tmp_path / "eng-pin"
    backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY R30-B pin",
            "--pin-host",
            "app.example.com=198.51.100.10,2001:db8::10",
            "--allow-callback-port",
            "4444",
            "--workdir",
            str(workdir),
        ],
        backend_factory=lambda _a: backend,
    )
    out = capsys.readouterr().out
    assert rc == 0, out
    assert len(captured) == 1
    assert [str(c) for c in captured[0].cidrs] == [
        "198.51.100.10/32",
        "2001:db8::10/128",
    ]
    assert "共享主机" in out
    assert "URL" in out
    assert "app.example.com" in backend.calls[0][0].content
    recs = [
        json.loads(line)
        for line in (workdir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
    assert len(hb) == 1
    assert hb[0]["action"] == "confirmed"
    assert hb[0]["source"] == "cli_pin"
    assert hb[0]["shared_host_risk_acknowledged"] is True
    assert hb[0]["bindings"][0]["hostname"] == "app.example.com"
    assert hb[0]["bindings"][0]["cidrs"] == ["198.51.100.10/32", "2001:db8::10/128"]
    cb = [r["payload"] for r in recs if r["kind"] == KIND_CALLBACK_PORTS_AUTHORIZED]
    assert len(cb) == 1
    assert cb[0]["bound_cidrs"] == ["198.51.100.10/32", "2001:db8::10/128"]
    assert verify(workdir / "audit.jsonl")


def test_r30b_cli_protected_interactive_tty_confirms_and_declines(
    tmp_path, monkeypatch, capsys
):
    import ipaddress

    from foam.guard import host_binding
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED
    from foam.guard.network import NetworkBoundary, NetworkPolicy

    class Boundary:
        boundary_id = "fb112233445566"
        epoch = 1

        def __init__(self, policy):
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(
        NetworkBoundary,
        "create",
        lambda scope, **kw: Boundary(NetworkPolicy.from_scope(scope, **kw)),
    )
    monkeypatch.setattr(
        host_binding,
        "resolve_hostname_bounded",
        lambda host, **_kw: (ipaddress.IPv4Address("198.51.100.12"),),
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scope_file = write_scope(tmp_path, "app.example.com\n")
    # 1) Decline ('n') -> exit 2, backend never invoked
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
    backend_no = FakeBackend([FINISH])
    rc_no = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "decline",
            "--workdir",
            str(tmp_path / "eng-no"),
        ],
        backend_factory=lambda _a: backend_no,
    )
    assert rc_no == 2
    assert backend_no.calls == []
    assert "共享主机" in capsys.readouterr().out

    # 2) Confirm ('y') -> exit 0, audits cli_interactive
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    workdir_yes = tmp_path / "eng-yes"
    backend_yes = FakeBackend([FINISH])
    rc_yes = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "confirm",
            "--workdir",
            str(workdir_yes),
        ],
        backend_factory=lambda _a: backend_yes,
    )
    out_yes = capsys.readouterr().out
    assert rc_yes == 0, out_yes
    assert "198.51.100.12/32" in out_yes
    assert "共享主机" in out_yes
    recs = [
        json.loads(line)
        for line in (workdir_yes / "audit.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
    assert len(hb) == 1 and hb[0]["source"] == "cli_interactive"
    assert verify(workdir_yes / "audit.jsonl")


def test_r30b_cli_resume_protected_requires_reconfirm_and_shows_ip_drift(
    tmp_path, monkeypatch, capsys
):
    from foam.guard.audit import KIND_HOST_BINDINGS_CONFIRMED
    from foam.guard.network import NetworkBoundary, NetworkPolicy

    seen_cidrs: list[list[str]] = []

    class Boundary:
        boundary_id = "fb998877665544"
        epoch = 1

        def __init__(self, policy):
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    def fake_create(scope, **kw):
        pol = NetworkPolicy.from_scope(scope, **kw)
        seen_cidrs.append([str(c) for c in pol.cidrs])
        return Boundary(pol)

    monkeypatch.setattr(NetworkBoundary, "create", fake_create)
    scope_file = write_scope(tmp_path, "app.example.com\n")
    workdir = tmp_path / "eng-res"

    # Run 1: pinned to 198.51.100.10
    assert (
        cli_main(
            [
                "run",
                "--protected",
                "--scope",
                str(scope_file),
                "--objective",
                "TESTONLY resume drift",
                "--pin-host",
                "app.example.com=198.51.100.10",
                "--workdir",
                str(workdir),
            ],
            backend_factory=lambda _a: FakeBackend([FINISH]),
        )
        == 0
    )
    capsys.readouterr()

    # Plain non-TTY resume WITHOUT --pin-host MUST NOT silently reuse old IP
    rc_plain = cli_main(
        ["resume", "--protected", str(workdir)],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    err_plain = capsys.readouterr().err
    assert rc_plain == 2
    assert "--pin-host" in err_plain
    assert len(seen_cidrs) == 1

    # Resume WITH new --pin-host shows drift from old IP -> new IP and logs new event
    rc_drift = cli_main(
        [
            "resume",
            "--protected",
            "--pin-host",
            "app.example.com=198.51.100.20",
            str(workdir),
        ],
        backend_factory=lambda _a: FakeBackend([FINISH]),
    )
    out_drift = capsys.readouterr().out
    assert rc_drift == 0, out_drift
    assert "漂移" in out_drift
    assert "198.51.100.10" in out_drift and "198.51.100.20" in out_drift
    assert seen_cidrs[-1] == ["198.51.100.20/32"]
    recs = [
        json.loads(line)
        for line in (workdir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    hb = [r["payload"] for r in recs if r["kind"] == KIND_HOST_BINDINGS_CONFIRMED]
    assert len(hb) == 2
    assert verify(workdir / "audit.jsonl")


def test_r33_cli_protected_never_exposes_host_scratch_and_legacy_sets_it(
    tmp_path, monkeypatch
):
    """R33:CLI protected 装配不注入宿主机 scratch_dir 且 prompt 不暴露宿主机路径;
    legacy 装配将默认工作目录与 FOAM_SCRATCH_DIR 绑定到 scratch/main/。"""
    from foam.guard.network import NetworkBoundary, NetworkPolicy
    from foam.tools.execution import ToolExecutor

    seen_executors: list[ToolExecutor] = []
    real_init = ToolExecutor.__init__

    def spy_init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        seen_executors.append(self)

    monkeypatch.setattr(ToolExecutor, "__init__", spy_init)

    boundary_work = tmp_path / "isolated-work"
    boundary_work.mkdir()

    class Boundary:
        boundary_id = "fb999999999999"
        epoch = 1
        workdir = boundary_work

        def __init__(self, policy):
            self.callback_ports = policy.callback_ports
            self.host_bindings = policy.host_bindings
            self.effective_cidrs = policy.cidrs

        def capabilities(self):
            return {"boundary_id": self.boundary_id, "epoch": self.epoch}

        def aclose(self):
            return {"cleanup_status": "clean", "remaining_resources": [], "errors": []}

    monkeypatch.setattr(
        NetworkBoundary,
        "create",
        lambda scope, **kw: Boundary(NetworkPolicy.from_scope(scope, **kw)),
    )
    scope_file = write_scope(tmp_path, "198.51.100.0/24\n")

    # 1) protected: executor.scratch_dir 必为 None,
    #    system prompt 绝不出现宿主机 scratch/main
    prot_dir = tmp_path / "eng-prot"
    prot_backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--protected",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY R33 protected",
            "--workdir",
            str(prot_dir),
        ],
        backend_factory=lambda _a: prot_backend,
    )
    assert rc == 0
    prot_exec = seen_executors[-1]
    assert prot_exec.boundary is not None
    assert prot_exec.scratch_dir is None
    prot_prompt = prot_backend.calls[0][0].content
    assert str(prot_dir / "scratch" / "main") not in prot_prompt
    assert "$HOME/$TMPDIR" in prot_prompt

    # 2) legacy: executor.scratch_dir 指向 scratch/main/,system prompt 明确暴露该路径
    leg_dir = tmp_path / "eng-leg"
    leg_backend = FakeBackend([FINISH])
    rc = cli_main(
        [
            "run",
            "--execution-mode",
            "legacy",
            "--scope",
            str(scope_file),
            "--objective",
            "TESTONLY R33 legacy",
            "--workdir",
            str(leg_dir),
        ],
        backend_factory=lambda _a: leg_backend,
    )
    assert rc == 0
    leg_exec = seen_executors[-1]
    assert leg_exec.boundary is None
    assert leg_exec.scratch_dir == (leg_dir / "scratch" / "main").resolve()
    leg_prompt = leg_backend.calls[0][0].content
    assert str((leg_dir / "scratch" / "main").resolve()) in leg_prompt
