"""v0.1.2/v0.1.3/v0.3.0 发布门槛的跨条目 CLI/TUI 组合验收。

只使用 tmp_path、脚本化后端、本机无害命令与 TESTONLY 数据；不访问外部
模型或目标，也不要求 Docker/sshd/msfconsole。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import stat
import subprocess  # noqa: S403  # 固定 pgrep 探针核查测试进程收割
import threading
import time
from pathlib import Path

import pytest
from textual import events
from textual.widgets import Button, ListView, Static

from foam.agent.backends.base import TextDelta, ToolCall, Usage
from foam.cli import main as cli_main
from foam.findings import query_findings_ro
from foam.guard.audit import (
    KIND_EXEC_DENIED,
    KIND_EXEC_RESULT_META,
    KIND_FINDING_VERIFIED,
    KIND_OPERATOR_INTERJECT,
    KIND_SCOPE_CONFIRMED,
    KIND_SCOPE_LOADED,
    verify,
)
from foam.replay import read_records
from foam.state.files import acquire_engagement_lock
from foam.state.index import Index
from foam.tasks import (
    PRIOR_SESSIONS_GONE_NOTE,
    ResumePreflightError,
    ResumeRequest,
    prepare_resume,
)
from foam.tools.state import mask_secret
from foam.tui import TuiApp, TUIConfig
from tests.test_cli import (
    COMPILE_OK,
    FINISH,
    LEGACY,
    FakeBackend,
    _hang_round,
    audit_records,
    write_scope,
)
from tests.test_findings_workbench import _ForbidLLMBackend
from tests.test_replay import bulk_insert_rows, make_engagement
from tests.test_tasks import _tree_snapshot
from tests.test_tui import (
    ScriptedBackend,
    enter_main,
    press_card,
    wait_for,
    wait_scope_card,
)
from tests.test_tui import (
    audit_records as tui_audit_records,
)

BROAD_SCOPE = "127.0.0.0/8\nlocalhost\n"
NARROW_SCOPE = "127.0.0.1/32\n"


@pytest.fixture(autouse=True)
def _isolate_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))


def _command_then_finish(marker: str) -> list:
    return [
        [
            ToolCall(
                f"tc-{marker}",
                "run_command",
                {"command": f"printf '%s\\n' '{marker}'"},
            ),
            Usage(1, 1),
        ],
        FINISH,
    ]


def _verify_pass(root: Path, capsys) -> dict:
    capsys.readouterr()
    rc = cli_main(["verify", str(root), "--json"])
    captured = capsys.readouterr()
    assert rc == 0, captured.out + captured.err
    result = json.loads(captured.out)
    assert result["overall"] == "pass"
    assert all(
        dimension["status"] == "pass"
        for dimension in result["dimensions"].values()
    )
    return result


def _export_report(
    root: Path, destination: Path, capsys, *, redact: bool = False
) -> str:
    capsys.readouterr()
    cmd = ["report", str(root), "--out", str(destination)]
    if redact:
        cmd.append("--redact")
    rc = cli_main(cmd)
    captured = capsys.readouterr()
    assert rc == 0, captured.out + captured.err
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    return destination.read_text(encoding="utf-8")


def _latest_manifest(root: Path) -> tuple[dict, list[dict]]:
    records = audit_records(root)
    assert records[-1]["kind"] == "run_finished"
    run_id = records[-1]["payload"]["run_id"]
    manifest_path = root / "evidence" / f"manifest-{run_id}.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["run_id"] == run_id
    assert manifest["chain"]["head_hash"] == records[-1]["hash"]
    assert (root / "evidence" / f"summary-{run_id}.md").is_file()
    return manifest, records


@pytest.mark.parametrize("channel", ["file", "nl"])
def test_release_file_nl_multi_run_journey(tmp_path, capsys, channel):
    """run→report→verify→收窄 resume→plain resume→verify/report 全链。"""
    broad = tmp_path / "broad.scope"
    narrow = tmp_path / "narrow.scope"
    broad.write_text(BROAD_SCOPE, encoding="utf-8")
    narrow.write_text(NARROW_SCOPE, encoding="utf-8")
    root = tmp_path / "engagement"
    first_marker = f"TESTONLY-release-{channel}-first"
    second_marker = f"TESTONLY-release-{channel}-second"
    script = _command_then_finish(first_marker)
    if channel == "nl":
        script = [COMPILE_OK, *script]
        scope_args = ["--scope-text", "仅授权 127.0.0.0/8 与 localhost"]
    else:
        scope_args = ["--scope", str(broad)]
    backend = FakeBackend(script)

    rc = cli_main(
        [
            "run", *LEGACY,
            *scope_args,
            "--objective",
            "TESTONLY 发布组合验收",
            "--workdir",
            str(root),
        ],
        backend_factory=lambda _args: backend,
    )
    assert rc == 0
    assert verify(root / "audit.jsonl")
    initial_report = _export_report(root, tmp_path / "initial.md", capsys)
    assert "- run 1 次 /" in initial_report
    assert first_marker in initial_report
    _verify_pass(root, capsys)

    narrowed = FakeBackend(_command_then_finish(second_marker))
    rc = cli_main(
        ["resume", *LEGACY, str(root), "--scope", str(narrow)],
        backend_factory=lambda _args: narrowed,
    )
    assert rc == 0
    narrow_sha = hashlib.sha256(NARROW_SCOPE.encode()).hexdigest()
    meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
    assert meta["scope"] == {"path": str(narrow.resolve()), "sha256": narrow_sha}
    confirmations = [
        record
        for record in audit_records(root)
        if record["kind"] == "scope_confirmed"
    ]
    assert len(confirmations) == 2
    assert meta["revision"] == {
        "seq": confirmations[-1]["seq"],
        "hash": confirmations[-1]["hash"],
    }
    _verify_pass(root, capsys)

    resumed = FakeBackend([FINISH])
    rc = cli_main(
        ["resume", *LEGACY, str(root)], backend_factory=lambda _args: resumed
    )
    assert rc == 0
    final_meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
    assert final_meta["scope"] == meta["scope"]
    assert final_meta["status"] == "closed"
    assert "127.0.0.1/32" in resumed.calls[0][1].content
    assert BROAD_SCOPE.splitlines()[0] not in resumed.calls[0][1].content

    manifest, records = _latest_manifest(root)
    assert final_meta["revision"]["seq"] > meta["revision"]["seq"]
    revision_record = next(
        record
        for record in records
        if record["seq"] == final_meta["revision"]["seq"]
    )
    assert revision_record["kind"] == "run_started"
    assert revision_record["hash"] == final_meta["revision"]["hash"]
    started = [record for record in records if record["kind"] == "run_started"]
    finished = [record for record in records if record["kind"] == "run_finished"]
    assert len(started) == len(finished) == 3
    expected_manifests = {
        f"manifest-{record['payload']['run_id']}.json" for record in finished
    }
    assert {path.name for path in (root / "evidence").glob("manifest-*.json")} == (
        expected_manifests
    )
    assert manifest["scope"]["sha256"] == narrow_sha
    assert manifest["scope"]["revision"] == final_meta["revision"]
    assert manifest["pending"] == {"job_events": 0, "unpaired_runs": []}
    command_outputs = [
        record["payload"]["output_path"]
        for record in records
        if record["kind"] == "exec_result_meta"
    ]
    assert len(command_outputs) == 2
    artifact_names = {Path(item["path"]).name for item in manifest["artifacts"]}
    assert {Path(path).name for path in command_outputs} <= artifact_names
    loaded = [record for record in records if record["kind"] == "scope_loaded"]
    assert loaded[-1]["payload"]["cidrs"] == ["127.0.0.1/32"]
    assert loaded[-1]["payload"]["hosts"] == []
    assert verify(root / "audit.jsonl")

    _verify_pass(root, capsys)
    final_report = _export_report(root, tmp_path / "final.md", capsys)
    assert "- run 3 次 /" in final_report
    assert first_marker in final_report and second_marker in final_report
    assert f"- 内容 sha256:{narrow_sha}" in final_report


def _sleep_pids(marker: str) -> list[int]:
    probe = subprocess.run(  # noqa: S603
        ["pgrep", "-f", f"sleep {marker}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return [int(line) for line in probe.stdout.split() if line.strip()]


@pytest.mark.parametrize(
    ("terminal", "expected_rc", "sleep_marker"),
    [("finished", 0, "41931"), ("error", 1, "41932"), ("killed", 130, "41933")],
)
def test_release_terminal_resources_and_evidence(
    tmp_path, capsys, terminal, expected_rc, sleep_marker
):
    """finished/error/killed 的退出码、资源收割与最新证据 manifest 一致。"""
    background = [
        ToolCall(
            f"tc-release-{terminal}",
            "run_command",
            {"command": f"sleep {sleep_marker}", "background": True},
        ),
        Usage(1, 1),
    ]
    if terminal == "finished":
        script = [background, FINISH]
    elif terminal == "error":
        script = [background, RuntimeError("TESTONLY-release-backend-error")]
    else:
        script = [background, _hang_round]
    backend = FakeBackend(script)
    scope = write_scope(tmp_path)
    root = tmp_path / "engagement"

    signal_thread = None
    if terminal == "killed":

        def fire_sigint() -> None:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if len(backend.calls) >= 2:
                    os.kill(os.getpid(), signal.SIGINT)
                    return
                time.sleep(0.02)
            raise AssertionError("TESTONLY 挂起轮未就位，未发送 SIGINT")

        signal_thread = threading.Thread(target=fire_sigint, daemon=True)
        signal_thread.start()
    rc = cli_main(
        [
            "run", *LEGACY,
            "--scope",
            str(scope),
            "--objective",
            f"TESTONLY {terminal} 终态验收",
            "--workdir",
            str(root),
        ],
        backend_factory=lambda _args: backend,
    )
    if signal_thread is not None:
        signal_thread.join(timeout=5)
        assert not signal_thread.is_alive()
    assert rc == expected_rc
    assert _sleep_pids(sleep_marker) == []
    assert backend.aclose_calls == 1
    lock = acquire_engagement_lock(root)
    assert lock is not None
    lock.release()

    meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
    assert meta["status"] == ("closed" if terminal == "finished" else "active")
    manifest, records = _latest_manifest(root)
    assert manifest["end_reason"]["status"] == terminal
    if terminal == "error":
        assert "TESTONLY-release-backend-error" in manifest["end_reason"]["error"]
    if terminal == "killed":
        assert "Ctrl-C" in manifest["end_reason"]["kill_reason"]
    assert records[-1]["payload"]["cleanup"]["cleanup_status"] == "ok"
    assert records[-1]["payload"]["cleanup"]["remaining_resources"] == []
    assert manifest["pending"] == {"job_events": 0, "unpaired_runs": []}
    assert verify(root / "audit.jsonl")
    result = _verify_pass(root, capsys)
    assert result["dimensions"]["coverage"]["extra"]["engagement_status"] == (
        meta["status"]
    )


def test_release_cli_report_1001_rows_exact_and_private(tmp_path, capsys):
    """真实 report CLI 导出 1001 条记录，token 不重不漏、统计同源、0600。"""
    root = make_engagement(tmp_path, with_index=False)
    with Index(root / "index.sqlite") as index:
        expected = bulk_insert_rows(index, "notes", 1001)
    destination = tmp_path / "report-1001.md"
    text = _export_report(root, destination, capsys)

    rendered = sorted(re.findall(r"TESTONLY-r04-notes-(\d{4})", text))
    assert rendered == [f"{i:04d}" for i in range(1001)]
    match = re.search(r"^- 索引库:(.+)$", text, re.MULTILINE)
    assert match is not None
    stats = {key: int(value) for key, value in re.findall(r"(\w+) (\d+)", match[1])}
    assert stats == expected
    assert "TESTONLY-r04-notes-0000" in text
    assert "TESTONLY-r04-notes-1000" in text


def _extract_latest_output_path(messages) -> str:
    """从消息序列末尾提取最近一条工具结果中的 output_path。"""
    for msg in reversed(messages):
        if msg.role != "tool" or not msg.content:
            continue
        try:
            payload = json.loads(msg.content)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("output_path"):
            return str(payload["output_path"])
    raise AssertionError("工具结果消息中缺少 output_path")


def _status_json(root: Path, capsys) -> dict:
    capsys.readouterr()
    rc = cli_main(["status", str(root), "--json"])
    captured = capsys.readouterr()
    assert rc == 0, captured.out + captured.err
    return json.loads(captured.out)


async def test_v030_release_journey_target_only_full_lifecycle(tmp_path, capsys):
    """v0.3.0 Target+Instruction 全旅程：新建粘贴->运行->核验->结束->只读/恢复。"""
    from foam.tui.app import LandingScreen, MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
    from foam.tui.widgets import NoticeBlock

    engagements_dir = tmp_path / "engagements"
    home_dir = tmp_path / "home"
    engagements_dir.mkdir()
    home_dir.mkdir()

    async def _round2_register(messages):
        out_path = _extract_latest_output_path(messages)
        return [
            ToolCall(
                "tc-to-vuln",
                "state_add_vuln",
                {
                    "host": "127.0.0.1",
                    "kind": "config",
                    "title": "TESTONLY 目标直入配置发现",
                    "confidence": "high",
                    "evidence_refs": [out_path],
                    "reproduction": "curl -i http://127.0.0.1/",
                },
            ),
            ToolCall(
                "tc-to-cred",
                "state_add_cred",
                {
                    "host": "127.0.0.1",
                    "username": "journey_admin",
                    "secret": "TESTONLY-JOURNEY-SECRET-7788",
                    "evidence_refs": [out_path],
                },
            ),
            Usage(4, 3),
        ]

    backend1 = ScriptedBackend(
        [
            [
                ToolCall(
                    "tc-to-cmd",
                    "run_command",
                    {"command": "printf 'TESTONLY-V030-TO-OK\\n'"},
                ),
                Usage(3, 2),
            ],
            _round2_register,
            [TextDelta("已完成目标直入初步核查，等待补充指令。"), Usage(3, 2)],
            [TextDelta("已根据补充指令复核响应。"), Usage(2, 1)],
        ]
    )
    app1 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            targets=("127.0.0.1",),
            instruction="重点核查本机目标配置暴露面",
            backend=backend1,
            model_label="k3-v030",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app1.run_test(headless=True, size=(120, 40)) as pilot:
        await wait_for(lambda: isinstance(app1.screen, LandingScreen))
        l_box = app1.screen.query_one("#landing-input")
        l_box.focus()

        pasted = "TESTONLY target-only 首轮侦察\n附带多行背景"
        app1.post_message(events.Paste(pasted))
        await wait_for(lambda: l_box.value == pasted)
        await pilot.pause(0.1)
        assert isinstance(app1.screen, LandingScreen)
        assert backend1.chat_count == 0

        await pilot.press("enter")
        await wait_for(lambda: isinstance(app1.screen, MainScreen))
        main = app1._main
        assert main is not None
        await wait_for(
            lambda: (
                app1.active_loop is not None
                and app1.active_loop._rounds >= 3
                and main.status_projection.snapshot().run_state == "idle"
            )
        )
        assert app1.engagement is not None
        root = app1.engagement.paths.root
        assert app1.config.scope is None

        sb_right = str(main.query_one("#sb-right", Static).render())
        assert "%" not in sb_right

        # 操作员插话介入并唤醒第 4 轮
        app1.submit_text("补充核查目标响应")
        await wait_for(
            lambda: (
                app1.active_loop is not None
                and app1.active_loop._rounds >= 4
                and app1.active_loop.status == "idle"
            )
        )
        assert any(
            r["kind"] == KIND_OPERATOR_INTERJECT for r in tui_audit_records(app1)
        )

        # R17: 模型 high 置信不升级为 verified；缺 severity 标 unknown
        vulns_before = query_findings_ro(root, category="vulns")
        assert vulns_before.total == 1
        assert vulns_before.items[0].confidence == "high"
        assert vulns_before.items[0].severity == "unknown"
        assert vulns_before.items[0].verification_status == "unverified"

        app1.submit_text("/verify-finding vuln:1 验收人工复核")
        await wait_for(
            lambda: (
                query_findings_ro(root, category="vulns")
                .items[0]
                .verification_status
                == "verified"
            )
        )
        assert any(
            r["kind"] == KIND_FINDING_VERIFIED for r in tui_audit_records(app1)
        )

        # 打开 /findings 工作台验证详情与凭证掩码后返回
        app1.submit_text("/findings")
        await wait_for(
            lambda: (
                isinstance(app1.screen, TaskResultScreen)
                and app1.screen.mounted_event.is_set()
            )
        )
        vuln_detail = str(
            app1.screen.query_one("#finding-detail", Static).render()
        )
        assert "TESTONLY 目标直入配置发现" in vuln_detail
        await pilot.press("2")
        await wait_for(
            lambda: mask_secret("TESTONLY-JOURNEY-SECRET-7788")
            in str(app1.screen.query_one("#finding-detail", Static).render())
        )
        cred_detail = str(
            app1.screen.query_one("#finding-detail", Static).render()
        )
        assert "TESTONLY-JOURNEY-SECRET-7788" not in cred_detail
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app1.screen, MainScreen))

        # R18: /finish 正常收尾与四维摘要导航
        app1.submit_text("/finish 目标直入路径验收收口")
        await wait_for(lambda: app1._final_result is not None and app1.runtime_closed)
        assert app1._final_result.status == "finished"
        assert app1._exit_code() == 0
        meta1 = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta1["status"] == "closed"
        assert meta1["guard_mode"] == "target_only"

        await wait_for(lambda: main.query_one("#terminal-bar").display)
        summary_text = main.query_one("#terminal-summary-text", Static).content
        assert "正常结束 ≠ 达成目标" in summary_text
        assert "goal_status=" in summary_text
        assert "cleanup_status=" in summary_text

        main.query_one("#btn-terminal-result", Button).press()
        await wait_for(
            lambda: (
                isinstance(app1.screen, TaskResultScreen)
                and app1.screen.mounted_event.is_set()
            )
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app1.screen, MainScreen))
        await app1.action_quit()

    # R15/R17/R20: 重启进 /tasks 零写入只读查看落盘成果
    before = _tree_snapshot(root)
    ro_app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ForbidLLMBackend(forbid_chat=True, forbid_probe=True),
            model_label="k3-v030",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=False,
            initial_screen="tasks",
        )
    )
    async with ro_app.run_test(headless=True, size=(120, 40)) as pilot:
        await wait_for(
            lambda: (
                isinstance(ro_app.screen, TasksScreen)
                and ro_app.screen.mounted_event.is_set()
            )
        )
        lv = ro_app.screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(ro_app.screen.entries) if e.root == root
        )
        await pilot.pause(0.05)
        detail = str(ro_app.screen.query_one("#tasks-detail", Static).render())
        assert "target_only" in detail
        await pilot.click("#btn-task-readonly")
        await wait_for(
            lambda: (
                isinstance(ro_app.screen, TaskResultScreen)
                and ro_app.screen.mounted_event.is_set()
            )
        )
        assert "TESTONLY 目标直入配置发现" in str(
            ro_app.screen.query_one("#finding-detail", Static).render()
        )
        await pilot.press("2")
        await wait_for(
            lambda: mask_secret("TESTONLY-JOURNEY-SECRET-7788")
            in str(ro_app.screen.query_one("#finding-detail", Static).render())
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(ro_app.screen, TasksScreen))
        await ro_app.action_quit()
    assert _tree_snapshot(root) == before

    # R15: 从 /tasks 恢复 target_only，校验不伪装硬护栏并附旧 PTY 已不存在简报
    resume_backend = ScriptedBackend(
        [[TextDelta("恢复后复核完成，等待收尾。"), Usage(2, 1)]]
    )
    resume_app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=resume_backend,
            model_label="k3-v030",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=True,
            initial_screen="tasks",
        )
    )
    async with resume_app.run_test(headless=True, size=(120, 40)) as pilot:
        await wait_for(
            lambda: (
                isinstance(resume_app.screen, TasksScreen)
                and resume_app.screen.mounted_event.is_set()
            )
        )
        lv = resume_app.screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(resume_app.screen.entries) if e.root == root
        )
        await pilot.pause(0.05)
        await pilot.click("#btn-task-resume")
        await wait_for(lambda: isinstance(resume_app.screen, MainScreen))
        await wait_for(
            lambda: (
                resume_app.active_loop is not None
                and resume_app.active_loop._rounds >= 1
                and resume_app.active_loop.status == "idle"
            )
        )
        assert resume_app.config.scope is None
        first_msgs = "\n".join(str(m.content or "") for m in resume_backend.calls[0])
        assert PRIOR_SESSIONS_GONE_NOTE in first_msgs or "不复存在" in first_msgs
        notices = [
            w.content
            for w in resume_app._main.narrative.children
            if isinstance(w, NoticeBlock)
        ]
        assert any("未启用参数级硬护栏" in text for text in notices)

        resume_app.submit_text("/finish 恢复后收口")
        await wait_for(
            lambda: resume_app._final_result is not None and resume_app.runtime_closed
        )
        assert resume_app._final_result.status == "finished"
        assert resume_app._exit_code() == 0
        await resume_app.action_quit()

    status_data = _status_json(root, capsys)
    assert status_data["guard_mode"] == "target_only"
    assert status_data["run_state"] == "closed"
    assert status_data["liveness"] == "gone"
    _verify_pass(root, capsys)
    records = read_records(root / "audit.jsonl")
    assert sum(1 for r in records if r["kind"] == "run_started") == 2
    assert sum(1 for r in records if r["kind"] == "run_finished") == 2
    assert verify(root / "audit.jsonl")

    redacted_report = _export_report(
        root, tmp_path / "to-report.md", capsys, redact=True
    )
    assert "TESTONLY 目标直入配置发现" in redacted_report
    assert "TESTONLY-JOURNEY-SECRET-7788" not in redacted_report
    assert mask_secret("TESTONLY-JOURNEY-SECRET-7788") in redacted_report


async def test_v030_release_journey_scope_guard_confirm_drift_and_resume(
    tmp_path, capsys
):
    """v0.3.0 scope_guard 全旅程：/scope 确认前态->拦截出网->结束->drift 拒绝->恢复。"""
    from foam.tui.app import MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

    engagements_dir = tmp_path / "engagements"
    home_dir = tmp_path / "home"
    engagements_dir.mkdir()
    home_dir.mkdir()

    async def _round2_vuln(messages):
        out_path = _extract_latest_output_path(messages)
        return [
            ToolCall(
                "tc-sg-vuln",
                "state_add_vuln",
                {
                    "host": "127.0.0.1",
                    "kind": "misconfig",
                    "title": "TESTONLY 护栏路径发现",
                    "evidence_refs": [out_path],
                },
            ),
            Usage(3, 2),
        ]

    backend = ScriptedBackend(
        [
            [TextDelta('{"rules": ["127.0.0.0/8", "localhost"]}'), Usage(5, 2)],
            [
                ToolCall(
                    "tc-sg-in",
                    "run_command",
                    {"command": "printf 'TESTONLY-IN-SCOPE\\n'"},
                ),
                ToolCall(
                    "tc-sg-out",
                    "run_command",
                    {"command": "curl http://198.51.100.99/"},
                ),
                Usage(4, 3),
            ],
            _round2_vuln,
            [TextDelta("护栏路径首轮完成，等待指令。"), Usage(2, 1)],
        ]
    )
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            targets=(),
            backend=backend,
            model_label="k3-v030",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app.run_test(headless=True, size=(120, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("/scope 仅授权 127.0.0.0/8 与 localhost")
        card = await wait_scope_card(main)
        await wait_for(lambda: not card.query_one("#scope-confirm", Button).disabled)
        ctx = card.query_one("#scope-card-context", Static).content
        assert "target_only" in ctx
        assert "尚未启用参数级硬护栏" in ctx

        press_card(card, "scope-confirm")
        await wait_for(lambda: app.config.scope is not None)
        assert app.config.scope.rules == ("127.0.0.0/8", "localhost")
        scope_file = Path(app.config.scope_source)
        predeclare_root = scope_file.parent

        app.submit_text("TESTONLY scope_guard 全旅程验收")
        await wait_for(
            lambda: (
                app.active_loop is not None
                and app.active_loop._rounds >= 3
                and app.active_loop.status == "idle"
            )
        )
        assert app.engagement is not None
        root = app.engagement.paths.root

        predeclare_records = read_records(predeclare_root / "audit.jsonl")
        assert any(r["kind"] == KIND_SCOPE_CONFIRMED for r in predeclare_records)
        run_records = tui_audit_records(app)
        assert any(r["kind"] == KIND_SCOPE_LOADED for r in run_records)
        denied = [r for r in run_records if r["kind"] == KIND_EXEC_DENIED]
        assert denied and any(
            "198.51.100.99" in str(r["payload"].get("violations", [])) for r in denied
        )
        assert any(r["kind"] == KIND_EXEC_RESULT_META for r in run_records)

        app.submit_text("/findings")
        await wait_for(
            lambda: (
                isinstance(app.screen, TaskResultScreen)
                and app.screen.mounted_event.is_set()
            )
        )
        assert "TESTONLY 护栏路径发现" in str(
            app.screen.query_one("#finding-detail", Static).render()
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app.screen, MainScreen))

        app.submit_text("/finish 护栏路径验收收口")
        await wait_for(lambda: app._final_result is not None and app.runtime_closed)
        assert app._final_result.status == "finished"
        assert app._exit_code() == 0
        meta = json.loads((root / "engagement.json").read_text(encoding="utf-8"))
        assert meta["guard_mode"] == "scope_guard"
        await wait_for(lambda: main.query_one("#terminal-bar").display)
        await app.action_quit()

    # Scope drift 拒绝：篡改 frozen scope 文件，prepare_resume 拒绝且零审计追加
    original_scope_bytes = scope_file.read_bytes()
    audit_before_drift = (root / "audit.jsonl").read_bytes()
    scope_file.write_bytes(original_scope_bytes + b"198.51.100.0/24\n")
    try:
        with pytest.raises(ResumePreflightError):
            prepare_resume(ResumeRequest(engagement_dir=root))
        assert (root / "audit.jsonl").read_bytes() == audit_before_drift
    finally:
        scope_file.write_bytes(original_scope_bytes)

    # 还原后从 /tasks 正常恢复并收尾
    resumed_backend = ScriptedBackend([[TextDelta("护栏任务恢复收尾。"), Usage(2, 1)]])
    resumed_app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=resumed_backend,
            model_label="k3-v030",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=True,
            initial_screen="tasks",
        )
    )
    async with resumed_app.run_test(headless=True, size=(120, 40)) as pilot:
        await wait_for(
            lambda: (
                isinstance(resumed_app.screen, TasksScreen)
                and resumed_app.screen.mounted_event.is_set()
            )
        )
        lv = resumed_app.screen.query_one("#tasks-list", ListView)
        lv.index = next(
            i for i, e in enumerate(resumed_app.screen.entries) if e.root == root
        )
        await pilot.pause(0.05)
        await pilot.click("#btn-task-resume")
        await wait_for(lambda: isinstance(resumed_app.screen, MainScreen))
        await wait_for(
            lambda: (
                resumed_app.active_loop is not None
                and resumed_app.active_loop._rounds >= 1
                and resumed_app.active_loop.status == "idle"
            )
        )
        assert resumed_app.config.scope is not None
        assert resumed_app.config.scope.rules == ("127.0.0.0/8", "localhost")
        resumed_app.submit_text("/finish 护栏恢复收口")
        await wait_for(
            lambda: (
                resumed_app._final_result is not None and resumed_app.runtime_closed
            )
        )
        assert resumed_app._final_result.status == "finished"
        assert resumed_app._exit_code() == 0
        await resumed_app.action_quit()

    status_data = _status_json(root, capsys)
    assert status_data["guard_mode"] == "scope_guard"
    assert status_data["run_state"] == "closed"
    assert status_data["liveness"] == "gone"
    _verify_pass(root, capsys)
    records = read_records(root / "audit.jsonl")
    assert sum(1 for r in records if r["kind"] == "run_started") == 2
    assert sum(1 for r in records if r["kind"] == "run_finished") == 2
    assert verify(root / "audit.jsonl")
