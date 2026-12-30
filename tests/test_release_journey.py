"""v0.1.2/v0.1.3/v0.3.0/v0.4.0 发布门槛的跨条目 CLI/TUI 组合验收。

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


def _write_v040_fixture_shim(shim_dir: Path, name: str, fixture_name: str) -> Path:
    """生成打印 tests/fixtures/<fixture_name> 内容的轻量只读可执行桩。"""
    fixture = Path(__file__).parent / "fixtures" / fixture_name
    shim = shim_dir / name
    shim.write_text(f"#!/bin/sh\ncat '{fixture}'\n", encoding="utf-8")
    shim.chmod(0o755)
    return shim


def _extract_session_id(messages) -> str:
    """从消息序列末尾提取最近一条 session_open 工具结果中的 session_id。"""
    for msg in reversed(messages):
        if msg.role != "tool" or not msg.content:
            continue
        try:
            payload = json.loads(msg.content)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("session_id"):
            return str(payload["session_id"])
    raise AssertionError("工具结果消息中缺少 session_id")


async def test_v040_release_journey_scope_guard_session_open_parse_anchor_workbench(
    tmp_path, monkeypatch, capsys
):
    """v0.4.0 护栏+会话+现代解析+压缩事实锚点+只读工作台跨条目旅程。

    串联覆盖：
    - R31: scope_guard 下 session_open 越界拒绝（TUI 卡片自展开、单写
      session_op(outcome="denied") 无 exec_denied 双写、零转录文件）、
      界内会话放行与 session_send 含引号/越界 IP 口令零拦截零明文入链；
    - R32-A: 同步 netexec + R06 后台 nuclei 解析入库（unverified、
      evidence_refs 绑定、summary ≤ 500B、口令掩码）及未注册工具通用路径；
    - R32-B: 两阶段上下文压缩后，≤ 1536 B 免压缩事实锚点保留同步+后台
      关键事实且消息流零明文口令泄漏；
    - R15/R17/R18/R09: 活动 /findings 工作台掩码、/finish 正常收口、重启后
      TasksScreen -> TaskResultScreen 严格零写入只读查看，以及 status/verify/
      replay/report --redact 全链闭环。
    """
    from foam.agent.loop import FACT_ANCHOR_HEADER, FACT_ANCHOR_MAX_BYTES
    from foam.guard.audit import KIND_SESSION_OP
    from foam.guard.scope import parse_scope
    from foam.tui import default_loop_factory
    from foam.tui.app import MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
    from foam.tui.widgets import ToolCard

    shim_dir = tmp_path / "v040_shims"
    shim_dir.mkdir()
    _write_v040_fixture_shim(shim_dir, "netexec", "netexec.txt")
    _write_v040_fixture_shim(shim_dir, "nuclei", "nuclei_jsonl.jsonl")
    ferox = shim_dir / "feroxbuster"
    ferox.write_text(
        "#!/bin/sh\necho '200 GET 12l 34w http://192.0.2.10:8080/health'\n",
        encoding="utf-8",
    )
    ferox.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    engagements_dir = tmp_path / "engagements"
    home_dir = tmp_path / "home"
    engagements_dir.mkdir()
    home_dir.mkdir()
    scope_file = tmp_path / "v040.scope"
    scope_text = "192.0.2.0/24\n127.0.0.0/8\nlocalhost\nhttp://192.0.2.10:8080/\n"
    scope_file.write_text(scope_text, encoding="utf-8")
    scope = parse_scope(scope_text)

    pty_secret = "P@ss'198.51.100.9"
    pty_cmd = (
        "python3 -u -c "
        "\"import sys; line = sys.stdin.readline().strip(); "
        "print('PTY_GOT_LEN=' + str(len(line)), flush=True)\""
    )
    big_pad_cmd = {
        "command": "python3 -c \"print('Z' * 6000)\"",
        "output_budget_bytes": 6500,
    }
    captured_loop = []

    def _compact_loop_factory(ctx):
        handle = default_loop_factory(ctx)
        handle.loop._keep_recent = 2
        captured_loop.append(handle.loop)
        return handle

    async def _round2_session_send_and_bg_nuclei(messages):
        sid = _extract_session_id(messages)
        return [
            TextDelta("R2 " + "B" * 600),
            ToolCall(
                "tc-r31-send",
                "session_send",
                {"session_id": sid, "text": f"{pty_secret}\n", "wait_ms": 1500},
            ),
            ToolCall(
                "tc-r32-bg-nuclei",
                "run_command",
                {
                    "command": "nuclei -u http://192.0.2.10:8080 -jsonl",
                    "background": True,
                },
            ),
            ToolCall(
                "tc-r32-ferox",
                "run_command",
                {"command": "feroxbuster -u http://192.0.2.10:8080/"},
            ),
            Usage(10, 8),
        ]

    async def _round3_wait_bg_and_pad(_messages):
        assert captured_loop
        loop = captured_loop[0]
        await wait_for(
            lambda: (
                loop._index is not None
                and any(
                    "cve-2021-41773" in str(r.get("title", "")).lower()
                    for r in loop._index.query("vulns")["rows"]
                )
            )
        )
        return [
            TextDelta("R3 " + "C" * 900),
            ToolCall("tc-pad-1", "run_command", big_pad_cmd),
            Usage(10, 8),
        ]

    backend = ScriptedBackend(
        [
            [
                TextDelta("R1 " + "A" * 600),
                ToolCall(
                    "tc-r31-denied",
                    "session_open",
                    {"command": "ssh root@198.51.100.9"},
                ),
                ToolCall(
                    "tc-r31-ok",
                    "session_open",
                    {"command": pty_cmd},
                ),
                ToolCall(
                    "tc-r32-nxc",
                    "run_command",
                    {"command": "netexec smb 192.0.2.20"},
                ),
                Usage(10, 8),
            ],
            _round2_session_send_and_bg_nuclei,
            _round3_wait_bg_and_pad,
            [
                TextDelta("R4 " + "D" * 900),
                ToolCall("tc-pad-2", "run_command", big_pad_cmd),
                Usage(10, 8),
            ],
            [TextDelta("v0.4.0 护栏与现代解析锚点旅程完成。"), Usage(6, 4)],
        ]
    )

    app = TuiApp(
        TUIConfig(
            scope=scope,
            scope_source=str(scope_file),
            scope_bytes=scope_text.encode("utf-8"),
            backend=backend,
            model_label="k3-v040",
            engagements_dir=engagements_dir,
            config_home=home_dir,
            wait_on_finish=True,
            show_landing=False,
            max_context_tokens=4200,
            loop_factory=_compact_loop_factory,
        )
    )
    async with app.run_test(headless=True, size=(120, 40)) as pilot:
        main = await enter_main(app, pilot)
        app.submit_text("TESTONLY v0.4.0 护栏、会话、现代解析与压缩锚点验收")
        await wait_for(
            lambda: (
                app.active_loop is not None
                and app.active_loop._rounds >= 5
                and app.active_loop.status == "idle"
            )
        )
        assert app.engagement is not None
        root = app.engagement.paths.root

        # R31: TUI 拒绝卡片自动展开显示 ⊘ / 护栏拒绝
        cards = list(main.narrative.query(ToolCard))
        denied_cards = [
            c
            for c in cards
            if "护栏拒绝" in str(c.query_one(".card-header", Static).render())
        ]
        assert len(denied_cards) == 1
        assert denied_cards[0].expanded is True
        assert "198.51.100.9" in str(
            denied_cards[0].query_one(".card-header", Static).render()
        )

        # R32-B: 第 5 轮发给后端的消息流——旧 netexec 已压缩、免压缩锚点完整且零明文
        final_sent = backend.calls[-1]
        nxc_msg = next(
            m for m in final_sent if m.role == "tool" and m.tool_call_id == "tc-r32-nxc"
        )
        assert "[已压缩]" in nxc_msg.content
        anchor_msgs = [
            m
            for m in final_sent
            if m.role == "system" and m.content.startswith(FACT_ANCHOR_HEADER)
        ]
        assert len(anchor_msgs) == 1
        assert final_sent[2] is anchor_msgs[0]
        anchor_text = anchor_msgs[0].content
        assert len(anchor_text.encode("utf-8")) <= FACT_ANCHOR_MAX_BYTES
        assert "192.0.2.20" in anchor_text
        assert "445/smb" in anchor_text
        assert "192.0.2.10" in anchor_text
        assert "cve-2021-41773" in anchor_text
        assert r"corp.example.com\admin" in anchor_text
        full_wire = "\n".join(m.content for m in final_sent)
        for secret in (
            "TESTONLY-AdminPass!",
            "TESTONLY-WebPass2",
            "TESTONLY-SshPass",
            pty_secret,
        ):
            assert secret not in anchor_text
            assert secret not in full_wire

        # R17: 活动工作台核对解析入库（均 unverified）与凭证掩码
        app.submit_text("/findings")
        await wait_for(
            lambda: (
                isinstance(app.screen, TaskResultScreen)
                and app.screen.mounted_event.is_set()
            )
        )
        await pilot.press("2")
        await wait_for(
            lambda: mask_secret("TESTONLY-AdminPass!")
            in str(app.screen.query_one("#finding-detail", Static).render())
        )
        cred_detail = str(app.screen.query_one("#finding-detail", Static).render())
        assert "TESTONLY-AdminPass!" not in cred_detail
        await pilot.press("escape")
        await wait_for(lambda: isinstance(app.screen, MainScreen))

        # R18: /finish 优雅收尾
        app.submit_text("/finish v0.4.0 护栏与解析锚点收口")
        await wait_for(
            lambda: (
                app._final_result is not None
                and app._runtime is not None
                and app._runtime.close_result is not None
            )
        )
        assert app._final_result.status == "finished"
        assert app._exit_code() == 0
        await app.action_quit()

    # R15/R17: 重启进入严格只读 TasksScreen -> TaskResultScreen，零磁盘写入、零 LLM
    before = _tree_snapshot(root)
    ro_app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_ForbidLLMBackend(forbid_chat=True, forbid_probe=True),
            model_label="k3-v040",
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
        await pilot.click("#btn-task-readonly")
        await wait_for(
            lambda: (
                isinstance(ro_app.screen, TaskResultScreen)
                and ro_app.screen.mounted_event.is_set()
            )
        )
        vulns_ro = query_findings_ro(root, category="vulns")
        assert vulns_ro.total >= 2
        assert all(item.verification_status == "unverified" for item in vulns_ro.items)
        await pilot.press("2")
        await wait_for(
            lambda: mask_secret("TESTONLY-AdminPass!")
            in str(ro_app.screen.query_one("#finding-detail", Static).render())
        )
        await pilot.press("escape")
        await wait_for(lambda: isinstance(ro_app.screen, TasksScreen))
        await ro_app.action_quit()
    assert _tree_snapshot(root) == before

    # 审计链、R31 单写、零明文、R32 parse_fallback/job_exit/compression 与 CLI 闭环
    raw_audit = (root / "audit.jsonl").read_text(encoding="utf-8")
    assert pty_secret not in raw_audit
    assert verify(root / "audit.jsonl")
    records = read_records(root / "audit.jsonl")
    denied_sessions = [
        r
        for r in records
        if r["kind"] == KIND_SESSION_OP
        and r["payload"].get("op") == "session_open"
        and r["payload"].get("outcome") == "denied"
    ]
    assert len(denied_sessions) == 1
    assert "198.51.100.9" in denied_sessions[0]["payload"]["violations"]
    assert not any(r["kind"] == KIND_EXEC_DENIED for r in records)
    assert any(r["kind"] == "job_exit" for r in records)
    assert any(
        r["kind"] == "context_compressed"
        and r["payload"].get("fact_anchor_bytes", 0) > 0
        for r in records
    )
    assert not any(r["kind"] == "parse_fallback" for r in records)

    status_data = _status_json(root, capsys)
    assert status_data["guard_mode"] == "scope_guard"
    assert status_data["run_state"] == "closed"
    assert status_data["liveness"] == "gone"
    _verify_pass(root, capsys)

    capsys.readouterr()
    rc_replay = cli_main(["replay", str(root)])
    replay_out = capsys.readouterr().out
    assert rc_replay == 0
    assert "护栏拒绝:" in replay_out
    assert "198.51.100.9" in replay_out

    redacted = _export_report(root, tmp_path / "v040-sg-report.md", capsys, redact=True)
    assert "session_open denied 1" in redacted
    assert "TESTONLY-AdminPass!" not in redacted
    assert mask_secret("TESTONLY-AdminPass!") in redacted


def test_v040_release_journey_target_only_fallback_doctor_and_workbench(
    tmp_path, monkeypatch, capsys
):
    """v0.4.0 CLI target_only + --fallback-profile + doctor 分层 + 只读工作台旅程。

    串联覆盖：
    - R23-A: foam doctor --json 在 fake PATH/dpkg 下准确输出 executable_present/
      package_only/missing/unknown 与 cache="none"，且零缓存文件写入；
    - R21-A/C: 顶层 `-n -t` target_only 模式主后端可重试错误耗尽后单次切至预授权
      `--fallback-profile`（Claude 后端），明示目标端点与上下文外发，记录
      KIND_MODEL_CHANGED 且 Claude ReasoningDelta 仅哈希入链、零明文泄漏；
    - R31-AC03: target_only 下 session_open 零护栏介入；
    - R32-A: ffuf JSON 产物经 parse 自动入库；
    - R22-C / R17: extract_foam_run_record 提取成败同构脱敏记录，且 TUI
      TasksScreen -> TaskResultScreen 严格零写入只读浏览落盘发现。
    """
    import asyncio
    import sys

    import foam.agent.toolmap as toolmap
    from foam.agent.backends.base import (
        NetworkError,
        RateLimitError,
        ReasoningDelta,
        ServerError,
    )
    from foam.agent.loop import AgentLoop
    from foam.config import put_profile
    from foam.guard.audit import (
        KIND_MODEL_CHANGED,
        KIND_SESSION_OP,
        KIND_TARGET_DECLARED,
    )
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen
    from tests.e2e.lab import load_scenarios
    from tests.e2e.records import extract_foam_run_record
    from tests.test_cli import _TypedFakeBackend

    # 1) R23-A: doctor --json 分层探测与零缓存文件写入
    fake_bin = tmp_path / "r23_bin"
    fake_opt = tmp_path / "r23_opt"
    fake_bin.mkdir()
    fake_opt.mkdir()
    ffuf_bin = _write_v040_fixture_shim(fake_bin, "ffuf", "ffuf_json.json")
    assert ffuf_bin.is_file()
    fake_dpkg = fake_bin / "dpkg"
    fake_dpkg.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.write('ii  nuclei  3.3.0  arm64  nuclei package only\\n')\n",
        encoding="utf-8",
    )
    fake_dpkg.chmod(0o755)
    orig_path = os.environ.get("PATH", "")
    monkeypatch.setenv("PATH", f"{fake_bin}")
    monkeypatch.setattr(toolmap, "EXTRA_PROBE_DIRS", (str(fake_opt),))
    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-v040-doctor")
    monkeypatch.setenv("FOAM_LLM_BASE_URL", "http://127.0.0.1:18080/v1")

    home_before_doctor = _tree_snapshot(tmp_path)
    capsys.readouterr()
    rc_doc = cli_main(["doctor", "--json"])
    doc_out = capsys.readouterr().out
    assert rc_doc == 0, doc_out
    doc = json.loads(doc_out)
    assert doc["schema"] == "foam.doctor/1"
    inv = next(c for c in doc["checks"] if c["code"] == "tools.inventory")
    assert inv["status"] == "pass"
    assert inv["details"]["executable_present"] == 1
    assert inv["details"]["package_only"] == 1
    assert inv["details"]["unknown"] == 0
    assert inv["details"]["cache"] == "none"
    assert inv["details"]["version_probe"] == "not_probed"
    assert _tree_snapshot(tmp_path) == home_before_doctor

    # 恢复完整 PATH（保留 fake_bin 在前，使 ffuf 命中 fixture 且 python3/sh 可用）
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{orig_path}")

    # 2) R21-C + target_only + R31 + R32-A CLI headless 旅程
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
    engagements_dir = tmp_path / "engagements"
    engagements_dir.mkdir()
    workdir = engagements_dir / "v040-target-only-fallback"

    primary = _TypedFakeBackend(
        provider="openai_compat",
        model="k3",
        script=[
            ([Usage(4, 2)], NetworkError("net-1", provider="openai_compat")),
            (
                [Usage(4, 2)],
                RateLimitError("429-2", provider="openai_compat", retry_after=1.0),
            ),
            (
                [Usage(4, 2)],
                ServerError("503-3", provider="openai_compat", status_code=503),
            ),
            (
                [Usage(4, 2)],
                ServerError("503-4", provider="openai_compat", status_code=503),
            ),
        ],
    )
    private_thought = "TESTONLY-CLAUDE-PRIVATE-THOUGHT-NO-PLAINTEXT"

    async def _close_session_and_finish(messages):
        sid = _extract_session_id(messages)
        return [
            ToolCall("tc-to-close", "session_close", {"session_id": sid}),
            Usage(3, 2),
        ]

    fallback = _TypedFakeBackend(
        provider="claude",
        model="claude-sonnet-5",
        script=[
            [
                ReasoningDelta(private_thought),
                ToolCall(
                    "tc-to-ffuf",
                    "run_command",
                    {"command": "ffuf -u http://192.0.2.10:8080/FUZZ -of json"},
                ),
                ToolCall(
                    "tc-to-sess",
                    "session_open",
                    {"command": "printf '198.51.100.9 target_only_ok\\n'"},
                ),
                Usage(6, 4),
            ],
            _close_session_and_finish,
            [TextDelta("target_only 与预授权备用后端任务完成。"), Usage(4, 3)],
        ],
    )

    def _factory(ns):
        if getattr(ns, "is_fallback", False):
            return fallback
        return primary

    capsys.readouterr()
    rc_run = cli_main(
        [
            "-n",
            "-t",
            "192.0.2.10",
            "--instruction",
            "TESTONLY v0.4.0 target_only fallback 旅程",
            "--fallback-profile",
            "backup-claude",
            "--workdir",
            str(workdir),
            *LEGACY,
        ],
        backend_factory=_factory,
    )
    run_out = capsys.readouterr().out
    assert rc_run == 0
    assert primary.aclose_calls == 1
    assert fallback.aclose_calls == 1
    assert "已预授权备用 profile '@backup-claude'" in run_out
    assert "即将切换至已预授权 profile '@backup-claude'" in run_out
    assert "发送当前会话上下文" in run_out

    raw_audit = (workdir / "audit.jsonl").read_text(encoding="utf-8")
    assert private_thought not in raw_audit
    assert verify(workdir / "audit.jsonl")
    records = read_records(workdir / "audit.jsonl")
    assert any(r["kind"] == KIND_TARGET_DECLARED for r in records)
    mc_idx = next(i for i, r in enumerate(records) if r["kind"] == KIND_MODEL_CHANGED)
    assert records[mc_idx]["payload"]["reason"] == "fallback_retry_exhausted"
    claude_idx = next(
        i
        for i, r in enumerate(records)
        if r["kind"] == "llm_exchange_meta"
        and r["payload"].get("provider") == "claude"
    )
    assert mc_idx < claude_idx
    assert records[claude_idx]["payload"]["reasoning_sha256"] == (
        hashlib.sha256(private_thought.encode("utf-8")).hexdigest()
    )
    # R31-AC03: target_only 下 session_open 零护栏拦截
    session_opens = [
        r["payload"]
        for r in records
        if r["kind"] == KIND_SESSION_OP and r["payload"].get("op") == "session_open"
    ]
    assert len(session_opens) == 1
    assert session_opens[0]["outcome"] == "ok"
    assert not any(
        r["kind"] == KIND_SESSION_OP and r["payload"].get("outcome") == "denied"
        for r in records
    )
    finished = [r["payload"] for r in records if r["kind"] == "run_finished"]
    assert len(finished) == 1
    # 4*6 + 10 + 5 + 7 + 2(R35-B 结项门检测到未完成看板卡有界拦截一次)
    assert finished[0]["budget"]["measured_total_tokens"] == 48
    assert finished[0]["goal_status"] == "partial"

    status_data = _status_json(workdir, capsys)
    assert status_data["guard_mode"] == "target_only"
    assert status_data["run_state"] == "closed"
    assert status_data["liveness"] == "gone"
    _verify_pass(workdir, capsys)

    capsys.readouterr()
    rc_replay = cli_main(["replay", str(workdir)])
    replay_out = capsys.readouterr().out
    assert rc_replay == 0
    assert "[fallback]" in replay_out
    assert "backup-claude" in replay_out

    # R32-A + R22-C: ffuf 解析入库元信息与独立评测记录提取契约一致
    exec_metas = [r["payload"] for r in records if r["kind"] == KIND_EXEC_RESULT_META]
    assert any(
        m.get("parsed", {}).get("tool") == "ffuf"
        and m["parsed"]["facts_applied"]["hosts"] >= 1
        and m["parsed"]["facts_applied"]["ports"] >= 1
        for m in exec_metas
    )
    ffuf_hosts = query_findings_ro(workdir, category="hosts")
    assert ffuf_hosts.total >= 1
    assert any(item.host == "192.0.2.10" for item in ffuf_hosts.items)
    spec = load_scenarios()["modern-multitool"]
    eval_rec = extract_foam_run_record(
        workdir,
        spec,
        trial_index=1,
        git_sha="TESTONLY000",
        backend="openai_compat",
        model="k3",
    )
    assert eval_rec.schema_version == "r22.eval_record.v1"
    assert eval_rec.guard_mode == "target_only"
    assert eval_rec.verify_overall == "pass"

    # R15/R17: 严格只读 TUI 工作台浏览 ffuf 解析入库主机/端口，零写盘、零 LLM
    before = _tree_snapshot(workdir)

    async def _verify_ro_workbench() -> None:
        ro_app = TuiApp(
            TUIConfig(
                scope=None,
                scope_source="",
                backend=_ForbidLLMBackend(forbid_chat=True, forbid_probe=True),
                model_label="k3-v040",
                engagements_dir=engagements_dir,
                config_home=tmp_path,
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
                i for i, e in enumerate(ro_app.screen.entries) if e.root == workdir
            )
            await pilot.pause(0.05)
            await pilot.click("#btn-task-readonly")
            await wait_for(
                lambda: (
                    isinstance(ro_app.screen, TaskResultScreen)
                    and ro_app.screen.mounted_event.is_set()
                )
            )
            await pilot.press("3")
            await wait_for(
                lambda: "192.0.2.10"
                in str(ro_app.screen.query_one("#finding-detail", Static).render())
            )
            detail = str(ro_app.screen.query_one("#finding-detail", Static).render())
            assert "ID: host:1" in detail
            assert "192.0.2.10" in detail
            await pilot.press("escape")
            await wait_for(lambda: isinstance(ro_app.screen, TasksScreen))
            await ro_app.action_quit()

    asyncio.run(_verify_ro_workbench())
    assert _tree_snapshot(workdir) == before
