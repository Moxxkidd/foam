"""R19 输入、导航、80/110/160 响应式布局与配置脱敏测试。

覆盖 docs/items/R19.md §4–§5：
- test_multiline_paste_requires_explicit_submit (R19-A / R19-AC01, AC02, AC04)
- test_keyboard_navigation_focus_and_security_shortcuts (R19-B / AC04, AC05, AC06)
- test_responsive_80_110_160_and_non_color_status (R19-B / AC06, AC07, AC08)
- test_callsign_audit_notice_and_config_excludes_history_and_secrets (R19-C 自动化)
"""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

import pytest
from textual import events
from textual.widgets import Button, Static

from foam.agent.backends.base import (
    ConnectionProbeResult,
    LLMBackend,
    TextDelta,
    Usage,
)
from foam.config import load_config, put_profile, save_config
from foam.tui import TuiApp, TUIConfig
from foam.tui.widgets import (
    InputDock,
    ModelPickerCard,
    ScopeConfirmCard,
)
from tests.test_tui import (
    enter_main,
    notices_containing,
    wait_for,
)


class _RoutedR19Backend(LLMBackend):
    provider = "fake-r19"

    def __init__(self, *, scope_json: str = '{"rules": ["127.0.0.0/8"]}') -> None:
        self.scope_json = scope_json
        self.chat_calls: list[list[Any]] = []
        self.probe_calls = 0
        self.aclose_calls = 0

    @property
    def chat_count(self) -> int:
        return len(self.chat_calls)

    async def aclose(self) -> None:
        self.aclose_calls += 1

    async def probe_connection(self) -> ConnectionProbeResult:
        self.probe_calls += 1
        return ConnectionProbeResult(
            status="verified", detail="ok", models=("k3-r19",)
        )

    def chat(self, messages, tools=None):
        snapshot = list(messages)
        self.chat_calls.append(snapshot)
        is_compiler = (
            tools is None
            and snapshot
            and "JSON" in str(snapshot[0].content or "")
            and "rules" in str(snapshot[0].content or "")
        )

        async def _gen():
            if is_compiler:
                yield TextDelta(self.scope_json)
                yield Usage(4, 2)
            else:
                yield TextDelta("已接收并完成多行核查。")
                yield Usage(5, 3)

        return _gen()


def _in_viewport(widget, width: int, height: int) -> None:
    region = widget.region
    assert region.width > 0 and region.height > 0, (widget.id, region)
    assert region.x >= 0 and region.right <= width, (widget.id, region, width)
    assert region.y >= 0 and region.bottom <= height, (widget.id, region, height)


# ---------------------------------------------------------------------------
# R19-A · test_multiline_paste_requires_explicit_submit
# ---------------------------------------------------------------------------


async def test_multiline_paste_requires_explicit_submit(tmp_path: Path) -> None:
    """CJK/长文本/斜杠多行粘贴不误提交;Ctrl+J 换行、Esc 取消、Ctrl+R 恢复、内存历史。"""
    # 1) MainScreen 多行输入、粘贴保护、取消/恢复、Ctrl+Z 与内存历史导航
    backend = _RoutedR19Backend()
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_main",
            config_home=tmp_path / "home_main",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    pasted = "/kill\r\n/finish\n请核查 192.0.2.10 的中文多行任务：" + ("长段内容" * 35)
    expected_norm = pasted.replace("\r\n", "\n").replace("\r", "\n")

    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        main = await enter_main(app, pilot)
        box = main.input_dock.input_box
        box.focus()

        # 粘贴包含斜杠命令、CRLF、中文与长文本：只插入一次且绝不提交或触发斜杠命令
        app.post_message(events.Paste(pasted))
        await wait_for(lambda: box.value == expected_norm)
        await pilot.pause(0.1)
        assert box.value.count("请核查 192.0.2.10") == 1
        assert backend.chat_count == 0
        assert app.run_handle is None
        assert not main.kill_armed
        hint = str(main.query_one("#input-hint", Static).render())
        assert "Enter" in hint and "未发送" in hint

        # Ctrl+J 与 Shift+Enter 仅插入换行，不提交
        await pilot.press("ctrl+j")
        await pilot.press(*"tail-line")
        await pilot.press("shift+enter")
        await pilot.press(*"end")
        expected_multiline = expected_norm + "\ntail-line\nend"
        assert box.value == expected_multiline
        assert backend.chat_count == 0

        # Esc 取消草稿并支持 Ctrl+R 恢复（同时允许 Ctrl+Z 撤销）
        await pilot.press("escape")
        await wait_for(lambda: box.value == "")
        assert backend.chat_count == 0
        hint_cancelled = str(main.query_one("#input-hint", Static).render())
        assert "Ctrl+R" in hint_cancelled

        await pilot.press("ctrl+r")
        await wait_for(lambda: box.value == expected_multiline)
        await pilot.press("ctrl+z")
        await wait_for(lambda: box.value == "")
        await pilot.press("ctrl+r")
        await wait_for(lambda: box.value == expected_multiline)

        # 显式 Enter 提交多行带斜杠文本 -> 作为 objective 发送而非误判未知命令
        await pilot.press("enter")
        await wait_for(
            lambda: (
                app.active_loop is not None
                and app.active_loop._rounds >= 1
                and app.active_loop.status == "idle"
            )
        )
        assert backend.chat_count == 1
        assert expected_multiline in str(backend.chat_calls[0][1].content)
        assert notices_containing(main, "未知命令") == []

        # 再发第二条命令与插话验证内存历史导航
        await pilot.press(*"second-round")
        await pilot.press("enter")
        await wait_for(lambda: backend.chat_count >= 2)
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )

        # 空框下输入未发草稿前缀，Up 浏览历史并 Down 恢复当前草稿
        await pilot.press(*"wip-draft")
        await pilot.press("ctrl+j")
        await pilot.press(*"line2")
        # 中间行仅移动光标而不切换历史；首行 Up 切历史
        await pilot.press("up")
        await pilot.pause(0.03)
        assert "wip-draft" in box.value and "line2" in box.value
        await pilot.press("up")
        await wait_for(lambda: box.value == "second-round")
        await pilot.press("up")
        await wait_for(lambda: box.value == expected_multiline)
        await pilot.press("down")
        await wait_for(lambda: box.value == "second-round")
        await pilot.press("down")
        await wait_for(lambda: box.value == "wip-draft\nline2")

    # 2) LandingScreen #landing-input 同样支持粘贴保护、多行、取消与恢复
    landing_backend = _RoutedR19Backend()
    app2 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=landing_backend,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_landing",
            config_home=tmp_path / "home_landing",
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app2.run_test(headless=True, size=(110, 36)) as pilot:
        from foam.tui.app import LandingScreen, MainScreen

        await wait_for(lambda: isinstance(app2.screen, LandingScreen))
        screen = app2.screen
        l_box = screen.query_one("#landing-input")
        l_box.focus()

        app2.post_message(events.Paste("/model\n第二行中文 target"))
        await wait_for(lambda: l_box.value == "/model\n第二行中文 target")
        await pilot.pause(0.1)
        assert isinstance(app2.screen, LandingScreen)
        assert landing_backend.chat_count == 0
        assert len(screen.query(ModelPickerCard)) == 0

        await pilot.press("escape")
        await wait_for(lambda: l_box.value == "")
        await pilot.press("ctrl+r")
        await wait_for(lambda: l_box.value == "/model\n第二行中文 target")
        await pilot.press("ctrl+j")
        await pilot.press(*"127.0.0.1")
        expected_landing = "/model\n第二行中文 target\n127.0.0.1"
        assert l_box.value == expected_landing

        await pilot.press("enter")
        await wait_for(lambda: isinstance(app2.screen, MainScreen))
        await wait_for(
            lambda: (
                app2.active_loop is not None
                and app2.active_loop._rounds >= 1
                and app2.active_loop.status == "idle"
            )
        )
        assert expected_landing in str(landing_backend.chat_calls[0][1].content)


# ---------------------------------------------------------------------------
# R19-B · test_keyboard_navigation_focus_and_security_shortcuts
# ---------------------------------------------------------------------------


async def test_keyboard_navigation_focus_and_security_shortcuts(
    tmp_path: Path,
) -> None:
    """Tab/Shift-Tab/Enter/Esc/补全/弹窗焦点流转，且 Ctrl-C/Ctrl-X 不被输入框吞掉。"""
    backend = _RoutedR19Backend()
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng",
            config_home=tmp_path / "home",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        main = await enter_main(app, pilot)
        dock = main.query_one("#inputdock", InputDock)
        box = dock.input_box

        # 1) 补全弹层 + Tab/Esc 焦点流转（Esc 仅关弹层，不清空命令草稿）
        await pilot.press(*"/sta")
        await wait_for(lambda: dock.popup_visible)
        await pilot.press("escape")
        await wait_for(lambda: not dock.popup_visible)
        assert box.value == "/sta"
        await pilot.press("escape")
        await wait_for(lambda: box.value == "")

        # 无补全时 Tab/Shift+Tab 从多行框切走并可返回，不插入 \t
        await pilot.press(*"draft-text")
        await pilot.press("tab")
        await wait_for(lambda: main.focused is not box)
        assert "\t" not in box.value
        await pilot.press("escape")
        await wait_for(lambda: box.value == "draft-text" or main.focused is box)
        # 确保再按 escape 清理后可回到输入框
        box.focus()
        await pilot.press("escape")
        await wait_for(lambda: box.value == "")

        # 2) /model 弹窗键盘 Tab / Shift+Tab / Esc 取消与归还焦点
        await pilot.press(*"/model")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 1)
        await pilot.press("tab")
        await pilot.press("shift+tab")
        await pilot.press("escape")
        await wait_for(lambda: len(main.narrative.query(ModelPickerCard)) == 0)
        assert main.focused is box

        # 3) 启动任务进入 idle，验证 ScopeConfirmCard Esc 取消 + Ctrl-C/X 不被吞
        await pilot.press(*"check localhost")
        await pilot.press("enter")
        await wait_for(
            lambda: (
                app.active_loop is not None
                and app.active_loop._rounds >= 1
                and app.active_loop.status == "idle"
            )
        )

        # /scope 仪式卡用 Tab/Shift+Tab 导航并用 Esc 取消
        await pilot.press(*"/scope only 127.0.0.0/8")
        await pilot.press("enter")
        await wait_for(lambda: len(main.narrative.query(ScopeConfirmCard)) == 1)
        card = main.narrative.query_one(ScopeConfirmCard)
        await wait_for(
            lambda: not card.query_one("#scope-confirm", Button).disabled
        )
        await pilot.press("tab")
        await pilot.press("shift+tab")
        await pilot.press("escape")
        await wait_for(lambda: len(main.narrative.query(ScopeConfirmCard)) == 0)

        # 聚焦在多行框且选中全部文本时，Ctrl-C 必须武装 killbar（绝不被复制吞掉）
        box.focus()
        app.post_message(events.Paste("multi-line\nselected-content"))
        await wait_for(lambda: box.value == "multi-line\nselected-content")
        box.select_all()
        await pilot.press("ctrl+c")
        await wait_for(lambda: main.kill_armed and main.killbar.display)
        # Esc 仅解除 kill 武装，不清空草稿
        await pilot.press("escape")
        await wait_for(lambda: not main.kill_armed and not main.killbar.display)
        assert box.value == "multi-line\nselected-content"

        # 连续两次 Ctrl-X 必须触发 kill（绝不被剪切吞掉）
        await pilot.press("ctrl+x")
        await wait_for(lambda: main.kill_armed)
        await pilot.press("ctrl+x")
        await wait_for(
            lambda: app._final_result is not None
            and app._final_result.status == "killed"
        )


# ---------------------------------------------------------------------------
# R19-B · test_responsive_80_110_160_and_non_color_status
# ---------------------------------------------------------------------------


async def _verify_width_journey(
    tmp_path: Path, width: int, height: int, theme: str
) -> None:
    from foam.tui.app import LandingScreen, MainScreen
    from foam.tui.screens.tasks import TaskResultScreen, TasksScreen

    backend = _RoutedR19Backend()
    sub = tmp_path / f"w{width}"
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=backend,
            model_label="k3-r19",
            targets=("127.0.0.1",),
            engagements_dir=sub / "engagements",
            config_home=sub / "home",
            theme=theme,
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app.run_test(headless=True, size=(width, height)) as pilot:
        await wait_for(lambda: isinstance(app.screen, LandingScreen))
        landing = app.screen
        assert app.theme == f"foam-{theme}"
        await wait_for(lambda: backend.probe_calls >= 1)
        await pilot.pause(0.05)

        for sel in (
            "#landing-logo",
            "#landing-card",
            "#landing-input",
            "#landing-footer",
        ):
            _in_viewport(landing.query_one(sel), width, height)
        probe_txt = str(landing.query_one("#landing-probe", Static).render())
        model_txt = str(landing.query_one("#landing-model", Static).render())
        assert "✓" in probe_txt
        assert "Model connection verified" in probe_txt
        assert "k3-r19" in model_txt

        # 无鼠标键盘提交进入 MainScreen
        await pilot.press(*f"scan {width} col lab")
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app.screen, MainScreen))
        main = app._main
        await wait_for(
            lambda: (
                main is not None
                and main.mounted_event.is_set()
                and app.active_loop is not None
                and app.active_loop.status == "idle"
            )
        )
        assert main is not None

        # 80 列隐藏侧栏，110/160 列显示侧栏；F2 可切换
        expect_sidebar = width >= 110
        assert main.sidebar.display is expect_sidebar
        if width == 80:
            await pilot.press("f2")
            await wait_for(lambda: main.sidebar.display)
            await pilot.press("f2")
            await wait_for(lambda: not main.sidebar.display)

        for sel in ("#statusbar", "#inputdock", "#input"):
            _in_viewport(main.query_one(sel), width, height)
        sb_badge = str(main.query_one("#sb-right", Static).render())
        assert any(mark in sb_badge for mark in ("○", "●", "✓", "■", "⏳", "⏸"))

        # /findings 进入 TaskResultScreen 检查工具栏与返回按钮全在视口内
        await pilot.press(*"/findings")
        await pilot.press("enter")
        await wait_for(
            lambda: isinstance(app.screen, TaskResultScreen)
            and app.screen.mounted_event.is_set()
        )
        res_screen = app.screen
        assert res_screen.styles.background.hex.lower() == app.current_theme.background
        for sel in (
            "#result-banner",
            "#findings-cat-row",
            "#findings-filter-row",
            "#findings-pager",
            "#btn-result-back",
        ):
            _in_viewport(res_screen.query_one(sel), width, height)
        await pilot.press("escape")
        await wait_for(lambda: app.screen is main)

        # /finish 正常结束并在 80/110/160 下检查终态摘要条
        await pilot.press(*"/finish ok")
        await pilot.press("enter")
        await wait_for(lambda: app._final_result is not None)
        await wait_for(lambda: main.terminal_bar.display)
        for sel in (
            "#terminal-bar",
            "#btn-terminal-result",
            "#btn-terminal-tasks",
        ):
            _in_viewport(main.query_one(sel), width, height)

        # /tasks 界面下 5 个按钮均须在视口内且可见
        await pilot.press(*"/tasks")
        await pilot.press("enter")
        await wait_for(
            lambda: isinstance(app.screen, TasksScreen)
            and app.screen.mounted_event.is_set()
        )
        tasks_screen = app.screen
        assert (
            tasks_screen.styles.background.hex.lower() == app.current_theme.background
        )
        for sel in (
            "#tasks-header",
            "#btn-task-new",
            "#btn-task-resume",
            "#btn-task-readonly",
            "#btn-task-refresh",
            "#btn-task-back",
        ):
            _in_viewport(tasks_screen.query_one(sel), width, height)
        await pilot.press("escape")
        await wait_for(lambda: app.screen is main)


@pytest.mark.parametrize("theme", ["dark", "light"])
async def test_responsive_80_110_160_and_non_color_status(
    tmp_path: Path, theme: str
) -> None:
    """80/110/160 列无鼠标完成全流程，全部按钮/卡片可见不越界且状态不止靠颜色。"""
    for width, height in ((80, 30), (110, 36), (160, 45)):
        await _verify_width_journey(tmp_path, width, height, theme)


# ---------------------------------------------------------------------------
# R19-C · test_callsign_audit_notice_and_config_excludes_history_and_secrets
# ---------------------------------------------------------------------------


async def test_callsign_audit_notice_and_config_excludes_history_and_secrets(
    tmp_path: Path, monkeypatch
) -> None:
    """/status、/help、WelcomeScreen 明示呼号审计用途，且共享配置不含历史与凭证。"""
    from foam.tui.app import WelcomeScreen

    monkeypatch.setenv("FOAM_LLM_API_KEY", "sk-TESTONLY-ENV-GUARD")
    home_dir = tmp_path / "home"

    # 1) require_welcome=False（默认）：/status 与 /help 说明呼号用途且历史不落盘
    app = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_RoutedR19Backend(),
            model_label="k3-r19",
            operator="nightowl",
            engagements_dir=tmp_path / "engagements",
            config_home=home_dir,
            wait_on_finish=True,
            show_landing=False,
        )
    )
    secret_prompt = "check http://127.0.0.1 token=TESTONLY-HISTORY-SECRET-999"
    async with app.run_test(headless=True, size=(120, 38)) as pilot:
        main = await enter_main(app, pilot)
        await pilot.press(*"/help")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "Ctrl+J") != [])
        help_txt = notices_containing(main, "Ctrl+J")[-1].content
        assert "Enter" in help_txt and "Ctrl+R" in help_txt
        assert "不写入共享配置" in help_txt
        assert "审计" in help_txt and "呼号" in help_txt

        await pilot.press(*"/status")
        await pilot.press("enter")
        await wait_for(lambda: notices_containing(main, "呼号 nightowl") != [])
        status_txt = notices_containing(main, "呼号 nightowl")[-1].content
        assert "审计" in status_txt

        # 发送包含敏感字符串的历史输入（仅存会话内存）
        app.post_message(events.Paste(secret_prompt))
        await wait_for(lambda: main.input_dock.input_box.value == secret_prompt)
        await pilot.press("enter")
        await wait_for(
            lambda: app.active_loop is not None and app.active_loop.status == "idle"
        )

    # save_config 与 put_profile 过滤顶层/profile 历史键、api_key 与含凭证 URL
    save_config(
        home_dir,
        {
            "input_history": [secret_prompt],
            "draft": "TESTONLY-TOP-DRAFT-SECRET",
        },
    )
    put_profile(
        home_dir,
        "lab",
        {
            "backend": "openai_compat",
            "model": "k3-r19",
            "base_url": "https://user:TESTONLY-URL-PASS@example.com/v1?api_key=TESTONLY-Q",
            "api_key": "sk-TESTONLY-CHAT-CRED",
            "history": [secret_prompt],
            "input_history": [secret_prompt],
            "chat_history": ["TESTONLY-HISTORY-SECRET-999"],
        },
    )
    cfg_file = home_dir / ".foam" / "config.json"
    assert cfg_file.is_file()
    assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600
    raw_json = cfg_file.read_text(encoding="utf-8")
    assert "TESTONLY-HISTORY-SECRET-999" not in raw_json
    assert "TESTONLY-CHAT-CRED" not in raw_json
    assert "TESTONLY-URL-PASS" not in raw_json
    assert "TESTONLY-Q" not in raw_json
    assert "input_history" not in raw_json
    assert "chat_history" not in raw_json
    assert "TESTONLY-TOP-DRAFT-SECRET" not in raw_json
    parsed = load_config(home_dir)
    assert "history" not in parsed["profiles"]["lab"]

    # 2) require_welcome=True 显式路径同样保留非阻塞呼号审计说明
    app_welcome = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=_RoutedR19Backend(),
            model_label="k3-r19",
            require_welcome=True,
            engagements_dir=tmp_path / "eng_w",
            config_home=tmp_path / "home_w",
        )
    )
    async with app_welcome.run_test(headless=True, size=(100, 32)):
        await wait_for(lambda: isinstance(app_welcome.screen, WelcomeScreen))
        hint_w = str(app_welcome.screen.query_one("#wm-redline", Static).render())
        assert "审计" in hint_w


# ---------------------------------------------------------------------------
# /exit 与 Ctrl-D 退出快捷键回归（规避 VS Code Ctrl-Q 冲突）
# ---------------------------------------------------------------------------


async def test_exit_command_and_ctrl_d_quit_shortcuts(tmp_path: Path) -> None:
    """/exit 与 Ctrl-D 支持全屏退出且不被输入框 delete_right 吞掉。"""
    import asyncio

    from foam.agent.backends.base import ToolCall
    from foam.tui.app import _PLACEHOLDER_ENDED, LandingScreen
    from tests.test_tui import ScriptedBackend

    # 1) LandingScreen: 输入框有文本聚焦时按 Ctrl+D 正常关闭后端并退出
    b_land_ctrl_d = _RoutedR19Backend()
    app_land1 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=b_land_ctrl_d,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_l1",
            config_home=tmp_path / "home_l1",
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app_land1.run_test(headless=True, size=(100, 32)) as pilot:
        await wait_for(lambda: isinstance(app_land1.screen, LandingScreen))
        l_box = app_land1.screen.query_one("#landing-input")
        l_box.focus()
        await pilot.press(*"draft")
        await pilot.press("ctrl+d")
        await wait_for(lambda: not app_land1.is_running)
    assert b_land_ctrl_d.aclose_calls == 1
    assert app_land1._exit_code() == 0
    assert app_land1.return_value == 0

    # 2) LandingScreen: 多行粘贴 "/exit\n不退出" 不退出；显式提交 "/exit" 退出
    b_land_cmd = _RoutedR19Backend()
    app_land2 = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=b_land_cmd,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_l2",
            config_home=tmp_path / "home_l2",
            wait_on_finish=True,
            show_landing=True,
        )
    )
    async with app_land2.run_test(headless=True, size=(100, 32)) as pilot:
        await wait_for(lambda: isinstance(app_land2.screen, LandingScreen))
        l_box = app_land2.screen.query_one("#landing-input")
        l_box.focus()
        app_land2.post_message(events.Paste("/exit\n不退出"))
        await wait_for(lambda: l_box.value == "/exit\n不退出")
        await pilot.pause(0.1)
        assert app_land2.is_running
        assert isinstance(app_land2.screen, LandingScreen)

        await pilot.press("escape")
        await wait_for(lambda: l_box.value == "")
        await pilot.press(*"/exit")
        await pilot.press("enter")
        await wait_for(lambda: not app_land2.is_running)
    assert b_land_cmd.chat_count == 0
    assert b_land_cmd.aclose_calls == 1
    assert app_land2._exit_code() == 0
    assert app_land2.return_value == 0

    # 3) MainScreen: 终态 /status /help /exit（支持 wait_on_finish=False 后终态 /exit）
    b_main_end = _RoutedR19Backend()
    app_end = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=b_main_end,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_end",
            config_home=tmp_path / "home_end",
            wait_on_finish=False,
            show_landing=False,
        )
    )
    async with app_end.run_test(headless=True, size=(110, 36)) as pilot:
        main = await enter_main(app_end, pilot)
        app_end.submit_text("/help")
        await wait_for(lambda: notices_containing(main, "Ctrl-D") != [])
        help_txt = notices_containing(main, "Ctrl-D")[-1].content
        assert "/exit" in help_txt

        app_end.submit_text("完成单轮即终态")
        assert "Ctrl-D" in _PLACEHOLDER_ENDED and "/exit" in _PLACEHOLDER_ENDED
        await wait_for(
            lambda: (
                app_end._final_result is not None
                and app_end.runtime_closed
                and main.input_dock.input_box.placeholder == _PLACEHOLDER_ENDED
            )
        )
        assert main.input_dock.input_box.placeholder == _PLACEHOLDER_ENDED

        app_end.submit_text("/exit")
        await wait_for(lambda: not app_end.is_running)
    assert b_main_end.aclose_calls == 1
    assert app_end._exit_code() == 0
    assert app_end.return_value == 0

    # 4) MainScreen 运行期: 首字符按 Delete 仍向右删字，按 Ctrl-D 杀任务退出
    stuck_started = asyncio.Event()
    stuck_release = asyncio.Event()

    async def _blocking_turn(_messages):
        stuck_started.set()
        await stuck_release.wait()
        return [ToolCall("t1", "run_command", {"command": "echo done"}), Usage(1, 1)]

    b_run = ScriptedBackend([_blocking_turn])
    app_run = TuiApp(
        TUIConfig(
            scope=None,
            scope_source="",
            backend=b_run,
            model_label="k3-r19",
            engagements_dir=tmp_path / "eng_run",
            config_home=tmp_path / "home_run",
            wait_on_finish=True,
            show_landing=False,
        )
    )
    async with app_run.run_test(headless=True, size=(110, 36)) as pilot:
        main = await enter_main(app_run, pilot)
        app_run.submit_text("长耗时运行测试")
        await wait_for(lambda: stuck_started.is_set())

        box = main.input_dock.input_box
        box.focus()
        await pilot.press(*"abc")
        await wait_for(lambda: box.value == "abc")
        await pilot.press("home")
        await pilot.press("delete")
        await wait_for(lambda: box.value == "bc")

        # 光标处于首字符时 ctrl+d 必须触发退出而非删除 "b"
        await pilot.press("ctrl+d")
        await wait_for(lambda: not app_run.is_running)
        assert box.value == "bc"
    stuck_release.set()
    assert app_run._final_result is not None
    assert app_run._final_result.status == "killed"
    assert app_run._exit_code() == 130
    assert app_run.return_value == 130
    assert b_run.aclose_calls == 1
