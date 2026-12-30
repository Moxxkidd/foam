"""R39 主题选择、命令与实际挂载的显示效果。"""

import json
import stat

import pytest

from foam import cli
from foam.tui import app as tui
from tests.test_tui import ScriptedBackend, notices_containing, wait_for


@pytest.mark.parametrize("prefix", [[], ["tui"]])
def test_theme_cli_preserves_explicit_auto(prefix, tmp_path, monkeypatch):
    """显式 auto 同样是覆盖选项，两个入口的未指定值都必须保留为空。"""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cli, "_build_backend", lambda args: ScriptedBackend())
    received = []
    monkeypatch.setattr(tui, "run_tui", lambda cfg: received.append(cfg.theme) or 0)
    for choice in ("auto", "light", "dark", None):
        flags = ["--theme", choice] if choice else []
        assert cli.main([*prefix, *flags]) == 0
        assert received[-1] == choice
    with pytest.raises(SystemExit) as exc:
        cli.main([*prefix, "--theme", "invalid"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "option,env,saved,bg,expected",
    [
        ("auto", "dark", "dark", "0;15", "foam-light"),
        ("dark", "light", "light", "0;15", "foam-dark"),
        (None, "light", "dark", "15;0", "foam-light"),
        (None, "auto", "light", "15;0", "foam-dark"),
        (None, None, "light", "15;0", "foam-light"),
        (None, "invalid", "light", "15;0", "foam-light"),
        (None, None, None, "0;15", "foam-light"),
        (None, None, {}, "", "foam-dark"),
    ],
)
async def test_theme_startup(option, env, saved, bg, expected, tmp_path, monkeypatch):
    """实际挂载前解析四级偏好，启动不写配置。"""

    monkeypatch.delenv("FOAM_THEME", raising=False)
    if env:
        monkeypatch.setenv("FOAM_THEME", env)
    monkeypatch.setenv("COLORFGBG", bg)
    config = tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=tmp_path, theme=option,
        show_landing=False,
    )
    path = tmp_path / "config.json"
    original = json.dumps({"theme": saved}) if saved is not None else None
    if original:
        path.write_text(original)
    app = tui.TuiApp(config)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert {"foam-light", "foam-dark"} <= app.available_themes.keys()
        assert app.theme == expected
        assert app.screen.styles.background.hex.lower() == app.current_theme.background
        assert (path.read_text() if path.exists() else None) == original


async def test_theme_command_persists_only_choice(tmp_path, monkeypatch):
    """经输入框切换，裸命令只读，覆盖只限当前会话和保存的偏好。"""
    monkeypatch.setenv("FOAM_THEME", "light")
    monkeypatch.setenv("FOAM_LLM_API_KEY", "TESTONLY_NONE")
    monkeypatch.setenv("COLORFGBG", "0;15")
    directory = tmp_path / "custom"
    directory.mkdir()
    path = directory / "config.json"
    kept = {"operator": "TESTONLY", "profiles": {"demo": {"model": "TESTONLY"}}}
    original = json.dumps({**kept, "draft": "TESTONLY_DRAFT"})
    path.write_text(original)
    config = tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=directory, theme="dark",
        show_landing=False,
    )
    app = tui.TuiApp(config)
    async with app.run_test(size=(110, 36)) as pilot:
        main = app.screen
        await pilot.press(*"/theme", "enter")
        assert notices_containing(main, "foam-dark")
        assert notices_containing(main, "--theme")
        await pilot.press(*"/theme TESTONLY_NONE", "enter")
        assert notices_containing(main, "用法")
        assert not notices_containing(main, "TESTONLY_NONE")
        assert app.theme == "foam-dark"
        assert path.read_text() == original

        for choice, effective in (
            ("light", "foam-light"), ("dark", "foam-dark"), ("auto", "foam-light")
        ):
            main.input_dock.input_box.value = f"/theme {choice}"
            await pilot.press("enter")
            await wait_for(lambda expected=effective: app.theme == expected)
            assert json.loads(path.read_text()) == {**kept, "theme": choice}
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            assert main.query_one("#input").has_focus
        main.input_dock.input_box.value = "/theme"
        await pilot.press("enter")
        status = notices_containing(main, "foam-light")[-1].content
        assert "auto" in status and "COLORFGBG" in status and "/theme" in status
        assert config.backend.chat_count == 0


async def test_landing_theme_preserves_frozen_frame_and_focus(tmp_path, monkeypatch):
    """停止动画，确保是热切触发原帧重绘且没有进入任务。"""
    from foam import __app_name__
    from foam.tui.banner import render_animated_wordmark

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("FOAM_THEME", raising=False)
    app = tui.TuiApp(tui.TUIConfig(None, "", ScriptedBackend(), theme="dark"))
    async with app.run_test(size=(80, 30)) as pilot:
        landing = app.screen
        logo = landing.query_one("#landing-logo")
        logo.stop_animation()
        field = landing.query_one("#landing-input")
        original = logo.content
        field.value = "/theme light"
        await pilot.press("enter")
        assert app.screen is landing and field.has_focus
        assert app.theme == "foam-light"
        assert logo.content.plain == original.plain
        assert logo.content.spans != original.spans
        assert logo.content == render_animated_wordmark(
            __app_name__, logo.frame, dark=False
        )
        assert app.current_theme.foreground in str(
            landing.query_one("#landing-model").content.spans
        )
        assert "已保存" in str(landing.query_one("#landing-probe").content)
        assert app.config.backend.chat_count == 0
    config = tmp_path / ".foam" / "config.json"
    assert json.loads(config.read_text()) == {"theme": "light"}
    app = tui.TuiApp(tui.TUIConfig(None, "", ScriptedBackend()))
    async with app.run_test() as pilot:
        assert app.theme == "foam-light"
        app.screen.query_one("#landing-input").value = "/theme"
        await pilot.press("enter")
        assert "config.json" in str(app.screen.query_one("#landing-probe").content)


async def test_welcome_wordmark_tracks_theme(tmp_path):
    """呼号门显示的五行字标也须响应异步到达的外观。"""
    app = tui.TuiApp(tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=tmp_path, theme="dark",
        require_welcome=True,
    ))
    async with app.run_test() as pilot:
        logo = app.screen.query_one("#wm-logo")
        original = logo.content
        assert original.plain.count("\n") == 4
        app.theme = "foam-light"
        await pilot.pause()
        assert logo.content.plain == original.plain
        assert logo.content.spans != original.spans
        assert app.current_theme.primary in logo.content.spans[0].style


async def test_theme_recolors_existing_rich_blocks(tmp_path):
    """已有折叠块、状态、侧栏与预算须同步改色且不丢文字标记。"""
    from foam.tui.widgets import ThinkingBlock

    app = tui.TuiApp(tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=tmp_path, theme="dark",
        show_landing=False,
    ))
    async with app.run_test(size=(160, 45)) as pilot:
        main = app.screen
        block = ThinkingBlock(done=True, text="TESTONLY [red]文本[/red]")
        await main.narrative.mount(block)
        main.statusbar.set_status("paused")
        main.sidebar.set_budget(80, 100)
        main.sidebar.set_jobs([{"status": "completed", "command": "TESTONLY"}])
        main.sidebar.set_sessions([{
            "status": "running", "command": "TESTONLY", "pending_events": True,
        }])
        main.execute_command("/theme light")
        await pilot.pause()
        assert app.theme == "foam-light"
        for selector, marker, role in (
            (".thinking-header", "▸", "primary"),
            ("#side-model", "fake-k3", "primary"),
            ("#side-budget", "80/100", "warning"),
            ("#side-jobs", "✓", "success"),
            ("#side-sessions", "⏳待输入", "warning"),
            ("#sb-right", "⏸ 已暂停", "warning"),
        ):
            text = main.query_one(selector).content
            assert marker in text.plain
            style = text.get_style_at_offset(app.console, text.plain.index(marker))
            assert style.color.name == getattr(app.current_theme, role), selector
        assert "[red]文本[/red]" in block.query_one(".thinking-header").content.plain


def test_launch_help_explains_theme_option(capsys):
    """默认入口的帮助也能找到主题参数。"""
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "--theme" in capsys.readouterr().out


async def test_theme_does_not_retain_removed_thinking_blocks(tmp_path):
    """不切换主题时，已被滚动窗口移除的块也能被回收。"""
    import gc
    import weakref

    from foam.tui.widgets import ThinkingBlock

    app = tui.TuiApp(tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=tmp_path, theme="dark",
        show_landing=False,
    ))
    async with app.run_test() as pilot:
        refs = []
        for _ in range(4):
            block = ThinkingBlock(done=True, text="TESTONLY")
            await app.screen.narrative.mount(block)
            refs.append(weakref.ref(block))
            await block.remove()
            del block
        await pilot.pause()
        gc.collect()
        # 消息泵可能仍在处理最后一次移除。
        assert all(ref() is None for ref in refs[:-1])


async def test_auto_theme_finishes_while_landing_is_switching(tmp_path, monkeypatch):
    """在新屏幕开始挂载前收到系统回复，不能访问尚不存在的状态控件。"""
    import asyncio

    probe = asyncio.Event()
    switching = asyncio.Event()
    proceed = asyncio.Event()

    async def delayed_appearance(*, headless):
        await probe.wait()
        return "light", "TESTONLY"

    monkeypatch.setattr(tui, "detect_appearance", delayed_appearance)
    app = tui.TuiApp(tui.TUIConfig(
        None, "", ScriptedBackend(), config_home=tmp_path, theme="dark",
    ))
    switch = app.switch_screen

    async def delayed_switch(screen):
        switching.set()
        await proceed.wait()
        await switch(screen)

    monkeypatch.setattr(app, "switch_screen", delayed_switch)
    async with app.run_test() as pilot:
        app.screen.query_one("#landing-input").value = "/theme auto"
        await pilot.press("enter")
        app.run_worker(app.launch_from_landing(""))
        await wait_for(switching.is_set)
        probe.set()
        await wait_for(lambda: app.theme == "foam-light")
        proceed.set()
        await wait_for(lambda: isinstance(app.screen, tui.MainScreen))
        await pilot.pause()
        assert notices_containing(app.screen, "已保存")
        assert json.loads((tmp_path / "config.json").read_text()) == {"theme": "auto"}
