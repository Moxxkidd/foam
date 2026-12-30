"""R39 双主题在普通正文、卡片与面板上的可读性。"""

from pathlib import Path

from rich.style import Style
from textual.app import App
from textual.color import Color
from textual.widgets import Button, Input, Label, ListItem, ListView, Static, TextArea

import foam.tui
from foam.tui.theme import DARK, LIGHT, palette

STYLES = Path(foam.tui.__file__).with_name("styles.tcss")


def _luminance(color: Color) -> float:
    """sRGB 线性化后的相对亮度。"""

    def linear(channel: int) -> float:
        value = channel / 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    return (
        0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b)
    )


def _contrast(a: Color, b: Color) -> float:
    low, high = sorted((_luminance(a), _luminance(b)))
    return (high + 0.05) / (low + 0.05)


def test_semantic_text_contrast_on_all_surfaces():
    assert DARK.name == "foam-dark" and DARK.dark
    assert LIGHT.name == "foam-light" and not LIGHT.dark
    assert DARK.background == "#0d1117"
    assert LIGHT.background == "#ffffff"
    for theme in (DARK, LIGHT):
        colors = theme.to_color_system().generate()
        surfaces = {colors[key] for key in ("background", "surface", "panel")}
        assert len(surfaces) == 3
        for role in (
            "foreground", "foreground-muted", "primary", "secondary", "accent",
            "success", "warning", "error",
        ):
            ink = Color.parse(colors[role])
            assert ink.a == 1
            for surface in surfaces:
                ratio = _contrast(ink, Color.parse(surface))
                assert ratio >= 4.5, (theme.name, role, surface, ratio)


def test_input_borders_and_scrollbars_are_visible_against_their_surfaces():
    for theme in (DARK, LIGHT):
        colors = theme.to_color_system().generate()
        for role, base in (
            ("border-blurred", "surface"),
            ("scrollbar", "scrollbar-background"),
        ):
            ratio = _contrast(Color.parse(colors[role]), Color.parse(colors[base]))
            assert ratio >= 3, (theme.name, role, ratio)


def _app():
    app = App(css_path=STYLES)
    app.register_theme(DARK)
    app.register_theme(LIGHT)
    return app


async def test_rich_palette_tracks_app_and_is_local_to_its_context():
    assert palette() is DARK
    app = _app()
    async with app.run_test():
        app.theme = DARK.name
        assert palette() is DARK
        app.theme = LIGHT.name
        assert palette() is LIGHT
    assert palette() is DARK


async def test_semantic_css_tracks_theme_changes_on_existing_widgets():
    app = _app()
    notices = {
        "ok": "success", "fail": "error", "warn": "warning",
        "phase": "primary", "blue": "secondary",
    }
    async with app.run_test() as pilot:
        await app.mount(
            Static(id="welcome-banner"),
            Static(id="killbar"),
            Static(id="tasks-warnings"),
            *(Static(classes=f"notice {kind}") for kind in notices),
        )
        for current in (LIGHT, DARK):
            app.theme = current.name
            await pilot.pause()
            assert app.screen.styles.background == Color.parse(current.background)
            banner = app.query_one("#welcome-banner")
            assert banner.styles.background == Color.parse(current.surface)
            for kind, role in notices.items():
                ink = app.query_one(f".notice.{kind}").styles.color
                # Textual 生成 CSS 时经过色彩空间转换，通道可能取整。
                assert ink == Color.parse(app.theme_variables[role])
            for selector in ("#tasks-warnings", "#killbar"):
                styles = app.query_one(selector).styles
                paper = app.screen.styles.background + styles.background
                assert _contrast(styles.color, paper) >= 4.5


def _assert_readable(style: Style):
    assert style.color and style.bgcolor
    ink = Color.from_rich_color(style.color)
    paper = Color.from_rich_color(style.bgcolor)
    assert _contrast(ink, paper) >= 4.5, str(style)


async def test_prompt_hints_cursor_and_selection_contrast():
    app = _app()
    async with app.run_test() as pilot:
        prompt = TextArea(id="input")
        callsign = Input(id="callsign")
        await app.mount(prompt, callsign)
        for current in (LIGHT, DARK):
            app.theme = current.name
            for field, prefix in ((prompt, "text-area"), (callsign, "input")):
                field.focus()
                await pilot.pause()
                for part in ("placeholder", "cursor", "selection"):
                    _assert_readable(field.get_component_rich_style(f"{prefix}--{part}"))


async def test_selected_controls_keep_text_and_keyboard_focus_visible():
    app = _app()
    async with app.run_test() as pilot:
        active = Button("当前", classes="compact-btn active")
        primary = Button("确定", variant="primary")
        row = ListItem(Label("选中"))
        choices = ListView(row, id="tasks-list")
        await app.mount(active, primary, choices)
        for current in (LIGHT, DARK):
            app.theme = current.name
            for button in (active, primary):
                button.focus()
                await pilot.pause()
                _assert_readable(button.rich_style)
                assert button.rich_style.underline
            choices.focus()
            await pilot.pause()
            _assert_readable(row.rich_style)
            assert row.rich_style.bold
            assert choices.styles.border_top[1] == Color.parse(current.primary)
