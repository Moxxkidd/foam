"""明暗主题共用的语义色。TCSS 与 Rich 均从原生 Theme 取色。"""

from rich.style import Style
from rich.text import Span, Text
from textual import active_app
from textual.theme import Theme

DARK = Theme(
    name="foam-dark",
    dark=True,
    background="#0d1117",
    surface="#161b22",
    panel="#21262d",
    foreground="#e6edf3",
    primary="#56d4dd",
    secondary="#58a6ff",
    accent="#38bdf8",
    success="#3fb950",
    warning="#d29922",
    error="#f85149",
    variables={
        "background-darken-1": "#090d12",
        "foreground-muted": "#8b949e",
        "border-blurred": "#647180",
        "scrollbar": "#647180",
        "scrollbar-hover": "#8b949e",
        "input-selection-background": "#255965",
    },
)

LIGHT = Theme(
    name="foam-light",
    dark=False,
    background="#ffffff",
    surface="#f6f8fa",
    panel="#eaeef2",
    foreground="#1f2328",
    primary="#00626b",
    secondary="#075ab1",
    accent="#006394",
    success="#146c2e",
    warning="#835500",
    error="#ab251e",
    variables={
        "background-darken-1": "#f2f5f8",
        "foreground-muted": "#59636e",
        "border-blurred": "#788390",
        "scrollbar": "#788390",
        "scrollbar-hover": "#59636e",
        "input-selection-background": "#acd9df",
    },
)


def palette() -> Theme:
    """按当前应用上下文为 Rich 取色。独立渲染沿用深色。"""
    app = active_app.get(None)
    return DARK if app is None or app.current_theme.dark else LIGHT


def themed_text(text: Text) -> Text:
    """把状态投影的 Rich 色名映射到主题。只替换样式，保留原文与强调。"""
    colors = palette()
    inks = {
        "dim": colors.variables["foreground-muted"],
        "cyan": colors.primary,
        "blue": colors.secondary,
        "green": colors.success,
        "yellow": colors.warning,
        "red": colors.error,
    }

    def resolve(style: str | Style) -> str | Style:
        if isinstance(style, Style):
            return style
        return " ".join(inks.get(word, word) for word in style.split())

    result = text.copy()
    result.style = resolve(text.style)
    result.spans = [Span(s.start, s.end, resolve(s.style)) for s in text.spans]
    return result
