"""R39 字标热切保持字形与动画相位，浅底也能看清波峰、阴影与气泡。"""

from rich.style import Style

from foam import __app_name__
from foam.tui.banner import render_animated_wordmark


def test_wordmark_theme_preserves_five_rows_and_animation_phase():
    for frame in (0, 6, 17):
        dark = render_animated_wordmark(__app_name__, frame, dark=True)
        light = render_animated_wordmark(__app_name__, frame, dark=False)
        assert render_animated_wordmark(__app_name__, frame) == dark
        assert dark.plain == light.plain
        assert sum("█" in line for line in light.plain.splitlines()) == 5
        assert dark.spans != light.spans

        # 浅色渐变的每一处均须对比白底足够清晰，包含高光与装饰。
        colors = set()
        for span in light.spans:
            color = Style.parse(span.style).color
            assert color is not None
            colors.add(color.get_truecolor())
        assert len(colors) > 10
        for rgb in colors:
            r, g, b = (
                c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
                for c in rgb.normalized
            )
            luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
            assert 1.05 / (luminance + 0.05) >= 4.5, rgb.hex
