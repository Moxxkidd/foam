"""字标双色板。渐变色标只在加载时转 RGB，逐帧渲染仅插值。"""

from typing import NamedTuple

from rich.color import Color

RGB = tuple[int, int, int]
Gradient = tuple[tuple[float, RGB], ...]


class WordmarkPalette(NamedTuple):
    wave: Gradient
    crest: RGB
    shadow: Gradient
    bubbles: tuple[str, str, str, str]


def _rgb(value: str) -> RGB:
    return Color.parse(value).get_truecolor()


DARK = WordmarkPalette(
    wave=(
        (0.00, _rgb("#0284c7")),
        (0.35, _rgb("#06b6d4")),
        (0.70, _rgb("#2dd4bf")),
        (1.00, _rgb("#99f6e4")),
    ),
    crest=_rgb("#ecfeff"),
    shadow=(
        (0.00, _rgb("#134e5e")),
        (0.50, _rgb("#0e7490")),
        (1.00, _rgb("#1e88a8")),
    ),
    bubbles=("#38bdf8", "#56d4dd", "#99f6e4", "#64748b"),
)

# 浅底用深蓝至墨绿的波纹，波峰限在深青色，避免扫光经过时笔画消失。
LIGHT = WordmarkPalette(
    wave=(
        (0.00, _rgb("#043973")),
        (0.35, _rgb("#005d8e")),
        (0.70, _rgb("#00666a")),
        (1.00, _rgb("#005745")),
    ),
    crest=_rgb("#107375"),
    shadow=(
        (0.00, _rgb("#506d87")),
        (0.50, _rgb("#426a7e")),
        (1.00, _rgb("#3d7381")),
    ),
    bubbles=("#075b92", "#0e6875", "#126855", "#506880"),
)
