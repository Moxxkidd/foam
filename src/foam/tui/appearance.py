"""只读探测终端与系统外观，返回明暗和可展示的来源。"""

import asyncio
import os
import re
import subprocess
import sys

from rich.color import Color


def terminal_appearance() -> str | None:
    """COLORFGBG 的背景索引在末段，中间可能带有 default。"""
    _, separator, background = os.getenv("COLORFGBG", "").rpartition(";")
    if separator and re.fullmatch(r"[0-9]{1,3}", background) and int(background) < 256:
        # 复用终端渲染已有的 ANSI 256 色表，按感知亮度近似分类。
        r, g, b = Color.from_ansi(int(background)).get_truecolor()
        light = (299 * r + 587 * g + 114 * b) > 128_000
        return "light" if light else "dark"
    return None


async def detect_appearance(*, headless: bool) -> tuple[str, str]:
    """优先使用终端信号，只有交互会话才向系统查询外观。"""
    if terminal := terminal_appearance():
        return terminal, "COLORFGBG"
    if headless or os.getenv("CI"):
        return "dark", "无头回退"
    if sys.platform == "linux":
        gtk_theme = os.getenv("GTK_THEME", "").strip().lower()
        if gtk_theme == "adwaita":
            return "light", "GTK_THEME"
        if match := re.search(r"(?:^|[:_-])(light|dark)$", gtk_theme):
            return match[1], "GTK_THEME"
        command = [
            "/usr/bin/gsettings", "get", "org.gnome.desktop.interface", "color-scheme"
        ]
    elif sys.platform == "darwin":
        command = ["/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle"]
    else:
        return "dark", "回退"

    try:
        # 子进程超时负责杀进程和回收，外层再限制排队与创建进程的等待。
        async with asyncio.timeout(0.2):
            result = await asyncio.to_thread(
                subprocess.run,
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=0.15,
            )
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return "dark", "回退"
    value = result.stdout.strip().strip("'").lower()
    if sys.platform == "darwin":
        if result.returncode == 0 and value in ("dark", "light"):
            return value, "AppleInterfaceStyle"
        # macOS 默认浅色通常不写该键，明确缺键与一般命令失败要区分。
        if (
            result.returncode == 1
            and "AppleInterfaceStyle) does not exist" in result.stderr
        ):
            return "light", "AppleInterfaceStyle"
    elif result.returncode == 0 and value in ("prefer-dark", "prefer-light"):
        return value.removeprefix("prefer-"), "GNOME color-scheme"
    return "dark", "回退"
