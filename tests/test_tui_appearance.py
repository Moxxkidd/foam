"""R39 自动主题只依赖终端与系统公开的外观信号。"""

import asyncio
import subprocess
import sys
import threading

import pytest

from foam.tui.appearance import detect_appearance, terminal_appearance


@pytest.fixture(autouse=True)
def clean_appearance_environment(monkeypatch):
    for key in ("COLORFGBG", "CI", "GTK_THEME"):
        monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize(
    ("colors", "expected"),
    [
        ("15;0", "dark"), ("0;15", "light"), ("0;default;7", "light"),
        ("7;8", "dark"), ("0;11", "light"), ("0;231", "light"), ("7;232", "dark"),
    ],
)
async def test_terminal_background_takes_priority(monkeypatch, colors, expected):
    monkeypatch.setenv("COLORFGBG", colors)
    monkeypatch.setenv("CI", "true")
    assert terminal_appearance() == expected
    assert await detect_appearance(headless=True) == (expected, "COLORFGBG")


@pytest.mark.parametrize(
    ("code", "output", "error", "expected"),
    [
        (0, "Dark\n", "", "dark"),
        (0, "Light\n", "", "light"),
        (
            1,
            "",
            "The domain/default pair of (kCFPreferencesAnyApplication, "
            "AppleInterfaceStyle) does not exist\n",
            "light",
        ),
    ],
)
async def test_macos_appearance(monkeypatch, code, output, error, expected):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("COLORFGBG", "15;256")

    def defaults(args, **kwargs):
        assert args == ["/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle"]
        return subprocess.CompletedProcess(args, code, output, error)

    monkeypatch.setattr(subprocess, "run", defaults)
    assert await detect_appearance(headless=False) == (expected, "AppleInterfaceStyle")


@pytest.mark.parametrize("headless", [True, False])
async def test_headless_or_ci_never_runs_commands(monkeypatch, headless):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("COLORFGBG", "7;default")
    if not headless:
        monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("外部命令"))
    mode, source = await detect_appearance(headless=headless)
    assert mode == "dark" and "回退" in source


@pytest.mark.parametrize(
    ("theme", "expected"),
    [("Adwaita:dark", "dark"), ("Yaru-light", "light"), ("Adwaita", "light")],
)
async def test_linux_gtk_hint(monkeypatch, theme, expected):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("GTK_THEME", theme)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("外部命令"))
    assert await detect_appearance(headless=False) == (expected, "GTK_THEME")


@pytest.mark.parametrize(
    ("output", "expected"),
    [("'prefer-dark'\n", "dark"), ("'prefer-light'\n", "light")],
)
async def test_linux_gnome_color_scheme(monkeypatch, output, expected):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("GTK_THEME", "TESTONLY")

    def gsettings(args, **kwargs):
        assert args == [
            "/usr/bin/gsettings", "get", "org.gnome.desktop.interface", "color-scheme"
        ]
        return subprocess.CompletedProcess(args, 0, output, "")

    monkeypatch.setattr(subprocess, "run", gsettings)
    mode, source = await detect_appearance(headless=False)
    assert mode == expected and "GNOME" in source


@pytest.mark.parametrize(
    "error",
    [subprocess.TimeoutExpired("TESTONLY", 0.15), FileNotFoundError(), UnicodeError()],
)
async def test_probe_failure_falls_back(monkeypatch, error):
    monkeypatch.setattr(sys, "platform", "linux")

    def fails(*args, **kwargs):
        assert 0 < kwargs["timeout"] <= 0.2
        assert kwargs["stdin"] == subprocess.DEVNULL
        raise error

    monkeypatch.setattr(subprocess, "run", fails)
    mode, source = await detect_appearance(headless=False)
    assert mode == "dark" and "回退" in source


async def test_process_startup_is_bounded(monkeypatch):
    # 模拟进程创建本身卡住，此时 subprocess.run 的 timeout 尚未开始计时。
    monkeypatch.setattr(sys, "platform", "darwin")
    release = threading.Event()

    def slow(args, **kwargs):
        release.wait(1.5)
        return subprocess.CompletedProcess(args, 0, "Light", "")

    monkeypatch.setattr(subprocess, "run", slow)
    try:
        async with asyncio.timeout(0.7):
            mode, source = await detect_appearance(headless=False)
        assert mode == "dark" and "回退" in source
    finally:
        release.set()


@pytest.mark.parametrize("value", ["15", "15;", "7;?", "7;-1", "7;256", "7;default"])
def test_no_usable_terminal_signal(monkeypatch, value):
    monkeypatch.setenv("COLORFGBG", value)
    assert terminal_appearance() is None
