"""工具地图测试(WP-08):目录完整性、伪环境盘点、dpkg 解析、预算裁剪、注入契约。

验收 2 的「fake PATH / 假 dpkg 输出」经 scan_tools 的 which/dpkg_packages/
extra_dirs 注入缝完成,不碰真机;真机只跑一致性冒烟(不断言具体工具)。
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from foam import __app_name__
from foam.agent import toolmap
from foam.agent.prompts import TOOL_MAP_PLACEHOLDER, build_system_prompt
from foam.agent.tool_catalog import TOOL_CATALOG, ToolEntry, ToolGroup
from foam.agent.toolmap import (
    MAP_BUDGET_BYTES,
    ScanResult,
    ToolStatus,
    _render_at_level,
    parse_dpkg_l,
    render_startup_line,
    render_tool_map,
    scan_tools,
)
from foam.tools.bash import BashTool

# ---------- 目录完整性(验收 1) ----------

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")  # 命令名
_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*$")  # dpkg 包名一律小写


def test_catalog_groups_and_size():
    assert [g.key for g in TOOL_CATALOG] == [
        "recon",
        "vuln",
        "web",
        "password",
        "sniff",
        "post",
        "report",
    ]
    total = sum(len(g.tools) for g in TOOL_CATALOG)
    assert total >= 100, f"目录只有 {total} 个工具,不足规格 100+"


def test_catalog_entries_wellformed():
    seen = set()
    for group in TOOL_CATALOG:
        assert group.title, f"{group.key} 缺组标题"
        assert group.tools, f"{group.key} 是空组"
        for entry in group.tools:
            assert _NAME_RE.match(entry.name), f"非法命令名 {entry.name!r}"
            assert entry.summary.strip(), f"{entry.name} 缺一句话用途"
            assert entry.usage.strip(), f"{entry.name} 缺用法提示"
            if entry.package is not None:
                assert _PACKAGE_RE.match(entry.package), (
                    f"{entry.name} 的包名 {entry.package!r} 非法"
                )
            assert entry.name not in seen, f"{entry.name} 重复登记"
            seen.add(entry.name)


def test_probe_key_is_catalog_name():
    """验收 1「无死链」:逐项盘点的探测键必须就是目录里的工具名。"""
    queried = []

    def recording_which(name: str) -> str | None:
        queried.append(name)
        return None

    scan_tools(
        which=recording_which,
        dpkg_packages=set(),
        extra_dirs=(),
        catalog=TOOL_CATALOG,
    )
    assert queried == [e.name for g in TOOL_CATALOG for e in g.tools]


# ---------- dpkg -l 解析 ----------

_DPKG_SAMPLE = """\
Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name                    Version      Architecture Description
+++-=======================-============-============-==================
ii  nmap                    7.94+dfsg1-1 amd64        The Network Mapper
rc  oldtool                 1.0          amd64        removed, config stays
ii  libimage-exiftool-perl  12.60-1      all          exif library
un  nevertool               <none>       <none>       (no description available)
ii  foreign-pkg:amd64       1.2-3        amd64        multi-arch package
"""


def test_parse_dpkg_l():
    assert parse_dpkg_l(_DPKG_SAMPLE) == {
        "nmap",
        "libimage-exiftool-perl",
        "foreign-pkg",  # :amd64 架构后缀剥掉
    }  # rc(残留配置)与 un(从未安装)都不算已安装
    assert parse_dpkg_l("") == set()


# ---------- 伪环境盘点(验收 2) ----------

_MINI_CATALOG = (
    ToolGroup(
        key="g1",
        title="组一",
        tools=(
            ToolEntry("tool-a", "用途A", "-h"),
            ToolEntry("tool-b", "用途B", "-h"),
            ToolEntry("tool-c", "用途C", "-h"),
            ToolEntry("tool-d", "用途D", "-h", package="pkg-d"),
            ToolEntry("tool-e", "用途E", "-h"),
        ),
    ),
    ToolGroup(key="g2", title="组二", tools=(ToolEntry("tool-f", "用途F", "-h"),)),
)


def test_scan_fake_environment(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "tool-b"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    noexec = bindir / "tool-e"  # 存在但无执行位 → 不算已安装
    noexec.write_text("x")
    noexec.chmod(0o644)
    optdir = tmp_path / "opt"
    optdir.mkdir()
    (optdir / "tool-c").mkdir()  # /opt/<工具> 目录形态

    def fake_which(name: str) -> str | None:
        return "/usr/bin/tool-a" if name == "tool-a" else None

    scan = scan_tools(
        which=fake_which,
        dpkg_packages={"pkg-d"},
        extra_dirs=(str(bindir), str(optdir)),
        catalog=_MINI_CATALOG,
    )
    by_name = {s.entry.name: s for s in scan.statuses}
    assert by_name["tool-a"].status == "executable_present"
    assert by_name["tool-a"].executable_present is True
    assert by_name["tool-a"].package_present is False
    assert by_name["tool-a"].available is True
    assert by_name["tool-a"].via == "which"
    assert by_name["tool-a"].location == "/usr/bin/tool-a"
    assert by_name["tool-b"].status == "executable_present"
    assert by_name["tool-b"].executable_present is True
    assert by_name["tool-b"].available is True
    assert by_name["tool-b"].via == "path"
    assert by_name["tool-c"].status == "package_only"
    assert by_name["tool-c"].executable_present is False
    assert by_name["tool-c"].available is False
    assert by_name["tool-c"].via == "dir"  # 空 /opt/<工具> 目录不冒充可执行
    assert by_name["tool-c"].location == str(optdir / "tool-c")
    assert by_name["tool-d"].status == "package_only"
    assert by_name["tool-d"].executable_present is False
    assert by_name["tool-d"].package_present is True
    assert by_name["tool-d"].available is False
    assert by_name["tool-d"].via == "dpkg"
    assert by_name["tool-d"].location == "apt:pkg-d"  # 命令名≠包名照查
    assert by_name["tool-e"].status == "missing"
    assert not by_name["tool-e"].available
    assert by_name["tool-f"].status == "missing"
    assert not by_name["tool-f"].available
    assert scan.dpkg_available is True

    counts = scan.counts()
    assert counts["total"] == 6
    assert counts["available"] == 2
    assert counts["executable_present"] == 2
    assert counts["package_only"] == 2
    assert counts["missing"] == 2
    assert counts["unknown"] == 0
    assert counts["groups"]["g1"] == {
        "available": 2,
        "executable_present": 2,
        "package_only": 2,
        "missing": 1,
        "unknown": 0,
        "total": 5,
    }
    assert counts["groups"]["g2"] == {
        "available": 0,
        "executable_present": 0,
        "package_only": 0,
        "missing": 1,
        "unknown": 0,
        "total": 1,
    }


def test_scan_probe_order_which_beats_dpkg():
    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}"

    scan = scan_tools(
        which=fake_which,
        dpkg_packages={"tool-a", "pkg-d"},
        extra_dirs=(),
        catalog=_MINI_CATALOG,
    )
    # which 命中即停,不再落 dpkg(探测顺序固定:which → 路径 → dpkg)
    assert all(s.via == "which" for s in scan.statuses)


def test_scan_real_machine_smoke():
    """真机冒烟(不注入 dpkg):macOS 无 dpkg 走降级路径;只断言账目自洽。"""
    scan = scan_tools()
    counts = scan.counts()
    total = sum(len(g.tools) for g in TOOL_CATALOG)
    assert counts["total"] == total == len(scan.statuses)
    assert (
        counts["executable_present"]
        + counts["package_only"]
        + counts["missing"]
        + counts["unknown"]
        == counts["total"]
    )
    assert counts["available"] == counts["executable_present"]
    assert len(scan.available) == counts["executable_present"]
    assert len(scan.executable) == counts["executable_present"]
    assert len(scan.package_only) == counts["package_only"]
    assert len(scan.missing) == counts["missing"]
    assert len(scan.unknown) == counts["unknown"]
    assert all(
        s.available and s.executable_present and s.status == "executable_present"
        for s in scan.available
    )
    # dpkg 标记与本机实况一致:macOS 开发机为 False,Kali 为 True
    # (2026-08-22 Kali 补测:dpkg_available=True 实证,验收 4 已核销)
    assert scan.dpkg_available == (shutil.which("dpkg") is not None)


# ---------- 渲染与预算(验收 3) ----------

_ALL_NAMES = {e.name for g in TOOL_CATALOG for e in g.tools}


def _fake_scan(available_names: set[str]) -> ScanResult:
    statuses = tuple(
        ToolStatus(
            entry=entry,
            group=group.key,
            available=entry.name in available_names,
            via="which" if entry.name in available_names else None,
            location=(
                f"/usr/bin/{entry.name}" if entry.name in available_names else None
            ),
        )
        for group in TOOL_CATALOG
        for entry in group.tools
    )
    return ScanResult(
        catalog=TOOL_CATALOG, statuses=statuses, dpkg_available=True
    )


def _utf8(text: str) -> int:
    return len(text.encode("utf-8"))


def test_render_budget_worst_case_all_installed():
    """极端情形:全部已安装(真实 Kali 近此),任何细节层级都必须落到 ≤2KB。"""
    scan = _fake_scan(_ALL_NAMES)
    text = render_tool_map(scan)
    assert _utf8(text) <= MAP_BUDGET_BYTES
    assert "可用" in text  # 仍有计数信息
    # 全装情形无 missing,预算够让可用名全保留 → 抽查两端各一名
    assert "nmap" in text and "keepassxc" in text


def test_render_levels_monotonic_nonincreasing():
    scan = _fake_scan(_ALL_NAMES)
    for phase in (None, "web"):
        sizes = [_utf8(_render_at_level(scan, lv, phase)) for lv in (3, 2, 1, 0)]
        assert sizes == sorted(sizes, reverse=True), f"phase={phase}: {sizes}"


def test_render_phase_priority_under_pressure():
    """预算压力下的两条地板承诺:可用名全保留;同预算下当前阶段组细节更多。"""
    scan = _fake_scan(_ALL_NAMES)
    size_boosted = _utf8(_render_at_level(scan, 1, "web"))  # web 带 summary
    size_floor = _utf8(_render_at_level(scan, 0, "web"))  # 全员只剩可用名
    assert size_floor < size_boosted

    budget = (size_boosted + size_floor) // 2  # 恰好只容得下 0 级
    text = render_tool_map(scan, budget_bytes=budget, current_phase="web")
    assert _utf8(text) <= budget
    assert "gobuster" in text  # 当前阶段组可用名在
    assert "hashcat" in text  # 非当前阶段组可用名也在(0 级地板)
    assert "目录/DNS/存储桶爆破" not in text  # 但 summary 细节已被裁掉
    assert "## Web 测试(web)" in text

    # 同一预算(刚好容下 1 级):指定阶段 → web 组保住 summary;不指定 → 全体无名细节
    boosted = render_tool_map(
        scan, budget_bytes=size_boosted, current_phase="web"
    )
    assert "目录/DNS/存储桶爆破" in boosted
    flat = render_tool_map(scan, budget_bytes=size_boosted)
    assert "目录/DNS/存储桶爆破" not in flat


def test_render_missing_marks_apt_package():
    scan = _fake_scan(_ALL_NAMES - {"searchsploit", "nmap"})
    text = render_tool_map(scan, budget_bytes=MAP_BUDGET_BYTES)
    assert "未安装" in text
    assert "searchsploit(apt 包 exploitdb)" in text  # 命令名≠包名时标注包名
    assert "nmap(apt 包" not in text  # 同名不啰嗦


def test_render_sparse_machine_keeps_available_names():
    """稀疏机(开发机情形):可用名永不被裁掉,未安装清单可以让位。"""
    scan = _fake_scan({"nmap", "curl"})
    text = render_tool_map(scan)
    assert _utf8(text) <= MAP_BUDGET_BYTES
    assert "nmap" in text and "curl" in text


def test_render_hard_truncate_and_bad_budget():
    scan = _fake_scan(_ALL_NAMES)
    text = render_tool_map(scan, budget_bytes=100)  # 连最稀疏层级都塞不下
    assert _utf8(text) <= 100
    assert text.endswith("…(已按预算截断)")
    with pytest.raises(ValueError, match="budget_bytes"):
        render_tool_map(scan, budget_bytes=0)


def test_no_brand_in_catalog_and_render():
    blob = "\n".join(
        f"{e.name} {e.summary} {e.usage} {e.package or ''}"
        for g in TOOL_CATALOG
        for e in g.tools
    )
    assert __app_name__.lower() not in blob.lower()
    scan = _fake_scan(_ALL_NAMES)
    for text in (
        render_tool_map(scan),
        render_tool_map(_fake_scan({"nmap"}), budget_bytes=200),
        render_startup_line(scan),
    ):
        assert __app_name__.lower() not in text.lower()


# ---------- 注入契约(验收 3,经 WP-04 prompts 层) ----------


def test_injection_through_build_system_prompt(tmp_path):
    scan = _fake_scan({"nmap", "gobuster"})
    text = render_tool_map(scan)
    prompt = build_system_prompt(workdir=tmp_path, tool_map_text=text)
    assert "# 工具地图" in prompt  # 标题由 prompts 层加,正文来自本模块
    assert "nmap" in prompt  # 已安装工具进入 system prompt
    assert TOOL_MAP_PLACEHOLDER not in prompt  # 占位文本已被整段替换
    assert _utf8(text) <= MAP_BUDGET_BYTES


# ---------- 启动行(供 WP-10 接线) ----------


def test_render_startup_line():
    scan = _fake_scan({"nmap", "gobuster", "john"})
    line = render_startup_line(scan)
    assert line.startswith("工具盘点:3/")
    assert "recon 1/" in line and "web 1/" in line and "password 1/" in line
    assert "dpkg" not in line  # dpkg 可用时不加注

    degraded = ScanResult(
        catalog=scan.catalog, statuses=scan.statuses, dpkg_available=False
    )
    assert "无 dpkg" in render_startup_line(degraded)


# ---------- R23-A:可执行性分层、无缓存实时直扫、有界安全探测与预算保真 ----------


def _write_exec(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _write_fake_dpkg(bin_dir: Path, payload_file: Path) -> Path:
    script = (
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        f"p = pathlib.Path({str(payload_file)!r})\n"
        "sys.stdout.write(p.read_text(encoding='utf-8') if p.exists() else '')\n"
    )
    return _write_exec(bin_dir / "dpkg", script)


def _snapshot_tree(root: Path) -> dict[str, dict]:
    snap = {}
    for path in [root, *sorted(root.rglob("*"))]:
        rel = "." if path == root else str(path.relative_to(root))
        info = path.lstat()
        kind = (
            "dir"
            if stat.S_ISDIR(info.st_mode)
            else "file"
            if stat.S_ISREG(info.st_mode)
            else "other"
        )
        entry = {
            "kind": kind,
            "mode": stat.S_IMODE(info.st_mode),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }
        if kind == "file":
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        snap[rel] = entry
    return snap


def test_package_present_but_executable_missing(tmp_path, monkeypatch):
    """R23-AC03:仅 dpkg 包存在或空 /opt/<dir> 不得混同为可执行;未登记工具照常可跑。"""
    fake_bin = tmp_path / "fake_bin"
    fake_opt = tmp_path / "opt"
    fake_bin.mkdir()
    fake_opt.mkdir()
    dpkg_payload = tmp_path / "dpkg.txt"
    dpkg_payload.write_text(
        "ii  tool-a  1.0  all  tool a\n"
        "ii  pkg-d   2.0  all  tool d package only\n"
        "rc  tool-f  1.0  all  removed config only\n",
        encoding="utf-8",
    )
    _write_fake_dpkg(fake_bin, dpkg_payload)

    # PATH 内真可执行(同时也在 dpkg 中)
    _write_exec(fake_bin / "tool-a", "#!/bin/sh\necho ok\n")
    # PATH 内存在但无执行位 -> missing
    noexec = fake_bin / "tool-e"
    noexec.write_text("#!/bin/sh\necho noexec\n", encoding="utf-8")
    noexec.chmod(0o644)
    # /opt/tool-b/tool-b 满足 X_OK -> executable_present
    opt_exe = _write_exec(fake_opt / "tool-b" / "tool-b", "#!/bin/sh\necho ok\n")
    # 空 /opt/tool-c 目录 -> package_only
    (fake_opt / "tool-c").mkdir()
    # /opt/tool-g 含不可执行文件 -> 仍是 package_only
    (fake_opt / "tool-g").mkdir()
    opt_noexec = fake_opt / "tool-g" / "tool-g"
    opt_noexec.write_text("data", encoding="utf-8")
    opt_noexec.chmod(0o644)

    catalog = (
        ToolGroup(
            key="g1",
            title="组一",
            tools=(
                ToolEntry("tool-a", "用途A", "-h"),
                ToolEntry("tool-b", "用途B", "-h"),
                ToolEntry("tool-c", "用途C", "-h"),
                ToolEntry("tool-d", "用途D", "-h", package="pkg-d"),
                ToolEntry("tool-e", "用途E", "-h"),
                ToolEntry("tool-f", "用途F", "-h"),
                ToolEntry("tool-g", "用途G", "-h"),
            ),
        ),
    )

    orig_path = os.environ.get("PATH", "")
    monkeypatch.setenv("PATH", str(fake_bin))
    scan = scan_tools(extra_dirs=(str(fake_opt),), catalog=catalog)
    by_name = {s.entry.name: s for s in scan.statuses}

    assert by_name["tool-a"].status == "executable_present"
    assert by_name["tool-a"].executable_present is True
    assert by_name["tool-a"].package_present is True
    assert by_name["tool-a"].available is True
    assert by_name["tool-a"].via == "which"
    assert by_name["tool-a"].version_probe == "not_probed"

    assert by_name["tool-b"].status == "executable_present"
    assert by_name["tool-b"].executable_present is True
    assert by_name["tool-b"].available is True
    assert by_name["tool-b"].via == "path"
    assert by_name["tool-b"].location == str(opt_exe)

    assert by_name["tool-c"].status == "package_only"
    assert by_name["tool-c"].executable_present is False
    assert by_name["tool-c"].available is False
    assert by_name["tool-c"].via == "dir"
    assert by_name["tool-c"].location == str(fake_opt / "tool-c")

    assert by_name["tool-d"].status == "package_only"
    assert by_name["tool-d"].executable_present is False
    assert by_name["tool-d"].package_present is True
    assert by_name["tool-d"].available is False
    assert by_name["tool-d"].via == "dpkg"
    assert by_name["tool-d"].location == "apt:pkg-d"

    assert by_name["tool-g"].status == "package_only"
    assert by_name["tool-g"].executable_present is False
    assert by_name["tool-g"].available is False
    assert by_name["tool-g"].via == "dir"

    assert by_name["tool-e"].status == "missing"
    assert by_name["tool-e"].executable_present is False
    assert by_name["tool-e"].available is False
    assert by_name["tool-f"].status == "missing"
    assert by_name["tool-f"].package_present is False

    counts = scan.counts()
    assert counts["executable_present"] == 2
    assert counts["package_only"] == 3
    assert counts["missing"] == 2
    assert counts["unknown"] == 0
    assert counts["available"] == 2
    assert counts["total"] == 7

    rendered = render_tool_map(scan)
    assert "仅包/目录" in rendered
    exe_lines = [line for line in rendered.splitlines() if "可执行:" in line]
    for pkg_only_name in ("tool-c", "tool-d", "tool-g"):
        assert not any(pkg_only_name in line for line in exe_lines)
        assert pkg_only_name in rendered
    assert "仅包/目录 3" in render_startup_line(scan)

    # 未登记工具继续经 run_command 自由运行(工具地图绝不是 allowlist)
    unlisted = _write_exec(
        fake_bin / "unlisted-r23-tool",
        f"#!{sys.executable}\nprint('UNLISTED_R23_OK')\n",
    )
    assert unlisted.name not in _ALL_NAMES
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{orig_path}")
    bash = BashTool(output_dir=tmp_path / "outputs")
    result = asyncio.run(bash.dispatch("run_command", {"command": unlisted.name}))
    assert result["exit_code"] == 0
    assert "UNLISTED_R23_OK" in result["output_view"]


def test_live_scan_reflects_path_dpkg_dir_changes_without_cache(tmp_path, monkeypatch):
    """R23-AC01/AC05:无持久化缓存,PATH/dpkg/目录形态变化下次扫描立即可见。"""
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    xdg_cache = tmp_path / "xdg_cache"
    home.mkdir()
    cwd.mkdir()
    xdg_cache.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_cache))
    monkeypatch.chdir(cwd)

    fake_bin = tmp_path / "bin"
    fake_opt = tmp_path / "opt"
    fake_bin.mkdir()
    fake_opt.mkdir()
    dpkg_payload = tmp_path / "dpkg.txt"
    dpkg_payload.write_text("", encoding="utf-8")
    _write_fake_dpkg(fake_bin, dpkg_payload)
    monkeypatch.setenv("PATH", str(fake_bin))

    mini = (
        ToolGroup(
            key="g1",
            title="组一",
            tools=(ToolEntry("tool-d", "用途D", "-h", package="pkg-d"),),
        ),
    )

    home_before = _snapshot_tree(home)
    cwd_before = _snapshot_tree(cwd)
    cache_before = _snapshot_tree(xdg_cache)

    # 1. 初始缺失
    s1 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s1.statuses[0].status == "missing"

    # 2. dpkg 包出现 -> package_only
    dpkg_payload.write_text("ii  pkg-d  1.0  all  desc\n", encoding="utf-8")
    s2 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s2.statuses[0].status == "package_only"
    assert s2.statuses[0].via == "dpkg"

    # 3. 卸包但创建空 /opt/tool-d -> package_only(via=dir)
    dpkg_payload.write_text("", encoding="utf-8")
    opt_dir = fake_opt / "tool-d"
    opt_dir.mkdir()
    s3 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s3.statuses[0].status == "package_only"
    assert s3.statuses[0].via == "dir"

    # 4. PATH 新增可执行 -> executable_present
    exe = _write_exec(fake_bin / "tool-d", "#!/bin/sh\necho hi\n")
    s4 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s4.statuses[0].status == "executable_present"
    assert s4.statuses[0].via == "which"

    # 5. 去掉执行位 -> 退回 package_only(因为空目录仍在)
    exe.chmod(0o644)
    s5 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s5.statuses[0].status == "package_only"
    assert s5.statuses[0].via == "dir"

    # 6. 移除空目录 -> missing
    opt_dir.rmdir()
    s6 = scan_tools(extra_dirs=(str(fake_opt),), catalog=mini)
    assert s6.statuses[0].status == "missing"

    # 全程零缓存落盘
    assert _snapshot_tree(home) == home_before
    assert _snapshot_tree(cwd) == cwd_before
    assert _snapshot_tree(xdg_cache) == cache_before


def test_scan_never_executes_catalog_tools_and_dpkg_failure_marks_unknown(
    tmp_path, monkeypatch
):
    """R23-AC02:不派生工具子进程、dpkg 15s 有界超时,失败判 unknown。"""
    fake_bin = tmp_path / "bin"
    fake_opt = tmp_path / "opt"
    fake_bin.mkdir()
    fake_opt.mkdir()
    trap_log = tmp_path / "trap.log"

    trap_script = (
        f"#!{sys.executable}\n"
        "import pathlib\n"
        f"pathlib.Path({str(trap_log)!r}).write_text('EXECUTED', encoding='utf-8')\n"
    )
    _write_exec(fake_bin / "tool-a", trap_script)
    _write_exec(fake_opt / "tool-b" / "tool-b", trap_script)
    (fake_opt / "tool-c").mkdir()

    dpkg_payload = tmp_path / "dpkg.txt"
    dpkg_payload.write_text("ii  pkg-d  1.0  all  desc\n", encoding="utf-8")
    _write_fake_dpkg(fake_bin, dpkg_payload)
    monkeypatch.setenv("PATH", str(fake_bin))

    # 拦截 subprocess.run 记录调用命令与 timeout
    recorded: list[tuple[list[str], float | None]] = []
    real_run = subprocess.run

    def spy_run(cmd, *args, **kwargs):
        recorded.append((list(cmd), kwargs.get("timeout")))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(toolmap.subprocess, "run", spy_run)
    scan = scan_tools(extra_dirs=(str(fake_opt),), catalog=_MINI_CATALOG)
    assert not trap_log.exists(), "不得派生目录内任意外部工具子进程"
    assert len(recorded) == 1
    assert os.path.basename(recorded[0][0][0]) == "dpkg"
    assert recorded[0][0][1:] == ["-l"]
    assert recorded[0][1] == 15.0
    assert scan.dpkg_error is None

    # dpkg -l 超时:有界返回,可执行与目录仍保真,其余标 unknown(不映射为已装或缺失)
    _write_exec(
        fake_bin / "dpkg",
        f"#!{sys.executable}\nimport time\ntime.sleep(5)\n",
    )
    monkeypatch.setattr(toolmap, "_DPKG_TIMEOUT_SECONDS", 0.15)
    timed_out = scan_tools(extra_dirs=(str(fake_opt),), catalog=_MINI_CATALOG)
    assert not trap_log.exists()
    assert timed_out.dpkg_available is True
    assert timed_out.dpkg_error and "超时" in timed_out.dpkg_error
    by_name = {s.entry.name: s for s in timed_out.statuses}
    assert by_name["tool-a"].status == "executable_present"
    assert by_name["tool-a"].package_present is None
    assert by_name["tool-b"].status == "executable_present"
    assert by_name["tool-c"].status == "package_only"
    assert by_name["tool-d"].status == "unknown"
    assert by_name["tool-e"].status == "unknown"
    assert by_name["tool-f"].status == "unknown"
    for unk_name in ("tool-d", "tool-e", "tool-f"):
        st = by_name[unk_name]
        assert st.available is False
        assert st.executable_present is False
        assert st.package_present is None
        assert st in timed_out.unknown
        assert st not in timed_out.available
        assert st not in timed_out.package_only
        assert st not in timed_out.missing
    counts = timed_out.counts()
    assert counts["executable_present"] == 2
    assert counts["package_only"] == 1
    assert counts["missing"] == 0
    assert counts["unknown"] == 3
    assert (
        counts["executable_present"]
        + counts["package_only"]
        + counts["missing"]
        + counts["unknown"]
        == counts["total"]
    )

    # dpkg -l 非零退出:同样记 dpkg_error 并判 unknown
    _write_exec(fake_bin / "dpkg", f"#!{sys.executable}\nimport sys\nsys.exit(2)\n")
    failed = scan_tools(extra_dirs=(str(fake_opt),), catalog=_MINI_CATALOG)
    assert failed.dpkg_available is True
    assert failed.dpkg_error and "2" in failed.dpkg_error
    assert failed.counts()["unknown"] == 3
    assert failed.counts()["missing"] == 0


def _fake_layered_scan(
    *,
    executable: set[str] = frozenset(),
    package_only: set[str] = frozenset(),
    unknown: set[str] = frozenset(),
    dpkg_error: str | None = None,
) -> ScanResult:
    statuses = []
    for group in TOOL_CATALOG:
        for entry in group.tools:
            if entry.name in executable:
                statuses.append(
                    ToolStatus(
                        entry=entry,
                        group=group.key,
                        available=True,
                        via="which",
                        location=f"/usr/bin/{entry.name}",
                        status="executable_present",
                        executable_present=True,
                        package_present=True,
                    )
                )
            elif entry.name in package_only:
                pkg = entry.package or entry.name
                statuses.append(
                    ToolStatus(
                        entry=entry,
                        group=group.key,
                        available=False,
                        via="dpkg",
                        location=f"apt:{pkg}",
                        status="package_only",
                        executable_present=False,
                        package_present=True,
                    )
                )
            elif entry.name in unknown:
                statuses.append(
                    ToolStatus(
                        entry=entry,
                        group=group.key,
                        available=False,
                        via=None,
                        location=None,
                        status="unknown",
                        executable_present=False,
                        package_present=None,
                    )
                )
            else:
                statuses.append(
                    ToolStatus(
                        entry=entry,
                        group=group.key,
                        available=False,
                        via=None,
                        location=None,
                        status="missing",
                        executable_present=False,
                        package_present=False,
                    )
                )
    return ScanResult(
        catalog=TOOL_CATALOG,
        statuses=tuple(statuses),
        dpkg_available=True,
        dpkg_error=dpkg_error,
    )


def test_render_budget_preserves_stratified_status_without_silent_drop():
    """R23-AC04:2048B 预算降级下不丢可执行可用性、不混入仅包/未知项。"""
    exe_set = set()
    pkg_set = set()
    for group in TOOL_CATALOG:
        for idx, entry in enumerate(group.tools):
            if idx % 2 == 0:
                exe_set.add(entry.name)
            else:
                pkg_set.add(entry.name)

    half_split = _fake_layered_scan(executable=exe_set, package_only=pkg_set)
    for phase in (None, "recon"):
        text = render_tool_map(
            half_split, budget_bytes=MAP_BUDGET_BYTES, current_phase=phase
        )
        assert _utf8(text) <= MAP_BUDGET_BYTES
        assert f"可执行 {len(exe_set)}/{len(_ALL_NAMES)}" in text
        assert f"仅包/目录 {len(pkg_set)}" in text
        # 不发生硬截断丢末尾组可执行工具
        assert not text.endswith("…(已按预算截断)")
        exe_lines = [line for line in text.splitlines() if "可执行:" in line]
        pkg_lines = [line for line in text.splitlines() if "仅包/目录:" in line]
        assert exe_lines and pkg_lines
        # 抽查首尾分组的可执行与仅包项归属严格隔离
        for name in ("nmap", "keepassxc"):
            if name in exe_set:
                assert any(name in line for line in exe_lines)
                assert not any(name in line for line in pkg_lines)
            else:
                assert any(name in line for line in pkg_lines)
                assert not any(name in line for line in exe_lines)

    # 全 137 项均仅包存在:可执行恒为 0/137,不出现 "可执行:" 行
    all_pkg = _fake_layered_scan(package_only=_ALL_NAMES)
    all_pkg_text = render_tool_map(all_pkg, budget_bytes=MAP_BUDGET_BYTES)
    assert _utf8(all_pkg_text) <= MAP_BUDGET_BYTES
    assert f"可执行 0/{len(_ALL_NAMES)}" in all_pkg_text
    assert f"仅包/目录 {len(_ALL_NAMES)}" in all_pkg_text
    assert "  可执行:" not in all_pkg_text

    # 含 unknown:顶部分层与分组均保留未知计数,不并入可执行或未装
    mixed_unk = _fake_layered_scan(
        executable={"nmap", "curl"},
        package_only={"searchsploit"},
        unknown={"sqlmap", "hydra"},
        dpkg_error="dpkg -l 超时(>15s)",
    )
    unk_text = render_tool_map(mixed_unk, budget_bytes=MAP_BUDGET_BYTES)
    assert _utf8(unk_text) <= MAP_BUDGET_BYTES
    assert "可执行 2/" in unk_text
    assert "仅包/目录 1" in unk_text
    assert "未知 2" in unk_text
    assert "sqlmap" not in "".join(
        line for line in unk_text.splitlines() if "可执行:" in line or "未安装:" in line
    )

    # 紧张自定义预算(1600B)下优先降级省去仅包名清单而非硬截断丢尾组可执行名
    tight = render_tool_map(half_split, budget_bytes=1600)
    assert _utf8(tight) <= 1600
    assert not tight.endswith("…(已按预算截断)")
    assert "## 报告与证据(report)" in tight
    assert "仅包" in tight

    # 分层混合场景仍满足单调不增
    for scan in (half_split, mixed_unk):
        sizes = [_utf8(_render_at_level(scan, lv, None)) for lv in (3, 2, 1, 0)]
        assert sizes == sorted(sizes, reverse=True), sizes
