"""工具盘点器与地图文本生成(WP-08 / R23-A / R35-A)。

职责:对静态目录(tool_catalog.TOOL_CATALOG)做无缓存实时直扫,区分:

1. ``executable_present``:可直接运行的可执行入口(PATH ``which`` 或常见目录中的普通
   文件,含 ``/opt/<工具>/<工具>``、``/opt/<工具>/bin/<工具>``,且满足执行位与 ``X_OK``,
   并支持主名与 ``aliases`` 双入口探测如 ``impacket-*`` / ``*.py``);
2. ``package_only``:仅 ``dpkg -l``(状态 ``ii``)包存在,或仅存在 ``/opt/<工具>`` 目录
   但无直接可执行入口——绝不混同为直接可执行命令;
3. ``missing``:未发现可执行入口、目录与已安装包;
4. ``unknown``:``dpkg`` 存在但查询失败/超时导致无入口工具无法判别——绝不映射为已安装
   或不可用。

R35-A 分层地图契约:
- 默认注入 system prompt 的 2 KB 地图仅渲染 ``core_top25``(25 个高壁垒工具),在全装环境
  下保持 ``level=3``(含一句话用途与关键非交互/JSON 参数),并按场景画像(``web_api`` /
  ``intranet_ad`` / ``hybrid``)动态调整分组与工具置顶顺序;
- ``extended`` 工具保留在完整盘点中供 ``foam doctor`` 诊断与显式 ``tier="all"``
  视图使用;
- 工具地图仅作提示,不是 allowlist——未列工具继续可经 ``run_command`` 自由运行。

安全红线:
- 无持久化工具缓存文件,每次启动轻量直扫,PATH/dpkg/目录变化下次扫描立即可见;
- 绝不派生目录内任意外部工具子进程(含 ``--version``),绝不自动安装缺失包;
- 仅对本机 ``dpkg -l`` 执行有界超时(15s)只读查询。
"""

from __future__ import annotations

import os
import shutil
import stat

# 只读查询本机包数据库,无外部输入拼接;bandit 对 subprocess 模块的泛化告警在此豁免。
import subprocess  # noqa: S404
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from foam.agent.tool_catalog import (
    CORE_GROUP_CRACK_REV,
    CORE_GROUP_INTRANET_AD,
    CORE_GROUP_NET_RECON,
    CORE_GROUP_SPECS,
    CORE_GROUP_TUNNEL_IO,
    CORE_GROUP_VULN_EXPLOIT,
    PROFILE_HYBRID,
    PROFILE_INTRANET_AD,
    PROFILE_WEB_API,
    TIER_CORE_TOP25,
    TIER_EXTENDED,
    TOOL_CATALOG,
    VALID_SCENARIO_PROFILES,
    ToolEntry,
    ToolGroup,
)

#: 注入 system prompt 的地图文本字节预算(规格:≤2KB,按 UTF-8 字节计)。
MAP_BUDGET_BYTES = 2048

#: which 之外直查的常见安装目录(含 /opt 的目录形态)。
EXTRA_PROBE_DIRS = (
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/opt",
)

STATUS_EXECUTABLE = "executable_present"
STATUS_PACKAGE_ONLY = "package_only"
STATUS_MISSING = "missing"
STATUS_UNKNOWN = "unknown"
VALID_TOOL_STATUSES = (
    STATUS_EXECUTABLE,
    STATUS_PACKAGE_ONLY,
    STATUS_MISSING,
    STATUS_UNKNOWN,
)
VERSION_PROBE_NOT_PROBED = "not_probed"

TIER_ALL = "all"
VALID_RENDER_TIERS = (TIER_CORE_TOP25, TIER_EXTENDED, TIER_ALL)

_DPKG_TIMEOUT_SECONDS = 15.0
_TRUNCATED_MARK = "\n…(已按预算截断)"

_CORE_GROUP_TITLES = dict(CORE_GROUP_SPECS)

#: 按场景画像决定 Top 25 五大分组的置顶顺序。
_PROFILE_GROUP_ORDER: dict[str, tuple[str, ...]] = {
    PROFILE_HYBRID: (
        CORE_GROUP_NET_RECON,
        CORE_GROUP_VULN_EXPLOIT,
        CORE_GROUP_INTRANET_AD,
        CORE_GROUP_TUNNEL_IO,
        CORE_GROUP_CRACK_REV,
    ),
    PROFILE_WEB_API: (
        CORE_GROUP_NET_RECON,
        CORE_GROUP_VULN_EXPLOIT,
        CORE_GROUP_TUNNEL_IO,
        CORE_GROUP_CRACK_REV,
        CORE_GROUP_INTRANET_AD,
    ),
    PROFILE_INTRANET_AD: (
        CORE_GROUP_INTRANET_AD,
        CORE_GROUP_TUNNEL_IO,
        CORE_GROUP_NET_RECON,
        CORE_GROUP_VULN_EXPLOIT,
        CORE_GROUP_CRACK_REV,
    ),
}

#: 同分组内在特定场景画像下的工具置顶顺序。
_PROFILE_TOOL_ORDER: dict[str, dict[str, tuple[str, ...]]] = {
    PROFILE_HYBRID: {
        CORE_GROUP_NET_RECON: ("nmap", "masscan", "ffuf", "httpx", "subfinder"),
        CORE_GROUP_VULN_EXPLOIT: (
            "nuclei",
            "sqlmap",
            "searchsploit",
            "msfconsole",
            "msfvenom",
        ),
        CORE_GROUP_INTRANET_AD: (
            "nxc",
            "impacket-secretsdump",
            "impacket-psexec",
            "impacket-wmiexec",
            "impacket-GetUserSPNs",
            "impacket-GetNPUsers",
            "bloodhound-python",
        ),
        CORE_GROUP_TUNNEL_IO: ("chisel", "proxychains4", "socat", "evil-winrm"),
        CORE_GROUP_CRACK_REV: ("hashcat", "john", "tshark", "r2"),
    },
    PROFILE_WEB_API: {
        CORE_GROUP_NET_RECON: ("ffuf", "httpx", "subfinder", "nmap", "masscan"),
        CORE_GROUP_VULN_EXPLOIT: (
            "nuclei",
            "sqlmap",
            "searchsploit",
            "msfconsole",
            "msfvenom",
        ),
        CORE_GROUP_TUNNEL_IO: ("socat", "chisel", "proxychains4", "evil-winrm"),
        CORE_GROUP_CRACK_REV: ("tshark", "hashcat", "john", "r2"),
        CORE_GROUP_INTRANET_AD: (
            "nxc",
            "impacket-secretsdump",
            "impacket-psexec",
            "impacket-wmiexec",
            "impacket-GetUserSPNs",
            "impacket-GetNPUsers",
            "bloodhound-python",
        ),
    },
    PROFILE_INTRANET_AD: {
        CORE_GROUP_INTRANET_AD: (
            "nxc",
            "impacket-secretsdump",
            "bloodhound-python",
            "impacket-GetUserSPNs",
            "impacket-GetNPUsers",
            "impacket-psexec",
            "impacket-wmiexec",
        ),
        CORE_GROUP_TUNNEL_IO: ("evil-winrm", "proxychains4", "chisel", "socat"),
        CORE_GROUP_NET_RECON: ("nmap", "masscan", "httpx", "ffuf", "subfinder"),
        CORE_GROUP_VULN_EXPLOIT: (
            "searchsploit",
            "msfconsole",
            "msfvenom",
            "nuclei",
            "sqlmap",
        ),
        CORE_GROUP_CRACK_REV: ("hashcat", "john", "tshark", "r2"),
    },
}

_LEGACY_PHASE_TO_CORE_GROUP: dict[str, str] = {
    "recon": CORE_GROUP_NET_RECON,
    "web": CORE_GROUP_NET_RECON,
    "vuln": CORE_GROUP_VULN_EXPLOIT,
    "post": CORE_GROUP_INTRANET_AD,
    "password": CORE_GROUP_CRACK_REV,
    "sniff": CORE_GROUP_CRACK_REV,
}


@dataclass(frozen=True)
class ToolStatus:
    """一个工具的盘点结果。

    ``available`` 与 ``executable_present`` 仅在 ``status == "executable_present"`` 时为
    True;``package_only`` 与 ``unknown`` 均不映射为可直接执行或未安装。
    """

    entry: ToolEntry
    group: str  # ToolGroup.key
    available: bool
    via: str | None  # "which" | "path" | "dir" | "dpkg" | None
    location: str | None  # which/path 为可执行路径;dir 为目录路径;dpkg 为 "apt:<包名>"
    status: str | None = None
    executable_present: bool | None = None
    package_present: bool | None = None
    version_probe: str = VERSION_PROBE_NOT_PROBED
    matched_name: str | None = None  # 实际命中的可执行命令名(如 secretsdump.py)

    def __post_init__(self) -> None:
        resolved_status = self.status
        if resolved_status is None:
            if self.via in ("dpkg", "dir"):
                resolved_status = STATUS_PACKAGE_ONLY
            elif self.available:
                resolved_status = STATUS_EXECUTABLE
            else:
                resolved_status = STATUS_MISSING
        if resolved_status not in VALID_TOOL_STATUSES:
            raise ValueError(f"非法工具状态: {resolved_status!r}")
        is_exe = resolved_status == STATUS_EXECUTABLE
        resolved_exe = (
            is_exe
            if self.executable_present is None
            else bool(self.executable_present)
        )
        if resolved_exe != is_exe:
            raise ValueError(
                f"ToolStatus 状态不一致: status={resolved_status!r} "
                f"与 executable_present={resolved_exe!r} 冲突"
            )
        resolved_pkg = self.package_present
        if resolved_pkg is None and self.via == "dpkg":
            resolved_pkg = True
        resolved_matched = self.matched_name
        if is_exe and not resolved_matched:
            resolved_matched = self.entry.name
        object.__setattr__(self, "status", resolved_status)
        object.__setattr__(self, "executable_present", is_exe)
        object.__setattr__(self, "available", is_exe)
        object.__setattr__(self, "package_present", resolved_pkg)
        object.__setattr__(self, "matched_name", resolved_matched)

    @property
    def display_name(self) -> str:
        """渲染可执行工具时优先展示实际命中的命令入口名。"""
        return self.matched_name or self.entry.name


def _summarize_statuses(statuses: Iterable[ToolStatus]) -> dict[str, int]:
    items = list(statuses)
    exe = sum(1 for s in items if s.status == STATUS_EXECUTABLE)
    pkg = sum(1 for s in items if s.status == STATUS_PACKAGE_ONLY)
    miss = sum(1 for s in items if s.status == STATUS_MISSING)
    unk = sum(1 for s in items if s.status == STATUS_UNKNOWN)
    return {
        "available": exe,
        "executable_present": exe,
        "package_only": pkg,
        "missing": miss,
        "unknown": unk,
        "total": len(items),
    }


@dataclass(frozen=True)
class ScanResult:
    """一次实时盘点的完整结果;渲染与计数同源。"""

    catalog: tuple[ToolGroup, ...]
    statuses: tuple[ToolStatus, ...]
    dpkg_available: bool  # 本机是否有 dpkg(显式传入包集合时视为有)
    dpkg_error: str | None = None

    @property
    def executable(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == STATUS_EXECUTABLE]

    @property
    def available(self) -> list[ToolStatus]:
        """直接可执行工具列表(``executable`` 兼容别名;不含 package_only/unknown)。"""
        return self.executable

    @property
    def package_only(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == STATUS_PACKAGE_ONLY]

    @property
    def missing(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == STATUS_MISSING]

    @property
    def unknown(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == STATUS_UNKNOWN]

    @property
    def core_top25(self) -> list[ToolStatus]:
        """Top 25 核心高壁垒工具盘点状态。"""
        return [s for s in self.statuses if s.entry.tier == TIER_CORE_TOP25]

    @property
    def extended(self) -> list[ToolStatus]:
        """扩展诊断工具盘点状态。"""
        return [s for s in self.statuses if s.entry.tier == TIER_EXTENDED]

    def by_group(self) -> dict[str, list[ToolStatus]]:
        """按分组归集状态,顺序与目录一致。"""
        grouped: dict[str, list[ToolStatus]] = {g.key: [] for g in self.catalog}
        for status in self.statuses:
            grouped[status.group].append(status)
        return grouped

    def counts(self) -> dict:
        """分层计数快照:全局总账、分组明细与 core_top25/extended 层级明细。"""
        groups = {
            key: _summarize_statuses(statuses)
            for key, statuses in self.by_group().items()
        }
        overall = _summarize_statuses(self.statuses)

        core_items = self.core_top25
        ext_items = self.extended
        core_groups = {
            key: _summarize_statuses(
                s for s in core_items if s.entry.core_group == key
            )
            for key, _ in CORE_GROUP_SPECS
        }
        core_summary = {
            **_summarize_statuses(core_items),
            "groups": core_groups,
        }
        ext_summary = _summarize_statuses(ext_items)

        return {
            **overall,
            "groups": groups,
            "tiers": {
                TIER_CORE_TOP25: core_summary,
                TIER_EXTENDED: ext_summary,
            },
        }


def parse_dpkg_l(output: str) -> set[str]:
    """解析 ``dpkg -l`` 文本,返回已安装包名集合(去掉 ``:amd64`` 等架构后缀)。

    只认状态列 ``ii``(已安装且配置完毕);``rc``(已卸载残留配置)等一律不算。
    """
    packages = set()
    for line in output.splitlines():
        if not line.startswith("ii "):
            continue
        fields = line.split()
        if len(fields) < 2:
            continue
        packages.add(fields[1].split(":", 1)[0])
    return packages


def _is_executable_file(path: str) -> bool:
    """检查路径是否为带执行位且满足 ``X_OK`` 的普通文件(只读 stat/access)。"""
    try:
        info = os.stat(path)
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    if (info.st_mode & 0o111) == 0:
        return False
    return os.access(path, os.X_OK)


def _load_dpkg_packages() -> tuple[set[str], bool, str | None]:
    """本机 ``dpkg -l`` 只读查询(有界超时 15s)。

    返回 ``(包名集合, 本机是否有 dpkg, 查询错误描述)``。
    """
    dpkg_path = shutil.which("dpkg")
    if dpkg_path is None:
        return set(), False, None
    try:
        # 只读查询本机包数据库,绝不派生目录内工具或自动安装;参数为固定只读字面量。
        proc = subprocess.run(  # noqa: S603
            [dpkg_path, "-l"],
            capture_output=True,
            text=True,
            timeout=_DPKG_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return set(), True, f"dpkg -l 超时(>{_DPKG_TIMEOUT_SECONDS:g}s)"
    except OSError as exc:
        return set(), True, f"dpkg -l 执行失败:{exc}"
    if proc.returncode != 0:
        return set(), True, f"dpkg -l 返回非零退出码:{proc.returncode}"
    return parse_dpkg_l(proc.stdout), True, None


def _probe(
    entry: ToolEntry,
    *,
    group_key: str,
    which: Callable[[str], str | None],
    dpkg_packages: set[str],
    dpkg_available: bool,
    dpkg_error: str | None,
    extra_dirs: tuple[str, ...],
) -> ToolStatus:
    """实时探测单个工具(支持主名与 aliases 双入口),区分四类可用状态。"""
    matched_package: str | None = None
    if not dpkg_available or dpkg_error is not None:
        package_present: bool | None = None
    else:
        for pkg in entry.probe_packages:
            if pkg in dpkg_packages:
                matched_package = pkg
                break
        package_present = matched_package is not None

    for probe_name in entry.probe_names:
        found = which(probe_name)
        if found and (not os.path.lexists(found) or _is_executable_file(found)):
            return ToolStatus(
                entry=entry,
                group=group_key,
                available=True,
                via="which",
                location=found,
                status=STATUS_EXECUTABLE,
                executable_present=True,
                package_present=package_present,
                matched_name=probe_name,
            )

    dir_location: str | None = None
    for probe_name in entry.probe_names:
        for directory in extra_dirs:
            candidate = os.path.join(directory, probe_name)
            if _is_executable_file(candidate):
                return ToolStatus(
                    entry=entry,
                    group=group_key,
                    available=True,
                    via="path",
                    location=candidate,
                    status=STATUS_EXECUTABLE,
                    executable_present=True,
                    package_present=package_present,
                    matched_name=probe_name,
                )
            if os.path.isdir(candidate):
                # 仅检查目录内 O(1) 直接同名入口,不递归遍历且不执行外部工具。
                for sub in (
                    os.path.join(candidate, probe_name),
                    os.path.join(candidate, "bin", probe_name),
                ):
                    if _is_executable_file(sub):
                        return ToolStatus(
                            entry=entry,
                            group=group_key,
                            available=True,
                            via="path",
                            location=sub,
                            status=STATUS_EXECUTABLE,
                            executable_present=True,
                            package_present=package_present,
                            matched_name=probe_name,
                        )
                if dir_location is None:
                    dir_location = candidate

    if dir_location is not None:
        return ToolStatus(
            entry=entry,
            group=group_key,
            available=False,
            via="dir",
            location=dir_location,
            status=STATUS_PACKAGE_ONLY,
            executable_present=False,
            package_present=package_present,
        )

    if package_present is True:
        return ToolStatus(
            entry=entry,
            group=group_key,
            available=False,
            via="dpkg",
            location=f"apt:{matched_package or entry.package or entry.name}",
            status=STATUS_PACKAGE_ONLY,
            executable_present=False,
            package_present=True,
        )

    if dpkg_available and dpkg_error is not None:
        return ToolStatus(
            entry=entry,
            group=group_key,
            available=False,
            via=None,
            location=None,
            status=STATUS_UNKNOWN,
            executable_present=False,
            package_present=None,
        )

    return ToolStatus(
        entry=entry,
        group=group_key,
        available=False,
        via=None,
        location=None,
        status=STATUS_MISSING,
        executable_present=False,
        package_present=package_present,
    )


def scan_tools(
    *,
    which: Callable[[str], str | None] = shutil.which,
    dpkg_packages: set[str] | None = None,
    extra_dirs: Iterable[str] | None = None,
    catalog: tuple[ToolGroup, ...] = TOOL_CATALOG,
) -> ScanResult:
    """实时盘点全目录(无持久化缓存;测试经 which/dpkg_packages/extra_dirs 注入伪环境)。

    ``dpkg_packages`` 为 None 时真实执行 ``dpkg -l``(无 dpkg 则跳过;失败记错误)。
    """
    if dpkg_packages is None:
        loaded_packages, dpkg_available, dpkg_error = _load_dpkg_packages()
    else:
        loaded_packages, dpkg_available, dpkg_error = dpkg_packages, True, None
    dirs = tuple(EXTRA_PROBE_DIRS if extra_dirs is None else extra_dirs)
    statuses = tuple(
        _probe(
            entry,
            group_key=group.key,
            which=which,
            dpkg_packages=loaded_packages,
            dpkg_available=dpkg_available,
            dpkg_error=dpkg_error,
            extra_dirs=dirs,
        )
        for group in catalog
        for entry in group.tools
    )
    return ScanResult(
        catalog=catalog,
        statuses=statuses,
        dpkg_available=dpkg_available,
        dpkg_error=dpkg_error,
    )


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _missing_label(entry: ToolEntry) -> str:
    package = entry.package
    if not package or package == entry.name:
        return entry.name
    return f"{entry.name}(apt 包 {package})"


def _package_only_label(status: ToolStatus) -> str:
    if status.via == "dir":
        return f"{status.entry.name}(目录)"
    if status.via == "dpkg":
        pkg = status.entry.package or status.entry.name
        return (
            f"{status.entry.name}(dpkg)"
            if pkg == status.entry.name
            else f"{status.entry.name}(apt:{pkg})"
        )
    return status.entry.name


def _render_group(group: ToolGroup, statuses: list[ToolStatus], level: int) -> str:
    exe = [s for s in statuses if s.status == STATUS_EXECUTABLE]
    pkg_only = [s for s in statuses if s.status == STATUS_PACKAGE_ONLY]
    miss = [s for s in statuses if s.status == STATUS_MISSING]
    unk = [s for s in statuses if s.status == STATUS_UNKNOWN]

    extras = []
    if pkg_only:
        extras.append(f"仅包{len(pkg_only)}")
    if unk:
        extras.append(f"未知{len(unk)}")
    suffix = f"({'/'.join(extras)})" if extras else ""
    lines = [f"## {group.title}({group.key}) {len(exe)}/{len(statuses)} 可用{suffix}"]

    if level >= 3:
        lines.extend(
            f"- {s.display_name} — {s.entry.summary}(`{s.entry.usage}`)"
            for s in exe
        )
    elif level == 2:
        lines.extend(f"- {s.display_name} — {s.entry.summary}" for s in exe)
    elif exe:
        lines.append("  可执行: " + ", ".join(s.display_name for s in exe))

    if pkg_only:
        if level >= 2:
            lines.append(
                "  仅包/目录(无入口): "
                + ", ".join(_package_only_label(s) for s in pkg_only)
            )
        elif level == 1:
            lines.append(
                "  仅包/目录: " + ", ".join(_package_only_label(s) for s in pkg_only)
            )
        elif level == 0:
            lines.append("  仅包/目录: " + ", ".join(s.entry.name for s in pkg_only))

    # 未知项不并入可执行或未安装;1 级及以上列出名称,0 级及以下保留标题与顶部分层计数。
    if level >= 1 and unk:
        lines.append("  未知: " + ", ".join(s.entry.name for s in unk))
    # 未安装清单(带 apt 包名)只保到 1 级;0 级由标题计数兜底,把预算让给可执行与仅包名。
    if level >= 1 and miss:
        lines.append("  未安装: " + ", ".join(_missing_label(s.entry) for s in miss))
    return "\n".join(lines)


def _resolve_render_view(
    scan: ScanResult,
    *,
    profile: str,
    tier: str | None,
) -> tuple[list[tuple[ToolGroup, list[ToolStatus]]], dict[str, int], bool]:
    """解析待渲染分组列表、同源分层计数及是否为 core_top25 视图。"""
    has_core = any(s.entry.tier == TIER_CORE_TOP25 for s in scan.statuses)
    effective_tier = (
        TIER_CORE_TOP25 if (tier is None and has_core) else (tier or TIER_ALL)
    )
    if effective_tier == TIER_CORE_TOP25:
        core_statuses = scan.core_top25
        by_core_group: dict[str, list[ToolStatus]] = {
            key: [] for key, _ in CORE_GROUP_SPECS
        }
        for st in core_statuses:
            if st.entry.core_group in by_core_group:
                by_core_group[st.entry.core_group].append(st)
        tool_priority = _PROFILE_TOOL_ORDER[profile]
        groups_out: list[tuple[ToolGroup, list[ToolStatus]]] = []
        for gkey in _PROFILE_GROUP_ORDER[profile]:
            items = by_core_group[gkey]
            order = tool_priority.get(gkey, ())
            rank = {name: idx for idx, name in enumerate(order)}
            sorted_items = sorted(
                items, key=lambda s: (rank.get(s.entry.name, len(order)), s.entry.name)
            )
            group_obj = ToolGroup(
                key=gkey,
                title=_CORE_GROUP_TITLES[gkey],
                tools=tuple(s.entry for s in sorted_items),
            )
            groups_out.append((group_obj, sorted_items))
        return groups_out, _summarize_statuses(core_statuses), True

    if effective_tier == TIER_EXTENDED:
        grouped = scan.by_group()
        ext_groups: list[tuple[ToolGroup, list[ToolStatus]]] = []
        ext_statuses: list[ToolStatus] = []
        for group in scan.catalog:
            items = [s for s in grouped[group.key] if s.entry.tier == TIER_EXTENDED]
            if items:
                ext_groups.append(
                    (
                        ToolGroup(
                            key=group.key,
                            title=group.title,
                            tools=tuple(s.entry for s in items),
                        ),
                        items,
                    )
                )
                ext_statuses.extend(items)
        return ext_groups, _summarize_statuses(ext_statuses), False

    grouped = scan.by_group()
    return (
        [(group, grouped[group.key]) for group in scan.catalog],
        _summarize_statuses(scan.statuses),
        False,
    )


def _render_at_level(
    scan: ScanResult,
    level: int,
    current_phase: str | None,
    *,
    profile: str = PROFILE_HYBRID,
    tier: str | None = TIER_ALL,
) -> str:
    view_groups, summary, is_core = _resolve_render_view(
        scan, profile=profile, tier=tier
    )
    if is_core:
        header = (
            f"核心工具(Top 25·画像:{profile}):可执行 "
            f"{summary['executable_present']}/{summary['total']},"
            f"仅包 {summary['package_only']},未装 {summary['missing']}"
        )
        if summary["unknown"]:
            header += f",未知 {summary['unknown']}"
        if scan.dpkg_error:
            header += "(dpkg异常)"
        header += "(未列工具仍可用 run_command;细节 man/--help)。"
        effective_phase = (
            _LEGACY_PHASE_TO_CORE_GROUP.get(current_phase, current_phase)
            if current_phase is not None
            else None
        )
    else:
        header = (
            f"本机工具盘点:可执行 {summary['executable_present']}/{summary['total']},"
            f"仅包/目录 {summary['package_only']},未装 {summary['missing']}"
        )
        if summary["unknown"]:
            header += f",未知 {summary['unknown']}"
        if scan.dpkg_error:
            header += "(dpkg 查询异常)"
        header += (
            "(仅包/目录无直接入口;未登记工具可直接用 run_command;细节请 man/--help)。"
        )
        effective_phase = current_phase

    parts = [header]
    for group, statuses in view_groups:
        # 当前阶段分组比其余组高一级细节(阶段优先裁剪);负层级或未指定则全体同级。
        group_level = (
            min(3, level + 1)
            if (level >= 0 and group.key == effective_phase)
            else level
        )
        parts.append(_render_group(group, statuses, group_level))
    return "\n\n".join(parts)


def _hard_truncate(text: str, budget_bytes: int) -> str:
    """兜底:最稀疏层级仍超预算时按字节硬截(防截断半个 UTF-8 字符)。"""
    raw = text.encode("utf-8")
    if len(raw) <= budget_bytes:
        return text
    keep = max(0, budget_bytes - _utf8_len(_TRUNCATED_MARK))
    return raw[:keep].decode("utf-8", errors="ignore") + _TRUNCATED_MARK


def render_tool_map(
    scan: ScanResult,
    *,
    budget_bytes: int = MAP_BUDGET_BYTES,
    current_phase: str | None = None,
    profile: str = PROFILE_HYBRID,
    tier: str | None = None,
) -> str:
    """渲染注入 system prompt 的地图正文(不含标题,标题由 prompts 层加)。

    返回文本保证 ≤ budget_bytes(UTF-8 字节)。
    - ``tier`` 默认 None:目录含 ``core_top25`` 时仅渲染 Top 25 核心高壁垒工具(全装环境
      维持 ``level=3`` 含关键用法),自定义小目录则按原分组渲染;显式传 ``"all"`` 可渲染
      全目录,传 ``"extended"`` 仅渲染扩展目录。
    - ``profile``:场景画像(``hybrid`` / ``web_api`` / ``intranet_ad``),动态调整 Top 25
      分组与工具置顶顺序。
    - ``current_phase``:可选阶段优先分组 key。
    """
    if budget_bytes <= 0:
        raise ValueError("budget_bytes 必须为正")
    if profile not in VALID_SCENARIO_PROFILES:
        raise ValueError(
            f"非法场景画像 profile={profile!r},可选: {VALID_SCENARIO_PROFILES}"
        )
    if tier is not None and tier not in VALID_RENDER_TIERS:
        raise ValueError(
            f"非法工具层级 tier={tier!r},可选: {VALID_RENDER_TIERS}"
        )

    for level in (3, 2, 1, 0):
        text = _render_at_level(
            scan, level, current_phase, profile=profile, tier=tier
        )
        if _utf8_len(text) <= budget_bytes:
            return text
    if current_phase is not None:
        text = _render_at_level(scan, 0, None, profile=profile, tier=tier)
        if _utf8_len(text) <= budget_bytes:
            return text
    floor = _render_at_level(scan, -1, None, profile=profile, tier=tier)
    if _utf8_len(floor) <= budget_bytes:
        return floor
    return _hard_truncate(floor, budget_bytes)


def render_startup_line(scan: ScanResult) -> str:
    """一行启动日志(供 ``foam run``):全局/Top 25 可执行计数、分层与分组计数。"""
    counts = scan.counts()
    groups = ", ".join(
        f"{g.key} {counts['groups'][g.key]['executable_present']}"
        f"/{counts['groups'][g.key]['total']}"
        for g in scan.catalog
    )
    layers = []
    core = counts["tiers"][TIER_CORE_TOP25]
    if core["total"]:
        layers.append(f"核心Top25 {core['executable_present']}/{core['total']}")
    if counts["package_only"]:
        layers.append(f"仅包/目录 {counts['package_only']}")
    if counts["unknown"]:
        layers.append(f"未知 {counts['unknown']}")
    layer_text = f"({', '.join(layers)})" if layers else ""
    if not scan.dpkg_available:
        note = "(本机无 dpkg,仅 PATH/常见路径探测)"
    elif scan.dpkg_error:
        note = f"(dpkg 查询降级:{scan.dpkg_error})"
    else:
        note = ""
    return (
        f"工具盘点:{counts['executable_present']}/{counts['total']} 可执行"
        f"{layer_text} [{groups}]{note}"
    )
