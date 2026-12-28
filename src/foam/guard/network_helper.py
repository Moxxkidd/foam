"""R11 限权网络边界 helper。

此模块只在 Linux/euid=0 的 protected 路径由 root Foam 控制面启动。对外仅
接收严格 JSON；网络与进程管理命令均由本模块生成固定 argv，不接受 shell
或 nft 文本。清理成功后保留 root 私有 cleaned 标记供重启对账。真实特权
验证限隔离 Linux harness。
"""

from __future__ import annotations

import argparse
import array
import ctypes
import hashlib
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess  # noqa: S403  # 管理面只执行固定 argv
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_MESSAGE_SIZE = 64 * 1024
COMMAND_TIMEOUT = 10.0
# R30-A: 受控入站回连硬边界（仅 TCP、非特权端口、单 run 最多 16 个离散端口）。
MIN_CALLBACK_PORT = 1024
MAX_CALLBACK_PORT = 65535
MAX_CALLBACK_PORTS = 16
CALLBACK_PROTOCOL = "tcp"
# R30-B: 冻结期精确主机名→固定 IP 绑定硬边界（防 DNS 放大与注入）。
MAX_BOUND_HOSTS = 32
MAX_IPS_PER_HOST = 8
MAX_TOTAL_BOUND_IPS = 64
_NETNS_ETC_ROOT = Path("/etc/netns")
_BOUND_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PORT_TOKEN_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_PROC_TCP_PATHS = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))
# 锁定 root exec/UID 切换的兼容语义；root 子进程也只能获得最小 bounding set。
REQUIRED_SECUREBITS = 0x0A
_CAPABILITIES = (
    ("setgid", 6),
    ("kill", 5),
    ("setuid", 7),
    ("net_admin", 12),
    ("sys_admin", 21),
)
_CAPABILITY_BITS = dict(_CAPABILITIES)
_BOUNDARY_RE = re.compile(r"^fb[0-9a-f]{12}$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9]{1,14}$")
_ALLOWED_KEYS = {
    "create": {"op", "policy"},
    "retire": {"op"},
    "apply": {"op", "policy"},
    "close": {"op"},
    "status": {"op"},
    "recover": {"op"},
}
_MANIFEST_KEYS = {
    "version",
    "boundary_id",
    "netns",
    "host_interface",
    "tool_interface",
    "nft_table",
    "ipv4",
    "ipv6",
    "helper_pid",
    "helper_start",
    "generation",
}
_OPTIONAL_MANIFEST_KEYS = {"callback_ports"}
_CLEANED_MANIFEST = "cleaned.json"


class BoundaryError(RuntimeError):
    """边界无法建立、验证或清理；调用方不得降级执行。"""


class ExecutionUnsupportedError(BoundaryError):
    """当前平台或权限配置不支持 protected 执行。"""


class ProtocolError(BoundaryError):
    """管理协议不符合严格 JSON schema。"""


def require_supported() -> None:
    """protected 只支持已以 root 启动的 Linux 控制面，不自动 sudo。"""
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ExecutionUnsupportedError("protected 执行仅支持 Linux 且 euid=root")


def _reject_constant(value: str) -> None:
    raise ProtocolError(f"非法 JSON 数值 {value}")


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError(f"重复字段 {key}")
        result[key] = value
    return result


def parse_callback_ports(specs: Any) -> tuple[int, ...]:
    """解析并校验操作员显式声明的受控 TCP 回连端口（1024-65535，上限 16 个）。"""
    if specs is None:
        return ()
    raw_items = [specs] if isinstance(specs, str) else list(specs)
    ports: set[int] = set()
    for raw in raw_items:
        if not isinstance(raw, str) or not raw.strip() or raw != raw.strip():
            raise ValueError(
                f"非法回连端口声明 {raw!r}: 必须为纯端口或窄区间(如 4444 或 8000-8003)"
            )
        for token in raw.split(","):
            if not token:
                raise ValueError(f"非法回连端口声明 {raw!r}: 含空端口项")
            if "-" in token:
                parts = token.split("-")
                if len(parts) != 2 or not all(
                    _PORT_TOKEN_RE.fullmatch(p) for p in parts
                ):
                    raise ValueError(
                        f"非法回连端口区间 {token!r}: "
                        "仅支持纯十进制非特权 TCP 端口区间(1024-65535)"
                    )
                lo, hi = int(parts[0]), int(parts[1])
                if lo > hi:
                    raise ValueError(
                        f"非法回连端口区间 {token!r}: 起始端口大于结束端口"
                    )
                if lo < MIN_CALLBACK_PORT or hi > MAX_CALLBACK_PORT:
                    raise ValueError(
                        f"回连端口 {token!r} 越界: 仅允许非特权端口 "
                        f"{MIN_CALLBACK_PORT}-{MAX_CALLBACK_PORT}"
                    )
                if hi - lo + 1 > MAX_CALLBACK_PORTS:
                    raise ValueError(
                        f"回连端口区间 {token!r} 超过单次 run 上限 "
                        f"{MAX_CALLBACK_PORTS} 个端口"
                    )
                ports.update(range(lo, hi + 1))
            else:
                if not _PORT_TOKEN_RE.fullmatch(token):
                    raise ValueError(
                        f"非法回连端口 {token!r}: 仅支持纯十进制 TCP 端口号(1024-65535)"
                    )
                port = int(token)
                if port < MIN_CALLBACK_PORT or port > MAX_CALLBACK_PORT:
                    raise ValueError(
                        f"回连端口 {port} 越界: 仅允许非特权端口 "
                        f"{MIN_CALLBACK_PORT}-{MAX_CALLBACK_PORT}"
                    )
                ports.add(port)
            if len(ports) > MAX_CALLBACK_PORTS:
                raise ValueError(
                    f"授权回连端口总数超过单次 run 上限 {MAX_CALLBACK_PORTS} 个"
                )
    return tuple(sorted(ports))


def normalize_callback_ports(
    ports: Any, *, require_canonical: bool = False
) -> tuple[int, ...]:
    """校验并规范化回连端口整数序列；helper 协议/manifest 要求已排序去重。"""
    if ports is None:
        return ()
    if require_canonical:
        if not isinstance(ports, list) or len(ports) > MAX_CALLBACK_PORTS:
            raise ProtocolError("callback_ports 必须是长度 <=16 的整数数组")
        prev = 0
        validated: list[int] = []
        for item in ports:
            if (
                not isinstance(item, int)
                or isinstance(item, bool)
                or item < MIN_CALLBACK_PORT
                or item > MAX_CALLBACK_PORT
                or item <= prev
            ):
                raise ProtocolError(
                    "callback_ports 必须是严格递增的 1024-65535 整数数组"
                )
            prev = item
            validated.append(item)
        return tuple(validated)
    if isinstance(ports, (str, bytes)):
        raise BoundaryError("callback_ports 必须是整数序列")
    collected: set[int] = set()
    for item in ports:
        if (
            not isinstance(item, int)
            or isinstance(item, bool)
            or item < MIN_CALLBACK_PORT
            or item > MAX_CALLBACK_PORT
        ):
            raise BoundaryError(
                f"回连端口 {item!r} 非法: 仅允许 "
                f"{MIN_CALLBACK_PORT}-{MAX_CALLBACK_PORT} 整数"
            )
        collected.add(item)
        if len(collected) > MAX_CALLBACK_PORTS:
            raise BoundaryError(f"授权回连端口总数超过上限 {MAX_CALLBACK_PORTS}")
    return tuple(sorted(collected))


def find_listening_tcp_ports(
    *,
    proc_paths: tuple[Path, ...] = _PROC_TCP_PATHS,
    require_present: bool = False,
) -> frozenset[int]:
    """只读解析 /proc/net/tcp{,6} 中处于 LISTEN(0A) 状态的本地 TCP 端口。"""
    listening: set[int] = set()
    found_any = False
    for proc_path in proc_paths:
        try:
            text = proc_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except OSError as exc:
            if require_present:
                raise BoundaryError(
                    f"无法读取宿主机监听端口表 {proc_path}: {exc}"
                ) from exc
            continue
        found_any = True
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3].upper() != "0A":
                continue
            _, sep, port_hex = parts[1].rpartition(":")
            if not sep:
                continue
            try:
                listening.add(int(port_hex, 16))
            except ValueError:
                continue
    if require_present and not found_any:
        raise BoundaryError("无法读取宿主机 /proc/net/tcp 监听表，拒绝安装回连 DNAT")
    return frozenset(listening)


def is_valid_bound_hostname(host: Any) -> bool:
    """校验可安全写入 /etc/hosts 的规范化 ASCII 精确主机名（严禁通配符/localhost）。"""
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    if host != host.lower() or host.startswith(".") or host.endswith("."):
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if all(ch.isdigit() or ch == "." for ch in host):
        return False
    return all(_BOUND_HOST_LABEL_RE.fullmatch(label) for label in host.split("."))


def ip_sort_key(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[int, int]:
    """确定性 IP 排序键：IPv4 升序在前，IPv6 升序在后。"""
    return (addr.version, int(addr))


def validate_bound_ip(
    raw_ip: Any,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """校验并规范化绑定 IP；拒绝未指定、回环、组播、链路本地、带 zone 与 v4-mapped。"""
    if isinstance(raw_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = raw_ip
    elif isinstance(raw_ip, str):
        if not raw_ip or raw_ip != raw_ip.strip() or "%" in raw_ip:
            raise BoundaryError(f"非法绑定 IP {raw_ip!r}: 含空白或 zone 后缀")
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise BoundaryError(f"非法绑定 IP {raw_ip!r}: {exc}") from exc
    else:
        raise BoundaryError(f"非法绑定 IP {raw_ip!r}: 必须是 IP 地址")
    if addr.is_unspecified:
        raise BoundaryError(f"拒绝绑定未指定地址 {addr}")
    if addr.is_loopback:
        raise BoundaryError(
            f"拒绝绑定回环地址 {addr}（protected 工具 netns 不可达宿主回环）"
        )
    if addr.is_multicast:
        raise BoundaryError(f"拒绝绑定组播地址 {addr}")
    if addr.is_link_local:
        raise BoundaryError(f"拒绝绑定链路本地地址 {addr}（防元数据/不可跨网段地址）")
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise BoundaryError(f"拒绝绑定 IPv4-mapped IPv6 地址 {addr}")
    return addr


def normalize_host_entries(
    entries: Any, *, require_canonical: bool = False
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """校验并规范化主机名→IP 列表；helper 协议要求已排序去重且字段严格。"""
    if entries is None:
        return ()
    if not isinstance(entries, list) or len(entries) > MAX_BOUND_HOSTS:
        err_cls = ProtocolError if require_canonical else BoundaryError
        raise err_cls(f"hosts 必须是长度 <={MAX_BOUND_HOSTS} 的数组")
    err_cls = ProtocolError if require_canonical else BoundaryError
    result: list[tuple[str, tuple[str, ...]]] = []
    seen_hosts: set[str] = set()
    prev_host = ""
    total_ips = 0
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"hostname", "ips"}:
            raise err_cls("hosts 条目必须仅包含 hostname 与 ips")
        raw_host = item["hostname"]
        if not isinstance(raw_host, str):
            raise err_cls("hosts.hostname 必须是字符串")
        host = raw_host if require_canonical else raw_host.strip().lower().rstrip(".")
        if not is_valid_bound_hostname(host):
            raise err_cls(f"非法绑定主机名 {raw_host!r}")
        if require_canonical and host <= prev_host:
            raise ProtocolError("hosts 必须按 hostname 严格升序且无重复")
        if host in seen_hosts:
            raise err_cls(f"重复的绑定主机名 {host!r}")
        seen_hosts.add(host)
        prev_host = host

        raw_ips = item["ips"]
        if (
            not isinstance(raw_ips, list)
            or not raw_ips
            or len(raw_ips) > MAX_IPS_PER_HOST
        ):
            raise err_cls(
                f"主机 {host!r} 的 ips 必须包含 1-{MAX_IPS_PER_HOST} 个 IP 地址"
            )
        parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        seen_ips: set[str] = set()
        prev_key: tuple[int, int] | None = None
        for raw_ip in raw_ips:
            if not isinstance(raw_ip, str):
                raise err_cls("hosts.ips 元素必须是字符串")
            try:
                addr = validate_bound_ip(raw_ip)
            except BoundaryError as exc:
                raise err_cls(str(exc)) from exc
            ip_str = str(addr)
            if require_canonical:
                if ip_str != raw_ip:
                    raise ProtocolError(f"hosts IP {raw_ip!r} 非规范形态")
                key = ip_sort_key(addr)
                if prev_key is not None and key <= prev_key:
                    raise ProtocolError("hosts.ips 必须严格升序去重")
                prev_key = key
            if ip_str in seen_ips:
                raise err_cls(f"主机 {host!r} 包含重复 IP {ip_str}")
            seen_ips.add(ip_str)
            parsed_ips.append(addr)
        total_ips += len(parsed_ips)
        if total_ips > MAX_TOTAL_BOUND_IPS:
            raise err_cls(f"绑定固定 IP 总数超过单次 run 上限 {MAX_TOTAL_BOUND_IPS}")
        if not require_canonical:
            parsed_ips.sort(key=ip_sort_key)
        result.append((host, tuple(str(addr) for addr in parsed_ips)))
    if not require_canonical:
        result.sort(key=lambda pair: pair[0])
    return tuple(result)


def render_netns_hosts(policy: Any) -> str:
    """生成 per-run netns /etc/hosts 隔离文件内容（始终阻断宿主机 /etc/hosts）。"""
    lines = [
        "# Managed by Foam protected boundary (read-only for tools)",
        "127.0.0.1 localhost",
        "::1 localhost ip6-localhost ip6-loopback",
    ]
    raw_hosts = getattr(policy, "hosts", ()) or ()
    for hostname, ips in raw_hosts:
        if not is_valid_bound_hostname(hostname):
            raise BoundaryError(f"非法 netns hosts 主机名 {hostname!r}")
        for ip_str in ips:
            addr = validate_bound_ip(ip_str)
            lines.append(f"{addr} {hostname}")
    return "\n".join(lines) + "\n"


def _validate_policy(value: Any) -> dict[str, Any]:
    required = {"cidrs", "dns", "digest"}
    allowed = required | {"callback_ports", "hosts"}
    if (
        not isinstance(value, dict)
        or not required.issubset(value)
        or not set(value).issubset(allowed)
    ):
        raise ProtocolError("policy 字段不完整或含未知字段")
    cidrs = value["cidrs"]
    if not isinstance(cidrs, list) or len(cidrs) > 4096:
        raise ProtocolError("policy.cidrs 必须是有界数组")
    normalized = []
    parsed_cidrs = []
    for cidr in cidrs:
        if not isinstance(cidr, str):
            raise ProtocolError("CIDR 必须是字符串")
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            normalized.append(str(net))
            parsed_cidrs.append(net)
        except ValueError as exc:
            raise ProtocolError("非法 CIDR") from exc
    dns = value["dns"]
    if dns is not None:
        if not isinstance(dns, str):
            raise ProtocolError("DNS 必须是 IP 字符串或 null")
        try:
            address = ipaddress.ip_address(dns)
        except ValueError as exc:
            raise ProtocolError("非法 DNS 地址") from exc
        if not any(address in net for net in parsed_cidrs):
            raise ProtocolError("DNS 不在授权 CIDR 内")
        dns = str(address)
    if not isinstance(value["digest"], str) or len(value["digest"]) > 1024:
        raise ProtocolError("policy.digest 非法")
    callback_ports = list(
        normalize_callback_ports(
            value.get("callback_ports", []), require_canonical=True
        )
    )
    hosts = normalize_host_entries(value.get("hosts", []), require_canonical=True)
    for host, ips in hosts:
        for ip_str in ips:
            addr = ipaddress.ip_address(ip_str)
            if not any(addr in net for net in parsed_cidrs):
                raise ProtocolError(
                    f"主机绑定 {host} -> {ip_str} 未被 policy.cidrs 授权覆盖"
                )
    return {
        "cidrs": normalized,
        "dns": dns,
        "digest": value["digest"],
        "callback_ports": callback_ports,
        "hosts": [{"hostname": host, "ips": list(ips)} for host, ips in hosts],
    }


def decode_request(raw: bytes) -> dict[str, Any]:
    """解析唯一管理协议；拒绝重复/未知字段、非有限数和超大输入。"""
    if len(raw) > MAX_MESSAGE_SIZE:
        raise ProtocolError("管理消息过大")
    try:
        text = raw.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("非法 JSON 管理消息") from exc
    if not isinstance(value, dict) or not isinstance(value.get("op"), str):
        raise ProtocolError("管理消息必须是含 op 的对象")
    op = value["op"]
    if op not in _ALLOWED_KEYS or set(value) != _ALLOWED_KEYS[op]:
        raise ProtocolError("未知命令或字段")
    if "policy" in value:
        value["policy"] = _validate_policy(value["policy"])
    return value


def required_capability_mask() -> int:
    return sum(1 << bit for _, bit in _CAPABILITIES)


def verify_security_status(
    status: dict[str, str], *, securebits: int
) -> dict[str, Any]:
    """回读五类 capability、securebits 与 NNP，任何偏差均拒绝监听。"""
    expected = required_capability_mask()
    expected_values = {
        "CapInh": 0,
        "CapPrm": expected,
        "CapEff": expected,
        "CapBnd": expected,
        "CapAmb": 0,
    }
    try:
        actual = {key: int(status[key], 16) for key in expected_values}
    except (KeyError, ValueError) as exc:
        raise BoundaryError("无法回读 helper capability 状态") from exc
    if actual != expected_values:
        raise BoundaryError(f"helper capability 集合不符: {actual}")
    if status.get("NoNewPrivs") != "1":
        raise BoundaryError("helper NoNewPrivs 未生效")
    if securebits != REQUIRED_SECUREBITS:
        raise BoundaryError("helper securebits 未按最小权限锁定")
    return {
        "capabilities": [name for name, _ in _CAPABILITIES],
        "capability_mask": f"{expected:016x}",
        "securebits": securebits,
        "no_new_privs": True,
    }


def _self_status() -> dict[str, str]:
    result = {}
    for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            result[key] = value.strip()
    return result


def harden_process() -> dict[str, Any]:
    """清 ambient/bounding，capset 到五个实际能力，并锁 securebits+NNP。"""
    require_supported()
    libc = ctypes.CDLL(None, use_errno=True)

    def prctl(option: int, arg2: int = 0, arg3: int = 0) -> int:
        result = libc.prctl(option, arg2, arg3, 0, 0)
        if result < 0:
            error = ctypes.get_errno()
            raise BoundaryError(f"prctl({option}) 失败: {os.strerror(error)}")
        return result

    prctl(47, 4)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    prctl(28, REQUIRED_SECUREBITS)  # PR_SET_SECUREBITS
    last_cap = int(Path("/proc/sys/kernel/cap_last_cap").read_text().strip())
    required = required_capability_mask()
    for bit in range(last_cap + 1):
        if not required & (1 << bit):
            prctl(24, bit)  # PR_CAPBSET_DROP

    class CapHeader(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class CapData(ctypes.Structure):
        _fields_ = [
            ("effective", ctypes.c_uint32),
            ("permitted", ctypes.c_uint32),
            ("inheritable", ctypes.c_uint32),
        ]

    header = CapHeader(0x20080522, 0)
    data = (CapData * 2)()
    for index, shift in ((0, 0), (1, 32)):
        data[index].effective = (required >> shift) & 0xFFFFFFFF
        data[index].permitted = (required >> shift) & 0xFFFFFFFF
        data[index].inheritable = 0
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0:
        error = ctypes.get_errno()
        raise BoundaryError(f"capset 失败: {os.strerror(error)}")
    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    return verify_security_status(
        _self_status(),
        securebits=prctl(27),  # PR_GET_SECUREBITS
    )


@dataclass(frozen=True)
class ResourceConfig:
    boundary_id: str
    netns: str
    host_interface: str
    tool_interface: str
    nft_table: str
    host_ipv4: str
    ipv4: str
    host_ipv6: str
    ipv6: str

    @property
    def manifest_names(self) -> dict[str, str]:
        return {
            "netns": self.netns,
            "host_interface": self.host_interface,
            "tool_interface": self.tool_interface,
            "nft_table": self.nft_table,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
        }


def resource_config(boundary_id: str) -> ResourceConfig:
    if not _BOUNDARY_RE.fullmatch(boundary_id):
        raise BoundaryError("非法 boundary_id")
    suffix = boundary_id[-12:]
    digest = hashlib.sha256(boundary_id.encode("ascii")).digest()
    base4 = f"10.{digest[0]}.{digest[1] & 0xFC}"
    base6 = f"fd11:{digest[2:4].hex()}::"
    return ResourceConfig(
        boundary_id=boundary_id,
        netns=f"fn{suffix}",
        host_interface=f"fh{suffix}",
        tool_interface=f"ft{suffix}",
        nft_table=f"ftb{suffix}",
        host_ipv4=f"{base4}.1",
        ipv4=f"{base4}.2",
        host_ipv6=f"{base6}1",
        ipv6=f"{base6}2",
    )


def _process_start(pid: int) -> str:
    text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    return text.rsplit(") ", 1)[1].split()[19]


def _pid_is_active(pid: int, start: str) -> bool:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        fields = raw.rsplit(") ", 1)[1].split()
    except OSError:
        return False
    return len(fields) > 19 and fields[19] == start and fields[0] != "Z"


def read_manifest(
    path: str | Path,
    *,
    expected_boundary_id: str,
    owner_uid: int = 0,
) -> dict[str, Any]:
    """只信 root 私有、字段完整且资源名与 boundary 精确匹配的 manifest。"""
    manifest_path = Path(path)
    try:
        info = manifest_path.lstat()
    except OSError as exc:
        raise BoundaryError(f"manifest 不可读取: {exc}") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != owner_uid
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise BoundaryError("manifest 所有权或权限不明")
    try:
        raw = manifest_path.read_bytes()
        if len(raw) > MAX_MESSAGE_SIZE:
            raise BoundaryError("manifest 过大")
        value = json.loads(raw, object_pairs_hook=_object_without_duplicates)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BoundaryError("manifest 格式非法") from exc
    if (
        not isinstance(value, dict)
        or not _MANIFEST_KEYS.issubset(value)
        or not set(value).issubset(_MANIFEST_KEYS | _OPTIONAL_MANIFEST_KEYS)
    ):
        raise BoundaryError("manifest 字段不完整或含未知字段")
    if "callback_ports" in value:
        try:
            normalize_callback_ports(value["callback_ports"], require_canonical=True)
        except ProtocolError as exc:
            raise BoundaryError(f"manifest callback_ports 非法: {exc}") from exc
    if value["version"] != 1 or value["boundary_id"] != expected_boundary_id:
        raise BoundaryError("manifest boundary 身份不符")
    config = resource_config(expected_boundary_id)
    if any(value[key] != expected for key, expected in config.manifest_names.items()):
        raise BoundaryError("manifest 资源归属不符")
    if (
        not isinstance(value["helper_pid"], int)
        or isinstance(value["helper_pid"], bool)
        or value["helper_pid"] <= 0
        or not isinstance(value["helper_start"], str)
        or not value["helper_start"].isdigit()
    ):
        raise BoundaryError("manifest helper 身份非法")
    generation = value["generation"]
    if generation is not None:
        if not isinstance(generation, dict) or set(generation) != {
            "pid",
            "start",
            "token",
        }:
            raise BoundaryError("manifest generation 非法")
        if (
            not isinstance(generation["pid"], int)
            or isinstance(generation["pid"], bool)
            or generation["pid"] <= 0
            or not isinstance(generation["start"], str)
            or not generation["start"].isdigit()
            or not isinstance(generation["token"], str)
            or not re.fullmatch(r"[0-9a-f]{32}", generation["token"])
        ):
            raise BoundaryError("manifest generation 身份非法")
    return value


def write_manifest(path: str | Path, value: dict[str, Any]) -> None:
    """以 0600 原子更新 root 私有 manifest。"""
    destination = Path(path)
    temporary = destination.with_suffix(".tmp")
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    fd = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
    )
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, destination)


def render_nft_rules(
    policy: Any,
    *,
    table: str,
    interface: str,
    ipv4: str,
    ipv6: str,
    replace: bool = False,
) -> str:
    """生成 per-run inet 表；无关 forward/input 默认 accept。"""
    if not _NAME_RE.fullmatch(table) or not _NAME_RE.fullmatch(interface):
        raise BoundaryError("非法 nft 资源名")
    address4 = str(ipaddress.IPv4Address(ipv4))
    address6 = str(ipaddress.IPv6Address(ipv6))
    callback_ports = normalize_callback_ports(
        getattr(policy, "callback_ports", ()) or ()
    )
    port_set = (
        "{ " + ", ".join(str(port) for port in callback_ports) + " }"
        if callback_ports
        else ""
    )
    v4_cidrs = [network for network in policy.cidrs if network.version == 4]
    v6_cidrs = [network for network in policy.cidrs if network.version == 6]
    lines = [f"delete table inet {table}"] if replace else []
    lines.append(f"table inet {table} {{")
    if callback_ports and (v4_cidrs or v6_cidrs):
        lines.extend(
            [
                "    chain prerouting {",
                "        type nat hook prerouting priority dstnat; policy accept;",
            ]
        )
        for network in v4_cidrs:
            lines.append(
                f'        iifname != "{interface}" iifname != "lo" '
                f"fib daddr type local ip saddr {network} "
                f"tcp dport {port_set} dnat ip to {address4}"
            )
        for network in v6_cidrs:
            lines.append(
                f'        iifname != "{interface}" iifname != "lo" '
                f"fib daddr type local ip6 saddr {network} "
                f"tcp dport {port_set} dnat ip6 to {address6}"
            )
        lines.append("    }")
    lines.extend(
        [
            "    chain forward {",
            "        type filter hook forward priority filter; policy accept;",
        ]
    )
    for network in policy.cidrs:
        if network.version == 4:
            lines.append(
                f'        oifname "{interface}" ip saddr {network} '
                f"ip daddr {address4} ct state established accept"
            )
            if callback_ports:
                lines.append(
                    f'        iifname != "{interface}" oifname "{interface}" '
                    f"ip saddr {network} ip daddr {address4} "
                    f"ct status dnat tcp dport {port_set} accept"
                )
            lines.extend(
                [
                    f'        iifname "{interface}" ip saddr {address4} '
                    f"ip daddr {network} meta l4proto {{ tcp, udp }} accept",
                    f'        iifname "{interface}" ip saddr {address4} '
                    f"ip daddr {network} icmp type echo-request accept",
                ]
            )
        else:
            lines.append(
                f'        oifname "{interface}" ip6 saddr {network} '
                f"ip6 daddr {address6} ct state established accept"
            )
            if callback_ports:
                lines.append(
                    f'        iifname != "{interface}" oifname "{interface}" '
                    f"ip6 saddr {network} ip6 daddr {address6} "
                    f"ct status dnat tcp dport {port_set} accept"
                )
            lines.extend(
                [
                    f'        iifname "{interface}" ip6 saddr {address6} '
                    f"ip6 daddr {network} meta l4proto {{ tcp, udp }} accept",
                    f'        iifname "{interface}" ip6 saddr {address6} '
                    f"ip6 daddr {network} icmpv6 type echo-request accept",
                ]
            )
    lines.extend(
        [
            f'        iifname "{interface}" ip saddr {address4} drop',
            f'        iifname "{interface}" ip6 saddr {address6} drop',
            f'        oifname "{interface}" ip daddr {address4} drop',
            f'        oifname "{interface}" ip6 daddr {address6} drop',
            "    }",
            "    chain input {",
            "        type filter hook input priority filter; policy accept;",
            f'        iifname "{interface}" icmpv6 type '
            "{ nd-neighbor-solicit, nd-neighbor-advert } accept",
            f'        iifname "{interface}" drop',
        ]
    )
    if callback_ports:
        lines.append(
            f'        iifname != "{interface}" iifname != "lo" '
            f"fib daddr type local tcp dport {port_set} drop"
        )
    lines.extend(
        [
            "    }",
            "    chain postrouting {",
            "        type nat hook postrouting priority srcnat; policy accept;",
            f'        iifname "{interface}" ip saddr {address4} '
            f'oifname != "{interface}" masquerade',
            f'        iifname "{interface}" ip6 saddr {address6} '
            f'oifname != "{interface}" masquerade',
            "    }",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class _Policy:
    cidrs: tuple[Any, ...]
    dns: Any
    digest: str
    callback_ports: tuple[int, ...] = ()
    hosts: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @classmethod
    def from_payload(cls, value: dict[str, Any]) -> _Policy:
        return cls(
            cidrs=tuple(ipaddress.ip_network(item) for item in value["cidrs"]),
            dns=ipaddress.ip_address(value["dns"]) if value["dns"] else None,
            digest=value["digest"],
            callback_ports=normalize_callback_ports(
                value.get("callback_ports", []), require_canonical=True
            ),
            hosts=normalize_host_entries(
                value.get("hosts", []), require_canonical=True
            ),
        )


class CommandRunner:
    """所有管理子命令统一 capture/timeout/check，无 shell。"""

    def run(
        self,
        argv: list[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        timeout: float = COMMAND_TIMEOUT,
    ) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(  # noqa: S603  # argv 由 helper 固定生成
                argv,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BoundaryError(f"管理命令 {argv[0]} 失败: {exc}") from exc
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise BoundaryError(
                f"管理命令 {argv[0]} 返回 {result.returncode}: {detail}"
            )
        return result


_REAPER = """\
import os
import signal
import socket
import sys
control = socket.socket(fileno=int(sys.argv[2]))
if control.recv(1) != b"R":
    raise SystemExit(1)
os.setgroups([])
os.setgid(65533)
os.setuid(65533)
control.send(b"R")
control.close()
while True:
    try:
        os.waitpid(-1, 0)
    except ChildProcessError:
        signal.pause()
    except InterruptedError:
        pass
"""


@dataclass
class _Generation:
    pid: int
    start: str
    token: str
    pidfd: int
    pid_namespace_fd: int
    mount_namespace_fd: int
    launcher: subprocess.Popen[bytes]

    def manifest(self) -> dict[str, Any]:
        return {"pid": self.pid, "start": self.start, "token": self.token}

    def close_fds(self) -> None:
        for fd in (self.pidfd, self.pid_namespace_fd, self.mount_namespace_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class BoundaryHelper:
    """单个 run 的特权实现；公开 client 不需要了解这些内部资源。"""

    def __init__(
        self,
        boundary_id: str,
        state_dir: str | Path,
        workdir: str | Path,
        *,
        runner: CommandRunner | None = None,
        recover: bool = False,
    ) -> None:
        self.config = resource_config(boundary_id)
        self.state_dir = Path(state_dir)
        self.workdir = Path(workdir)
        self.manifest_path = self.state_dir / "manifest.json"
        self.runner = runner or CommandRunner()
        self.policy: _Policy | None = None
        self.generation: _Generation | None = None
        self._cleanup_result: dict[str, Any] | None = None
        self._recover = recover
        self._netns_created = False
        self._veth_created = False
        self._nft_created = False
        self._resolver_created = False
        self._hosts_created = False
        self._resolver_dir_created = False
        if not recover:
            self._write_manifest(None)

    def _manifest_value(self, generation: dict[str, Any] | None) -> dict[str, Any]:
        return {
            "version": 1,
            "boundary_id": self.config.boundary_id,
            **self.config.manifest_names,
            "helper_pid": os.getpid(),
            "helper_start": _process_start(os.getpid()),
            "generation": generation,
            "callback_ports": (
                list(self.policy.callback_ports) if self.policy is not None else []
            ),
        }

    def _write_manifest(self, generation: dict[str, Any] | None) -> None:
        write_manifest(self.manifest_path, self._manifest_value(generation))

    def _check_callback_port_conflicts(self, ports: tuple[int, ...]) -> None:
        if not ports:
            return
        listening = find_listening_tcp_ports(require_present=True)
        host_conflicts = sorted(p for p in ports if p in listening)
        if host_conflicts:
            joined = ",".join(str(p) for p in host_conflicts)
            raise BoundaryError(
                f"受控回连端口 {joined} 已被宿主机 TCP 服务占用，拒绝安装 DNAT"
            )
        state_root = self.state_dir.parent
        if state_root.is_dir():
            for entry in sorted(state_root.iterdir()):
                if (
                    entry.name == self.config.boundary_id
                    or not entry.is_dir()
                    or not _BOUNDARY_RE.fullmatch(entry.name)
                ):
                    continue
                peer_manifest = entry / "manifest.json"
                if not peer_manifest.exists():
                    continue
                try:
                    data = read_manifest(peer_manifest, expected_boundary_id=entry.name)
                except BoundaryError:
                    continue
                if not _pid_is_active(data["helper_pid"], data["helper_start"]):
                    continue
                peer_ports = set(data.get("callback_ports") or ())
                overlap = sorted(p for p in ports if p in peer_ports)
                if overlap:
                    joined = ",".join(str(p) for p in overlap)
                    raise BoundaryError(
                        f"受控回连端口 {joined} 与活动边界 {entry.name} 冲突，"
                        "拒绝安装 DNAT"
                    )

    def _install_rules(self, policy: _Policy, *, replace: bool = False) -> None:
        rules = render_nft_rules(
            policy,
            table=self.config.nft_table,
            interface=self.config.host_interface,
            ipv4=self.config.ipv4,
            ipv6=self.config.ipv6,
            replace=replace,
        )
        self.runner.run(["nft", "-f", "-"], input_text=rules)

    def _delete_conntrack(self) -> None:
        # 双向精确清除：-s(orig-src)、-r(入站 DNAT reply-src)、-d(orig-dst)。
        commands = (
            ["conntrack", "-D", "-s", self.config.ipv4],
            ["conntrack", "-D", "-r", self.config.ipv4],
            ["conntrack", "-D", "-d", self.config.ipv4],
            ["conntrack", "-D", "-f", "ipv6", "-s", self.config.ipv6],
            ["conntrack", "-D", "-f", "ipv6", "-r", self.config.ipv6],
            ["conntrack", "-D", "-f", "ipv6", "-d", self.config.ipv6],
        )
        for argv in commands:
            result = self.runner.run(argv, check=False)
            if result.returncode not in (0, 1):
                detail = (result.stderr or result.stdout).strip()
                raise BoundaryError(f"精确删除 conntrack 失败: {detail}")

    def _start_generation(self) -> _Generation:
        """先持有 reaper 身份与 ns FD，再降 UID 并确认 ready。"""
        token = os.urandom(16).hex()
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        argv = [
            "unshare",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child=KILL",
            "--mount-proc",
            sys.executable,
            "-I",
            "-S",
            "-c",
            _REAPER,
            token,
            str(child.fileno()),
        ]
        try:
            launcher = subprocess.Popen(  # noqa: S603  # 固定 reaper argv
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(child.fileno(),),
                start_new_session=True,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except OSError as exc:
            parent.close()
            child.close()
            raise BoundaryError(f"无法启动 PID namespace reaper: {exc}") from exc
        child.close()
        parent.settimeout(COMMAND_TIMEOUT)
        deadline = time.monotonic() + COMMAND_TIMEOUT
        owned_fds = []
        try:
            while time.monotonic() < deadline:
                found = self._find_init(token)
                if found is not None:
                    pid, start, pidfd = found
                    pidns = -1
                    try:
                        pidns = os.open(f"/proc/{pid}/ns/pid", os.O_RDONLY)
                        mntns = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY)
                    except OSError:
                        if pidns >= 0:
                            os.close(pidns)
                        os.close(pidfd)
                        raise
                    owned_fds = [pidfd, pidns, mntns]
                    parent.send(b"R")
                    if parent.recv(1) != b"R":
                        raise BoundaryError("reaper 降权后未确认 ready")
                    owned_fds = []
                    return _Generation(pid, start, token, pidfd, pidns, mntns, launcher)
                if launcher.poll() is not None:
                    raise BoundaryError("PID namespace reaper 提前退出")
                time.sleep(0.02)
            raise BoundaryError("等待 PID namespace reaper ready 超时")
        except BaseException:
            for fd in owned_fds:
                os.close(fd)
            if launcher.poll() is None:
                launcher.kill()
            launcher.wait(timeout=COMMAND_TIMEOUT)
            raise
        finally:
            parent.close()

    def _find_init(self, token: str) -> tuple[int, str, int] | None:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                cmdline = (entry / "cmdline").read_bytes()
                if token.encode("ascii") not in cmdline:
                    continue
                status = (entry / "status").read_text(encoding="utf-8")
                nspid = next(
                    line.split()[1:]
                    for line in status.splitlines()
                    if line.startswith("NSpid:")
                )
                if not nspid or nspid[-1] != "1":
                    continue
                start = _process_start(pid)
                pidfd = os.pidfd_open(pid)
            except (FileNotFoundError, ProcessLookupError, StopIteration):
                continue
            try:
                if _process_start(pid) != start:
                    raise BoundaryError("reaper PID 启动身份发生变化")
                return pid, start, pidfd
            except BaseException:
                os.close(pidfd)
                raise
        return None

    def _signal_generation(self, generation: _Generation) -> None:
        try:
            if _process_start(generation.pid) != generation.start:
                raise BoundaryError("拒绝终止启动身份不符的 reaper")
        except FileNotFoundError:
            return
        try:
            signal.pidfd_send_signal(generation.pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + COMMAND_TIMEOUT
        while time.monotonic() < deadline:
            readable, _, _ = select.select([generation.pidfd], [], [], 0.05)
            if readable:
                break
        else:
            raise BoundaryError("终止 PID namespace init 超时")

    def _stop_generation(self) -> None:
        generation = self.generation
        if generation is None:
            return
        error = None
        try:
            self._signal_generation(generation)
        except BoundaryError as exc:
            error = exc
        try:
            generation.launcher.wait(timeout=COMMAND_TIMEOUT)
        except (subprocess.SubprocessError, OSError) as exc:
            error = error or BoundaryError(f"收割 unshare wrapper 失败: {exc}")
        if error is not None:
            raise error
        generation.close_fds()
        self.generation = None
        self._write_manifest(None)

    def _generation_response(self, epoch: int) -> tuple[dict[str, Any], list[int]]:
        if self.generation is None or self.policy is None:
            raise BoundaryError("没有活动代际")
        return {
            "ok": True,
            "boundary_id": self.config.boundary_id,
            "epoch": epoch,
            "init_pid": self.generation.pid,
            "init_start": self.generation.start,
            "helper_pid": os.getpid(),
            "netns": self.config.netns,
            "scope_digest": self.policy.digest,
            "capabilities": {
                "helper": [name for name, _ in _CAPABILITIES],
                "tool": [],
                "no_new_privs": True,
                "callback_ports": list(self.policy.callback_ports),
                "callback_protocol": CALLBACK_PROTOCOL,
                "bound_hosts": [
                    {"hostname": host, "ips": list(ips)}
                    for host, ips in self.policy.hosts
                ],
            },
        }, [self.generation.pid_namespace_fd, self.generation.mount_namespace_fd]

    def _validate_policy_for_boundary(self, policy: _Policy) -> None:
        """禁止主机绑定 IP 落入本边界内部 veth 网段，防打穿宿主 veth 网关。"""
        v4_veth = ipaddress.IPv4Network(f"{self.config.host_ipv4}/30", strict=False)
        v6_veth = ipaddress.IPv6Network(f"{self.config.host_ipv6}/64", strict=False)
        for host, ips in policy.hosts:
            for ip_str in ips:
                addr = ipaddress.ip_address(ip_str)
                if (addr.version == 4 and addr in v4_veth) or (
                    addr.version == 6 and addr in v6_veth
                ):
                    raise BoundaryError(
                        f"主机绑定 {host} -> {ip_str} 命中边界内部 veth 网段，拒绝安装"
                    )

    @staticmethod
    def _write_netns_file(path: Path, text: str) -> None:
        """无临时文件残留写入 /etc/netns/<netns>/ 下配置（防 bind_etc 误挂）。"""
        encoded = text.encode("utf-8")
        fd = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644
        )
        try:
            os.fchmod(fd, 0o644)
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

    def create(self, policy_value: dict[str, Any]) -> tuple[dict[str, Any], list[int]]:
        if self.policy is not None:
            raise BoundaryError("boundary 已创建")
        policy = _Policy.from_payload(policy_value)
        self._validate_policy_for_boundary(policy)
        config = self.config
        try:
            if (
                shutil.which("conntrack", path="/usr/sbin:/usr/bin:/sbin:/bin")
                is None
            ):
                raise ExecutionUnsupportedError(
                    "宿主机缺少 protected 必需命令: conntrack"
                )
            for key in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
                result = self.runner.run(["sysctl", "-n", key])
                if result.stdout.strip() != "1":
                    raise BoundaryError(
                        f"宿主机未预置 {key}=1，拒绝修改全局 forwarding"
                    )
            self._check_callback_port_conflicts(policy.callback_ports)
            self.runner.run(["ip", "netns", "add", config.netns])
            self._netns_created = True
            self.runner.run(
                [
                    "ip",
                    "link",
                    "add",
                    config.host_interface,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    config.tool_interface,
                ]
            )
            self._veth_created = True
            self.runner.run(
                ["ip", "link", "set", config.tool_interface, "netns", config.netns]
            )
            self.runner.run(
                [
                    "ip",
                    "addr",
                    "add",
                    f"{config.host_ipv4}/30",
                    "dev",
                    config.host_interface,
                ]
            )
            self.runner.run(
                [
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    f"{config.host_ipv6}/64",
                    "nodad",
                    "dev",
                    config.host_interface,
                ]
            )
            self.runner.run(["ip", "link", "set", config.host_interface, "up"])
            self.runner.run(
                [
                    "ip",
                    "-n",
                    config.netns,
                    "addr",
                    "add",
                    f"{config.ipv4}/30",
                    "dev",
                    config.tool_interface,
                ]
            )
            self.runner.run(
                [
                    "ip",
                    "-n",
                    config.netns,
                    "-6",
                    "addr",
                    "add",
                    f"{config.ipv6}/64",
                    "nodad",
                    "dev",
                    config.tool_interface,
                ]
            )
            self.runner.run(
                ["ip", "-n", config.netns, "link", "set", config.tool_interface, "up"]
            )
            self.runner.run(["ip", "-n", config.netns, "link", "set", "lo", "up"])
            self.runner.run(
                [
                    "ip",
                    "-n",
                    config.netns,
                    "route",
                    "add",
                    "default",
                    "via",
                    config.host_ipv4,
                ]
            )
            self.runner.run(
                [
                    "ip",
                    "-n",
                    config.netns,
                    "-6",
                    "route",
                    "add",
                    "default",
                    "via",
                    config.host_ipv6,
                ]
            )
            self.runner.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    config.netns,
                    "sysctl",
                    "-qw",
                    "net.ipv4.ping_group_range=0 65534",
                ]
            )
            self._write_resolver(policy)
            self._install_rules(policy)
            self._nft_created = True
            self.policy = policy
            self.generation = self._start_generation()
            self._write_manifest(self.generation.manifest())
            return self._generation_response(1)
        except BaseException:
            self.cleanup()
            raise

    def _write_resolver(self, policy: _Policy) -> None:
        directory = _NETNS_ETC_ROOT / self.config.netns
        resolver = directory / "resolv.conf"
        hosts_file = directory / "hosts"
        if not self._resolver_dir_created:
            directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            self._resolver_dir_created = True
        nameserver = f"nameserver {policy.dns}\n" if policy.dns is not None else ""
        self._write_netns_file(resolver, f"{nameserver}options ndots:0\n")
        self._resolver_created = True
        self._write_netns_file(hosts_file, render_netns_hosts(policy))
        self._hosts_created = True

    def retire(self) -> dict[str, Any]:
        self._stop_generation()
        return {"ok": True}

    def apply(
        self, policy_value: dict[str, Any], epoch: int
    ) -> tuple[dict[str, Any], list[int]]:
        if self.policy is None:
            raise BoundaryError("boundary 尚未创建")
        policy = _Policy.from_payload(policy_value)
        self._validate_policy_for_boundary(policy)
        added_ports = tuple(
            p for p in policy.callback_ports if p not in self.policy.callback_ports
        )
        self._check_callback_port_conflicts(added_ports)
        self._stop_generation()
        try:
            self._write_resolver(policy)
            self._install_rules(policy, replace=True)
            self._delete_conntrack()
            self.generation = self._start_generation()
            self.policy = policy
            self._write_manifest(self.generation.manifest())
            return self._generation_response(epoch)
        except BaseException:
            if self.generation is not None:
                self._stop_generation()
            raise

    def _recover_generation(self) -> None:
        value = read_manifest(
            self.manifest_path, expected_boundary_id=self.config.boundary_id
        )
        generation = value["generation"]
        if generation is None:
            return
        pid = generation["pid"]
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            if _process_start(pid) != generation["start"]:
                raise BoundaryError("recover 发现 reaper 启动身份不符")
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
            if generation["token"].encode("ascii") not in cmdline:
                raise BoundaryError("recover 发现 reaper 命令身份不符")
            owned = _Generation(
                pid, generation["start"], generation["token"], pidfd, -1, -1, None
            )
            self._signal_generation(owned)
        except FileNotFoundError:
            pass
        finally:
            os.close(pidfd)

    def cleanup(self) -> dict[str, Any]:
        if self._cleanup_result is not None:
            return dict(self._cleanup_result)
        errors = []
        remaining = []
        try:
            if self._recover:
                read_manifest(
                    self.manifest_path, expected_boundary_id=self.config.boundary_id
                )
                self._netns_created = True
                self._veth_created = True
                self._nft_created = True
                self._resolver_created = True
                self._hosts_created = True
                self._resolver_dir_created = True
                self._recover_generation()
            else:
                self._stop_generation()
        except (BoundaryError, OSError) as exc:
            errors.append(str(exc))
        # 先删 nftables 阻断新 DNAT/转发再清双方向 conntrack，防清理窗新建流。
        deletions = []
        if self._nft_created:
            deletions.append(
                (["nft", "delete", "table", "inet", self.config.nft_table], "nft")
            )
        if self._netns_created:
            deletions.append((["ip", "netns", "del", self.config.netns], "netns"))
        if self._veth_created:
            deletions.append(
                (["ip", "link", "del", self.config.host_interface], "veth")
            )
        for argv, label in deletions:
            try:
                result = self.runner.run(argv, check=False)
                if result.returncode != 0:
                    output = (result.stderr or result.stdout).lower()
                    if not self._is_absent(output):
                        errors.append(f"{label} 删除失败: {output.strip()}")
            except BoundaryError as exc:
                errors.append(str(exc))
        if self._nft_created:
            self._delete_conntrack_best_effort(errors)
        probes = []
        if self._nft_created:
            probes.append(
                (
                    "nft",
                    self.config.nft_table,
                    ["nft", "list", "table", "inet", self.config.nft_table],
                )
            )
        if self._veth_created:
            probes.append(
                (
                    "veth",
                    self.config.host_interface,
                    ["ip", "link", "show", self.config.host_interface],
                )
            )
        for label, resource, argv in probes:
            try:
                probe = self.runner.run(argv, check=False)
                if probe.returncode == 0:
                    remaining.append(f"{label}:{resource}")
                elif not self._is_absent((probe.stderr or probe.stdout).lower()):
                    errors.append(f"{label} 残留查询失败")
            except BoundaryError as exc:
                errors.append(str(exc))
        if self._netns_created:
            try:
                listing = self.runner.run(["ip", "netns", "list"], check=False)
                if listing.returncode != 0:
                    errors.append("无法核对 netns 残留")
                elif self.config.netns in listing.stdout.split():
                    remaining.append(f"netns:{self.config.netns}")
            except BoundaryError as exc:
                errors.append(str(exc))
        netns_dir = _NETNS_ETC_ROOT / self.config.netns
        resolver = netns_dir / "resolv.conf"
        hosts_file = netns_dir / "hosts"
        resolver_removed = not self._resolver_created
        hosts_removed = not self._hosts_created
        if self._resolver_created:
            try:
                resolver.unlink(missing_ok=True)
                resolver_removed = True
            except OSError as exc:
                errors.append(f"resolver 清理失败: {exc}")
        if self._hosts_created:
            try:
                hosts_file.unlink(missing_ok=True)
                hosts_removed = True
            except OSError as exc:
                errors.append(f"netns hosts 清理失败: {exc}")
        if resolver_removed and hosts_removed and self._resolver_dir_created:
            try:
                netns_dir.rmdir()
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"resolver 目录清理失败: {exc}")
        if self._resolver_dir_created and netns_dir.exists():
            remaining.append(f"netns_etc:{netns_dir}")
        result = {
            "cleanup_status": "clean" if not errors and not remaining else "failed",
            "remaining_resources": remaining,
            "errors": errors,
        }
        if result["cleanup_status"] == "clean":
            try:
                os.replace(
                    self.manifest_path, self.state_dir / _CLEANED_MANIFEST
                )
            except OSError as exc:
                result["cleanup_status"] = "failed"
                result["errors"].append(f"cleaned 标记写入失败: {exc}")
        self._cleanup_result = result
        return dict(result)

    @staticmethod
    def _is_absent(output: str) -> bool:
        return any(
            text in output
            for text in ("no such", "not found", "cannot find", "does not exist")
        )

    def _delete_conntrack_best_effort(self, errors: list[str]) -> None:
        try:
            self._delete_conntrack()
        except BoundaryError as exc:
            errors.append(str(exc))

    def handle(
        self, request: dict[str, Any], *, epoch: int = 0
    ) -> tuple[dict[str, Any], list[int]]:
        op = request["op"]
        if op == "create":
            return self.create(request["policy"])
        if op == "retire":
            return self.retire(), []
        if op == "apply":
            return self.apply(request["policy"], epoch)
        if op == "close":
            return {"ok": True, **self.cleanup()}, []
        if op == "recover":
            self._recover = True
            return {"ok": True, **self.cleanup()}, []
        return {
            "ok": True,
            "active": self.policy is not None,
            "generation": self.generation.manifest() if self.generation else None,
        }, []


def _send_message(
    connection: socket.socket, value: dict[str, Any], fds: list[int]
) -> None:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_MESSAGE_SIZE:
        raise ProtocolError("管理响应过大")
    ancillary = []
    if fds:
        values = array.array("i", fds)
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, values.tobytes())]
    connection.sendmsg([raw], ancillary)


def serve(boundary_id: str, state_dir: Path, workdir: Path, *, recover: bool) -> None:
    """单控制连接；Foam 断连 EOF 时立即进入本 helper 的清理路径。"""
    require_supported()
    for path, owner in ((state_dir, 0), (workdir, 65534)):
        info = path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise BoundaryError(f"helper 目录所有权或权限不安全: {path}")
    security = harden_process()
    del security  # 回读验证成功才允许继续；capabilities 随 create 响应报告。
    helper = BoundaryHelper(boundary_id, state_dir, workdir, recover=recover)
    socket_path = state_dir / "control.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        socket_path.unlink(missing_ok=True)
        server.bind(str(socket_path))
        socket_path.chmod(0o600)
        server.listen(1)
        server.settimeout(COMMAND_TIMEOUT * 3)
        connection, _ = server.accept()
        with connection:
            connection.settimeout(COMMAND_TIMEOUT * 3)
            epoch = 0
            while True:
                raw = connection.recv(MAX_MESSAGE_SIZE + 1)
                if not raw:
                    break
                fds = []
                op = None
                try:
                    request = decode_request(raw)
                    op = request["op"]
                    next_epoch = epoch + 1 if op == "apply" else epoch
                    response, fds = helper.handle(request, epoch=next_epoch)
                    if op == "create":
                        epoch = 1
                    elif op == "apply":
                        epoch = next_epoch
                except (BoundaryError, OSError) as exc:
                    response = {"ok": False, "error": str(exc)}
                _send_message(connection, response, fds)
                if op in {"close", "recover"}:
                    break
    finally:
        server.close()
        helper.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--boundary-id", required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--recover", action="store_true")
    args = parser.parse_args(argv)
    serve(args.boundary_id, args.state_dir, args.workdir, recover=args.recover)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
