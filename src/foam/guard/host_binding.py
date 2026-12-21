"""R30-B protected 冻结期精确主机名/URL host → 固定 IP 有界解析与确认模型。

本模块完全 LLM-free、仅依赖标准库：
- 严格拒绝任何通配域（`*.example.com` 或含 `*` 的 URL host）；
- 在宿主机控制面以守护线程 + 严格墙钟上界执行有界 DNS 解析（单主机 3s、总计 10s、
  单主机 ≤8 IP、单次 run ≤32 主机 / ≤64 IP）；
- 拒绝回环（含 localhost）、未指定、组播、链路本地与 IPv4-mapped IPv6 地址；
- 提供 `--pin-host` 解析校验、共享主机风险明示与 `resume` 历史漂移比对渲染。
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from foam.guard.network_helper import (
    MAX_BOUND_HOSTS,
    MAX_IPS_PER_HOST,
    MAX_TOTAL_BOUND_IPS,
    BoundaryError,
    ip_sort_key,
    is_valid_bound_hostname,
    validate_bound_ip,
)
from foam.guard.scope import Scope, _parse_url_parts

DNS_PER_HOST_TIMEOUT_SECONDS = 3.0
DNS_TOTAL_TIMEOUT_SECONDS = 10.0

SHARED_HOST_RISK_WARNING = (
    "⚠ 共享主机与网络层边界风险：protected 网络层（nftables）按精确 /32 或 /128 "
    "固定 IP 放行流量。若目标 IP 为共享虚拟主机、反向代理或 CDN 节点，同 IP 上托管的"
    "其他未授权域名在网络层共用该 IP；确认后固定 IP 与 netns /etc/hosts 将固化进本次 "
    "run（工具访问域名保留原 Host 头），运行期外部 DNS 漂移不会自动扩权。"
)

URL_L3L4_BOUNDARY_WARNING = (
    "ℹ URL 边界说明：URL 路径与端口限制仅在参数级护栏生效；"
    "protected 网络层（nftables）按固定 /32 或 /128 IP 放行流量。"
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class HostBinding:
    """经操作员确认（或显式 --pin-host）的精确主机名 → 固定 IP 映射。"""

    hostname: str
    ips: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    source: str = "dns_confirmed"  # "dns_confirmed" | "cli_pin"
    resolved_at: str = ""

    def __post_init__(self) -> None:
        if not is_valid_bound_hostname(self.hostname):
            raise BoundaryError(f"非法绑定主机名 {self.hostname!r}")
        if not self.ips or len(self.ips) > MAX_IPS_PER_HOST:
            raise BoundaryError(
                f"主机 {self.hostname!r} 必须绑定 1-{MAX_IPS_PER_HOST} 个固定 IP"
            )
        normalized = tuple(
            sorted({validate_bound_ip(ip) for ip in self.ips}, key=ip_sort_key)
        )
        if len(normalized) != len(self.ips):
            object.__setattr__(self, "ips", normalized)
        elif normalized != self.ips:
            object.__setattr__(self, "ips", normalized)

    @property
    def cidrs(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(
            ipaddress.ip_network(
                f"{ip}/{32 if ip.version == 4 else 128}", strict=True
            )
            for ip in self.ips
        )

    def as_helper_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "ips": [str(ip) for ip in self.ips],
        }

    def as_audit_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "ips": [str(ip) for ip in self.ips],
            "cidrs": [str(net) for net in self.cidrs],
            "binding_source": self.source,
            "resolved_at": self.resolved_at,
        }


@dataclass(frozen=True)
class ScopeHostRequirements:
    """从 Scope 中提取的 protected 主机名与 URL IP 边界确认需求。"""

    exact_hosts: tuple[str, ...]
    url_ip_hosts: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    url_rules: tuple[str, ...]

    @property
    def needs_confirmation(self) -> bool:
        return bool(self.exact_hosts or self.url_ip_hosts)


def extract_scope_hosts(scope: Scope) -> ScopeHostRequirements:
    """提取 protected 所需的精确主机名与 URL IP host；通配域一律 fail-closed 拒绝。"""
    if scope.wildcards:
        joined = ", ".join(f"*.{suffix}" for suffix in scope.wildcards)
        raise BoundaryError(
            f"protected 模式不支持通配域 ({joined})，"
            "绝不放行通配域动态解析、任意 DNS 外联或退化为宽网段授权；"
            "请改用精确主机名或显式 CIDR"
        )
    exact: set[str] = set()
    url_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    for host in scope.hosts:
        normalized = host.strip().lower().rstrip(".")
        if not is_valid_bound_hostname(normalized):
            raise BoundaryError(
                f"protected 模式拒绝无法安全绑定的主机名 {host!r}"
                "（禁止 localhost/通配符/非法标签）"
            )
        exact.add(normalized)

    for rule in scope.url_prefixes:
        parts = _parse_url_parts(rule, for_rule=True)
        if parts is None:
            raise BoundaryError(f"protected 模式拒绝非法 URL 规则 {rule!r}")
        raw_host = parts.host
        if "*" in raw_host:
            raise BoundaryError(
                f"protected 模式不支持含通配符的 URL 规则 ({rule!r})，"
                "请改用精确主机名或显式 CIDR"
            )
        try:
            addr = ipaddress.ip_address(raw_host)
        except ValueError:
            if not is_valid_bound_hostname(raw_host):
                raise BoundaryError(
                    f"protected 模式拒绝无法安全绑定的 URL 主机名 {raw_host!r}"
                ) from None
            exact.add(raw_host)
        else:
            url_ips.add(validate_bound_ip(addr))

    ordered_hosts = tuple(sorted(exact))
    if len(ordered_hosts) > MAX_BOUND_HOSTS:
        raise BoundaryError(
            f"protected 精确主机名数量 ({len(ordered_hosts)}) "
            f"超过单次 run 上限 {MAX_BOUND_HOSTS}"
        )
    ordered_url_ips = tuple(sorted(url_ips, key=ip_sort_key))
    return ScopeHostRequirements(
        exact_hosts=ordered_hosts,
        url_ip_hosts=ordered_url_ips,
        url_rules=tuple(scope.url_prefixes),
    )


def parse_pin_hosts(
    specs: Any,
) -> dict[str, tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]]:
    """解析并校验操作员显式声明的 `--pin-host HOST=IP[,IP...]` 参数。"""
    if specs is None:
        return {}
    raw_items = [specs] if isinstance(specs, str) else list(specs)
    collected: dict[str, set[ipaddress.IPv4Address | ipaddress.IPv6Address]] = {}
    for raw in raw_items:
        if not isinstance(raw, str) or not raw.strip() or raw != raw.strip():
            raise ValueError(
                f"非法 --pin-host 声明 {raw!r}: 格式必须为 HOST=IP[,IP...]"
            )
        if raw.count("=") != 1:
            raise ValueError(
                f"非法 --pin-host 声明 {raw!r}: "
                "必须且仅能包含一个 '='（HOST=IP[,IP...]）"
            )
        raw_host, raw_ips = raw.split("=", 1)
        if not raw_host or raw_host != raw_host.strip():
            raise ValueError(f"非法 --pin-host 主机名 {raw_host!r}")
        if "*" in raw_host:
            raise ValueError(
                f"非法 --pin-host 主机名 {raw_host!r}: 严禁通配域，请指定精确主机名"
            )
        host = raw_host.lower().rstrip(".")
        if not is_valid_bound_hostname(host):
            raise ValueError(
                f"非法 --pin-host 主机名 {raw_host!r}: "
                "必须是合法 ASCII 精确主机名（禁止 localhost）"
            )
        if not raw_ips or raw_ips != raw_ips.strip():
            raise ValueError(f"非法 --pin-host IP 列表 {raw_ips!r}")
        ip_tokens = raw_ips.split(",")
        if any(not tok or tok != tok.strip() for tok in ip_tokens):
            raise ValueError(f"非法 --pin-host IP 列表 {raw_ips!r}: 含空项或空白")
        bucket = collected.setdefault(host, set())
        for tok in ip_tokens:
            if "/" in tok:
                raise ValueError(
                    f"非法 --pin-host IP {tok!r}: 仅接受单个固定 IP，不接受网段 CIDR"
                )
            try:
                addr = validate_bound_ip(tok)
            except BoundaryError as exc:
                raise ValueError(str(exc)) from None
            bucket.add(addr)
        if len(bucket) > MAX_IPS_PER_HOST:
            raise ValueError(
                f"--pin-host 主机 {host!r} 绑定 IP 数量超过上限 {MAX_IPS_PER_HOST}"
            )
    if len(collected) > MAX_BOUND_HOSTS:
        raise ValueError(
            f"--pin-host 主机数量 ({len(collected)}) 超过上限 {MAX_BOUND_HOSTS}"
        )
    total_ips = sum(len(ips) for ips in collected.values())
    if total_ips > MAX_TOTAL_BOUND_IPS:
        raise ValueError(
            f"--pin-host 绑定 IP 总数 ({total_ips}) 超过上限 {MAX_TOTAL_BOUND_IPS}"
        )
    return {
        host: tuple(sorted(ips, key=ip_sort_key))
        for host, ips in sorted(collected.items())
    }


def resolve_hostname_bounded(
    hostname: str,
    *,
    timeout: float = DNS_PER_HOST_TIMEOUT_SECONDS,
    lookup_fn: Callable[[str], Sequence[Any]] | None = None,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """在受控守护线程中执行有界 DNS 解析；超时即返回，绝不阻塞主进程。"""
    host = hostname.strip().lower().rstrip(".")
    if not is_valid_bound_hostname(host):
        raise BoundaryError(f"拒绝解析非法主机名 {hostname!r}")
    if timeout <= 0:
        raise BoundaryError(f"解析主机 {host!r} 超时（剩余预算不足）")

    resolver = lookup_fn or (
        lambda h: socket.getaddrinfo(h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    )
    done = threading.Event()
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["result"] = resolver(host)
        except BaseException as exc:
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(
        target=_worker, name=f"foam-dns-{host[:24]}", daemon=True
    )
    thread.start()
    if not done.wait(timeout=timeout):
        raise BoundaryError(
            f"主机名 {host!r} DNS 解析超时（>{timeout:.1f}s）；"
            "请检查 DNS 可达性或改用 --pin-host 显式指定固定 IP"
        )
    if "error" in box:
        exc = box["error"]
        raise BoundaryError(f"主机名 {host!r} DNS 解析失败: {exc}") from exc

    records = box.get("result") or ()
    addrs: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for entry in records:
        try:
            family = entry[0]
            sockaddr = entry[4]
        except (IndexError, TypeError):
            continue
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        raw_ip = str(sockaddr[0])
        addrs.add(validate_bound_ip(raw_ip))

    if not addrs:
        raise BoundaryError(f"主机名 {host!r} 未解析到任何有效 A/AAAA 记录")
    if len(addrs) > MAX_IPS_PER_HOST:
        raise BoundaryError(
            f"主机名 {host!r} 解析出 {len(addrs)} 个唯一 IP，"
            f"超过单主机上限 {MAX_IPS_PER_HOST}（疑似大型 CDN/Anycast 池）；"
            "绝不静默截断，请核实目标 IP 后使用 --pin-host 显式窄化"
        )
    return tuple(sorted(addrs, key=ip_sort_key))


def resolve_scope_host_bindings(
    scope: Scope,
    *,
    pinned_hosts: Mapping[
        str, Sequence[ipaddress.IPv4Address | ipaddress.IPv6Address]
    ]
    | None = None,
    per_host_timeout: float = DNS_PER_HOST_TIMEOUT_SECONDS,
    total_timeout: float = DNS_TOTAL_TIMEOUT_SECONDS,
    lookup_fn: Callable[[str], Sequence[Any]] | None = None,
) -> tuple[ScopeHostRequirements, tuple[HostBinding, ...]]:
    """提取并解析 scope 内全部精确主机名/URL host（优先采用已校验的 pinned_hosts）。"""
    req = extract_scope_hosts(scope)
    pins = dict(pinned_hosts or {})
    extra = sorted(set(pins) - set(req.exact_hosts))
    if extra:
        raise BoundaryError(
            f"--pin-host 包含不在当前 scope 内的主机名: {', '.join(extra)}; 拒绝扩权"
        )
    if not req.exact_hosts:
        return req, ()

    deadline = time.monotonic() + total_timeout
    resolved_at = _utc_now_iso()
    bindings: list[HostBinding] = []
    total_ips = 0
    for host in req.exact_hosts:
        if host in pins:
            ips = tuple(
                sorted({validate_bound_ip(ip) for ip in pins[host]}, key=ip_sort_key)
            )
            binding = HostBinding(
                hostname=host,
                ips=ips,
                source="cli_pin",
                resolved_at=resolved_at,
            )
        else:
            remaining = min(per_host_timeout, deadline - time.monotonic())
            if remaining <= 0:
                raise BoundaryError(
                    f"protected 主机名 DNS 解析总超时（>{total_timeout:.1f}s）；"
                    "请检查网络或改用 --pin-host 显式固化"
                )
            ips = resolve_hostname_bounded(
                host, timeout=remaining, lookup_fn=lookup_fn
            )
            binding = HostBinding(
                hostname=host,
                ips=ips,
                source="dns_confirmed",
                resolved_at=resolved_at,
            )
        total_ips += len(binding.ips)
        if total_ips > MAX_TOTAL_BOUND_IPS:
            raise BoundaryError(
                f"protected 绑定固定 IP 总数超过单次 run 上限 {MAX_TOTAL_BOUND_IPS}"
            )
        bindings.append(binding)
    return req, tuple(bindings)


def format_prior_binding_diff(
    bindings: Sequence[HostBinding], prior_record: Mapping[str, Any] | None
) -> list[str]:
    """对比本次固定 IP 与历史审计记录，返回漂移提示行（供 resume/热换明示）。"""
    if not prior_record:
        return []
    old_map: dict[str, list[str]] = {}
    for item in prior_record.get("bindings") or ():
        host = str(item.get("hostname") or "").strip().lower()
        ips = [str(ip) for ip in (item.get("ips") or ())]
        if host:
            old_map[host] = ips
    if not old_map:
        return []
    lines: list[str] = []
    for binding in bindings:
        new_ips = [str(ip) for ip in binding.ips]
        old_ips = old_map.get(binding.hostname)
        if old_ips is None:
            lines.append(
                f"  · 新增主机绑定: {binding.hostname} → {', '.join(new_ips)}"
            )
        elif old_ips != new_ips:
            lines.append(
                f"  ⚠ IP 漂移({binding.hostname}): "
                f"旧 [{', '.join(old_ips)}] → 新 [{', '.join(new_ips)}]"
            )
    return lines


def format_host_bindings_inline(
    bindings: Sequence[HostBinding], *, max_items: int = 4
) -> str:
    """紧凑单行主机绑定摘要（供 Banner / CLI 启动行 / 状态摘要）。"""
    if not bindings:
        return ""
    parts = [
        f"{b.hostname}→{','.join(str(ip) for ip in b.ips)}"
        for b in bindings[:max_items]
    ]
    if len(bindings) > max_items:
        parts.append(f"+{len(bindings) - max_items}")
    return "; ".join(parts)


def format_host_confirmation_block(
    req: ScopeHostRequirements,
    bindings: Sequence[HostBinding],
    *,
    scope_cidrs: Sequence[Any] = (),
    callback_ports: Sequence[int] = (),
    prior_record: Mapping[str, Any] | None = None,
) -> str:
    """渲染操作员确认块：精确 /32|/128 清单、漂移比对、URL 边界与共享主机风险。"""
    lines: list[str] = []
    if bindings:
        lines.append("待固化的精确主机名 → 固定 IP 边界（/32 或 /128）：")
        for b in bindings:
            cidrs_text = ", ".join(str(c) for c in b.cidrs)
            src_label = "显式 --pin-host" if b.source == "cli_pin" else "有界 DNS 解析"
            ts_note = f" @ {b.resolved_at}" if b.resolved_at else ""
            lines.append(f"  - {b.hostname} → {cidrs_text} ({src_label}{ts_note})")
    if req.url_ip_hosts:
        url_cidrs = ", ".join(
            f"{ip}/{32 if ip.version == 4 else 128}" for ip in req.url_ip_hosts
        )
        lines.append(f"URL 字面量 IP 网络层边界：{url_cidrs}")
    drift_lines = format_prior_binding_diff(bindings, prior_record)
    if drift_lines:
        lines.append("与上次审计记录比对（resume/热换对账）：")
        lines.extend(drift_lines)
    if req.url_rules:
        lines.append(URL_L3L4_BOUNDARY_WARNING)
    if callback_ports:
        eff: list[str] = []
        seen: set[str] = set()
        for net in scope_cidrs:
            s = str(net)
            if s not in seen:
                seen.add(s)
                eff.append(s)
        for b in bindings:
            for c in b.cidrs:
                s = str(c)
                if s not in seen:
                    seen.add(s)
                    eff.append(s)
        for ip in req.url_ip_hosts:
            s = f"{ip}/{32 if ip.version == 4 else 128}"
            if s not in seen:
                seen.add(s)
                eff.append(s)
        ports_csv = ",".join(str(p) for p in sorted({int(p) for p in callback_ports}))
        lines.append(
            f"受控入站回连白名单将绑定至 TCP {ports_csv} ← 源 CIDR: "
            f"[{', '.join(eff) if eff else '(空)'}]"
        )
    lines.append(SHARED_HOST_RISK_WARNING)
    return "\n".join(lines)
