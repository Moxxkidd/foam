"""R37-A: 纯 Python 可选 HTTP 证据代理、URL/3xx 越界防线与历史检索工具。

设计要点:
- 零新增重依赖: 仅使用 Python 标准库与既有核心依赖 ``httpx``;
- 按需绑定本机回环随机端口 (``127.0.0.1:0``), 提供 ``proxy_env()`` /
  ``playwright_proxy()`` 自动向 ``run_command`` 工具与 Playwright 注入代理;
- 双层实时越界防线: 每个外发请求(含 ``CONNECT`` 隧道)与上游返回的每个 3xx
  ``Location`` 重定向跳转目标均实时过同一 :func:`check_url_in_scope` 校验,
  默认拦截未显式授权的云元数据 IP/域名(如 ``169.254.169.254``)与模糊 IP 变形
  (十进制/十六进制/八进制/短点分), 严防经 302 重定向 SSRF 打到圈外;
- ``protected`` 边界不可绕过: 若传入非空 ``boundary`` 直接 fail-closed 拒绝启动
  宿主机代理, 严防借宿主机代理逃逸隔离 netns;
- 敏感头/URL 凭据自动脱敏: ``Authorization`` / ``Cookie`` / ``Set-Cookie`` /
  ``X-API-Key`` 等在可重放 raw HTTP 文件与 ``http_history_query`` 中自动打码;
- 证据闭环: 每条交换原子落盘(0600)至 ``evidence/attachments/http/`` 并通过
  ``Index.add_evidence_attachment(kind="http_exchange")`` 登记 sha256,
  直接纳入 ``foam verify`` 篡改核验。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import tempfile
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

import httpx

from foam.events import LEVEL_MILESTONE, LEVEL_TOOL_ACTIVITY, redact_text
from foam.guard.audit import KIND_HTTP_PROXY_DENIED
from foam.guard.scope import Scope, target_in_scope

if TYPE_CHECKING:
    from foam.events import EventBus
    from foam.guard.audit import AuditLog
    from foam.state.index import Index

logger = logging.getLogger(__name__)

#: 代理关闭时的在途连接收割超时上界(秒)。
CLOSE_REAP_TIMEOUT_SECONDS = 5.0
#: 单条 HTTP 请求头最大字节数(64 KiB,防头炸弹)。
MAX_HEADER_BYTES = 64 * 1024
#: 单条 HTTP 请求体最大字节数(16 MiB,防 OOM)。
MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024
#: 落盘 raw HTTP 单个请求/响应体预览上限(256 KiB)。
DEFAULT_MAX_BODY_EVIDENCE_BYTES = 256 * 1024
#: http_history_query 单条 body 预览上限(4 KiB)。
_QUERY_BODY_PREVIEW_CHARS = 4096
#: 脱敏占位符。
REDACTED_MARKER = "<REDACTED>"

#: 明确敏感的 HTTP 头名(小写精确匹配)。
SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-google-metadata-request",
        "private-token",
        "token",
    }
)

_SENSITIVE_HEADER_SUFFIXES = (
    "-token",
    "-secret",
    "-api-key",
    "-apikey",
    "-auth",
    "-password",
    "-passwd",
    "-key",
)

#: URL query 中需要打码的参数名(unquote+lower 匹配)。
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "auth",
        "auth_token",
        "session",
        "session_id",
        "sid",
        "secret",
        "password",
        "passwd",
        "pwd",
        "jwt",
        "signature",
        "sig",
    }
)

#: Cookie 属性名(Set-Cookie 脱敏时保留属性本身,仅掩码业务键值)。
_COOKIE_ATTR_NAMES = frozenset(
    {
        "path",
        "domain",
        "expires",
        "max-age",
        "secure",
        "httponly",
        "samesite",
        "priority",
        "partitioned",
    }
)

#: 代理转发时必须剥离的 hop-by-hop 头。
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

#: 常见云元数据主机名(全小写,去尾点)。
CLOUD_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.com",
    }
)

#: 常见云元数据 IP(AWS/GCP/Azure/ECS/Alibaba/IPv6 IMDS)。
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("169.254.169.253"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("fe80::a9fe:a9fe"),
    }
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHAR_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_HEX_OR_DEC_INT_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
_IPV4_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
_QUERY_SECRET_INLINE_RE = re.compile(
    r"([?&](?:api_key|apikey|token|access_token|refresh_token|"
    r"auth_token|secret|password|passwd|pwd|jwt)=)([^&\s'\"<>]+)",
    re.IGNORECASE,
)

#: LLM 只读 HTTP 历史检索工具 Schema(provider 中立)。
HTTP_PROXY_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "http_history_query",
        "description": (
            "只读检索本轮经纯 Python HTTP 证据代理捕获的请求/响应历史。"
            "所有记录均已自动脱敏敏感头(Authorization/Cookie/Set-Cookie/"
            "X-API-Key 等)并落盘可重放 raw HTTP 至 evidence/attachments/http/。"
            "支持按 host/method/path_contains/status_code/header_contains/"
            "body_contains/exchange_id 过滤分页。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "按目标主机名或 IP 过滤(子串匹配,大小写不敏感)。",
                },
                "method": {
                    "type": "string",
                    "description": "按 HTTP 方法精确过滤,如 GET/POST/CONNECT。",
                },
                "path_contains": {
                    "type": "string",
                    "description": "按路径或 URL 关键字过滤。",
                },
                "status_code": {
                    "type": "integer",
                    "description": "按 HTTP 响应状态码过滤,如 200 / 302 / 403。",
                },
                "header_contains": {
                    "type": "string",
                    "description": "按请求或响应头(已脱敏)关键字过滤。",
                },
                "body_contains": {
                    "type": "string",
                    "description": "按请求或响应体预览(已脱敏)关键字过滤。",
                },
                "exchange_id": {
                    "type": "string",
                    "description": "按单条交换 ID 精确查询。",
                },
                "include_bodies": {
                    "type": "boolean",
                    "default": False,
                    "description": "为 true 时附带已脱敏请求/响应体截断预览。",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "本页最多返回的记录条数(默认 20,上限 100)。",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "分页偏移量。",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    }
]

#: 与其他工具模块同构的别名。
TOOL_SCHEMAS = HTTP_PROXY_TOOL_SCHEMAS


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _atomic_write_0600(path: Path, text: str) -> None:
    """0600 原子写盘(同目录 mkstemp + os.replace;失败清理临时文件)。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=path.name + ".", suffix=".tmp"
    )
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# 共享 URL / 3xx / 云元数据 SSRF 授权校验防线(R37-A / R37-B / R37-C 共用)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UrlScopeDecision:
    """单个 URL 的授权边界判定结果(fail-closed)。"""

    allowed: bool
    url: str
    normalized_host: str = ""
    port: int | None = None
    reason: str = ""
    violation: str = ""
    is_cloud_metadata: bool = False
    redirect_from: str | None = None


def _is_ambiguous_ip_literal(host: str) -> bool:
    """检测可被 inet_aton 解释为 IPv4 的模糊变形写法(防绕过字符串/CIDR 校验)。

    拦截:
    - 纯整数或十六进制整数: ``2852039166``, ``0xa9fea9fe``;
    - 少于 4 段的全数字/八进制/十六进制点分: ``127.1``, ``169.254.43518``;
    - 含前导零八进制段或 0x 十六进制段的 4 段点分: ``0251.0376.0251.0376``,
      ``0xa9.0xfe.0xa9.0xfe``。
    """
    if not host or ":" in host:
        return False
    if _HEX_OR_DEC_INT_RE.fullmatch(host):
        return True
    parts = host.split(".")
    if 2 <= len(parts) <= 4 and all(_IPV4_PART_RE.fullmatch(p) for p in parts):
        if len(parts) != 4:
            return True
        for p in parts:
            if p.lower().startswith("0x"):
                return True
            if len(p) > 1 and p.startswith("0"):
                return True
    return False


def _extract_ip_and_unwrapped(
    host: str,
) -> tuple[
    ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    ipaddress.IPv4Address | ipaddress.IPv6Address | None,
]:
    """解析 IP 字面量;若是 IPv4-mapped IPv6(``::ffff:a.b.c.d``),同时返回解包 IPv4。"""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None, None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr, addr.ipv4_mapped
    return addr, addr


def _is_cloud_metadata_target(
    host: str,
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    unwrapped: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
) -> bool:
    norm = host.lower().rstrip(".")
    if norm in CLOUD_METADATA_HOSTS:
        return True
    for candidate in (addr, unwrapped):
        if candidate is not None and candidate in CLOUD_METADATA_IPS:
            return True
    return False


def _is_metadata_explicitly_authorized(
    host: str,
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    unwrapped: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    scope: Scope | None,
) -> bool:
    """云元数据仅在 scope 显式声明精确主机名或 /32(/128) 单主机规则时才允许。"""
    if scope is None:
        return False
    norm = host.lower().rstrip(".")
    if norm in scope.hosts:
        return True
    candidates = {c for c in (addr, unwrapped) if c is not None}
    for net in scope.cidrs:
        if net.prefixlen == net.max_prefixlen and any(
            c == net.network_address for c in candidates
        ):
            return True
    for rule in scope.url_prefixes:
        try:
            rparts = urlsplit(rule)
            rhost = (rparts.hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if rhost == norm:
            return True
        try:
            r_ip = ipaddress.ip_address(rhost)
        except ValueError:
            continue
        if r_ip in candidates:
            return True
    return False


def check_url_in_scope(
    url: str,
    scope: Scope | None,
    *,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
    blocked_self_ports: frozenset[int] = frozenset(),
    block_cloud_metadata: bool = True,
    redirect_from: str | None = None,
) -> UrlScopeDecision:
    """校验 URL 是否允许访问(fail-closed)。

    1. 畸形 URL、控制字符、空白或非白名单 scheme 一律拒绝;
    2. 模糊 IPv4 变形写法(十进制/十六进制/八进制/短点分)一律拒绝;
    3. 代理回环自连(命中 ``blocked_self_ports``)一律拒绝;
    4. 云元数据 IP/域名(含 IPv4-mapped IPv6)默认 fail-closed 拦截,
       仅在 ``scope`` 显式声明精确单主机规则时放行;
    5. ``scope is not None`` 时,必须命中 :func:`foam.guard.scope.target_in_scope`
       (且对 IPv4-mapped IPv6 同时校验解包后的 IPv4 地址)。
    """
    raw = str(url or "").strip()
    if not raw or _CONTROL_CHAR_RE.search(raw) or any(ch.isspace() for ch in raw):
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            reason="URL 缺失或含非法控制/空白字符(fail-closed 拒绝)",
            violation=raw or "<empty>",
            redirect_from=redirect_from,
        )
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            reason=f"URL 解析失败({exc})(fail-closed 拒绝)",
            violation=raw,
            redirect_from=redirect_from,
        )
    scheme = parts.scheme.lower()
    if scheme not in allowed_schemes:
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            reason=(
                f"拒绝非授权协议 scheme={scheme!r}"
                f"(仅允许 {sorted(allowed_schemes)})"
            ),
            violation=raw,
            redirect_from=redirect_from,
        )
    if not host:
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            reason="URL 缺少合法 host(fail-closed 拒绝)",
            violation=raw,
            redirect_from=redirect_from,
        )
    norm_host = host.lower().rstrip(".")
    if not norm_host:
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            reason="URL host 归一化为空(fail-closed 拒绝)",
            violation=raw,
            redirect_from=redirect_from,
        )
    if _is_ambiguous_ip_literal(norm_host):
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            normalized_host=norm_host,
            port=port,
            reason=f"拒绝模糊 IP 字面量变形 {norm_host!r}(防 SSRF/护栏绕过)",
            violation=norm_host,
            redirect_from=redirect_from,
        )

    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    eff_port = port if port is not None else default_port
    addr, unwrapped = _extract_ip_and_unwrapped(norm_host)
    normalized_display = str(unwrapped) if unwrapped is not None else norm_host

    # 防代理自连环路
    is_loopback = norm_host in _LOOPBACK_HOSTS or (
        unwrapped is not None and unwrapped.is_loopback
    )
    if blocked_self_ports and is_loopback and eff_port in blocked_self_ports:
        return UrlScopeDecision(
            allowed=False,
            url=raw,
            normalized_host=normalized_display,
            port=eff_port,
            reason=(
                f"拒绝访问代理自身监听端口 {normalized_display}:{eff_port}"
                "(防递归环路)"
            ),
            violation=f"{normalized_display}:{eff_port}",
            redirect_from=redirect_from,
        )

    # 云元数据 SSRF 防线
    if block_cloud_metadata and _is_cloud_metadata_target(norm_host, addr, unwrapped):
        if not _is_metadata_explicitly_authorized(norm_host, addr, unwrapped, scope):
            return UrlScopeDecision(
                allowed=False,
                url=raw,
                normalized_host=normalized_display,
                port=eff_port,
                reason=(
                    f"拒绝访问云元数据地址 {normalized_display}"
                    "(防 3xx/SSRF 窃取云实例凭据)"
                ),
                violation=normalized_display,
                is_cloud_metadata=True,
                redirect_from=redirect_from,
            )

    if scope is not None:
        in_scope = target_in_scope(raw, scope)
        if (
            in_scope
            and addr is not None
            and unwrapped is not None
            and addr != unwrapped
        ):
            # IPv4-mapped IPv6: 同时确认解包后的 IPv4 也在授权范围内
            in_scope = target_in_scope(str(unwrapped), scope)
        if not in_scope:
            prefix = (
                f"3xx 重定向目标 {raw} (来源 {redirect_from})"
                if redirect_from
                else f"目标 {raw}"
            )
            return UrlScopeDecision(
                allowed=False,
                url=raw,
                normalized_host=normalized_display,
                port=eff_port,
                reason=f"{prefix} 不在授权 scope 范围内(fail-closed 拒绝)",
                violation=raw,
                redirect_from=redirect_from,
            )

    return UrlScopeDecision(
        allowed=True,
        url=raw,
        normalized_host=normalized_display,
        port=eff_port,
        reason="allowed",
        redirect_from=redirect_from,
    )


async def check_resolved_ips_safe(
    host: str,
    port: int,
    scope: Scope | None,
    *,
    block_cloud_metadata: bool = True,
) -> UrlScopeDecision | None:
    """域名连接前二次解析检查: 拦截 DNS 重绑定至未授权云元数据 IP。

    返回 None 表示安全/无需拦截; 返回拒绝决策表示命中未授权云元数据 IP。
    离线/无 DNS 时静默交由后续连接器自然报错, 不误杀合法离线场景。
    """
    if not block_cloud_metadata:
        return None
    norm = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(norm)
        return None  # 字面量 IP 已在 check_url_in_scope 校验
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            norm, port, type=socket.SOCK_STREAM
        )
    except OSError:
        return None
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        addr, unwrapped = _extract_ip_and_unwrapped(ip_str)
        if _is_cloud_metadata_target(ip_str, addr, unwrapped):
            if not _is_metadata_explicitly_authorized(ip_str, addr, unwrapped, scope):
                return UrlScopeDecision(
                    allowed=False,
                    url=f"{norm}:{port}",
                    normalized_host=str(unwrapped or ip_str),
                    port=port,
                    reason=(
                        f"域名 {norm} 解析到未授权云元数据 IP {unwrapped or ip_str}"
                        "(防 DNS 重绑定 SSRF)"
                    ),
                    violation=str(unwrapped or ip_str),
                    is_cloud_metadata=True,
                )
    return None


# ---------------------------------------------------------------------------
# 敏感头与 URL 脱敏工具(R37-A / R37-B / R37-C 共用)
# ---------------------------------------------------------------------------


def is_sensitive_header(name: str) -> bool:
    norm = str(name or "").strip().lower()
    if norm in SENSITIVE_HEADER_NAMES:
        return True
    return norm.endswith(_SENSITIVE_HEADER_SUFFIXES)


def _redact_cookie_header(value: str, *, is_set_cookie: bool) -> str:
    parts = [segment.strip() for segment in str(value).split(";")]
    out: list[str] = []
    for idx, seg in enumerate(parts):
        if not seg:
            continue
        if "=" not in seg:
            keep = is_set_cookie and seg.lower() in _COOKIE_ATTR_NAMES
            out.append(seg if keep else REDACTED_MARKER)
            continue
        k, _, v = seg.partition("=")
        key_clean = k.strip()
        if is_set_cookie and idx > 0 and key_clean.lower() in _COOKIE_ATTR_NAMES:
            out.append(f"{key_clean}={v.strip()}")
        else:
            out.append(f"{key_clean}={REDACTED_MARKER}")
    return "; ".join(out) if out else REDACTED_MARKER


def redact_header_value(name: str, value: str) -> str:
    norm = str(name or "").strip().lower()
    val = str(value or "")
    if norm in ("authorization", "proxy-authorization"):
        parts = val.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in (
            "bearer",
            "basic",
            "digest",
            "token",
            "negotiate",
            "ntlm",
            "aws4-hmac-sha256",
        ):
            return f"{parts[0]} {REDACTED_MARKER}"
        return REDACTED_MARKER
    if norm == "cookie":
        return _redact_cookie_header(val, is_set_cookie=False)
    if norm == "set-cookie":
        return _redact_cookie_header(val, is_set_cookie=True)
    if is_sensitive_header(norm):
        return REDACTED_MARKER
    return redact_text(val)


def redact_headers(
    headers: Sequence[tuple[str, str]] | Mapping[str, str],
) -> list[tuple[str, str]]:
    items = (
        list(headers.items())
        if isinstance(headers, Mapping)
        else [(str(k), str(v)) for k, v in headers]
    )
    return [(str(k), redact_header_value(str(k), str(v))) for k, v in items]


def redact_url_for_evidence(url: str) -> str:
    """脱敏 URL 中的 userinfo 与敏感 query 参数,保持可读可定位。"""
    raw = str(url or "")
    try:
        parts = urlsplit(raw)
    except ValueError:
        return redact_text(raw)
    netloc = parts.netloc
    if "@" in netloc:
        try:
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            netloc = REDACTED_MARKER
        else:
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{port}" if port is not None else host
    query = parts.query
    if query:
        segments: list[str] = []
        for seg in query.split("&"):
            if "=" not in seg:
                segments.append(seg)
                continue
            k, _, v = seg.partition("=")
            if unquote(k).strip().lower() in _SENSITIVE_QUERY_KEYS:
                segments.append(f"{k}={REDACTED_MARKER}")
            else:
                segments.append(f"{k}={redact_text(v)}")
        query = "&".join(segments)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _extract_exchange_secrets(
    url: str,
    request_headers: Sequence[tuple[str, str]],
    response_headers: Sequence[tuple[str, str]],
) -> list[str]:
    """提取本次交换中出现的敏感凭据值,防止上游回显在响应体中泄露。"""
    secrets: list[str] = []

    def _add(val: str) -> None:
        cleaned = val.strip()
        if len(cleaned) >= 4:
            secrets.append(cleaned)

    try:
        parts = urlsplit(url)
        if parts.password:
            _add(parts.password)
        if parts.query:
            for seg in parts.query.split("&"):
                if "=" in seg:
                    k, _, v = seg.partition("=")
                    if unquote(k).strip().lower() in _SENSITIVE_QUERY_KEYS:
                        _add(v)
                        _add(unquote(v))
    except ValueError:
        pass

    for name, value in (*request_headers, *response_headers):
        norm = name.strip().lower()
        if norm in ("authorization", "proxy-authorization"):
            tokens = value.strip().split(None, 1)
            _add(tokens[1] if len(tokens) == 2 else value)
        elif norm in ("cookie", "set-cookie"):
            for idx, seg in enumerate(value.split(";")):
                seg = seg.strip()
                if "=" not in seg:
                    continue
                k, _, v = seg.partition("=")
                if (
                    norm == "set-cookie"
                    and idx > 0
                    and k.strip().lower() in _COOKIE_ATTR_NAMES
                ):
                    continue
                _add(v)
        elif is_sensitive_header(norm):
            _add(value)
    return secrets


def redact_body_preview(
    body: bytes,
    content_type: str = "",
    *,
    max_bytes: int = DEFAULT_MAX_BODY_EVIDENCE_BYTES,
    extra_secrets: Iterable[str] = (),
) -> tuple[str, bool]:
    """把 HTTP 负载转为安全可读脱敏文本;二进制负载返回摘要,大负载截断。"""
    if not body:
        return "", False
    ct = (content_type or "").lower()
    binary_prefixes = (
        "image/",
        "audio/",
        "video/",
        "font/",
        "application/octet-stream",
        "application/pdf",
        "application/zip",
    )
    is_binary_ct = any(ct.startswith(prefix) for prefix in binary_prefixes)
    if is_binary_ct or b"\x00" in body[:512]:
        digest = hashlib.sha256(body).hexdigest()[:16]
        label = ct or "unknown"
        return (
            f"[binary {len(body)} bytes content-type={label} sha256={digest}]",
            False,
        )
    truncated = len(body) > max_bytes
    sliced = body[:max_bytes]
    text = sliced.decode("utf-8", errors="replace")
    redacted = redact_text(text, extra_secrets=extra_secrets)
    redacted = _QUERY_SECRET_INLINE_RE.sub(rf"\1{REDACTED_MARKER}", redacted)
    if truncated:
        redacted += f"\n...[truncated {len(body) - max_bytes} bytes]"
    return redacted, truncated


def _render_raw_http_exchange(
    *,
    exchange_id: str,
    seq: int,
    captured_at: str,
    method: str,
    safe_url: str,
    request_target: str,
    request_headers: Sequence[tuple[str, str]],
    request_body_text: str,
    status_code: int | None,
    reason_phrase: str,
    response_headers: Sequence[tuple[str, str]],
    response_body_text: str,
    duration_ms: int,
    blocked: bool = False,
    block_reason: str = "",
    redirect_target: str | None = None,
) -> str:
    """渲染标准脱敏可重放 raw HTTP 证据文本。"""
    lines = [
        "# Foam HTTP Evidence Exchange",
        f"# exchange_id: {exchange_id}",
        f"# seq: {seq}",
        f"# captured_at: {captured_at}",
        f"# url: {safe_url}",
        f"# status_code: {status_code if status_code is not None else 'none'}",
        f"# duration_ms: {duration_ms}",
        "# redacted: true",
    ]
    if redirect_target:
        lines.append(f"# redirect_target: {redact_url_for_evidence(redirect_target)}")
    if blocked:
        lines.append("# blocked: true")
        lines.append(f"# block_reason: {block_reason}")
    lines.extend(["", "=== REQUEST ===", f"{method} {request_target} HTTP/1.1"])
    for k, v in request_headers:
        lines.append(f"{k}: {v}")
    lines.append("")
    if request_body_text:
        lines.append(request_body_text)
    lines.extend(["", "=== RESPONSE ==="])
    if status_code is not None:
        lines.append(f"HTTP/1.1 {status_code} {reason_phrase}".rstrip())
    else:
        lines.append("HTTP/1.1 000 NO_RESPONSE")
    for k, v in response_headers:
        lines.append(f"{k}: {v}")
    lines.append("")
    if response_body_text:
        lines.append(response_body_text)
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 内存交换记录与纯 Python 异步 HTTP 证据代理
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HttpExchangeRecord:
    """一条已脱敏的 HTTP 交换索引条目(供 http_history_query 检索)。"""

    exchange_id: str
    seq: int
    captured_at: str
    method: str
    url: str
    host: str
    path: str
    status_code: int | None
    duration_ms: int
    request_headers: tuple[tuple[str, str], ...] = ()
    response_headers: tuple[tuple[str, str], ...] = ()
    request_body_preview: str = ""
    response_body_preview: str = ""
    attachment_id: int | None = None
    attachment_path: str | None = None
    sha256: str | None = None
    redirect_target: str | None = None
    blocked: bool = False
    block_reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_query_dict(self, *, include_bodies: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "exchange_id": self.exchange_id,
            "seq": self.seq,
            "captured_at": self.captured_at,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "status_code": self.status_code,
            "duration_ms": self.duration_ms,
            "request_headers": [
                {"name": k, "value": v} for k, v in self.request_headers
            ],
            "response_headers": [
                {"name": k, "value": v} for k, v in self.response_headers
            ],
            "attachment_id": self.attachment_id,
            "attachment_path": self.attachment_path,
            "sha256": self.sha256,
            "blocked": self.blocked,
        }
        if self.redirect_target:
            data["redirect_target"] = self.redirect_target
        if self.block_reason:
            data["block_reason"] = self.block_reason
        if include_bodies:
            data["request_body_preview"] = self.request_body_preview[
                :_QUERY_BODY_PREVIEW_CHARS
            ]
            data["response_body_preview"] = self.response_body_preview[
                :_QUERY_BODY_PREVIEW_CHARS
            ]
        return data


class HttpEvidenceProxy:
    """纯 Python 异步 HTTP 证据代理(零新增重依赖,回环随机端口,实时 Scope/3xx 校验)。"""

    def __init__(
        self,
        engagement_root: str | Path,
        *,
        index: Index | None = None,
        scope: Scope | None = None,
        scope_provider: Callable[[], Scope | None] | None = None,
        audit: AuditLog | None = None,
        event_bus: EventBus | None = None,
        agent_id: str = "main",
        host: str = "127.0.0.1",
        port: int = 0,
        boundary: Any | None = None,
        upstream_timeout: float = 30.0,
        max_body_bytes: int = DEFAULT_MAX_BODY_EVIDENCE_BYTES,
        max_history: int = 2000,
        verify_tls: bool = False,
    ) -> None:
        if boundary is not None:
            raise ValueError(
                "protected 模式禁止在宿主机启动 HTTP 证据代理"
                "(严禁借宿主机代理逃逸隔离 netns)"
            )
        self._root = Path(engagement_root).resolve()
        self._http_dir = self._root / "evidence" / "attachments" / "http"
        self._index = index
        self._scope = scope
        self._scope_provider = scope_provider
        self._audit = audit
        self._event_bus = event_bus
        self._agent_id = str(agent_id or "main").strip() or "main"
        self._bind_host = host
        self._bind_port = int(port)
        self._upstream_timeout = float(upstream_timeout)
        self._max_body_bytes = max(1024, int(max_body_bytes))
        self._verify_tls = bool(verify_tls)

        self._server: asyncio.AbstractServer | None = None
        self._client: httpx.AsyncClient | None = None
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._records: deque[HttpExchangeRecord] = deque(
            maxlen=max(10, int(max_history))
        )
        self._seq = 0
        self._port = 0
        self._closed = False
        self._close_result: dict[str, Any] | None = None

    @property
    def port(self) -> int:
        return self._port

    @property
    def proxy_url(self) -> str | None:
        if self._server is None or self._port <= 0:
            return None
        return f"http://{self._bind_host}:{self._port}"

    @property
    def is_running(self) -> bool:
        return self._server is not None and not self._closed

    def set_scope(self, scope: Scope | None) -> None:
        """运行期同步更新静态 scope(存在 scope_provider 时以 provider 为准)。"""
        self._scope = scope

    def set_scope_provider(self, provider: Callable[[], Scope | None] | None) -> None:
        """绑定动态 scope 读取回调(例如 ``lambda: loop._scope``)。"""
        self._scope_provider = provider

    def _current_scope(self) -> Scope | None:
        if self._scope_provider is not None:
            return self._scope_provider()
        return self._scope

    def proxy_env(self) -> dict[str, str]:
        """返回供子进程/bash/工具自动注入的代理环境变量(未启动时返回空字典)。"""
        url = self.proxy_url
        if not url:
            return {}
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
            "FOAM_HTTP_PROXY": url,
        }

    def playwright_proxy(self) -> dict[str, str] | None:
        """返回供 Playwright ``browser.launch(proxy=...)`` 消费的代理配置。"""
        url = self.proxy_url
        if not url:
            return None
        return {"server": url}

    async def start(self) -> str:
        """启动本机回环代理监听(幂等),返回 ``http://127.0.0.1:<port>``。"""
        if self._closed:
            raise RuntimeError("HTTP 证据代理已关闭,不可重新启动")
        if self._server is not None and self.proxy_url is not None:
            return self.proxy_url
        self._http_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self._http_dir, 0o700)
        # 授权渗透测试目标常见自签名 TLS 证书,verify_tls 默认 False(可配置)。
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            verify=self._verify_tls,
            timeout=httpx.Timeout(self._upstream_timeout),
        )
        self._server = await asyncio.start_server(
            self._accept_connection,
            host=self._bind_host,
            port=self._bind_port,
        )
        sockets = self._server.sockets or []
        if not sockets:
            await self.aclose()
            raise RuntimeError("HTTP 证据代理未能绑定监听 socket")
        self._port = int(sockets[0].getsockname()[1])
        return str(self.proxy_url)

    async def aclose(self) -> dict[str, Any]:
        """幂等、有界关闭监听 socket、取消在途连接并关闭上游客户端。"""
        if self._close_result is not None:
            return self._close_result
        self._closed = True
        errors: list[str] = []
        remaining: list[dict[str, Any]] = []

        if self._server is not None:
            try:
                self._server.close()
                await asyncio.wait_for(
                    self._server.wait_closed(), timeout=CLOSE_REAP_TIMEOUT_SECONDS
                )
            except Exception as exc:
                errors.append(f"http_proxy server 关闭异常: {exc!r}")
            finally:
                self._server = None
                self._port = 0

        tasks = [t for t in self._active_tasks if not t.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=CLOSE_REAP_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                remaining.append(
                    {
                        "kind": "http_proxy_connection",
                        "count": sum(1 for t in tasks if not t.done()),
                    }
                )
        self._active_tasks.clear()

        if self._client is not None:
            try:
                await asyncio.wait_for(
                    self._client.aclose(), timeout=CLOSE_REAP_TIMEOUT_SECONDS
                )
            except Exception as exc:
                errors.append(f"http_proxy upstream client 关闭异常: {exc!r}")
            finally:
                self._client = None

        result: dict[str, Any] = {
            "cleanup_status": "partial" if (remaining or errors) else "ok",
            "remaining_resources": remaining,
            "errors": errors,
        }
        self._close_result = result
        return result

    # ---------- LLM 工具分发面 ----------

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name != "http_history_query":
            raise KeyError(name)
        try:
            return self.http_history_query(**arguments)
        except (TypeError, ValueError) as exc:
            return {"error": str(exc)}

    def http_history_query(
        self,
        *,
        host: str | None = None,
        method: str | None = None,
        path_contains: str | None = None,
        status_code: int | None = None,
        header_contains: str | None = None,
        body_contains: str | None = None,
        exchange_id: str | None = None,
        include_bodies: bool = False,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """只读过滤检索历史 HTTP 交换(所有输出字段均已脱敏)。"""
        lim = max(1, min(int(limit), 100))
        off = max(0, int(offset))
        host_q = str(host).strip().lower() if host else ""
        method_q = str(method).strip().upper() if method else ""
        path_q = str(path_contains).strip().lower() if path_contains else ""
        hdr_q = str(header_contains).strip().lower() if header_contains else ""
        body_q = str(body_contains).strip().lower() if body_contains else ""
        eid_q = str(exchange_id).strip() if exchange_id else ""

        matched: list[HttpExchangeRecord] = []
        for rec in self._records:
            if eid_q and rec.exchange_id != eid_q:
                continue
            if host_q and host_q not in rec.host.lower():
                continue
            if method_q and rec.method.upper() != method_q:
                continue
            if (
                path_q
                and path_q not in rec.path.lower()
                and path_q not in rec.url.lower()
            ):
                continue
            if status_code is not None and rec.status_code != int(status_code):
                continue
            if hdr_q:
                all_hdrs = "\n".join(
                    f"{k}: {v}"
                    for k, v in (*rec.request_headers, *rec.response_headers)
                ).lower()
                if hdr_q not in all_hdrs:
                    continue
            if body_q:
                combined_body = (
                    rec.request_body_preview + "\n" + rec.response_body_preview
                ).lower()
                if body_q not in combined_body:
                    continue
            matched.append(rec)

        total = len(matched)
        page = matched[off : off + lim]
        return {
            "proxy_running": self.is_running,
            "proxy_url": self.proxy_url,
            "total": total,
            "count": len(page),
            "truncated": off + len(page) < total,
            "entries": [
                rec.to_query_dict(include_bodies=bool(include_bodies or eid_q))
                for rec in page
            ],
        }

    # ---------- 内部: 连接受理与 HTTP/1.1 代理实现 ----------

    def _accept_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await self._read_http_head(reader)
            if raw_head is None:
                return
            parsed = self._parse_request_head(raw_head)
            if parsed is None:
                await self._send_error_response(
                    writer, 400, "Bad Request", "畸形 HTTP 请求头"
                )
                return
            method, target, version, headers = parsed
            if method.upper() == "CONNECT":
                await self._handle_connect(reader, writer, target, headers)
                return
            body = await self._read_request_body(reader, headers)
            await self._handle_http_request(
                writer, method, target, version, headers, body
            )
        except ValueError as exc:
            await self._send_error_response(writer, 400, "Bad Request", str(exc))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("http_proxy 处理连接异常: %s", exc)
            with contextlib.suppress(OSError):
                await self._send_error_response(
                    writer, 502, "Bad Gateway", f"代理内部错误: {type(exc).__name__}"
                )
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    @staticmethod
    async def _read_http_head(reader: asyncio.StreamReader) -> bytes | None:
        buf = bytearray()
        while len(buf) <= MAX_HEADER_BYTES:
            try:
                chunk = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), timeout=15.0
                )
            except (asyncio.IncompleteReadError, TimeoutError):
                return None
            except asyncio.LimitOverrunError:
                raise ValueError("HTTP 请求头超过大小上限") from None
            buf.extend(chunk)
            if len(buf) > MAX_HEADER_BYTES:
                raise ValueError("HTTP 请求头超过 64 KiB 上限")
            return bytes(buf)
        return None

    @staticmethod
    def _parse_request_head(
        raw_head: bytes,
    ) -> tuple[str, str, str, list[tuple[str, str]]] | None:
        try:
            text = raw_head.decode("latin-1")
        except UnicodeDecodeError:
            return None
        lines = text.split("\r\n")
        if not lines or not lines[0].strip():
            return None
        req_parts = lines[0].split(" ")
        if len(req_parts) != 3:
            return None
        method, target, version = req_parts
        if not method or not target or not version.startswith("HTTP/"):
            return None
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                break
            if ":" not in line:
                return None
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
        return method.upper(), target, version, headers

    @staticmethod
    async def _read_request_body(
        reader: asyncio.StreamReader, headers: Sequence[tuple[str, str]]
    ) -> bytes:
        te = ""
        cl_val: int | None = None
        for k, v in headers:
            lk = k.lower()
            if lk == "transfer-encoding":
                te = v.lower()
            elif lk == "content-length":
                try:
                    cl_val = int(v)
                except ValueError as exc:
                    raise ValueError("非法 Content-Length") from exc
                if cl_val < 0 or cl_val > MAX_REQUEST_BODY_BYTES:
                    raise ValueError("Content-Length 越界")
        if "chunked" in te:
            chunks = bytearray()
            while True:
                line = await reader.readuntil(b"\r\n")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_str, 16)
                except ValueError as exc:
                    raise ValueError("非法 chunked 长度") from exc
                if size == 0:
                    # 读完尾部 CRLF(含可选 trailers)
                    while True:
                        trailer = await reader.readuntil(b"\r\n")
                        if trailer == b"\r\n":
                            break
                    break
                if len(chunks) + size > MAX_REQUEST_BODY_BYTES:
                    raise ValueError("chunked 请求体超过上限")
                chunks.extend(await reader.readexactly(size))
                await reader.readexactly(2)  # CRLF
            return bytes(chunks)
        if cl_val is not None and cl_val > 0:
            return await reader.readexactly(cl_val)
        return b""

    def _resolve_target_url(
        self, target: str, headers: Sequence[tuple[str, str]]
    ) -> str:
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", target):
            return target
        host = next((v for k, v in headers if k.lower() == "host"), "")
        if not host:
            return ""
        path = target if target.startswith("/") else "/" + target
        return f"http://{host}{path}"

    def _check_redirect_location(
        self,
        request_url: str,
        status_code: int,
        response_headers: Sequence[tuple[str, str]],
        scope: Scope | None,
    ) -> UrlScopeDecision | None:
        """对 3xx 响应的 Location 跳转目标执行实时授权边界校验。

        若为 3xx 且跳转目标越界或指向未授权云元数据,返回拒绝的 UrlScopeDecision;
        否则返回 None(放行)。
        """
        if not (300 <= status_code < 400):
            return None
        location = next(
            (v for k, v in response_headers if k.lower() == "location"),
            "",
        ).strip()
        if not location:
            return None
        redirect_url = urljoin(request_url, location)
        decision = check_url_in_scope(
            redirect_url,
            scope,
            blocked_self_ports=frozenset({self._port}) if self._port else frozenset(),
            block_cloud_metadata=True,
            redirect_from=request_url,
        )
        if not decision.allowed:
            return decision
        return None

    def _record_denial_audit_and_event(
        self,
        *,
        method: str,
        decision: UrlScopeDecision,
        status_code: int | None = None,
    ) -> None:
        safe_url = redact_url_for_evidence(decision.url)
        safe_from = (
            redact_url_for_evidence(decision.redirect_from)
            if decision.redirect_from
            else None
        )
        payload: dict[str, Any] = {
            "method": method,
            "url": safe_url,
            "normalized_host": decision.normalized_host,
            "violation": decision.violation,
            "reason": decision.reason,
            "is_cloud_metadata": decision.is_cloud_metadata,
            "agent_id": self._agent_id,
        }
        if safe_from:
            payload["redirect_from"] = safe_from
        if status_code is not None:
            payload["upstream_status_code"] = status_code
        if self._audit is not None:
            with contextlib.suppress(Exception):
                self._audit.append(KIND_HTTP_PROXY_DENIED, payload)
        if self._event_bus is not None:
            with contextlib.suppress(Exception):
                self._event_bus.emit(
                    LEVEL_MILESTONE,
                    "guard_denied",
                    {
                        "source": "http_proxy",
                        "allowed": False,
                        "targets": [safe_url],
                        "violations": [decision.violation or safe_url],
                        "reason": decision.reason,
                        "is_cloud_metadata": decision.is_cloud_metadata,
                        "redirect_from": safe_from,
                    },
                    agent_id=self._agent_id,
                )

    def _persist_exchange(
        self,
        *,
        method: str,
        url: str,
        request_target: str,
        request_headers: Sequence[tuple[str, str]],
        request_body: bytes,
        status_code: int | None,
        reason_phrase: str,
        response_headers: Sequence[tuple[str, str]],
        response_body: bytes,
        duration_ms: int,
        blocked: bool = False,
        block_reason: str = "",
        redirect_target: str | None = None,
    ) -> HttpExchangeRecord:
        self._seq += 1
        seq = self._seq
        exchange_id = f"http-{uuid.uuid4().hex[:10]}"
        captured_at = _utc_now_iso()
        safe_url = redact_url_for_evidence(url)
        safe_req_headers = redact_headers(request_headers)
        safe_resp_headers = redact_headers(response_headers)

        req_ct = next(
            (v for k, v in request_headers if k.lower() == "content-type"), ""
        )
        resp_ct = next(
            (v for k, v in response_headers if k.lower() == "content-type"), ""
        )
        exchange_secrets = _extract_exchange_secrets(
            url, request_headers, response_headers
        )
        req_body_text, _ = redact_body_preview(
            request_body,
            req_ct,
            max_bytes=self._max_body_bytes,
            extra_secrets=exchange_secrets,
        )
        resp_body_text, _ = redact_body_preview(
            response_body,
            resp_ct,
            max_bytes=self._max_body_bytes,
            extra_secrets=exchange_secrets,
        )

        # 请求行中的 query 参数同样脱敏
        safe_req_target = (
            redact_url_for_evidence(request_target)
            if "?" in request_target or "@" in request_target
            else request_target
        )
        raw_http = _render_raw_http_exchange(
            exchange_id=exchange_id,
            seq=seq,
            captured_at=captured_at,
            method=method,
            safe_url=safe_url,
            request_target=safe_req_target,
            request_headers=safe_req_headers,
            request_body_text=req_body_text,
            status_code=status_code,
            reason_phrase=reason_phrase,
            response_headers=safe_resp_headers,
            response_body_text=resp_body_text,
            duration_ms=duration_ms,
            blocked=blocked,
            block_reason=block_reason,
            redirect_target=redirect_target,
        )

        attachment_id: int | None = None
        attachment_path: str | None = None
        sha256: str | None = None
        file_path = self._http_dir / f"exchange-{seq:05d}-{exchange_id}.http"
        try:
            _atomic_write_0600(file_path, raw_http)
            if self._index is not None:
                att = self._index.add_evidence_attachment(
                    kind="http_exchange",
                    path=file_path,
                    mime_type="message/http",
                    agent_id=self._agent_id,
                    captured_at=captured_at,
                    redacted=True,
                    engagement_root=self._root,
                )
                attachment_id = int(att["id"])
                attachment_path = str(att["path"])
                sha256 = str(att["sha256"])
            else:
                attachment_path = str(file_path.relative_to(self._root))
                sha256 = hashlib.sha256(file_path.read_bytes()).hexdigest()
        except Exception as exc:
            logger.warning("HTTP 证据落盘或索引登记失败(不中断代理转发): %s", exc)
            # 防止未登记文件滞留 evidence/attachments 导致 foam verify unknown
            if attachment_id is None and self._index is not None:
                file_path.unlink(missing_ok=True)

        try:
            parts = urlsplit(safe_url)
            host = parts.netloc or (parts.hostname or "")
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
        except ValueError:
            host, path = "", request_target

        record = HttpExchangeRecord(
            exchange_id=exchange_id,
            seq=seq,
            captured_at=captured_at,
            method=method,
            url=safe_url,
            host=host,
            path=path,
            status_code=status_code,
            duration_ms=duration_ms,
            request_headers=tuple(safe_req_headers),
            response_headers=tuple(safe_resp_headers),
            request_body_preview=req_body_text,
            response_body_preview=resp_body_text,
            attachment_id=attachment_id,
            attachment_path=attachment_path,
            sha256=sha256,
            redirect_target=(
                redact_url_for_evidence(redirect_target) if redirect_target else None
            ),
            blocked=blocked,
            block_reason=block_reason,
        )
        self._records.append(record)
        if self._event_bus is not None and not blocked:
            with contextlib.suppress(Exception):
                self._event_bus.emit(
                    LEVEL_TOOL_ACTIVITY,
                    "http_exchange_recorded",
                    {
                        "exchange_id": exchange_id,
                        "method": method,
                        "url": safe_url,
                        "status_code": status_code,
                        "duration_ms": duration_ms,
                        "attachment_path": attachment_path,
                    },
                    agent_id=self._agent_id,
                )
        return record

    async def _handle_http_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> None:
        started = time.monotonic()
        scope = self._current_scope()
        full_url = self._resolve_target_url(target, headers)
        self_ports = frozenset({self._port}) if self._port else frozenset()
        decision = check_url_in_scope(
            full_url,
            scope,
            blocked_self_ports=self_ports,
            block_cloud_metadata=True,
        )
        if not decision.allowed:
            self._record_denial_audit_and_event(method=method, decision=decision)
            duration_ms = round((time.monotonic() - started) * 1000)
            self._persist_exchange(
                method=method,
                url=full_url or target,
                request_target=target,
                request_headers=headers,
                request_body=body,
                status_code=403,
                reason_phrase="Forbidden",
                response_headers=[("Content-Type", "application/json")],
                response_body=json.dumps(
                    {"error": decision.reason, "blocked": True}, ensure_ascii=False
                ).encode("utf-8"),
                duration_ms=duration_ms,
                blocked=True,
                block_reason=decision.reason,
            )
            await self._send_error_response(writer, 403, "Forbidden", decision.reason)
            return

        # 域名 DNS 重绑定云元数据检查
        if decision.normalized_host and decision.port is not None:
            dns_denial = await check_resolved_ips_safe(
                decision.normalized_host, decision.port, scope
            )
            if dns_denial is not None:
                self._record_denial_audit_and_event(method=method, decision=dns_denial)
                duration_ms = round((time.monotonic() - started) * 1000)
                self._persist_exchange(
                    method=method,
                    url=full_url,
                    request_target=target,
                    request_headers=headers,
                    request_body=body,
                    status_code=403,
                    reason_phrase="Forbidden",
                    response_headers=[("Content-Type", "application/json")],
                    response_body=json.dumps(
                        {"error": dns_denial.reason, "blocked": True},
                        ensure_ascii=False,
                    ).encode("utf-8"),
                    duration_ms=duration_ms,
                    blocked=True,
                    block_reason=dns_denial.reason,
                )
                await self._send_error_response(
                    writer, 403, "Forbidden", dns_denial.reason
                )
                return

        assert self._client is not None  # noqa: S101
        forward_headers = [
            (k, v)
            for k, v in headers
            if k.lower() not in _HOP_BY_HOP_HEADERS and k.lower() != "content-length"
        ]
        try:
            resp = await self._client.request(
                method=method,
                url=full_url,
                headers=forward_headers,
                content=body if body else None,
            )
        except httpx.HTTPError as exc:
            await self._send_error_response(
                writer, 502, "Bad Gateway", f"上游请求失败: {exc}"
            )
            return

        duration_ms = round((time.monotonic() - started) * 1000)
        resp_headers_list = list(resp.headers.multi_items())
        location_raw = next(
            (v for k, v in resp_headers_list if k.lower() == "location"), None
        )
        redirect_abs = (
            urljoin(full_url, location_raw.strip()) if location_raw else None
        )

        # 关键防线: 3xx 重定向跳转目标实时过同一 Scope 与云元数据校验
        redirect_denial = self._check_redirect_location(
            full_url, resp.status_code, resp_headers_list, scope
        )
        if redirect_denial is not None:
            self._record_denial_audit_and_event(
                method=method,
                decision=redirect_denial,
                status_code=resp.status_code,
            )
            blocked_body = json.dumps(
                {
                    "error": redirect_denial.reason,
                    "blocked": True,
                    "redirect_blocked": True,
                    "upstream_status_code": resp.status_code,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._persist_exchange(
                method=method,
                url=full_url,
                request_target=target,
                request_headers=headers,
                request_body=body,
                status_code=403,
                reason_phrase="Forbidden",
                response_headers=[("Content-Type", "application/json")],
                response_body=blocked_body,
                duration_ms=duration_ms,
                blocked=True,
                block_reason=redirect_denial.reason,
                redirect_target=redirect_abs,
            )
            # 绝不透传越界 Location 头给客户端
            await self._send_error_response(
                writer, 403, "Forbidden", redirect_denial.reason
            )
            return

        resp_body = resp.content
        req_path = urlsplit(full_url).path or "/"
        if urlsplit(full_url).query:
            req_path += "?" + urlsplit(full_url).query

        self._persist_exchange(
            method=method,
            url=full_url,
            request_target=req_path,
            request_headers=headers,
            request_body=body,
            status_code=resp.status_code,
            reason_phrase=resp.reason_phrase or "",
            response_headers=resp_headers_list,
            response_body=resp_body,
            duration_ms=duration_ms,
            redirect_target=redirect_abs,
        )

        # 回写客户端: httpx 已解码压缩/分块,剥离冲突头并重算 Content-Length
        out_headers: list[tuple[str, str]] = []
        for k, v in resp_headers_list:
            lk = k.lower()
            if lk in _HOP_BY_HOP_HEADERS or lk in (
                "content-length",
                "content-encoding",
            ):
                continue
            out_headers.append((k, v))
        out_headers.append(("Content-Length", str(len(resp_body))))
        out_headers.append(("Connection", "close"))

        status_line = f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}".rstrip()
        head_bytes = (
            status_line
            + "\r\n"
            + "\r\n".join(f"{k}: {v}" for k, v in out_headers)
            + "\r\n\r\n"
        ).encode("latin-1", errors="replace")
        writer.write(head_bytes)
        if method != "HEAD" and resp_body:
            writer.write(resp_body)
        await writer.drain()

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        headers: Sequence[tuple[str, str]],
    ) -> None:
        started = time.monotonic()
        scope = self._current_scope()
        connect_url = f"https://{target}/"
        self_ports = frozenset({self._port}) if self._port else frozenset()
        decision = check_url_in_scope(
            connect_url,
            scope,
            blocked_self_ports=self_ports,
            block_cloud_metadata=True,
        )
        if not decision.allowed:
            self._record_denial_audit_and_event(method="CONNECT", decision=decision)
            duration_ms = round((time.monotonic() - started) * 1000)
            self._persist_exchange(
                method="CONNECT",
                url=connect_url,
                request_target=target,
                request_headers=headers,
                request_body=b"",
                status_code=403,
                reason_phrase="Forbidden",
                response_headers=[("Content-Type", "application/json")],
                response_body=json.dumps(
                    {"error": decision.reason, "blocked": True}, ensure_ascii=False
                ).encode("utf-8"),
                duration_ms=duration_ms,
                blocked=True,
                block_reason=decision.reason,
            )
            await self._send_error_response(writer, 403, "Forbidden", decision.reason)
            return

        host = decision.normalized_host
        port = decision.port or 443
        dns_denial = await check_resolved_ips_safe(host, port, scope)
        if dns_denial is not None:
            self._record_denial_audit_and_event(method="CONNECT", decision=dns_denial)
            await self._send_error_response(writer, 403, "Forbidden", dns_denial.reason)
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=self._upstream_timeout
            )
        except (OSError, TimeoutError) as exc:
            await self._send_error_response(
                writer, 502, "Bad Gateway", f"CONNECT 上游连接失败: {exc}"
            )
            return

        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            async def _pipe(
                src: asyncio.StreamReader, dst: asyncio.StreamWriter
            ) -> int:
                total = 0
                try:
                    while data := await src.read(32768):
                        total += len(data)
                        dst.write(data)
                        await dst.drain()
                except (ConnectionResetError, BrokenPipeError, OSError):
                    pass
                finally:
                    with contextlib.suppress(OSError):
                        if dst.can_write_eof():
                            dst.write_eof()
                return total

            up_bytes, down_bytes = await asyncio.gather(
                _pipe(reader, up_writer), _pipe(up_reader, writer)
            )
        finally:
            up_writer.close()
            with contextlib.suppress(OSError):
                await up_writer.wait_closed()

        duration_ms = round((time.monotonic() - started) * 1000)
        self._persist_exchange(
            method="CONNECT",
            url=connect_url,
            request_target=target,
            request_headers=headers,
            request_body=b"",
            status_code=200,
            reason_phrase="Connection Established",
            response_headers=[],
            response_body=(
                f"[TLS tunnel bytes_up={up_bytes} bytes_down={down_bytes}]"
            ).encode(),
            duration_ms=duration_ms,
        )

    @staticmethod
    async def _send_error_response(
        writer: asyncio.StreamWriter, status: int, reason: str, detail: str
    ) -> None:
        payload = json.dumps(
            {"error": detail, "status": status}, ensure_ascii=False
        ).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + payload)
        await writer.drain()
