"""R37-C: 确定性独立 PoC 复验器(强制等价负对照差分验真 · 硬反自证门)。

设计要点:
- **脱离模型上下文独立运行**: 模型经 ``state_add_vuln`` 登记漏洞并附结构化
  ``poc_spec_json`` 后, 仅在 harness 侧自动触发本模块重放验证, LLM 绝不参与
  复验判定; LLM/解析器登记路径仍永久硬禁止写入 ``verification_status="verified"``;
- **强制等价负对照 (Differential Negative Control)**: ``poc_spec`` 必须同时提供
  ``exploit_probe`` 与等价无害 ``negative_control``(别名 ``baseline``)及确定性
  结构化 ``assertions``; 先跑负对照、再跑正例探测, **仅当「负对照成功收到响应且
  不命中」与「正例命中」同时成立**, 才允许升级为 ``verified``(根治目标对任意输入
  返回泛 500 或泛回显导致的假阳性);
- **非破坏性与零 shell 注入**: 严禁 ``command``/``shell``/``script``/``eval`` 等
  任意命令字段; HTTP 方法白名单限定 ``GET/HEAD/OPTIONS/POST``; 扫描 URL/头/体
  禁止 ``DROP TABLE`` / ``DELETE FROM`` / ``rm -rf`` 等破坏性载荷;
- **同一授权边界**: 所有正负探测请求及有限 3xx 跳转逐跳实时过
  :func:`foam.tools.http_proxy.check_url_in_scope`(含云元数据 SSRF 防线);
  ``protected`` 模式下绝不从宿主机直连发包, 必须经 ``ToolExecutor.spawn`` 在同一
  隔离 netns + nftables 边界内执行受控单跳 HTTP 探测;
- **证据闭环与权威来源区分**: 双侧脱敏证据 JSON 及(若启用 Playwright 且请求)
  无头截图均原子落盘(0600)至 ``evidence/attachments/poc/`` 并登记
  ``evidence_attachments(kind="poc_replay")``; 仅验证通过时调用
  ``index.verify_finding("vuln", vuln_id, status="verified",
  source="harness_poc_verifier")``, 写 ``KIND_FINDING_VERIFIED`` 审计事件与
  ``milestone(poc_verified)``, 与人工 ``source="operator"`` 清晰区分。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import httpx

from foam.events import LEVEL_MILESTONE
from foam.guard.audit import KIND_FINDING_VERIFIED, KIND_POC_VERIFICATION_FAILED
from foam.guard.scope import Scope
from foam.tools.http_proxy import (
    check_resolved_ips_safe,
    check_url_in_scope,
    redact_body_preview,
    redact_headers,
    redact_url_for_evidence,
)

if TYPE_CHECKING:
    from foam.events import EventBus
    from foam.guard.audit import AuditLog
    from foam.state.index import Index

logger = logging.getLogger(__name__)

#: 允许的协议白名单。
ALLOWED_PROTOCOLS = frozenset({"http"})
#: 非破坏性 HTTP 方法白名单(硬拒 DELETE/PUT/PATCH 等写/破坏方法)。
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
#: 严禁出现在 poc_spec 任意层级的命令/代码执行字段名(防任意 shell 注入)。
FORBIDDEN_SPEC_KEYS = frozenset(
    {
        "command",
        "cmd",
        "shell",
        "bash",
        "sh",
        "script",
        "code",
        "eval",
        "exec",
        "python",
        "argv",
        "subprocess",
        "system",
    }
)
#: 允许的确定性断言键白名单(拒绝任何口头/LLM 判断类未知字段)。
ALLOWED_ASSERTION_KEYS = frozenset(
    {
        "status_code",
        "status_code_not",
        "body_contains",
        "body_not_contains",
        "body_regex",
        "header_contains",
        "json_path_equals",
        "json_path_exists",
        "min_body_length",
    }
)
#: 破坏性载荷黑名单正则(禁止在复验前执行破坏性 SQL/OS 动作)。
_DESTRUCTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sql_drop",
        re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|USER)\b", re.IGNORECASE),
    ),
    ("sql_truncate", re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE)),
    ("sql_delete", re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE)),
    ("sql_alter", re.compile(r"\bALTER\s+(?:TABLE|DATABASE|USER)\b", re.IGNORECASE)),
    ("sql_update_set", re.compile(r"\bUPDATE\s+\w+\s+SET\b", re.IGNORECASE)),
    ("sql_shutdown", re.compile(r";\s*SHUTDOWN\b", re.IGNORECASE)),
    ("os_rm_rf", re.compile(r"\brm\s+-[A-Za-z]*[rf]", re.IGNORECASE)),
    ("os_mkfs", re.compile(r"\bmkfs(?:\.[A-Za-z0-9]+)?\b", re.IGNORECASE)),
    ("os_dd", re.compile(r"\bdd\s+if=", re.IGNORECASE)),
    (
        "os_destructive_cmd",
        re.compile(
            r"\b(?:userdel|chpasswd|shutdown|reboot|poweroff|halt|wipefs|shred)\b",
            re.IGNORECASE,
        ),
    ),
    ("os_chmod_777_root", re.compile(r"\bchmod\s+(?:-R\s+)?777\s+/", re.IGNORECASE)),
)

DEFAULT_PROBE_TIMEOUT_SECONDS = 10.0
MIN_PROBE_TIMEOUT_SECONDS = 1.0
MAX_PROBE_TIMEOUT_SECONDS = 30.0
MAX_ALLOWED_REDIRECTS = 3
MAX_RESPONSE_BODY_BYTES = 512 * 1024
MAX_REGEX_LENGTH = 512

#: protected 模式下在隔离 netns 内运行的纯标准库单跳 HTTP 探测脚本(不自动跟随重定向)。
_ISOLATED_HTTP_PROBE_SCRIPT = """\
import json, ssl, sys, urllib.error, urllib.request
req_data = json.loads(sys.stdin.read() or "{}")
url = str(req_data["url"])
method = str(req_data.get("method") or "GET").upper()
headers = {str(k): str(v) for k, v in (req_data.get("headers") or {}).items()}
body_str = req_data.get("body")
data = body_str.encode("utf-8") if isinstance(body_str, str) else None
timeout = float(req_data.get("timeout_seconds") or 10.0)
max_body = int(req_data.get("max_body_bytes") or 524288)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(
    _NoRedirect(),
    urllib.request.HTTPSHandler(context=ctx),
    urllib.request.ProxyHandler({}),
)
req = urllib.request.Request(url, data=data, headers=headers, method=method)
try:
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_body + 1)
        out = {
            "ok": True,
            "status_code": int(resp.status),
            "reason": str(getattr(resp, "reason", "") or ""),
            "headers": [[k, v] for k, v in resp.headers.items()],
            "body_text": raw[:max_body].decode("utf-8", errors="replace"),
            "body_bytes_len": len(raw),
            "truncated": len(raw) > max_body,
        }
except urllib.error.HTTPError as err:
    raw = err.read(max_body + 1) if err.fp is not None else b""
    out = {
        "ok": True,
        "status_code": int(err.code),
        "reason": str(getattr(err, "reason", "") or ""),
        "headers": [[k, v] for k, v in (err.headers.items() if err.headers else [])],
        "body_text": raw[:max_body].decode("utf-8", errors="replace"),
        "body_bytes_len": len(raw),
        "truncated": len(raw) > max_body,
    }
except Exception as exc:
    out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
sys.stdout.write(json.dumps(out, ensure_ascii=False))
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _atomic_write_0600(path: Path, text: str) -> None:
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


@dataclass(frozen=True)
class NormalizedProbe:
    """规范化后的单次 HTTP 探测规格。"""

    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: str | None
    origin: tuple[str, str, int | None]

    def signature(self) -> tuple[Any, ...]:
        return (
            self.method,
            self.url,
            tuple(sorted((k.lower(), v) for k, v in self.headers)),
            self.body or "",
        )


@dataclass(frozen=True)
class NormalizedPocSpec:
    """已通过静态安全与等价负对照检查的 PoC 复验规格。"""

    protocol: str
    exploit_probe: NormalizedProbe
    negative_control: NormalizedProbe
    assertions: dict[str, Any]
    negative_assertions: dict[str, Any] | None
    timeout_seconds: float
    max_redirects: int
    capture_screenshot: bool


@dataclass(frozen=True)
class ProbeResponse:
    """受控 HTTP 单次(含受限安全跳转)执行结果。"""

    ok: bool
    final_url: str
    status_code: int | None = None
    reason_phrase: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    body_text: str = ""
    body_bytes_len: int = 0
    duration_ms: int = 0
    redirects: tuple[str, ...] = ()
    error: str = ""
    scope_denied: bool = False
    is_cloud_metadata: bool = False


@dataclass(frozen=True)
class AssertionEvaluation:
    """确定性断言求值结果。"""

    matched: bool
    checks: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class PocVerificationResult:
    """PoC 复验完整输出。"""

    vuln_id: int
    verified: bool
    reason: str
    detail: str
    verified_source: str | None = None
    baseline_matched: bool | None = None
    exploit_matched: bool | None = None
    execution_mode: str = "legacy"
    replay_attachment_id: int | None = None
    replay_attachment_path: str | None = None
    replay_sha256: str | None = None
    screenshot_attachment_id: int | None = None
    screenshot_attachment_path: str | None = None
    screenshot_sha256: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_tool_summary(self) -> dict[str, Any]:
        """返回给模型/调用方的脱敏结构化摘要。"""
        out: dict[str, Any] = {
            "vuln_id": self.vuln_id,
            "verified": self.verified,
            "reason": self.reason,
            "detail": self.detail,
            "verified_source": self.verified_source,
            "baseline_matched": self.baseline_matched,
            "exploit_matched": self.exploit_matched,
            "execution_mode": self.execution_mode,
        }
        if self.replay_attachment_path:
            out["replay_attachment"] = self.replay_attachment_path
        if self.screenshot_attachment_path:
            out["screenshot_attachment"] = self.screenshot_attachment_path
        return out


# ---------------------------------------------------------------------------
# 静态规格校验(反自证、防 shell 注入、非破坏性、等价负对照必填)
# ---------------------------------------------------------------------------


def _scan_forbidden_keys(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_low = str(k).strip().lower()
            if key_low in FORBIDDEN_SPEC_KEYS:
                return key_low
            nested = _scan_forbidden_keys(v)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _scan_forbidden_keys(item)
            if nested is not None:
                return nested
    return None


def _scan_destructive_payload(text: str) -> str | None:
    for label, pattern in _DESTRUCTIVE_PATTERNS:
        if pattern.search(text):
            return label
    return None


def _merge_url_with_params(url: str, params: Mapping[str, Any] | None) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    extra = urlencode(
        [(str(k), str(v)) for k, v in params.items()],
        doseq=False,
    )
    query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _url_origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    eff_port = port if port is not None else (80 if scheme == "http" else 443)
    return (scheme, host.lower().rstrip("."), eff_port)


def _normalize_probe(
    raw_probe: Any,
    *,
    role: str,
    fallback_url: str | None = None,
) -> tuple[NormalizedProbe | None, tuple[str, str] | None]:
    if not isinstance(raw_probe, dict) or not raw_probe:
        return None, (f"invalid_{role}", f"{role} 必须为非空 JSON 对象")
    raw_url = raw_probe.get("url")
    if (raw_url is None or not str(raw_url).strip()) and fallback_url:
        url = fallback_url
    elif isinstance(raw_url, str) and raw_url.strip():
        url = raw_url.strip()
    else:
        return None, (f"invalid_{role}_url", f"{role}.url 缺失或为空")

    params = raw_probe.get("params")
    if params is not None:
        if not isinstance(params, dict):
            return None, (f"invalid_{role}_params", f"{role}.params 必须为对象")
        url = _merge_url_with_params(url, params)

    origin = _url_origin(url)
    if origin is None:
        return None, (
            f"invalid_{role}_url",
            f"{role}.url 必须为合法 http/https URL",
        )

    method = str(raw_probe.get("method") or "GET").strip().upper()
    if method not in ALLOWED_HTTP_METHODS:
        return None, (
            "unsafe_http_method",
            f"{role}.method={method!r} 被禁止(非破坏性白名单仅允许 "
            f"{sorted(ALLOWED_HTTP_METHODS)})",
        )

    raw_headers = raw_probe.get("headers") or {}
    if not isinstance(raw_headers, dict):
        return None, (f"invalid_{role}_headers", f"{role}.headers 必须为对象")
    headers: list[tuple[str, str]] = []
    for k, v in raw_headers.items():
        ks, vs = str(k).strip(), str(v)
        if not ks or "\r" in ks or "\n" in ks or "\r" in vs or "\n" in vs:
            return None, (
                f"invalid_{role}_headers",
                f"{role}.headers 含非法头名或换行注入",
            )
        headers.append((ks, vs))

    has_body = raw_probe.get("body") is not None
    has_json = "json" in raw_probe and raw_probe.get("json") is not None
    if has_body and has_json:
        return None, (
            f"invalid_{role}_body",
            f"{role} 不可同时指定 body 与 json",
        )
    body: str | None = None
    if has_json:
        body = json.dumps(raw_probe["json"], ensure_ascii=False, sort_keys=True)
        if not any(k.lower() == "content-type" for k, _ in headers):
            headers.append(("Content-Type", "application/json"))
    elif has_body:
        body = str(raw_probe["body"])

    # 非破坏性载荷检查(覆盖 URL、头值、请求体)
    inspect_blob = "\n".join(
        [url, *(f"{k}: {v}" for k, v in headers), body or ""]
    )
    hit = _scan_destructive_payload(inspect_blob)
    if hit is not None:
        return None, (
            "destructive_payload_forbidden",
            f"{role} 命中破坏性载荷禁令 ({hit}),拒绝执行复验",
        )

    return (
        NormalizedProbe(
            method=method,
            url=url,
            headers=tuple(headers),
            body=body,
            origin=origin,
        ),
        None,
    )


def _validate_assertions_dict(
    raw: Any, *, field_name: str
) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
    if not isinstance(raw, dict) or not raw:
        return None, (
            "missing_or_invalid_assertions",
            f"{field_name} 必须为非空确定性断言对象",
        )
    unknown = set(raw) - ALLOWED_ASSERTION_KEYS
    if unknown:
        return None, (
            "missing_or_invalid_assertions",
            f"{field_name} 含不支持或非确定性断言键: {sorted(unknown)}",
        )
    cleaned: dict[str, Any] = {}
    for key, value in raw.items():
        if key in ("status_code", "status_code_not"):
            codes = [value] if isinstance(value, int) else value
            if (
                not isinstance(codes, list)
                or not codes
                or not all(
                    isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599
                    for c in codes
                )
            ):
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.{key} 须为合法 HTTP 状态码整数或整数列表",
                )
            cleaned[key] = list(codes)
        elif key in ("body_contains", "body_not_contains", "json_path_exists"):
            items = [value] if isinstance(value, str) else value
            if (
                not isinstance(items, list)
                or not items
                or not all(isinstance(s, str) and s for s in items)
            ):
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.{key} 须为非空字符串或字符串列表",
                )
            cleaned[key] = list(items)
        elif key == "body_regex":
            items = [value] if isinstance(value, str) else value
            if (
                not isinstance(items, list)
                or not items
                or not all(
                    isinstance(s, str) and 0 < len(s) <= MAX_REGEX_LENGTH
                    for s in items
                )
            ):
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.body_regex 须为非空正则且长度 ≤ {MAX_REGEX_LENGTH}",
                )
            for pat in items:
                try:
                    re.compile(pat)
                except re.error as exc:
                    return None, (
                        "missing_or_invalid_assertions",
                        f"{field_name}.body_regex 非法正则: {exc}",
                    )
            cleaned[key] = list(items)
        elif key == "header_contains":
            if not isinstance(value, dict) or not value:
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.header_contains 须为非空对象",
                )
            cleaned[key] = {str(k).lower(): str(v) for k, v in value.items()}
        elif key == "json_path_equals":
            if not isinstance(value, dict) or not value:
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.json_path_equals 须为非空对象",
                )
            cleaned[key] = dict(value)
        elif key == "min_body_length":
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None, (
                    "missing_or_invalid_assertions",
                    f"{field_name}.min_body_length 须为非负整数",
                )
            cleaned[key] = int(value)
    return cleaned, None


def parse_and_validate_poc_spec(
    raw_spec: str | dict[str, Any] | None,
) -> tuple[NormalizedPocSpec | None, tuple[str, str] | None]:
    """解析并静态校验结构化 PoC 规格;返回 (spec, None) 或 (None, (reason, detail))。"""
    if raw_spec is None:
        return None, ("invalid_poc_spec", "缺少 poc_spec")
    if isinstance(raw_spec, str):
        text = raw_spec.strip()
        if not text:
            return None, ("invalid_poc_spec", "poc_spec 为空")
        try:
            spec = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, ("invalid_poc_spec", f"poc_spec JSON 解析失败: {exc}")
    elif isinstance(raw_spec, dict):
        spec = raw_spec
    else:
        return None, ("invalid_poc_spec", "poc_spec 必须为 JSON 对象或字符串")

    if not isinstance(spec, dict) or not spec:
        return None, ("invalid_poc_spec", "poc_spec 顶层必须为非空对象")

    # 1. 硬拒任意 shell/代码字段
    forbidden_key = _scan_forbidden_keys(spec)
    if forbidden_key is not None:
        return None, (
            "unsafe_shell_or_code_forbidden",
            f"poc_spec 含禁止的命令/代码字段 {forbidden_key!r}"
            "(复验器严禁任意 shell 执行)",
        )

    protocol = str(spec.get("protocol") or "http").strip().lower()
    if protocol not in ALLOWED_PROTOCOLS:
        return None, (
            "unsupported_protocol",
            f"poc_spec.protocol={protocol!r} 不支持"
            f"(当前仅支持 {sorted(ALLOWED_PROTOCOLS)})",
        )

    # 2. 校验正例探测
    raw_exploit = spec.get("exploit_probe")
    if not isinstance(raw_exploit, dict) or not raw_exploit:
        return None, ("missing_exploit_probe", "poc_spec 缺少有效的 exploit_probe")

    # 3. 强制校验等价负对照(negative_control / baseline 必填其一)
    raw_negative = spec.get("negative_control")
    if raw_negative is None:
        raw_negative = spec.get("baseline")
    if not isinstance(raw_negative, dict) or not raw_negative:
        return None, (
            "missing_negative_control",
            "poc_spec 缺少有效的等价负对照 negative_control/baseline(防假阳性硬门禁)",
        )

    exploit_probe, err = _normalize_probe(raw_exploit, role="exploit_probe")
    if err is not None or exploit_probe is None:
        return None, err or ("invalid_exploit_probe", "exploit_probe 无效")

    negative_probe, err = _normalize_probe(
        raw_negative, role="negative_control", fallback_url=exploit_probe.url
    )
    if err is not None or negative_probe is None:
        return None, err or ("invalid_negative_control", "negative_control 无效")

    # 4. 负对照与正例必须同源且存在真实差异(防敷衍与跨主机假对照)
    if negative_probe.origin != exploit_probe.origin:
        return None, (
            "negative_control_origin_mismatch",
            f"负对照 origin {negative_probe.origin} 与正例 origin "
            f"{exploit_probe.origin} 不一致(必须指向同一目标源)",
        )
    if negative_probe.signature() == exploit_probe.signature():
        return None, (
            "negative_control_identical_to_exploit",
            "负对照请求与正例探测完全相同,无法构成有效差分对照",
        )

    # 5. 确定性断言校验
    raw_assertions = spec.get("assertions")
    if raw_assertions is None:
        raw_assertions = raw_exploit.get("assertions")
    assertions, err = _validate_assertions_dict(raw_assertions, field_name="assertions")
    if err is not None or assertions is None:
        return None, err or ("missing_or_invalid_assertions", "断言无效")

    neg_assertions: dict[str, Any] | None = None
    if spec.get("negative_assertions") is not None:
        neg_assertions, err = _validate_assertions_dict(
            spec["negative_assertions"], field_name="negative_assertions"
        )
        if err is not None:
            return None, err

    timeout_raw = spec.get("timeout_seconds", DEFAULT_PROBE_TIMEOUT_SECONDS)
    try:
        timeout = float(timeout_raw)
    except (TypeError, ValueError):
        timeout = DEFAULT_PROBE_TIMEOUT_SECONDS
    timeout = max(MIN_PROBE_TIMEOUT_SECONDS, min(timeout, MAX_PROBE_TIMEOUT_SECONDS))

    max_redir_raw = spec.get("max_redirects", 0)
    try:
        max_redirects = int(max_redir_raw)
    except (TypeError, ValueError):
        max_redirects = 0
    max_redirects = max(0, min(max_redirects, MAX_ALLOWED_REDIRECTS))

    capture_screenshot = bool(spec.get("capture_screenshot", False))

    return (
        NormalizedPocSpec(
            protocol=protocol,
            exploit_probe=exploit_probe,
            negative_control=negative_probe,
            assertions=assertions,
            negative_assertions=neg_assertions,
            timeout_seconds=timeout,
            max_redirects=max_redirects,
            capture_screenshot=capture_screenshot,
        ),
        None,
    )


def validate_poc_spec(
    raw_spec: str | dict[str, Any] | None,
) -> tuple[str, str] | None:
    """快捷校验入口: 合法返回 None, 非法返回 ``(reason_code, detail)``。"""
    _spec, err = parse_and_validate_poc_spec(raw_spec)
    return err


# ---------------------------------------------------------------------------
# 确定性断言求值器
# ---------------------------------------------------------------------------


def _resolve_json_path(data: Any, path: str) -> tuple[bool, Any]:
    cur = data
    for segment in path.split("."):
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        elif isinstance(cur, list) and segment.isdigit():
            idx = int(segment)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return False, None
        else:
            return False, None
    return True, cur


def evaluate_assertions(
    response: ProbeResponse, assertions: Mapping[str, Any]
) -> AssertionEvaluation:
    """对单次受控 HTTP 响应执行全部确定性断言(全 AND 语义)。"""
    checks: list[dict[str, Any]] = []
    if not response.ok or response.status_code is None:
        return AssertionEvaluation(
            matched=False,
            checks=(
                {"check": "transport_ok", "passed": False, "error": response.error},
            ),
        )

    headers_lower: dict[str, list[str]] = {}
    for k, v in response.headers:
        headers_lower.setdefault(k.lower(), []).append(v)

    parsed_json: tuple[bool, Any] | None = None

    def _get_json() -> tuple[bool, Any]:
        nonlocal parsed_json
        if parsed_json is None:
            try:
                parsed_json = (True, json.loads(response.body_text))
            except json.JSONDecodeError:
                parsed_json = (False, None)
        return parsed_json

    for key, expected in assertions.items():
        if key == "status_code":
            ok = response.status_code in expected
            checks.append(
                {
                    "check": "status_code",
                    "expected": expected,
                    "actual": response.status_code,
                    "passed": ok,
                }
            )
        elif key == "status_code_not":
            ok = response.status_code not in expected
            checks.append(
                {
                    "check": "status_code_not",
                    "forbidden": expected,
                    "actual": response.status_code,
                    "passed": ok,
                }
            )
        elif key == "body_contains":
            for needle in expected:
                ok = needle in response.body_text
                checks.append(
                    {"check": "body_contains", "needle": needle, "passed": ok}
                )
        elif key == "body_not_contains":
            for needle in expected:
                ok = needle not in response.body_text
                checks.append(
                    {"check": "body_not_contains", "needle": needle, "passed": ok}
                )
        elif key == "body_regex":
            for pat in expected:
                ok = re.search(pat, response.body_text) is not None
                checks.append({"check": "body_regex", "pattern": pat, "passed": ok})
        elif key == "header_contains":
            for h_name, substr in expected.items():
                vals = headers_lower.get(h_name.lower(), [])
                ok = any(substr in val for val in vals)
                checks.append(
                    {
                        "check": "header_contains",
                        "header": h_name,
                        "needle": substr,
                        "passed": ok,
                    }
                )
        elif key == "json_path_equals":
            ok_json, doc = _get_json()
            for jpath, exp_val in expected.items():
                if not ok_json:
                    checks.append(
                        {
                            "check": "json_path_equals",
                            "path": jpath,
                            "passed": False,
                            "detail": "响应体非合法 JSON",
                        }
                    )
                    continue
                found, actual = _resolve_json_path(doc, jpath)
                checks.append(
                    {
                        "check": "json_path_equals",
                        "path": jpath,
                        "expected": exp_val,
                        "actual": actual if found else "<missing>",
                        "passed": found and actual == exp_val,
                    }
                )
        elif key == "json_path_exists":
            ok_json, doc = _get_json()
            for jpath in expected:
                found = _resolve_json_path(doc, jpath)[0] if ok_json else False
                checks.append(
                    {"check": "json_path_exists", "path": jpath, "passed": found}
                )
        elif key == "min_body_length":
            ok = response.body_bytes_len >= int(expected)
            checks.append(
                {
                    "check": "min_body_length",
                    "expected_min": int(expected),
                    "actual": response.body_bytes_len,
                    "passed": ok,
                }
            )

    all_passed = bool(checks) and all(c["passed"] for c in checks)
    return AssertionEvaluation(matched=all_passed, checks=tuple(checks))


# ---------------------------------------------------------------------------
# 确定性独立 PoC 复验器
# ---------------------------------------------------------------------------


RequestRunner = Callable[[NormalizedProbe, float], Awaitable[ProbeResponse]]


class DeterministicPocVerifier:
    """脱离模型上下文的独立 PoC 复验器(强制等价负对照差分 + 同源边界强制)。"""

    def __init__(
        self,
        engagement_root: str | Path,
        *,
        index: Index,
        scope: Scope | None = None,
        scope_provider: Callable[[], Scope | None] | None = None,
        audit: AuditLog | None = None,
        event_bus: EventBus | None = None,
        agent_id: str = "main",
        executor: Any | None = None,
        browser: Any | None = None,
        verify_tls: bool = False,
        request_runner: RequestRunner | None = None,
    ) -> None:
        self._root = Path(engagement_root).resolve()
        self._poc_dir = self._root / "evidence" / "attachments" / "poc"
        self._index = index
        self._scope = scope
        self._scope_provider = scope_provider
        self._audit = audit
        self._event_bus = event_bus
        self._agent_id = str(agent_id or "main").strip() or "main"
        self._executor = executor
        self._browser = browser
        self._verify_tls = bool(verify_tls)
        self._request_runner = request_runner

    def _current_scope(self) -> Scope | None:
        if self._scope_provider is not None:
            return self._scope_provider()
        return self._scope

    @property
    def execution_mode(self) -> str:
        if (
            self._executor is not None
            and getattr(self._executor, "boundary", None) is not None
        ):
            return "protected"
        return "legacy"

    @staticmethod
    def _differential_passes(
        exploit_matched: bool,
        baseline_matched: bool,
        negative_assertions_ok: bool,
    ) -> bool:
        """核心差分判定: 正例命中 AND 负对照不命中 AND 负对照附加断言通过。"""
        return bool(
            exploit_matched and (not baseline_matched) and negative_assertions_ok
        )

    async def verify_vuln(
        self,
        vuln_id: int,
        poc_spec: str | dict[str, Any] | None = None,
    ) -> PocVerificationResult:
        """对已登记漏洞执行独立差分复验;通过时以 harness_poc_verifier 升 verified。"""
        mode = self.execution_mode
        effective_spec = poc_spec
        if effective_spec is None:
            row = self._lookup_vuln_row(vuln_id)
            if row is None:
                return self._record_failure(
                    vuln_id=vuln_id,
                    reason="vuln_not_found",
                    detail=f"索引中未找到漏洞 vulns/{vuln_id}",
                    execution_mode=mode,
                )
            effective_spec = row.get("poc_spec_json")

        spec, err = parse_and_validate_poc_spec(effective_spec)
        if err is not None or spec is None:
            reason_code, detail = err or ("invalid_poc_spec", "poc_spec 无效")
            return self._record_failure(
                vuln_id=vuln_id,
                reason=reason_code,
                detail=detail,
                execution_mode=mode,
            )

        scope = self._current_scope()
        # 1. 发包前先对正负双侧目标过同一授权边界与云元数据防线
        for role, probe in (
            ("negative_control", spec.negative_control),
            ("exploit_probe", spec.exploit_probe),
        ):
            decision = check_url_in_scope(
                probe.url, scope, block_cloud_metadata=True
            )
            if not decision.allowed:
                return self._record_failure(
                    vuln_id=vuln_id,
                    reason="scope_denied",
                    detail=f"{role} 越界或命中云元数据防线: {decision.reason}",
                    execution_mode=mode,
                    spec=spec,
                )

        # 2. 先跑等价负对照 (negative_control)
        baseline_resp = await self._execute_probe_with_redirects(
            spec.negative_control,
            scope=scope,
            timeout_seconds=spec.timeout_seconds,
            max_redirects=spec.max_redirects,
        )
        if baseline_resp.scope_denied:
            return self._record_failure(
                vuln_id=vuln_id,
                reason="scope_denied",
                detail=f"negative_control 跳转越界: {baseline_resp.error}",
                execution_mode=mode,
                spec=spec,
                baseline_resp=baseline_resp,
            )
        if not baseline_resp.ok:
            return self._record_failure(
                vuln_id=vuln_id,
                reason="baseline_request_failed",
                detail=(
                    f"negative_control 未收到有效响应({baseline_resp.error});"
                    "拒绝把网络错误当作负对照未命中"
                ),
                execution_mode=mode,
                spec=spec,
                baseline_resp=baseline_resp,
            )

        # 3. 再跑正例探测 (exploit_probe)
        exploit_resp = await self._execute_probe_with_redirects(
            spec.exploit_probe,
            scope=scope,
            timeout_seconds=spec.timeout_seconds,
            max_redirects=spec.max_redirects,
        )
        if exploit_resp.scope_denied:
            return self._record_failure(
                vuln_id=vuln_id,
                reason="scope_denied",
                detail=f"exploit_probe 跳转越界: {exploit_resp.error}",
                execution_mode=mode,
                spec=spec,
                baseline_resp=baseline_resp,
                exploit_resp=exploit_resp,
            )
        if not exploit_resp.ok:
            return self._record_failure(
                vuln_id=vuln_id,
                reason="exploit_request_failed",
                detail=f"exploit_probe 请求失败: {exploit_resp.error}",
                execution_mode=mode,
                spec=spec,
                baseline_resp=baseline_resp,
                exploit_resp=exploit_resp,
            )

        # 4. 确定性双侧断言评估与差分判定
        baseline_eval = evaluate_assertions(baseline_resp, spec.assertions)
        exploit_eval = evaluate_assertions(exploit_resp, spec.assertions)
        neg_extra_eval = (
            evaluate_assertions(baseline_resp, spec.negative_assertions)
            if spec.negative_assertions
            else None
        )
        neg_extra_ok = neg_extra_eval.matched if neg_extra_eval is not None else True

        passed = self._differential_passes(
            exploit_eval.matched, baseline_eval.matched, neg_extra_ok
        )

        if not passed:
            if not exploit_eval.matched:
                fail_reason = "exploit_assertion_failed"
                fail_detail = "正例探测未命中确定性断言,保持 unverified"
            elif baseline_eval.matched:
                fail_reason = "negative_control_also_matched"
                fail_detail = (
                    "等价负对照与正例命中相同特征(疑似泛 500/泛回显假阳性),"
                    "差分校验未通过,拒绝升级并保持 unverified"
                )
            else:
                fail_reason = "negative_assertions_failed"
                fail_detail = "等价负对照未满足附加 negative_assertions,保持 unverified"
            return self._record_failure(
                vuln_id=vuln_id,
                reason=fail_reason,
                detail=fail_detail,
                execution_mode=mode,
                spec=spec,
                baseline_resp=baseline_resp,
                exploit_resp=exploit_resp,
                baseline_eval=baseline_eval,
                exploit_eval=exploit_eval,
                neg_extra_eval=neg_extra_eval,
            )

        # 5. 差分校验通过: 落盘双侧脱敏证据 JSON + 可选无头截图 -> 升级 verified
        replay_att = self._persist_replay_evidence(
            vuln_id=vuln_id,
            verified=True,
            reason="differential_verified",
            detail="正例断言命中且等价负对照不命中,确定性差分复验通过",
            execution_mode=mode,
            spec=spec,
            baseline_resp=baseline_resp,
            exploit_resp=exploit_resp,
            baseline_eval=baseline_eval,
            exploit_eval=exploit_eval,
            neg_extra_eval=neg_extra_eval,
        )

        shot_att_id: int | None = None
        shot_att_path: str | None = None
        shot_sha256: str | None = None
        if (
            spec.capture_screenshot
            and self._browser is not None
            and getattr(self._browser, "available", False)
            and mode == "legacy"
        ):
            try:
                shot = await self._browser.capture_evidence_screenshot(
                    label=f"poc-vuln-{vuln_id}",
                    url=exploit_resp.final_url or spec.exploit_probe.url,
                    finding_kind="vuln",
                    finding_id=vuln_id,
                    attachment_kind="poc_replay",
                )
                if shot.get("captured"):
                    shot_att_id = shot.get("attachment_id")
                    shot_att_path = shot.get("path")
                    shot_sha256 = shot.get("sha256")
            except Exception as exc:
                logger.warning("PoC 复验无头截图失败(不影响已确认复验结论): %s", exc)

        # 授权权威路径升级为 verified(source="harness_poc_verifier")
        res = self._index.verify_finding(
            "vuln",
            vuln_id,
            status="verified",
            source="harness_poc_verifier",
        )
        replay_path = replay_att.get("path") if replay_att else None
        replay_sha = replay_att.get("sha256") if replay_att else None
        replay_id = replay_att.get("id") if replay_att else None

        if self._audit is not None:
            note = (
                f"确定性 PoC 差分复验通过(replay={replay_path})"
                if replay_path
                else "确定性 PoC 差分复验通过"
            )
            with contextlib.suppress(Exception):
                self._audit.append(
                    KIND_FINDING_VERIFIED,
                    {
                        "record_id": res["record_id"],
                        "kind": res["kind"],
                        "db_id": res["db_id"],
                        "host": res["host"],
                        "summary": res["summary"],
                        "old_status": res["old_status"],
                        "new_status": res["new_status"],
                        "source": "harness_poc_verifier",
                        "operator": "harness_poc_verifier",
                        "note": note,
                        "execution_mode": mode,
                        "replay_attachment": replay_path,
                        "replay_sha256": replay_sha,
                        "screenshot_attachment": shot_att_path,
                        "screenshot_sha256": shot_sha256,
                    },
                )
        if self._event_bus is not None:
            with contextlib.suppress(Exception):
                self._event_bus.emit(
                    LEVEL_MILESTONE,
                    "poc_verified",
                    {
                        "record_id": res["record_id"],
                        "vuln_id": vuln_id,
                        "host": res["host"],
                        "summary": res["summary"],
                        "verified_source": "harness_poc_verifier",
                        "execution_mode": mode,
                        "replay_attachment": replay_path,
                        "screenshot_attachment": shot_att_path,
                    },
                    agent_id=self._agent_id,
                )

        return PocVerificationResult(
            vuln_id=vuln_id,
            verified=True,
            reason="differential_verified",
            detail=(
                "正例断言命中且等价负对照不命中,"
                "已以 harness_poc_verifier 升为 verified"
            ),
            verified_source="harness_poc_verifier",
            baseline_matched=baseline_eval.matched,
            exploit_matched=exploit_eval.matched,
            execution_mode=mode,
            replay_attachment_id=replay_id,
            replay_attachment_path=replay_path,
            replay_sha256=replay_sha,
            screenshot_attachment_id=shot_att_id,
            screenshot_attachment_path=shot_att_path,
            screenshot_sha256=shot_sha256,
        )

    def _lookup_vuln_row(self, vuln_id: int) -> dict[str, Any] | None:
        rows = self._index.query("vulns", limit=500)["rows"]
        for row in rows:
            if int(row.get("id") or 0) == int(vuln_id):
                return row
        return None

    async def _execute_probe_with_redirects(
        self,
        probe: NormalizedProbe,
        *,
        scope: Scope | None,
        timeout_seconds: float,
        max_redirects: int,
    ) -> ProbeResponse:
        current_probe = probe
        redirects: list[str] = []
        for hop in range(max_redirects + 1):
            decision = check_url_in_scope(
                current_probe.url,
                scope,
                block_cloud_metadata=True,
                redirect_from=redirects[-1] if redirects else None,
            )
            if not decision.allowed:
                return ProbeResponse(
                    ok=False,
                    final_url=current_probe.url,
                    redirects=tuple(redirects),
                    error=decision.reason,
                    scope_denied=True,
                    is_cloud_metadata=decision.is_cloud_metadata,
                )
            # legacy 模式下对域名做 DNS 重绑定云元数据检查
            if (
                self.execution_mode == "legacy"
                and decision.normalized_host
                and decision.port is not None
            ):
                dns_denial = await check_resolved_ips_safe(
                    decision.normalized_host, decision.port, scope
                )
                if dns_denial is not None:
                    return ProbeResponse(
                        ok=False,
                        final_url=current_probe.url,
                        redirects=tuple(redirects),
                        error=dns_denial.reason,
                        scope_denied=True,
                        is_cloud_metadata=True,
                    )

            resp = await self._execute_single_hop(current_probe, timeout_seconds)
            if not resp.ok or resp.status_code is None:
                return resp

            if 300 <= resp.status_code < 400:
                loc = next(
                    (v for k, v in resp.headers if k.lower() == "location"), ""
                ).strip()
                if loc:
                    next_url = urljoin(current_probe.url, loc)
                    redir_decision = check_url_in_scope(
                        next_url,
                        scope,
                        block_cloud_metadata=True,
                        redirect_from=current_probe.url,
                    )
                    if not redir_decision.allowed:
                        return ProbeResponse(
                            ok=False,
                            final_url=current_probe.url,
                            status_code=resp.status_code,
                            headers=resp.headers,
                            redirects=tuple(redirects),
                            error=redir_decision.reason,
                            scope_denied=True,
                            is_cloud_metadata=redir_decision.is_cloud_metadata,
                        )
                    if hop < max_redirects:
                        redirects.append(current_probe.url)
                        next_origin = _url_origin(next_url) or current_probe.origin
                        next_method = (
                            "GET"
                            if resp.status_code in (301, 302, 303)
                            else current_probe.method
                        )
                        current_probe = NormalizedProbe(
                            method=next_method,
                            url=next_url,
                            headers=current_probe.headers,
                            body=None if next_method == "GET" else current_probe.body,
                            origin=next_origin,
                        )
                        continue
            return ProbeResponse(
                ok=resp.ok,
                final_url=current_probe.url,
                status_code=resp.status_code,
                reason_phrase=resp.reason_phrase,
                headers=resp.headers,
                body_text=resp.body_text,
                body_bytes_len=resp.body_bytes_len,
                duration_ms=resp.duration_ms,
                redirects=tuple(redirects),
                error=resp.error,
            )
        return ProbeResponse(
            ok=False,
            final_url=current_probe.url,
            redirects=tuple(redirects),
            error="超过最大重定向次数",
        )

    async def _execute_single_hop(
        self, probe: NormalizedProbe, timeout_seconds: float
    ) -> ProbeResponse:
        if self._request_runner is not None:
            return await self._request_runner(probe, timeout_seconds)
        if self.execution_mode == "protected":
            return await self._execute_protected_hop(probe, timeout_seconds)
        return await self._execute_legacy_hop(probe, timeout_seconds)

    async def _execute_legacy_hop(
        self, probe: NormalizedProbe, timeout_seconds: float
    ) -> ProbeResponse:
        started = time.monotonic()
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                trust_env=False,
                verify=self._verify_tls,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.request(
                    method=probe.method,
                    url=probe.url,
                    headers=list(probe.headers),
                    content=(
                        probe.body.encode("utf-8") if probe.body is not None else None
                    ),
                )
        except httpx.HTTPError as exc:
            return ProbeResponse(
                ok=False,
                final_url=probe.url,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=f"{type(exc).__name__}: {exc}",
            )
        raw = resp.content
        truncated_raw = raw[:MAX_RESPONSE_BODY_BYTES]
        return ProbeResponse(
            ok=True,
            final_url=probe.url,
            status_code=int(resp.status_code),
            reason_phrase=str(resp.reason_phrase or ""),
            headers=tuple(resp.headers.multi_items()),
            body_text=truncated_raw.decode("utf-8", errors="replace"),
            body_bytes_len=len(raw),
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    async def _execute_protected_hop(
        self, probe: NormalizedProbe, timeout_seconds: float
    ) -> ProbeResponse:
        """protected 模式下经 ToolExecutor.spawn 在隔离 netns 内发单跳探测。"""
        started = time.monotonic()
        req_payload = json.dumps(
            {
                "url": probe.url,
                "method": probe.method,
                "headers": dict(probe.headers),
                "body": probe.body,
                "timeout_seconds": timeout_seconds,
                "max_body_bytes": MAX_RESPONSE_BODY_BYTES,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        try:
            proc = await self._executor.spawn(
                [sys.executable, "-I", "-c", _ISOLATED_HTTP_PROBE_SCRIPT],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(req_payload),
                timeout=timeout_seconds + 5.0,
            )
        except TimeoutError:
            with contextlib.suppress(Exception):
                proc.kill()
            return ProbeResponse(
                ok=False,
                final_url=probe.url,
                duration_ms=round((time.monotonic() - started) * 1000),
                error="protected 隔离探测超时",
            )
        except Exception as exc:
            return ProbeResponse(
                ok=False,
                final_url=probe.url,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=f"protected 隔离探测启动失败: {exc}",
            )
        duration_ms = round((time.monotonic() - started) * 1000)
        try:
            decoded = json.loads((stdout or b"").decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            err_tail = (stderr or b"").decode("utf-8", errors="replace")[:300]
            return ProbeResponse(
                ok=False,
                final_url=probe.url,
                duration_ms=duration_ms,
                error=f"protected 隔离探测输出不可解析: {err_tail}",
            )
        if not decoded.get("ok"):
            return ProbeResponse(
                ok=False,
                final_url=probe.url,
                duration_ms=duration_ms,
                error=str(decoded.get("error") or "protected 探测失败"),
            )
        hdrs = tuple(
            (str(pair[0]), str(pair[1]))
            for pair in (decoded.get("headers") or ())
            if isinstance(pair, list) and len(pair) == 2
        )
        return ProbeResponse(
            ok=True,
            final_url=probe.url,
            status_code=int(decoded["status_code"]),
            reason_phrase=str(decoded.get("reason") or ""),
            headers=hdrs,
            body_text=str(decoded.get("body_text") or ""),
            body_bytes_len=int(decoded.get("body_bytes_len") or 0),
            duration_ms=duration_ms,
        )

    def _serialize_probe_side(
        self,
        probe: NormalizedProbe | None,
        resp: ProbeResponse | None,
        eval_res: AssertionEvaluation | None,
    ) -> dict[str, Any] | None:
        if probe is None and resp is None:
            return None
        side: dict[str, Any] = {}
        if probe is not None:
            safe_req_headers = redact_headers(probe.headers)
            req_body_preview, _ = redact_body_preview(
                (probe.body or "").encode("utf-8"), "text/plain", max_bytes=32768
            )
            side["request"] = {
                "method": probe.method,
                "url": redact_url_for_evidence(probe.url),
                "headers": [{"name": k, "value": v} for k, v in safe_req_headers],
                "body_preview": req_body_preview,
            }
        if resp is not None:
            safe_resp_headers = redact_headers(resp.headers)
            ct = next((v for k, v in resp.headers if k.lower() == "content-type"), "")
            resp_body_preview, _ = redact_body_preview(
                resp.body_text.encode("utf-8"), ct, max_bytes=65536
            )
            side["response"] = {
                "ok": resp.ok,
                "final_url": redact_url_for_evidence(resp.final_url),
                "status_code": resp.status_code,
                "reason_phrase": resp.reason_phrase,
                "duration_ms": resp.duration_ms,
                "body_bytes_len": resp.body_bytes_len,
                "headers": [{"name": k, "value": v} for k, v in safe_resp_headers],
                "body_preview": resp_body_preview,
                "error": resp.error,
                "scope_denied": resp.scope_denied,
            }
        if eval_res is not None:
            side["assertions"] = {
                "matched": eval_res.matched,
                "checks": list(eval_res.checks),
            }
        return side

    def _persist_replay_evidence(
        self,
        *,
        vuln_id: int,
        verified: bool,
        reason: str,
        detail: str,
        execution_mode: str,
        spec: NormalizedPocSpec | None = None,
        baseline_resp: ProbeResponse | None = None,
        exploit_resp: ProbeResponse | None = None,
        baseline_eval: AssertionEvaluation | None = None,
        exploit_eval: AssertionEvaluation | None = None,
        neg_extra_eval: AssertionEvaluation | None = None,
    ) -> dict[str, Any] | None:
        captured_at = _utc_now_iso()
        replay_id = uuid.uuid4().hex[:10]
        report: dict[str, Any] = {
            "schema_version": "foam.poc_replay.v1",
            "replay_id": replay_id,
            "vuln_id": vuln_id,
            "captured_at": captured_at,
            "execution_mode": execution_mode,
            "verified": verified,
            "verified_source": "harness_poc_verifier" if verified else None,
            "reason": reason,
            "detail": detail,
            "redacted": True,
            "negative_control": self._serialize_probe_side(
                spec.negative_control if spec else None,
                baseline_resp,
                baseline_eval,
            ),
            "exploit_probe": self._serialize_probe_side(
                spec.exploit_probe if spec else None,
                exploit_resp,
                exploit_eval,
            ),
        }
        if neg_extra_eval is not None:
            report["negative_assertions"] = {
                "matched": neg_extra_eval.matched,
                "checks": list(neg_extra_eval.checks),
            }
        self._poc_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self._poc_dir, 0o700)
        file_path = self._poc_dir / f"poc-vuln-{vuln_id}-{replay_id}.json"
        text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        try:
            _atomic_write_0600(file_path, text)
            att = self._index.add_evidence_attachment(
                kind="poc_replay",
                path=file_path,
                mime_type="application/json",
                finding_kind="vuln",
                finding_id=vuln_id,
                agent_id=self._agent_id,
                captured_at=captured_at,
                redacted=True,
                engagement_root=self._root,
            )
            return {
                "id": int(att["id"]),
                "path": str(att["path"]),
                "sha256": str(att["sha256"]),
            }
        except Exception as exc:
            logger.warning("PoC 复验产物落盘或登记失败: %s", exc)
            file_path.unlink(missing_ok=True)
            return None

    def _record_failure(
        self,
        *,
        vuln_id: int,
        reason: str,
        detail: str,
        execution_mode: str,
        spec: NormalizedPocSpec | None = None,
        baseline_resp: ProbeResponse | None = None,
        exploit_resp: ProbeResponse | None = None,
        baseline_eval: AssertionEvaluation | None = None,
        exploit_eval: AssertionEvaluation | None = None,
        neg_extra_eval: AssertionEvaluation | None = None,
    ) -> PocVerificationResult:
        replay_att = (
            self._persist_replay_evidence(
                vuln_id=vuln_id,
                verified=False,
                reason=reason,
                detail=detail,
                execution_mode=execution_mode,
                spec=spec,
                baseline_resp=baseline_resp,
                exploit_resp=exploit_resp,
                baseline_eval=baseline_eval,
                exploit_eval=exploit_eval,
                neg_extra_eval=neg_extra_eval,
            )
            if vuln_id > 0
            else None
        )
        replay_path = replay_att.get("path") if replay_att else None
        replay_sha = replay_att.get("sha256") if replay_att else None
        replay_id = replay_att.get("id") if replay_att else None

        if self._audit is not None:
            with contextlib.suppress(Exception):
                self._audit.append(
                    KIND_POC_VERIFICATION_FAILED,
                    {
                        "record_id": f"vuln:{vuln_id}",
                        "vuln_id": vuln_id,
                        "reason": reason,
                        "detail": detail,
                        "execution_mode": execution_mode,
                        "baseline_matched": (
                            baseline_eval.matched if baseline_eval else None
                        ),
                        "exploit_matched": (
                            exploit_eval.matched if exploit_eval else None
                        ),
                        "replay_attachment": replay_path,
                        "replay_sha256": replay_sha,
                        "agent_id": self._agent_id,
                    },
                )
        if self._event_bus is not None:
            with contextlib.suppress(Exception):
                self._event_bus.emit(
                    LEVEL_MILESTONE,
                    "poc_verification_failed",
                    {
                        "record_id": f"vuln:{vuln_id}",
                        "vuln_id": vuln_id,
                        "reason": reason,
                        "detail": detail,
                        "baseline_matched": (
                            baseline_eval.matched if baseline_eval else None
                        ),
                        "exploit_matched": (
                            exploit_eval.matched if exploit_eval else None
                        ),
                        "replay_attachment": replay_path,
                    },
                    agent_id=self._agent_id,
                )
        return PocVerificationResult(
            vuln_id=vuln_id,
            verified=False,
            reason=reason,
            detail=detail,
            verified_source=None,
            baseline_matched=baseline_eval.matched if baseline_eval else None,
            exploit_matched=exploit_eval.matched if exploit_eval else None,
            execution_mode=execution_mode,
            replay_attachment_id=replay_id,
            replay_attachment_path=replay_path,
            replay_sha256=replay_sha,
        )
