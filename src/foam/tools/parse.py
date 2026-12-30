"""parse 增强库(WP-07):把高频工具输出变成「LLM 摘要 + 索引事实」二元组。

**增强而非门槛**(产品底线):
- 注册表未命中(冷门工具)→ 返回 None,loop 走 WP-01 通用输出路径,
  LLM 用任何工具都不被挡;
- 解析失败(输出格式变了/被截断)→ 同样返回 None 静默回退,**绝不把
  异常抛给 LLM**;若传入 WP-02 的 AuditLog,记一条 ``parse_fallback``
  debug 审计(reason 区分 exception / no_match)。

产出二元组:``summary``(≤ ``SUMMARY_LIMIT_BYTES`` 字节的紧凑中文摘要,
给 LLM)+ ``facts``(原子事实 dict 列表,经 :func:`apply_facts` 喂
WP-06 索引)。fact 形状:

- ``{"kind": "host", "ip", "hostname"?}``
- ``{"kind": "port", "host", "port", "proto"?, "service"?, "product"?, "version"?}``
- ``{"kind": "cred", "host", "username", "secret", "source"?,
  "evidence_refs"?, "verification_status"?, "observed_at"?}``
- ``{"kind": "vuln", "host", "vkind", "title", "evidence_path"?, "confidence"?,
  "source"?, "evidence_refs"?, "verification_status"?, "observed_at"?,
  "reproduction"?}``
- ``{"kind": "loot", "path", "lkind"?, "note"?, "size_bytes"?}``(sqlmap
  dump CSV 登记;``lkind`` 避开 ``kind`` 判别键)
- 其余 kind(如 gobuster 的 ``endpoint``):apply_facts 跳过并计数,
  留给未来索引扩展。

R08(决策 7):vuln/cred facts 接同一证据模型——解析器产出带
source=工具名、有 output_path 时带 evidence_refs=[output_path]
(sqlmap-dump cred 的证据是 dump CSV 本体);facts 未带时 apply_facts
默认 source="parse",新行 verification_status 默认 "unverified";
登记路径(含本模块)不接受 verified(决策 2,索引层拒绝归 skipped)。

接线形状与 WP-01 同构:``PARSERS`` 注册表(后续 WP 加解析器 =
``PARSERS["tool"] = fn`` 或 ``@register("tool")``)+ :func:`maybe_parse`
单入口(相当于 dispatch),loop 接线不在本 WP 范围。

R35-A 维护契约(冻结边缘老工具正则扩编):
- 正式冻结对边缘/过时 CLI 工具非结构化文本的新增正则解析器扩编,避免陷入脆弱文本
  适配泥潭;
- 后续新增解析能力优先消费确定性结构化产物(JSON / JSONL / XML,如 ``nmap -oX``、
  ``ffuf -of json``、``nuclei -jsonl``、``httpx -json`` 等);未注册或非结构化工具
  直接走通用输出视图与模型自身代码解析,坚守「增强而非门槛」。

敏感红线:hydra 等解析器的 facts 带完整 secret(落盘进索引,WP-10 报告
可见),但 **summary 里一律掩码**(复用 WP-06 ``mask_secret``)——summary
是 LLM 视图。
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shlex
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from xml.etree import ElementTree

from foam.guard.scope import extract_targets
from foam.tools.state import mask_secret

if TYPE_CHECKING:
    from foam.guard.audit import AuditLog
    from foam.state.index import Index

#: 解析回退的 debug 审计 kind(WP-02 审计链允许扩展新 kind)。
KIND_PARSE_FALLBACK = "parse_fallback"

#: summary 字节预算(规格:≤500 字节)。
SUMMARY_LIMIT_BYTES = 500

#: 常见提权/环境/计时包装命令:识别工具名时跳过。
_WRAPPER_COMMANDS = frozenset({"sudo", "doas", "env", "timeout", "stdbuf"})
#: 前置无害环境准备命令(仅跳过段首,不跨管道/业务命令):常见如 `cd <dir> && nmap ...`。
_SETUP_COMMANDS = frozenset({"cd", "mkdir", "export", "unset", "umask", "true", ":"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

#: 解析器读取额外落盘产物(-o/-je)的单文件字节上界(与 loop 预算对齐,防 OOM)。
_PARSE_FILE_BUDGET_BYTES = 1_048_576

#: ANSI 转义序列(颜色/清行等):仅在解析器文本清洗时剥离,不影响落盘原文。
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


@dataclass
class ParsedOutput:
    """解析器产出:summary(LLM 视图)+ facts(索引事实)。"""

    tool: str
    summary: str
    facts: list[dict[str, Any]] = field(default_factory=list)


#: 注册表:工具名(命令首 token 的 basename)→ 解析函数,
#: 签名 (command, output_text, output_path) -> ParsedOutput | None。
PARSERS: dict[str, Any] = {}


def register(tool: str):
    """注册解析器装饰器(后续 WP 扩充解析器的标准方式)。"""

    def _decorator(fn):
        PARSERS[tool] = fn
        return fn

    return _decorator


def cap_summary(text: str, limit: int = SUMMARY_LIMIT_BYTES) -> str:
    """把 summary 截进字节预算(含省略号 3 字节;不截断半个多字节字符)。

    limit 最小有效值 4(再小连省略号都放不下),小于 4 按 4 处理。
    """
    limit = max(limit, 4)
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    truncated = encoded[: limit - 3].decode("utf-8", errors="ignore")
    return truncated.rstrip() + "…"


def _strip_wrappers(tokens: list[str]) -> list[str]:
    """剥离命令段开头的环境变量赋值与 sudo/doas/env/timeout/stdbuf 包装。"""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = tok.rsplit("/", 1)[-1]
        if base in ("sudo", "doas"):
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                opt = tokens[idx]
                idx += 1
                if opt in ("-u", "-g", "-C", "-p", "-h", "-r", "-t") and idx < n:
                    idx += 1
            continue
        if base == "env":
            idx += 1
            while idx < n and (
                tokens[idx].startswith("-") or _ENV_ASSIGN_RE.match(tokens[idx])
            ):
                opt = tokens[idx]
                idx += 1
                if opt in ("-u", "-C", "-S") and idx < n:
                    idx += 1
            continue
        if base == "timeout":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                opt = tokens[idx]
                idx += 1
                if opt in ("-k", "-s", "--kill-after", "--signal") and idx < n:
                    idx += 1
            if idx < n:
                idx += 1  # 跳过 duration 参数
            continue
        if base == "stdbuf":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                opt = tokens[idx]
                idx += 1
                if opt in ("-i", "-o", "-e") and idx < n:
                    idx += 1
            continue
        break
    return tokens[idx:]


def _extract_primary_command(command: str) -> tuple[str | None, list[str], Path | None]:
    """提取命令行首个真实执行工具名、其命令段 token 列表及前置 cd 目录。

    仅跳过段首无害前置准备命令(``cd``/``mkdir``/``export`` 等由 ``&&``/``;``
    串联)及环境变量赋值/包装命令;遇管道 ``|`` 即止于上游工具段,避免误把
    ``tail``/``grep`` 或其参数当作主工具。
    """
    if not command or not command.strip():
        return None, [], None
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return None, [], None
    if not tokens:
        return None, [], None

    # 按顺序分隔符 && / ; 切分顶层语句段;单段内遇 | / || / & 截断保留首命令
    segments: list[list[str]] = []
    cur: list[str] = []
    in_pipe_tail = False
    for tok in tokens:
        if tok in ("&&", ";"):
            if cur:
                segments.append(cur)
                cur = []
            in_pipe_tail = False
            continue
        if tok in ("|", "||", "&"):
            in_pipe_tail = True
            continue
        if not in_pipe_tail:
            cur.append(tok)
    if cur:
        segments.append(cur)

    base_dir: Path | None = None
    for seg in segments:
        stripped = _strip_wrappers(seg)
        if not stripped:
            continue
        head = stripped[0].rsplit("/", 1)[-1]
        if head in _SETUP_COMMANDS:
            if head == "cd" and len(stripped) >= 2:
                cd_arg = stripped[1]
                if cd_arg and not cd_arg.startswith("-"):
                    cand = Path(cd_arg)
                    if cand.is_absolute():
                        base_dir = cand
                    elif base_dir is not None:
                        base_dir = base_dir / cand
                    else:
                        base_dir = cand
            continue
        return head, stripped, base_dir
    return None, [], base_dir


def _tool_name(command: str) -> str | None:
    """取命令行首个有效业务命令 token 的 basename;跳过前置 cd/mkdir 与包装层。"""
    tool, _, _ = _extract_primary_command(command)
    return tool


def _command_base_dir(command: str) -> Path | None:
    """若命令行以 `cd <dir> && ...` 开头,返回前置目录供相对 -o/-oX 产物定位。"""
    _, _, base_dir = _extract_primary_command(command)
    return base_dir


def maybe_parse(
    command: str,
    output_text: str,
    *,
    output_path: str | None = None,
    audit: AuditLog | None = None,
) -> ParsedOutput | None:
    """增强入口(相当于 dispatch):命中注册表就解析,任何失败静默回退 None。

    loop 接线示意(后续 WP 负责):``result = maybe_parse(cmd, output, ...)``;
    result 为 None 时走 WP-01 通用截断视图,否则把 summary 给 LLM、
    facts 经 :func:`apply_facts` 进索引。
    """
    tool = _tool_name(command)
    if tool is None:
        return None
    parser = PARSERS.get(tool)
    if parser is None:
        return None  # 注册表未命中:通用路径(不记审计——这是常态,不是异常)
    try:
        result = parser(command, output_text, output_path)
    except Exception as exc:  # 解析器永不为门槛:任何异常静默回退
        _audit_fallback(audit, tool, command, "exception", repr(exc))
        return None
    if result is None:
        _audit_fallback(audit, tool, command, "no_match", None)
        return None
    # 解析器是后续 WP 的扩展点:畸形返回形状同样走回退,绝不上抛
    if not isinstance(result, ParsedOutput) or not isinstance(result.summary, str):
        _audit_fallback(
            audit, tool, command, "exception",
            f"bad parser result type: {type(result).__name__}",
        )
        return None
    try:
        result.summary = cap_summary(result.summary)
    except Exception as exc:  # 孤代理字符等触发 UnicodeEncodeError
        _audit_fallback(audit, tool, command, "exception", repr(exc))
        return None
    return result


def _audit_fallback(
    audit: AuditLog | None, tool: str, command: str, reason: str, detail: str | None
) -> None:
    if audit is None:
        return
    payload: dict[str, Any] = {"tool": tool, "reason": reason, "command": command}
    if detail:
        payload["detail"] = detail
    audit.append(KIND_PARSE_FALLBACK, payload)


def apply_facts(index: Index, facts: list[dict[str, Any]]) -> dict[str, int]:
    """把 facts 喂进 WP-06 索引。畸形/未知 kind 跳过计数——增强永不为门槛。

    返回各表写入计数(含 skipped),供 loop 记 exec_result_meta 或调试。
    sqlite 约束错误(如必填字段为 None)与其余 DB 故障同样归 skipped:
    索引问题不该打断 loop,调用方可对 stats 与 Index.counts() 对账。
    """
    stats = {
        "hosts": 0, "ports": 0, "creds": 0, "vulns": 0, "loot": 0, "skipped": 0,
    }
    for fact in facts:
        if not isinstance(fact, dict):
            stats["skipped"] += 1
            continue
        kind = fact.get("kind")
        try:
            if kind == "host":
                index.upsert_host(fact["ip"], fact.get("hostname"))
                stats["hosts"] += 1
            elif kind == "port":
                index.upsert_port(
                    fact["host"],
                    int(fact["port"]),
                    fact.get("proto", "tcp"),
                    service=fact.get("service"),
                    product=fact.get("product"),
                    version=fact.get("version"),
                )
                stats["ports"] += 1
            elif kind == "cred":
                index.add_cred(
                    fact["host"],
                    fact["username"],
                    fact["secret"],
                    source=fact.get("source", "parse"),
                    evidence_refs=fact.get("evidence_refs"),
                    verification_status=fact.get("verification_status"),
                    observed_at=fact.get("observed_at"),
                )
                stats["creds"] += 1
            elif kind == "vuln":
                index.add_vuln(
                    fact["host"],
                    fact.get("vkind", "finding"),
                    fact["title"],
                    evidence_path=fact.get("evidence_path"),
                    confidence=fact.get("confidence"),
                    source=fact.get("source", "parse"),
                    evidence_refs=fact.get("evidence_refs"),
                    verification_status=fact.get("verification_status"),
                    observed_at=fact.get("observed_at"),
                    reproduction=fact.get("reproduction"),
                    severity=fact.get("severity"),
                    remediation=fact.get("remediation"),
                    poc_spec_json=fact.get("poc_spec_json"),
                )
                stats["vulns"] += 1
            elif kind == "loot":
                loot_path = str(fact["path"])
                loot_sha = fact.get("sha256")
                if loot_sha is None:
                    # R09/R22：解析器登记本机既有 loot（如 sqlmap dump CSV）时补采
                    # 登记时 sha256 快照，保证 foam verify 闭环且不改旧 fact 形态。
                    try:
                        p = Path(loot_path)
                        if p.is_file():
                            loot_sha = hashlib.sha256(p.read_bytes()).hexdigest()
                    except OSError:
                        loot_sha = None
                index.add_loot(
                    loot_path,
                    kind=fact.get("lkind"),
                    note=fact.get("note"),
                    size_bytes=fact.get("size_bytes"),
                    sha256=loot_sha,
                )
                stats["loot"] += 1
            else:
                stats["skipped"] += 1
        except (KeyError, TypeError, ValueError, sqlite3.Error):
            stats["skipped"] += 1
    return stats


# ================================================================ 工具函数

def _host_port_scheme_from_url(
    url: str,
) -> tuple[str | None, int | None, str | None]:
    """从 URL 取 (host, port, scheme);无显式端口按 scheme 默认。非法返回三 None。"""
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        host = parts.hostname
        port = parts.port  # 惰性求值:非数字端口在这里才抛 ValueError
    except ValueError:
        return None, None, None
    if host is None:
        return None, None, None
    scheme = (parts.scheme or "http").lower()
    if port is None:
        port = 443 if scheme == "https" else 80
    return host, port, scheme


def _host_port_from_url(url: str) -> tuple[str | None, int | None]:
    """从 URL 取 (host, port);无显式端口按 scheme 默认。非法返回 (None, None)。"""
    host, port, _ = _host_port_scheme_from_url(url)
    return host, port


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _cmd_option_value(command: str, flags: tuple[str, ...]) -> str | None:
    """从主命令段取指定选项值(支持 `-f val` / `-f=val` / `--flag val`)。"""
    _, primary_tokens, _ = _extract_primary_command(command)
    if primary_tokens:
        tokens = primary_tokens
    else:
        try:
            tokens = shlex.split(command)
        except ValueError:
            return None
    for idx, token in enumerate(tokens):
        for flag in flags:
            if token == flag and idx + 1 < len(tokens):
                return tokens[idx + 1]
            if token.startswith(flag + "="):
                return token[len(flag) + 1 :]
    return None


def _read_bounded_file(
    path_str: str | None, *, base_dir: Path | None = None
) -> str | None:
    """有界读取工具自产输出文件(≤1MiB 常规文件);异常静默返 None。"""
    if not path_str:
        return None
    raw_path = Path(path_str)
    candidates: list[Path] = []
    if not raw_path.is_absolute() and base_dir is not None:
        candidates.append(base_dir / raw_path)
    candidates.append(raw_path)
    for path in candidates:
        try:
            if not path.is_file():
                continue
            if path.stat().st_size > _PARSE_FILE_BUDGET_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return None


def _split_host_port_target(target: str) -> tuple[str | None, int | None, str | None]:
    """解析 URL 或 `host:port` 形态目标,返回 (host, port, service)。"""
    raw = target.strip()
    if not raw:
        return None, None, None
    if "://" in raw:
        host, port, scheme = _host_port_scheme_from_url(raw)
        return host, port, scheme
    # 尝试 IPv6 `[::1]:22` 或 `192.0.2.10:22`
    try:
        parts = urlsplit(f"tcp://{raw}")
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None, None, None
    return host, port, None


def _target_host_from_command(command: str) -> str | None:
    """从命令行借 WP-02 提取器拿第一个目标的主机部分(供 nikto/hydra 等
    输出里不重复出现目标的工具确定 fact 归属 host)。"""
    try:
        targets = extract_targets(command)
    except ValueError:
        return None
    if not targets:
        return None
    first = targets[0]
    if "://" in first:
        host, _ = _host_port_from_url(first)
        return host
    return first


# ================================================================ nmap

_NMAP_REPORT_RE = re.compile(
    r"^Nmap scan report for (?P<name>\S+)(?: \((?P<ip>\S+)\))?$"
)
_NMAP_PORT_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp|sctp)\s+(?P<state>\S+)\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$"
)


def _nmap_summary(hosts: list[dict], ports: list[dict]) -> str:
    per_host: dict[str, list[str]] = {}
    for p in ports:
        label = f"{p['port']}/{p.get('service') or '?'}"
        per_host.setdefault(p["host"], []).append(label)
    host_bits = []
    for h in hosts:
        open_ports = per_host.get(h["ip"], [])
        name = f"({h['hostname']})" if h.get("hostname") else ""
        joined = ", ".join(open_ports) if open_ports else "无开放端口"
        host_bits.append(f"{h['ip']}{name}: {joined}")
    return (
        f"nmap:{len(hosts)} 台存活,开放端口 {len(ports)} 个。"
        + " | ".join(host_bits)
    )


@register("nmap")
def parse_nmap(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """nmap:-oX XML 优先;容忍 grepable(-oG)与表格;stdout 截断时回退读 -oX/-oG/-oN。"""
    text = output_text.lstrip()
    result = None
    if text.startswith(("<?xml", "<nmaprun")):
        try:
            result = _parse_nmap_xml(text)
        except ElementTree.ParseError:
            result = None  # 截断/损坏的 XML:落回文本路径再试一次
    if result is None:
        result = _parse_nmap_grepable(output_text) or _parse_nmap_table(output_text)
    if result is None:
        base_dir = _command_base_dir(command)
        xml_file = _cmd_option_value(command, ("-oX",))
        xml_raw = _read_bounded_file(xml_file, base_dir=base_dir)
        if xml_raw and xml_raw.lstrip().startswith(("<?xml", "<nmaprun")):
            try:
                result = _parse_nmap_xml(xml_raw.lstrip())
            except ElementTree.ParseError:
                result = None
        if result is None:
            grep_raw = _read_bounded_file(
                _cmd_option_value(command, ("-oG",)), base_dir=base_dir
            )
            if grep_raw:
                result = _parse_nmap_grepable(grep_raw)
        if result is None:
            norm_raw = _read_bounded_file(
                _cmd_option_value(command, ("-oN",)), base_dir=base_dir
            )
            if norm_raw:
                result = _parse_nmap_table(norm_raw)
    return result


def _parse_nmap_xml(text: str) -> ParsedOutput | None:
    # noqa 说明:解析对象是本地执行的授权工具 stdout;规格限定只用标准库,
    # defusedxml 不可用;Python 3.12 捆绑的 expat 默认抑制实体放大攻击。
    root = ElementTree.fromstring(text)  # noqa: S314
    if root.tag != "nmaprun":
        return None
    facts: list[dict[str, Any]] = []
    hosts: list[dict] = []
    ports: list[dict] = []
    for host_el in root.iter("host"):
        status_el = host_el.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue
        addr_el = host_el.find("address")
        if addr_el is None or not addr_el.get("addr"):
            continue
        ip = addr_el.get("addr")
        hostname_el = host_el.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else None
        host_fact: dict[str, Any] = {"kind": "host", "ip": ip}
        if hostname:
            host_fact["hostname"] = hostname
        facts.append(host_fact)
        hosts.append({"ip": ip, "hostname": hostname})
        for port_el in host_el.iter("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service_el = port_el.find("service")
            port_fact: dict[str, Any] = {
                "kind": "port",
                "host": ip,
                "port": int(port_el.get("portid")),
                "proto": port_el.get("protocol", "tcp"),
            }
            if service_el is not None:
                port_fact["service"] = service_el.get("name")
                port_fact["product"] = service_el.get("product")
                port_fact["version"] = service_el.get("version")
            facts.append(port_fact)
            ports.append(port_fact)
    if not hosts:
        return None
    return ParsedOutput("nmap", _nmap_summary(hosts, ports), facts)


_NMAP_G_HOST_RE = re.compile(r"^Host: (?P<ip>\S+)(?: \((?P<hn>[^)]*)\))?")
_NMAP_G_STATUS_UP_RE = re.compile(r"\tStatus: Up\s*$")


def _nmap_clean_service(name: str | None) -> str | None:
    """清洗 nmap 服务名修饰符:`ajp13?`(-sV 不确定)→ ajp13;
    `ssl|http`(SSL 隧道前缀)→ http——索引服务列只放可查询的裸名。"""
    if not name:
        return None
    if "|" in name:
        name = name.rsplit("|", 1)[-1]
    return name.rstrip("?") or None


def _parse_nmap_grepable(text: str) -> ParsedOutput | None:
    facts: list[dict[str, Any]] = []
    host_records: dict[str, dict[str, Any]] = {}  # ip → 回填用记录
    hosts: list[dict] = []
    ports: list[dict] = []

    def record_host(ip: str, hostname: str | None) -> None:
        rec = host_records.get(ip)
        if rec is None:
            fact: dict[str, Any] = {"kind": "host", "ip": ip}
            if hostname:
                fact["hostname"] = hostname
            summary_entry = {"ip": ip, "hostname": hostname}
            host_records[ip] = {"fact": fact, "summary": summary_entry}
            facts.append(fact)
            hosts.append(summary_entry)
        elif hostname and not rec["summary"].get("hostname"):
            # 真实 -oG:Status 行常无主机名,Ports 行才带 rDNS——回填
            rec["fact"]["hostname"] = hostname
            rec["summary"]["hostname"] = hostname

    for line in text.splitlines():
        if not line.startswith("Host: "):
            continue
        match = _NMAP_G_HOST_RE.match(line)
        if not match:
            continue
        ip = match.group("ip")
        hostname = match.group("hn") or None
        if "Ports:" not in line:
            # `Host: <ip> ()\tStatus: Up` 行:补录「存活但无开放端口」主机
            if _NMAP_G_STATUS_UP_RE.search(line):
                record_host(ip, hostname)
            continue
        record_host(ip, hostname)
        segments = line.split("\t")
        ports_seg = next((s for s in segments[1:] if s.startswith("Ports: ")), None)
        if ports_seg is None:
            continue
        for item in ports_seg[len("Ports: "):].split(","):
            fields = item.strip().split("/")
            if len(fields) < 5 or fields[1] != "open":
                continue
            # 段式:port/state/proto/owner/service/[version…];version 内
            # 可能含斜杠(不转义),把 service 之后的非空段 join 回 version
            tail = [seg for seg in fields[5:] if seg]
            port_fact = {
                "kind": "port",
                "host": ip,
                "port": int(fields[0]),
                "proto": fields[2] or "tcp",
                "service": _nmap_clean_service(fields[4]),
                "product": None,
                "version": "/".join(tail) or None,
            }
            facts.append(port_fact)
            ports.append(port_fact)
    if not hosts:
        return None
    return ParsedOutput("nmap", _nmap_summary(hosts, ports), facts)


def _parse_nmap_table(text: str) -> ParsedOutput | None:
    facts: list[dict[str, Any]] = []
    hosts: list[dict] = []
    ports: list[dict] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        line = line.rstrip()
        report = _NMAP_REPORT_RE.match(line)
        if report:
            name, ip = report.group("name"), report.group("ip")
            if ip is None:
                ip, hostname = name, None  # 无括号形式:报告名即 IP(或仅主机名)
                if not re.fullmatch(r"[\d.]+", name):
                    ip, hostname = None, name
            else:
                hostname = name
            if ip is None:
                current = None  # 只有主机名的报告:host 归属不明,跳过其端口
                continue
            current = {"ip": ip, "hostname": hostname}
            fact: dict[str, Any] = {"kind": "host", "ip": ip}
            if hostname:
                fact["hostname"] = hostname
            facts.append(fact)
            hosts.append(current)
            continue
        port_match = _NMAP_PORT_RE.match(line.strip())
        if port_match and current is not None:
            if port_match.group("state") != "open":
                continue
            port_fact = {
                "kind": "port",
                "host": current["ip"],
                "port": int(port_match.group("port")),
                "proto": port_match.group("proto"),
                "service": _nmap_clean_service(port_match.group("service")),
                "product": None,
                "version": (port_match.group("version") or "").strip() or None,
            }
            facts.append(port_fact)
            ports.append(port_fact)
    if not hosts:
        return None
    return ParsedOutput("nmap", _nmap_summary(hosts, ports), facts)


# ================================================================ sqlmap

_SQLMAP_PARAM_RE = re.compile(r"^Parameter: (?P<param>.+?) \((?P<ptype>.+)\)$")
_SQLMAP_TITLE_RE = re.compile(r"^\s+Title: (?P<title>.+)$")
_SQLMAP_DBMS_RES = [
    re.compile(r"back-end DBMS(?: is)?: (?P<dbms>\S[^\n]*)", re.IGNORECASE),
    re.compile(r"the back-end DBMS is (?P<dbms>\S[^\n]*)", re.IGNORECASE),
]
_SQLMAP_OUTPUT_DIR_RE = re.compile(r"logged to text files under '(?P<dir>[^']+)'")

#: dump CSV 口令/用户名列名启发式(小写子串匹配);命中才提 cred,否则只登记 loot。
_SQLMAP_SECRET_COLS = ("pass", "pwd", "hash")
_SQLMAP_USER_COLS = ("user", "login")
_SQLMAP_MAX_CSV = 20
_SQLMAP_MAX_ROWS = 1000
_SQLMAP_MAX_CREDS_PER_CSV = 50


def _sqlmap_loot_facts(
    output_text: str, host: str | None, output_path: str | None = None
) -> tuple[list[dict[str, Any]], int]:
    """best-effort 扫 sqlmap output 目录下的 dump CSV:逐份登记 loot fact,
    列名像口令/用户的行提 cred fact(完整 secret 进索引,与 hydra 同红线)。

    任何 IO/格式问题只丢 loot 部分,绝不影响 stdout 主解析(增强非门槛)。
    返回 (facts, cred_count)。R08:dump 凭据的证据引用指向 CSV 本体
    (stdout 日志不含这些凭据——以证据真实性为准,R08.md §7 决策 7 偏差),
    有 output_path 时再追加 stdout 日志。
    """
    match = _SQLMAP_OUTPUT_DIR_RE.search(output_text)
    if not match:
        return [], 0
    facts: list[dict[str, Any]] = []
    cred_count = 0
    try:
        root = Path(match.group("dir"))
        if not root.is_dir():
            return [], 0
        for csv_path in sorted(root.rglob("*.csv"))[:_SQLMAP_MAX_CSV]:
            try:
                size = csv_path.stat().st_size
                with csv_path.open(
                    newline="", encoding="utf-8", errors="replace"
                ) as fh:
                    rows = list(csv.reader(fh))[:_SQLMAP_MAX_ROWS]
            except (OSError, csv.Error):
                continue
            if not rows:
                continue
            header = [str(col).strip() for col in rows[0]]
            data = rows[1:]
            facts.append(
                {
                    "kind": "loot",
                    "path": str(csv_path),
                    "lkind": "sqlmap-dump",
                    "note": f"{csv_path.stem}:{len(data)} 行,列 {','.join(header[:6])}",
                    "size_bytes": size,
                }
            )
            if not host:
                continue
            lowered = [col.lower() for col in header]
            secret_idx = next(
                (i for i, c in enumerate(lowered)
                 if any(tag in c for tag in _SQLMAP_SECRET_COLS)),
                None,
            )
            user_idx = next(
                (i for i, c in enumerate(lowered)
                 if any(tag in c for tag in _SQLMAP_USER_COLS)),
                None,
            )
            if secret_idx is None or user_idx is None:
                continue
            per_csv = 0
            for row in data:
                if per_csv >= _SQLMAP_MAX_CREDS_PER_CSV:
                    break
                if max(secret_idx, user_idx) >= len(row):
                    continue
                username, secret = row[user_idx].strip(), row[secret_idx].strip()
                if not username or not secret:
                    continue
                facts.append(
                    {
                        "kind": "cred",
                        "host": host,
                        "username": username,
                        "secret": secret,
                        "source": "sqlmap-dump",
                        # R08:证据是 CSV 本体;有 stdout 日志路径时追加
                        "evidence_refs": [str(csv_path)]
                        + ([output_path] if output_path else []),
                    }
                )
                per_csv += 1
                cred_count += 1
    except OSError:
        return facts, cred_count
    return facts, cred_count


@register("sqlmap")
def parse_sqlmap(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """sqlmap:stdout 注入确认段(Parameter/Type/Title)+ DBMS 识别 + loot CSV。

    loot CSV 经 stdout 的 output 目录行定位,本地存在才扫(规格:stdout
    关键段 + loot CSV);目录不存在只丢 loot,注入确认不受影响。
    """
    host = _target_host_from_command(command)
    facts: list[dict[str, Any]] = []
    findings: list[str] = []
    current_param: str | None = None
    for line in output_text.splitlines():
        if line.startswith("Parameter:"):
            param_match = _SQLMAP_PARAM_RE.match(line)
            # 不匹配( exotic 形态)也要重置:宁可丢该条,也不把后续
            # Title 误归属到上一个参数(错误 facts 比丢失更糟)。
            current_param = None
            if param_match:
                current_param = (
                    f"{param_match.group('param')}({param_match.group('ptype')})"
                )
            continue
        title_match = _SQLMAP_TITLE_RE.match(line)
        if title_match and current_param:
            title = title_match.group("title").strip()
            findings.append(f"{current_param}:{title}")
            if host:
                vuln_fact: dict[str, Any] = {
                    "kind": "vuln",
                    "host": host,
                    "vkind": "sqli",
                    "title": f"SQL 注入 {current_param}:{title}",
                    "evidence_path": output_path,  # legacy 兼容键(决策 7)
                    "source": "sqlmap",
                    "confidence": "confirmed",
                }
                if output_path:
                    vuln_fact["evidence_refs"] = [output_path]
                facts.append(vuln_fact)
    dbms = None
    for dbms_re in _SQLMAP_DBMS_RES:
        match = dbms_re.search(output_text)
        if match:
            dbms = match.group("dbms").strip()
            break
    loot_facts, loot_cred_count = _sqlmap_loot_facts(output_text, host, output_path)
    facts.extend(loot_facts)
    loot_csv_count = sum(1 for f in loot_facts if f["kind"] == "loot")
    if not findings and not loot_facts:
        return None
    summary = f"sqlmap:确认 {len(findings)} 个注入点(目标 {host or '见命令行'})"
    if dbms:
        summary += f",后端 DBMS {dbms}"
    if findings:
        summary += ":" + ";".join(findings[:3])
        if len(findings) > 3:
            summary += f" 等 {len(findings)} 项"
    if loot_csv_count:
        summary += f";dump 已登记 {loot_csv_count} 个 CSV"
        if loot_cred_count:
            summary += f"(含 {loot_cred_count} 条凭据,完整值已入索引)"
    return ParsedOutput("sqlmap", summary, facts)


# ================================================================ gobuster

_GOBUSTER_RE = re.compile(
    r"^(?P<path>/\S*)\s+\(Status: (?P<status>\d{3})\)"
    r"(?:\s+\[Size: (?P<size>\d+)\])?(?:\s+\[--> (?P<redirect>\S+)\])?"
)
_GOBUSTER_INTERESTING = ("200", "301", "302", "401", "403")


@register("gobuster")
def parse_gobuster(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """gobuster 目录爆破:逐行 (Status: NNN);stdout 未命中时回退读 -o 产物。"""
    def _scan(text: str) -> tuple[list[dict[str, Any]], dict[str, int], list[str]]:
        facts_local: list[dict[str, Any]] = []
        by_status_local: dict[str, int] = {}
        highlights_local: list[str] = []
        for line in text.splitlines():
            match = _GOBUSTER_RE.match(line.strip())
            if not match:
                continue
            status = match.group("status")
            path = match.group("path")
            fact: dict[str, Any] = {
                "kind": "endpoint",
                "path": path,
                "status": int(status),
            }
            if match.group("redirect"):
                fact["redirect"] = match.group("redirect")
            facts_local.append(fact)
            by_status_local[status] = by_status_local.get(status, 0) + 1
            if status in _GOBUSTER_INTERESTING and status != "403":
                highlights_local.append(f"{path}({status})")
        return facts_local, by_status_local, highlights_local

    facts, by_status, highlights = _scan(output_text)
    if not facts:
        out_file = _cmd_option_value(command, ("-o", "--output"))
        file_raw = _read_bounded_file(out_file, base_dir=_command_base_dir(command))
        if file_raw:
            facts, by_status, highlights = _scan(file_raw)
    if not facts:
        return None
    dist = " ".join(f"{s}×{n}" for s, n in sorted(by_status.items()))
    summary = f"gobuster:命中 {len(facts)} 条路径({dist})"
    if highlights:
        summary += ";亮点:" + ", ".join(highlights[:6])
        if len(highlights) > 6:
            summary += f" 等 {len(highlights)} 条"
    return ParsedOutput("gobuster", summary, facts)


# ================================================================ nikto

_NIKTO_TARGET_IP_RE = re.compile(r"^\+\s+Target IP:\s+(?P<ip>\S+)")
_NIKTO_TARGET_HOSTNAME_RE = re.compile(r"^\+\s+Target Hostname:\s+(?P<hn>\S+)")
_NIKTO_TARGET_PORT_RE = re.compile(r"^\+\s+Target Port:\s+(?P<port>\d+)")
_NIKTO_SERVER_RE = re.compile(r"^\+\s+Server:\s+(?P<server>.+)$")
# 注意:skip 前缀必须带冒号精确到头行,宽泛的 "+ Target" 会把
# "+ Target Port:" 行一并吞掉,端口永远解析不出来。
_NIKTO_SKIP_PREFIXES = (
    "+ Start Time:",
    "+ End Time:",
    "+ SSL Info:",  # 证书元数据(Ciphers/Issuer 续行无 "+ " 前缀不会误中)
    "+-",
)
_NIKTO_STATS_RES = (
    re.compile(r"^\+\s+\d+ requests:"),
    re.compile(r"^\+\s+\d+ host\(s\)"),
)


@register("nikto")
def parse_nikto(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """nikto:Target IP 定 facts 归属(避免与 nmap 的 IP 行分裂成两台 host);
    Server 指纹进 port facts;findings 行进 vuln facts(统计/SSL 信息行剔除)。"""
    cli_host = _target_host_from_command(command)
    target_ip: str | None = None
    target_hostname: str | None = None
    port: int | None = None
    server: str | None = None
    findings: list[str] = []
    for line in output_text.splitlines():
        if any(line.startswith(p) for p in _NIKTO_SKIP_PREFIXES):
            continue
        ip_match = _NIKTO_TARGET_IP_RE.match(line)
        if ip_match:
            target_ip = ip_match.group("ip")
            continue
        hn_match = _NIKTO_TARGET_HOSTNAME_RE.match(line)
        if hn_match:
            target_hostname = hn_match.group("hn")
            continue
        port_match = _NIKTO_TARGET_PORT_RE.match(line)
        if port_match:
            port = int(port_match.group("port"))
            continue
        server_match = _NIKTO_SERVER_RE.match(line)
        if server_match:
            server = server_match.group("server").strip()
            continue
        if any(stats_re.match(line) for stats_re in _NIKTO_STATS_RES):
            continue  # 统计行(requests 汇总 / host(s) tested)
        if line.startswith("+ ") and line[2:].strip():
            findings.append(line[2:].strip())
    if server is None and not findings:
        return None
    # facts 归属:输出自带 Target IP 时以 IP 为准(与 nmap host 行合一);
    # 只有主机名时回退命令行目标。
    host = target_ip or cli_host
    facts: list[dict[str, Any]] = []
    if target_ip:
        host_fact: dict[str, Any] = {"kind": "host", "ip": target_ip}
        if target_hostname:
            host_fact["hostname"] = target_hostname
        facts.append(host_fact)
    if host and port and server:
        product, _, version = server.partition("/")
        facts.append(
            {
                "kind": "port",
                "host": host,
                "port": port,
                "proto": "tcp",
                "service": "http",
                "product": product,
                "version": version or None,
            }
        )
    for finding in findings:
        if host:
            vuln_fact: dict[str, Any] = {
                "kind": "vuln",
                "host": host,
                "vkind": "nikto",
                "title": finding,
                "evidence_path": output_path,  # legacy 兼容键(决策 7)
                "source": "nikto",
                "confidence": "medium",
            }
            if output_path:
                vuln_fact["evidence_refs"] = [output_path]
            facts.append(vuln_fact)
    display = target_hostname or cli_host or target_ip or "目标见命令行"
    summary = f"nikto:{display}"
    if server:
        summary += f" Server {server}"
    summary += f";{len(findings)} 项发现"
    if findings:
        summary += ":" + ";".join(findings[:2])
        if len(findings) > 2:
            summary += f" 等 {len(findings)} 项"
    return ParsedOutput("nikto", summary, facts)


# ================================================================ hydra

_HYDRA_RE = re.compile(
    r"^\[(?P<port>\d+)\]\[(?P<proto>[\w-]+)\] host: (?P<host>\S+)\s+"
    r"login: (?P<login>\S+)\s+password: (?P<password>.*)$"
)


@register("hydra")
def parse_hydra(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """hydra:有效凭据行进 cred facts(完整 secret 进索引);summary 掩码。

    R08:有 output_path 时 cred facts 带 evidence_refs=[output_path]。
    """
    facts: list[dict[str, Any]] = []
    masked_pairs: list[str] = []
    for line in output_text.splitlines():
        match = _HYDRA_RE.match(line.strip())
        if not match:
            continue
        password = match.group("password").strip()
        cred_fact: dict[str, Any] = {
            "kind": "cred",
            "host": match.group("host"),
            "username": match.group("login"),
            "secret": password,
            "source": "hydra",
        }
        if output_path:
            cred_fact["evidence_refs"] = [output_path]
        facts.append(cred_fact)
        masked_pairs.append(f"{match.group('login')}/{mask_secret(password)}")
    if not facts:
        return None
    first = facts[0]
    summary = (
        f"hydra:{len(facts)} 组有效凭据({first['host']}):"
        + ", ".join(masked_pairs[:4])
        + "——完整值已入索引,报告可见"
    )
    if len(facts) > 4:
        summary += f" 等 {len(facts)} 组"
    return ParsedOutput("hydra", summary, facts)


# ================================================================ whatweb

_WHATWEB_LINE_RE = re.compile(r"^(?P<url>https?://\S+) \[(?P<status>\d{3})")


def _whatweb_plugin_values(line: str, name: str) -> list[str]:
    """抓 whatweb 行里某插件的全部 [值] 段(HTTPServer[Unix][Apache/2.4.49]
    这类多段写法 → ['Unix', 'Apache/2.4.49'])。"""
    match = re.search(re.escape(name) + r"((?:\[[^\]]*\])+)", line)
    if not match:
        return []
    return re.findall(r"\[([^\]]*)\]", match.group(1))


@register("whatweb")
def parse_whatweb(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """whatweb:单行汇总格式(URL [status] 插件[值]...);技术栈进 port facts。"""
    facts: list[dict[str, Any]] = []
    summaries: list[str] = []
    for line in _strip_ansi(output_text).splitlines():
        line_match = _WHATWEB_LINE_RE.match(line.strip())
        if not line_match:
            continue
        url = line_match.group("url")
        host, port = _host_port_from_url(url)
        if host is None:
            continue
        product = version = None
        server_segs = _whatweb_plugin_values(line, "HTTPServer")
        if server_segs:
            product, _, version = server_segs[-1].partition("/")
        else:
            apache = _whatweb_plugin_values(line, "Apache")
            if apache:
                product, version = "Apache", apache[0]
        php = _whatweb_plugin_values(line, "PHP")
        title = _whatweb_plugin_values(line, "Title")
        if port is not None and product:
            facts.append(
                {
                    "kind": "port",
                    "host": host,
                    "port": port,
                    "proto": "tcp",
                    "service": "http",
                    "product": product,
                    "version": version or None,
                }
            )
        bit = f"{url} → {line_match.group('status')}"
        if product:
            bit += f";{product} {version or ''}".rstrip()
        if php:
            bit += f" + PHP {php[0]}"
        if title:
            bit += f";标题《{title[0]}》"
        summaries.append(bit)
    if not summaries:
        return None
    summary = f"whatweb:{len(summaries)} 个站点 — " + " | ".join(summaries[:3])
    if len(summaries) > 3:
        summary += f" 等 {len(summaries)} 个"
    return ParsedOutput("whatweb", summary, facts)


# ================================================================ ffuf (R32-A)

_FFUF_TEXT_RE = re.compile(
    r"^(?P<target>.+?)\s+\[Status:\s*(?P<status>\d{3}),\s*Size:\s*(?P<size>\d+)"
    r"(?:,\s*Words:\s*(?P<words>\d+))?(?:,\s*Lines:\s*(?P<lines>\d+))?"
    r"(?:,\s*Duration:\s*[^\]]+)?\]\s*$"
)
_FFUF_VERBOSE_STATUS_RE = re.compile(
    r"^\[Status:\s*(?P<status>\d{3}),\s*Size:\s*(?P<size>\d+)"
    r"(?:,\s*Words:\s*(?P<words>\d+))?(?:,\s*Lines:\s*(?P<lines>\d+))?"
    r"(?:,\s*Duration:\s*[^\]]+)?\]\s*$"
)
_FFUF_REDIRECT_RE = re.compile(r"^\|\s*-->\s*\|\s*(?P<redirect>\S+)")
_FFUF_URL_RE = re.compile(r"^\|\s*URL\s*\|\s*(?P<url>\S+)")
_FFUF_BANNER_URL_RE = re.compile(r"^::\s*URL\s*:\s*(?P<url>https?://\S+)")
_FFUF_INTERESTING = ("200", "201", "204", "301", "302", "307", "308", "401", "403")


def _ffuf_parse_json_entries(raw: str) -> list[dict[str, Any]]:
    """解析 ffuf JSON 对象(`{"results": [...]}`)或 `-json` JSONL 行。"""
    cleaned = _strip_ansi(raw)
    stripped = cleaned.lstrip()
    if not stripped:
        return []
    entries: list[dict[str, Any]] = []
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            results = doc.get("results")
            if isinstance(results, list):
                for item in results:
                    if isinstance(item, dict) and "status" in item:
                        entries.append(item)
                return entries
            if "status" in doc and ("url" in doc or "input" in doc):
                return [doc]
    # 回退尝试逐行 JSONL(ffuf -json 输出,先剥离 \x1b[2K 等 ANSI 清除序列)
    for line in cleaned.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "status" in obj and (
            "url" in obj or "input" in obj
        ):
            entries.append(obj)
    return entries


def _ffuf_parse_text_entries(
    output_text: str, template_url: str | None
) -> list[dict[str, Any]]:
    """解析 ffuf 标准输出命中行(兼容进度条 \\r 覆写、ANSI、重定向与 -v 块)。"""
    cleaned = _strip_ansi(output_text)
    entries: list[dict[str, Any]] = []
    pending_verbose: dict[str, Any] | None = None
    for raw_line in re.split(r"[\r\n]+", cleaned):
        line = raw_line.strip()
        if not line:
            continue
        if template_url is None:
            bmatch = _FFUF_BANNER_URL_RE.match(line)
            if bmatch:
                template_url = bmatch.group("url")
                continue
        if line.startswith("::"):
            continue
        rmatch = _FFUF_REDIRECT_RE.match(line)
        if rmatch and entries:
            entries[-1]["redirectlocation"] = rmatch.group("redirect")
            continue
        umatch = _FFUF_URL_RE.match(line)
        if umatch:
            if pending_verbose is not None:
                pending_verbose["url"] = umatch.group("url")
                entries.append(pending_verbose)
                pending_verbose = None
            elif entries and not entries[-1].get("url"):
                entries[-1]["url"] = umatch.group("url")
            continue
        vmatch = _FFUF_VERBOSE_STATUS_RE.match(line)
        if vmatch:
            pending_verbose = {
                "status": int(vmatch.group("status")),
                "length": int(vmatch.group("size")),
            }
            continue
        match = _FFUF_TEXT_RE.match(line)
        if not match:
            continue
        pending_verbose = None
        target = match.group("target").strip()
        if not target:
            continue
        entry: dict[str, Any] = {
            "status": int(match.group("status")),
            "length": int(match.group("size")),
        }
        if target.startswith(("http://", "https://")):
            entry["url"] = target
        elif template_url and "FUZZ" in template_url:
            entry["url"] = template_url.replace("FUZZ", target, 1)
            entry["input"] = {"FUZZ": target}
        else:
            entry["path"] = target if target.startswith("/") else f"/{target}"
            if template_url:
                entry["template_url"] = template_url
        entries.append(entry)
    return entries


@register("ffuf")
def parse_ffuf(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """ffuf:支持 JSON 产物(stdout / -o 文件)、JSONL 与标准文本命中行。"""
    template_url = _cmd_option_value(command, ("-u", "--url"))
    entries = _ffuf_parse_json_entries(output_text)
    if not entries:
        out_file = _cmd_option_value(command, ("-o", "--output"))
        file_raw = _read_bounded_file(out_file, base_dir=_command_base_dir(command))
        if file_raw is not None:
            entries = _ffuf_parse_json_entries(file_raw)
    if not entries:
        entries = _ffuf_parse_text_entries(output_text, template_url)
    if not entries:
        return None

    facts: list[dict[str, Any]] = []
    seen_hosts: set[str] = set()
    seen_ports: set[tuple[str, int, str]] = set()
    by_status: dict[str, int] = {}
    highlights: list[str] = []

    def _record_host_port(url_str: str | None) -> None:
        if not url_str:
            return
        host, port, scheme = _host_port_scheme_from_url(url_str)
        if not host or "fuzz" in host.lower():
            return
        if host not in seen_hosts:
            seen_hosts.add(host)
            facts.append({"kind": "host", "ip": host})
        if port is not None:
            service = "https" if scheme == "https" else "http"
            pkey = (host, port, service)
            if pkey not in seen_ports:
                seen_ports.add(pkey)
                facts.append(
                    {
                        "kind": "port",
                        "host": host,
                        "port": port,
                        "proto": "tcp",
                        "service": service,
                    }
                )

    for entry in entries:
        try:
            status_int = int(entry["status"])
        except (KeyError, TypeError, ValueError):
            continue
        status_str = str(status_int)
        url = entry.get("url")
        url_str = str(url).strip() if isinstance(url, str) and url.strip() else None
        _record_host_port(url_str or entry.get("template_url") or template_url)

        path = entry.get("path")
        if not path and url_str:
            try:
                parts = urlsplit(url_str)
                path = parts.path or "/"
                if parts.query:
                    path = f"{path}?{parts.query}"
            except ValueError:
                path = None
        if not path:
            inp = entry.get("input")
            if isinstance(inp, dict) and inp:
                # ffuf 2.1.0-dev JSON 的 input 含 FFUFHASH 键,优先取 FUZZ 或首个非哈希键
                raw_input = inp.get("FUZZ")
                if raw_input is None:
                    raw_input = next(
                        (v for k, v in inp.items() if k != "FFUFHASH"),
                        next(iter(inp.values())),
                    )
                first_val = str(raw_input).strip()
                path = first_val if first_val.startswith("/") else f"/{first_val}"
            else:
                path = "/"
        ep_fact: dict[str, Any] = {
            "kind": "endpoint",
            "path": str(path),
            "status": status_int,
        }
        if isinstance(entry.get("length"), int):
            ep_fact["size"] = entry["length"]
        redirect = entry.get("redirectlocation")
        if isinstance(redirect, str) and redirect.strip():
            ep_fact["redirect"] = redirect.strip()
        if url_str:
            ep_fact["url"] = url_str
        facts.append(ep_fact)
        by_status[status_str] = by_status.get(status_str, 0) + 1
        if status_str in _FFUF_INTERESTING and status_str != "403":
            highlights.append(f"{path}({status_str})")

    endpoint_count = sum(1 for f in facts if f["kind"] == "endpoint")
    if endpoint_count == 0:
        return None
    dist = " ".join(f"{s}×{n}" for s, n in sorted(by_status.items()))
    summary = f"ffuf:命中 {endpoint_count} 条路径({dist})"
    if highlights:
        summary += ";亮点:" + ", ".join(highlights[:6])
        if len(highlights) > 6:
            summary += f" 等 {len(highlights)} 条"
    return ParsedOutput("ffuf", summary, facts)


# ================================================================ nuclei (R32-A)

_NUCLEI_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}
_NUCLEI_TEXT_RE = re.compile(
    r"^(?:\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]\s+)?"
    r"\[(?P<tid>[^\]]+)\]\s+"
    r"\[(?P<proto>[A-Za-z0-9_-]+)\]\s+"
    r"\[(?P<sev>critical|high|medium|low|info|unknown)\]\s+"
    r"(?P<target>\S+)(?:\s+(?P<extra>.*))?$",
    re.IGNORECASE,
)


def _nuclei_parse_jsonl(raw: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for line in raw.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        tid = obj.get("template-id") or obj.get("templateID")
        if not isinstance(tid, str) or not tid.strip():
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        sev = str(info.get("severity") or obj.get("severity") or "unknown").lower()
        if sev not in _NUCLEI_SEVERITY_ORDER:
            sev = "unknown"
        name = str(info.get("name") or "").strip()
        matcher = str(
            obj.get("matcher-name") or obj.get("matcher_name") or ""
        ).strip()
        proto = str(obj.get("type") or "http").lower()
        matched = str(
            obj.get("matched-at")
            or obj.get("matched")
            or obj.get("url")
            or obj.get("host")
            or ""
        ).strip()
        host_raw = str(obj.get("host") or matched or "").strip()
        ip_raw = str(obj.get("ip") or "").strip() or None
        port_val: int | None = None
        raw_port = obj.get("port")
        if raw_port is not None and str(raw_port).strip().isdigit():
            parsed_port = int(str(raw_port).strip())
            if 1 <= parsed_port <= 65535:
                port_val = parsed_port
        hits.append(
            {
                "tid": f"{tid.strip()}:{matcher}" if matcher else tid.strip(),
                "base_tid": tid.strip(),
                "name": name,
                "severity": sev,
                "proto": proto,
                "matched": matched,
                "host_raw": host_raw,
                "ip": ip_raw,
                "port": port_val,
            }
        )
    return hits


def _nuclei_parse_text(raw: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw_line in _strip_ansi(raw).splitlines():
        line = raw_line.strip()
        match = _NUCLEI_TEXT_RE.match(line)
        if not match:
            continue
        tid = match.group("tid").strip()
        proto = match.group("proto").strip().lower()
        sev = match.group("sev").strip().lower()
        target = match.group("target").strip()
        hits.append(
            {
                "tid": tid,
                "base_tid": tid.split(":", 1)[0],
                "name": "",
                "severity": sev,
                "proto": proto,
                "matched": target,
                "host_raw": target,
                "ip": None,
                "port": None,
            }
        )
    return hits


@register("nuclei")
def parse_nuclei(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """nuclei:支持 JSONL(-jsonl/-j/-je)与标准文本命中行;入库恒 unverified。"""
    hits = _nuclei_parse_jsonl(output_text)
    if not hits:
        je_file = _cmd_option_value(command, ("-je", "-jsonl-export", "--jsonl-export"))
        file_raw = _read_bounded_file(je_file, base_dir=_command_base_dir(command))
        if file_raw is not None:
            hits = _nuclei_parse_jsonl(file_raw)
    if not hits:
        hits = _nuclei_parse_text(output_text)
    if not hits:
        return None

    cli_host = _target_host_from_command(command)
    facts: list[dict[str, Any]] = []
    host_facts: dict[str, dict[str, Any]] = {}
    seen_ports: set[tuple[str, int, str]] = set()
    seen_vulns: set[tuple[str, str]] = set()
    by_sev: dict[str, int] = {}
    ordered_highlights: list[tuple[int, str]] = []

    def _record_host(ip: str, hostname: str | None) -> None:
        existing = host_facts.get(ip)
        if existing is None:
            hfact: dict[str, Any] = {"kind": "host", "ip": ip}
            if hostname and hostname != ip:
                hfact["hostname"] = hostname
            host_facts[ip] = hfact
            facts.append(hfact)
        elif hostname and hostname != ip and not existing.get("hostname"):
            existing["hostname"] = hostname

    for hit in hits:
        url_host, url_port, url_service = _split_host_port_target(
            hit["host_raw"] or hit["matched"]
        )
        canonical_host = hit["ip"] or url_host or cli_host
        if not canonical_host:
            continue
        hostname = (
            url_host if (hit["ip"] and url_host and url_host != hit["ip"]) else None
        )
        _record_host(canonical_host, hostname)

        port = hit["port"] if hit["port"] is not None else url_port
        if port is not None:
            proto_name = hit["proto"]
            service = url_service or (
                proto_name
                if proto_name
                not in ("network", "javascript", "file", "code", "headless")
                else "tcp"
            )
            pkey = (canonical_host, port, service)
            if pkey not in seen_ports:
                seen_ports.add(pkey)
                facts.append(
                    {
                        "kind": "port",
                        "host": canonical_host,
                        "port": port,
                        "proto": "tcp",
                        "service": service,
                    }
                )

        sev = hit["severity"]
        title = f"[{sev}] {hit['tid']}"
        if hit["name"] and hit["name"].lower() != hit["base_tid"].lower():
            title += f" ({hit['name']})"
        if hit["matched"]:
            title += f" @ {hit['matched']}"

        vkey = (canonical_host, title)
        if vkey in seen_vulns:
            continue
        seen_vulns.add(vkey)
        vuln_fact: dict[str, Any] = {
            "kind": "vuln",
            "host": canonical_host,
            "vkind": "nuclei",
            "title": title,
            "evidence_path": output_path,
            "source": "nuclei",
            "confidence": sev,
            "verification_status": "unverified",
        }
        if output_path:
            vuln_fact["evidence_refs"] = [output_path]
        facts.append(vuln_fact)
        by_sev[sev] = by_sev.get(sev, 0) + 1
        short_label = f"[{sev}] {hit['tid']}"
        if hit["matched"]:
            short_label += f" @ {hit['matched']}"
        ordered_highlights.append((_NUCLEI_SEVERITY_ORDER.get(sev, 9), short_label))

    if not seen_vulns:
        return None
    sev_dist = " ".join(
        f"{s}×{by_sev[s]}"
        for s in sorted(by_sev, key=lambda k: _NUCLEI_SEVERITY_ORDER.get(k, 9))
    )
    ordered_highlights.sort(key=lambda item: item[0])
    top_items = [label for _, label in ordered_highlights[:3]]
    summary = (
        f"nuclei:命中 {len(seen_vulns)} 项发现({sev_dist}):" + "; ".join(top_items)
    )
    if len(ordered_highlights) > 3:
        summary += f" 等 {len(ordered_highlights)} 项"
    return ParsedOutput("nuclei", summary, facts)


# ================================================================ netexec / cme (R32-A)

_NXC_LINE_RE = re.compile(
    r"^(?P<proto>[A-Z][A-Z0-9_-]{1,15})\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+\.[A-Za-z]{2,}|\[?[0-9a-fA-F:]+\]?)\s+"
    r"(?P<port>\d{1,5})\s+"
    r"(?P<label>\S+)\s+"
    r"(?P<marker>\[\*\]|\[\+\]|\[-\]|\[!\])\s*"
    r"(?P<body>.*)$"
)
_NXC_PROTO_SERVICES = {
    "SMB": "smb",
    "WINRM": "winrm",
    "SSH": "ssh",
    "LDAP": "ldap",
    "LDAPS": "ldaps",
    "MSSQL": "mssql",
    "RDP": "rdp",
    "FTP": "ftp",
    "WMI": "wmi",
    "NFS": "nfs",
    "VNC": "vnc",
}
_NXC_PORT_SERVICES = {
    21: "ftp",
    22: "ssh",
    135: "wmi",
    389: "ldap",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    3389: "rdp",
    5985: "winrm",
    5986: "winrm",
}
_NXC_META_TAG_RE = re.compile(r"\((?P<k>[A-Za-z0-9_-]+):(?P<v>[^)]*)\)")
_NXC_TRAILING_TAG_RE = re.compile(
    r"\s+(?:\((?:Pwn3d!|Guest|Linux|Windows|admin|read|write|domain:[^)]*)\)\s*)+$",
    re.IGNORECASE,
)
# netexec/nxc 1.4.0 SSH 认证成功行尾缀:
# `{user}:{secret} {mark_pwned()} {uac}{platform}[ - Shell access!]`
_NXC_SSH_SUFFIX_RE = re.compile(
    r"(?:(?:\s+|(?<=\))\s*)(?:with UAC - )?"
    r"(?:Linux|Windows|Network Devices)\s*-\s*Shell access!"
    r"|(?:\s{2,}|(?<=\))\s+)(?:with UAC - )?(?:Linux|Windows|Network Devices))\s*$",
    re.IGNORECASE,
)
_NXC_NON_CRED_PREFIXES = frozenset({"http", "https", "ftp", "smb", "ldap", "ldaps"})
_NXC_VULN_BODY_RE = re.compile(
    r"(?:\bVULNERABLE\b|signing\s+not\s+enforced|guest\s+account\s+enabled"
    r"|anonymous\s+login)",
    re.IGNORECASE,
)
_NXC_NOT_VULN_RE = re.compile(r"\bnot\s+vulnerable\b", re.IGNORECASE)


def _nxc_parse_cred_body(body: str) -> tuple[str, str, bool] | None:
    """从 netexec `[+]` 行解析有效凭据 `(username, secret, is_pwned)`。

    严防误抓模块/漏洞行(`MS17-010: VULNERABLE`、`Enumerated shares` 等):
    netexec 凭据行固定形如 `domain\\user:secret` 或 `user:secret`,冒号前无空格、
    冒号后紧跟非空白口令/哈希。
    """
    is_pwned = "(pwn3d!)" in body.lower()
    cleaned = body.strip()
    while True:
        updated = _NXC_SSH_SUFFIX_RE.sub("", cleaned)
        updated = _NXC_TRAILING_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated.strip()
    if ":" not in cleaned:
        return None
    principal, _, raw_val = cleaned.partition(":")
    if not principal or not raw_val:
        return None
    if any(ch.isspace() for ch in principal):
        return None
    if principal.lower() in _NXC_NON_CRED_PREFIXES:
        return None
    if raw_val[0].isspace():
        return None
    if raw_val.lower() in ("vulnerable", "true", "false", "enabled", "disabled"):
        return None
    return principal, raw_val, is_pwned


@register("netexec")
@register("nxc")
@register("crackmapexec")
def parse_netexec(
    command: str, output_text: str, output_path: str | None = None
) -> ParsedOutput | None:
    """netexec/nxc/crackmapexec:提存活主机、开放端口、凭据(视图掩码)与高危标记。"""
    invoked = _tool_name(command) or "netexec"
    tool_label = "crackmapexec" if invoked == "crackmapexec" else "netexec"

    facts: list[dict[str, Any]] = []
    host_facts: dict[str, dict[str, Any]] = {}
    port_facts: dict[tuple[str, int], dict[str, Any]] = {}
    seen_creds: set[tuple[str, str, str]] = set()
    seen_vulns: set[tuple[str, str]] = set()
    masked_creds: list[str] = []
    vuln_highlights: list[str] = []

    def _record_host(ip: str, hostname: str | None) -> None:
        existing = host_facts.get(ip)
        if existing is None:
            hfact: dict[str, Any] = {"kind": "host", "ip": ip}
            if hostname and hostname != ip:
                hfact["hostname"] = hostname
            host_facts[ip] = hfact
            facts.append(hfact)
            return
        if hostname and hostname != ip:
            prev = existing.get("hostname")
            # 优先用含域名的 FQDN 覆盖裸 NetBIOS 名
            if not prev or ("." in hostname and "." not in prev):
                existing["hostname"] = hostname

    def _record_port(
        ip: str, port: int, service: str, version: str | None = None
    ) -> None:
        pkey = (ip, port)
        existing = port_facts.get(pkey)
        if existing is None:
            pfact: dict[str, Any] = {
                "kind": "port",
                "host": ip,
                "port": port,
                "proto": "tcp",
                "service": service,
            }
            if version:
                pfact["version"] = version
            port_facts[pkey] = pfact
            facts.append(pfact)
        elif version and not existing.get("version"):
            existing["version"] = version

    def _record_vuln(ip: str, title: str, confidence: str) -> None:
        vkey = (ip, title)
        if vkey in seen_vulns:
            return
        seen_vulns.add(vkey)
        vfact: dict[str, Any] = {
            "kind": "vuln",
            "host": ip,
            "vkind": tool_label,
            "title": title,
            "evidence_path": output_path,
            "source": tool_label,
            "confidence": confidence,
            "verification_status": "unverified",
        }
        if output_path:
            vfact["evidence_refs"] = [output_path]
        facts.append(vfact)
        vuln_highlights.append(title)

    for raw_line in _strip_ansi(output_text).splitlines():
        line = raw_line.strip()
        match = _NXC_LINE_RE.match(line)
        if not match:
            continue
        proto_upper = match.group("proto").upper()
        ip = match.group("ip").strip("[]")
        port = int(match.group("port"))
        if not (1 <= port <= 65535):
            continue
        label = match.group("label").strip()
        marker = match.group("marker")
        body = match.group("body").strip()

        meta_tags = {
            m.group("k").lower(): m.group("v").strip()
            for m in _NXC_META_TAG_RE.finditer(body)
        }
        name_tag = meta_tags.get("name")
        domain_tag = meta_tags.get("domain")
        hostname: str | None = None
        if name_tag and domain_tag:
            hostname = (
                name_tag
                if (
                    name_tag.lower() == domain_tag.lower()
                    or name_tag.lower().endswith("." + domain_tag.lower())
                )
                else f"{name_tag}.{domain_tag}"
            )
        elif name_tag:
            hostname = name_tag
        elif label not in ("None", "-", ip):
            hostname = label
        _record_host(ip, hostname)

        service = _NXC_PROTO_SERVICES.get(
            proto_upper, _NXC_PORT_SERVICES.get(port, proto_upper.lower())
        )
        banner: str | None = None
        if marker == "[*]" and body and not body.startswith(("http://", "https://")):
            stripped_banner = _NXC_META_TAG_RE.sub("", body).strip()
            if stripped_banner:
                banner = stripped_banner
        _record_port(ip, port, service, banner)

        if marker == "[*]":
            if meta_tags.get("signing", "").lower() == "false":
                _record_vuln(
                    ip, f"{proto_upper}/{port} 未强制签名 (signing:False)", "medium"
                )
            if meta_tags.get("smbv1", "").lower() == "true":
                _record_vuln(
                    ip, f"{proto_upper}/{port} 启用 SMBv1 (SMBv1:True)", "medium"
                )
            continue

        if marker == "[-]":
            continue

        if marker == "[+]":
            cred_parsed = _nxc_parse_cred_body(body)
            if cred_parsed is not None:
                principal, raw_val, is_pwned = cred_parsed
                ckey = (ip, principal, raw_val)
                if ckey not in seen_creds:
                    seen_creds.add(ckey)
                    cfact: dict[str, Any] = {
                        "kind": "cred",
                        "host": ip,
                        "username": principal,
                        "secret": raw_val,
                        "source": tool_label,
                        "verification_status": "unverified",
                    }
                    if output_path:
                        cfact["evidence_refs"] = [output_path]
                    facts.append(cfact)
                    suffix = "(Pwn3d!)" if is_pwned else ""
                    masked_creds.append(
                        f"{principal}/{mask_secret(raw_val)}{suffix}"
                    )
                if is_pwned:
                    # 严禁将口令混入 vuln title:只带主体名与协议/端口
                    _record_vuln(
                        ip,
                        f"{proto_upper}/{port} 特权访问 (Pwn3d!): {principal}",
                        "high",
                    )
                continue
            if "(pwn3d!)" in body.lower():
                _record_vuln(ip, f"{proto_upper}/{port} 特权访问 (Pwn3d!)", "high")
            elif _NXC_VULN_BODY_RE.search(body) and not _NXC_NOT_VULN_RE.search(body):
                conf = "high" if "vulnerable" in body.lower() else "medium"
                _record_vuln(ip, f"{proto_upper}/{port} {body}", conf)
            continue

        if marker == "[!]":
            if _NXC_VULN_BODY_RE.search(body) and not _NXC_NOT_VULN_RE.search(body):
                conf = "high" if "vulnerable" in body.lower() else "medium"
                _record_vuln(ip, f"{proto_upper}/{port} {body}", conf)

    if not host_facts:
        return None
    parts = [
        f"{tool_label}:{len(host_facts)} 台存活,端口 {len(port_facts)} 个"
    ]
    if masked_creds:
        shown = ", ".join(masked_creds[:3])
        extra = f" 等 {len(masked_creds)} 组" if len(masked_creds) > 3 else ""
        parts.append(f"凭据 {len(masked_creds)} 组({shown}{extra}——完整值已入索引)")
    if vuln_highlights:
        shown_v = "; ".join(vuln_highlights[:2])
        extra_v = f" 等 {len(vuln_highlights)} 项" if len(vuln_highlights) > 2 else ""
        parts.append(f"高危标记 {len(vuln_highlights)} 项:{shown_v}{extra_v}")
    return ParsedOutput(tool_label, ";".join(parts), facts)
