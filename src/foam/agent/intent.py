"""目标意图结构化解析、初始看板播种、结项自检门与真实 goal_status 评估(R35-B)。

职责边界:
- 启动前对自由文本目标/背景材料做零外部 LLM 开销的轻量结构化解析,产出目标资产清单、
  场景画像(``web_api`` / ``intranet_ad`` / ``hybrid``)、关键成功标准与初始任务看板草案;
- 常规清晰输入快速回显直跑;仅存在歧义、高危破坏性意图、``scope`` 或 ``protected``
  模式时触发确认门(**绝不绕过 ``scope_compiler`` 冻结确认仪式**);
- 运行中在预算剩余 <=15% 或模型拟无 ``tool_call`` 结束时核对看板未完成高优卡、未登记
  ``loot/`` 文件与待复验漏洞,生成有界(<=768 B UTF-8)结项提醒;
- 终态基于看板完成度与独立证据闭环产出真实 ``goal_status``(``achieved`` / ``partial`` /
  ``unfinished``),严格遵守反自证门(未独立验真漏洞不得判定为 ``achieved``);
- 严格遵守零固定攻击 playbook 与零品牌字面量契约。
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from foam.agent.tool_catalog import (
    PROFILE_HYBRID,
    PROFILE_INTRANET_AD,
    PROFILE_WEB_API,
)

GOAL_STATUS_ACHIEVED = "achieved"
GOAL_STATUS_PARTIAL = "partial"
GOAL_STATUS_UNFINISHED = "unfinished"
VALID_TERMINAL_GOAL_STATUSES = (
    GOAL_STATUS_ACHIEVED,
    GOAL_STATUS_PARTIAL,
    GOAL_STATUS_UNFINISHED,
)

#: 看板高优任务卡阈值(priority 越小越优先;<=30 视为高优必查卡)。
HIGH_PRIORITY_THRESHOLD = 30

#: 结项自检提醒单条 UTF-8 字节硬上界(有界防膨胀)。
CLOSING_GATE_MAX_BYTES = 768

#: 审计事件 kind(向后兼容 audit.jsonl 纯追加扩展)。
KIND_INTENT_PARSED = "intent_parsed"
KIND_CLOSING_GATE = "closing_gate"

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&*+;%=-]+", re.IGNORECASE)
_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_@./-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)"
    r"(?::(\d{1,5}))?"
    r"(?![A-Za-z0-9_.-])"
)
_TRAILING_PUNCT = ".,;:!?)]}'\"`，。；！？、】）》"

_FILE_EXT_BLOCKLIST = frozenset(
    {
        "asp",
        "aspx",
        "bak",
        "bat",
        "bin",
        "c",
        "cfg",
        "conf",
        "cpp",
        "crt",
        "css",
        "csv",
        "db",
        "dll",
        "doc",
        "docx",
        "env",
        "exe",
        "go",
        "gz",
        "h",
        "htm",
        "html",
        "ico",
        "ini",
        "java",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsonl",
        "jsp",
        "key",
        "lock",
        "log",
        "map",
        "md",
        "out",
        "pcap",
        "pdf",
        "pem",
        "php",
        "pl",
        "png",
        "ps1",
        "py",
        "rb",
        "rs",
        "scope",
        "sh",
        "sqlite",
        "svg",
        "tar",
        "toml",
        "ts",
        "txt",
        "woff",
        "woff2",
        "xls",
        "xlsx",
        "xml",
        "yaml",
        "yml",
        "zip",
    }
)

_GREETING_EXACT = frozenset(
    {
        "hi",
        "hello",
        "hey",
        "help",
        "你好",
        "您好",
        "嗨",
        "在吗",
        "早上好",
        "下午好",
        "晚上好",
        "你能做什么",
        "你是谁",
        "帮助",
    }
)

_WEB_KEYWORDS = (
    "web",
    "api",
    "http",
    "https",
    "rest",
    "graphql",
    "jwt",
    "oauth",
    "xss",
    "sqli",
    "sql注入",
    "sql 注入",
    "ssrf",
    "idor",
    "csrf",
    "swagger",
    "openapi",
    "cookie",
    "session",
    "网站",
    "网页",
    "接口",
    "登录",
    "后台",
    "前端",
    "越权",
    "注入",
    "目录",
    "站点",
    "juice-shop",
)

_AD_KEYWORDS = (
    "active directory",
    "kerberos",
    "kerberoast",
    "kerberoasting",
    "as-rep",
    "asrep",
    "ntlm",
    "smb",
    "ldap",
    "ldaps",
    "winrm",
    "rdp",
    "bloodhound",
    "impacket",
    "secretsdump",
    "dcsync",
    "domain admin",
    "pivoting",
    "域控",
    "域管",
    "内网",
    "横向",
    "跳板",
    "代理链",
    "黄金票据",
    "白银票据",
    "内网漫游",
    "测试域",
    "活动目录",
)

_WEB_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8080, 8443})
_AD_PORTS = frozenset({88, 135, 139, 389, 445, 636, 3389, 5985, 5986})

_HIGH_RISK_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\b(?:d?dos)\b|拒绝服务|压测打挂|打挂", "可能影响目标可用性(DoS/打挂)"),
    (r"删库|drop\s+(?:table|database)|rm\s+-rf", "包含破坏性数据删除意图"),
    (r"勒索|ransomware|加密文件", "包含破坏性加密/勒索语义"),
    (r"擦除日志|清除日志|\bwipe\b", "包含日志擦除/破坏证据语义"),
    (r"生产环境|\bproduction\b|\bprod\.", "涉及生产环境高影响目标"),
    (r"停机|重启生产|破坏业务", "可能造成业务中断或停机"),
)

_UNCERTAIN_PATTERNS: tuple[str, ...] = (
    r"不确定|不知道哪个|随便扫|大概在|可能在",
    r"\b(?:not sure|unsure|maybe one of|somewhere in)\b",
)

_PROFILE_LABELS = {
    PROFILE_WEB_API: "Web/API",
    PROFILE_INTRANET_AD: "企业内网/AD",
    PROFILE_HYBRID: "混合场景",
}

_CONFIRM_REASON_LABELS = {
    "scope_mode": "已启用 scope 护栏(须走既有 scope 冻结确认仪式)",
    "protected_mode": "已启用 protected 内核隔离模式",
    "missing_or_ambiguous_target": "目标资产不明确或缺失具体地址",
    "broad_target_scope": "目标范围过宽(大网段/通配/过多未分组资产)",
    "uncertain_objective": "目标描述含不确定表述",
    "high_risk_intent": "检测到高危/破坏性或生产环境关键词",
}


@dataclass(frozen=True)
class DraftTaskCard:
    """启动前意图解析产出的初始任务看板草案卡。"""

    task_id: str
    title: str
    asset_ref: str | None = None
    priority: int = 20
    depends_on: tuple[str, ...] = ()
    note: str | None = None


@dataclass(frozen=True)
class ParsedIntent:
    """目标意图结构化解析结果(启动前回显、确认门与初始看板同源输入)。"""

    objective: str
    assets: tuple[str, ...]
    profile: str
    success_criteria: tuple[str, ...]
    draft_cards: tuple[DraftTaskCard, ...]
    confirmation_required: bool
    confirmation_reasons: tuple[str, ...]
    ambiguities: tuple[str, ...]
    high_risk_flags: tuple[str, ...]
    is_greeting_only: bool = False

    def to_audit_payload(self) -> dict[str, Any]:
        return {
            "assets": list(self.assets),
            "profile": self.profile,
            "success_criteria": list(self.success_criteria),
            "draft_card_count": len(self.draft_cards),
            "draft_card_titles": [c.title for c in self.draft_cards],
            "confirmation_required": self.confirmation_required,
            "confirmation_reasons": list(self.confirmation_reasons),
            "ambiguities": list(self.ambiguities),
            "high_risk_flags": list(self.high_risk_flags),
            "is_greeting_only": self.is_greeting_only,
        }

    def render_echo(self) -> str:
        """常规清晰输入的轻量启动回显(零品牌字面量)。"""
        profile_label = _PROFILE_LABELS.get(self.profile, self.profile)
        assets_text = (
            ", ".join(self.assets[:4])
            + (f" 等共 {len(self.assets)} 项" if len(self.assets) > 4 else "")
            if self.assets
            else "未指定固定资产"
        )
        return (
            f"意图解析: 画像={self.profile}({profile_label}) · "
            f"资产=[{assets_text}] · 初始看板={len(self.draft_cards)}张 · "
            f"成功标准={len(self.success_criteria)}条"
        )

    def render_confirmation_prompt(self) -> str:
        """歧义/高危/scope/protected 场景下的结构化确认卡文案(零品牌字面量)。"""
        lines = [self.render_echo()]
        if self.confirmation_reasons:
            reasons_text = "；".join(
                _CONFIRM_REASON_LABELS.get(r, r) for r in self.confirmation_reasons
            )
            lines.append(f"确认原因: {reasons_text}")
        if self.ambiguities:
            lines.append("待澄清歧义: " + "；".join(self.ambiguities))
        if self.high_risk_flags:
            lines.append("高危提示: " + "；".join(self.high_risk_flags))
        if self.success_criteria:
            lines.append("成功标准: " + "；".join(self.success_criteria))
        if self.draft_cards:
            cards_text = ", ".join(c.title for c in self.draft_cards[:4])
            lines.append(f"初始看板草案: {cards_text}")
        if "scope_mode" in self.confirmation_reasons:
            lines.append(
                "注: 启用 scope 护栏时,授权范围仍须经既有 scope 冻结确认仪式生效,"
                "本核对不绕过护栏。"
            )
        return "\n".join(lines)

    def render_prompt_section(self) -> str:
        """供 system prompt 注入的结构化意图与成功标准段(零 playbook、零品牌字面量)。"""
        if self.is_greeting_only:
            return ""
        profile_label = _PROFILE_LABELS.get(self.profile, self.profile)
        assets_text = ", ".join(self.assets) if self.assets else "(由对话补充确认)"
        criteria_lines = "\n".join(f"- {c}" for c in self.success_criteria)
        return (
            "# 任务意图与成功标准\n\n"
            f"- 场景画像: {self.profile}({profile_label})\n"
            f"- 识别资产: {assets_text}\n"
            "- 成功标准:\n"
            f"{criteria_lines}\n"
            "- 结项纪律: 收尾前核对共享看板未完成高优任务卡、已产出的 loot 文件登记"
            "(state_add_loot)及可复现证据;未独立验真的漏洞保持 unverified。"
        )


@dataclass(frozen=True)
class ClosingGaps:
    """结项自检核查结果:高优未完成看板卡、未登记 loot 与待复验漏洞。"""

    pending_high_priority_tasks: tuple[dict[str, Any], ...] = ()
    unregistered_loot_files: tuple[str, ...] = ()
    unverified_vulns: tuple[dict[str, Any], ...] = ()
    loot_count: int = 0
    findings_count: int = 0

    @property
    def has_gaps(self) -> bool:
        return bool(
            self.pending_high_priority_tasks
            or self.unregistered_loot_files
            or self.unverified_vulns
        )

    def to_audit_payload(self) -> dict[str, Any]:
        return {
            "pending_high_priority_task_ids": [
                str(t.get("id") or "") for t in self.pending_high_priority_tasks
            ],
            "pending_high_priority_count": len(self.pending_high_priority_tasks),
            "unregistered_loot_files": list(self.unregistered_loot_files),
            "unregistered_loot_count": len(self.unregistered_loot_files),
            "unverified_vuln_ids": [
                v.get("id") for v in self.unverified_vulns
            ],
            "unverified_vuln_count": len(self.unverified_vulns),
            "loot_count": self.loot_count,
            "findings_count": self.findings_count,
        }


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    ellipsis = "…"
    keep = max(0, max_bytes - len(ellipsis.encode("utf-8")))
    return raw[:keep].decode("utf-8", errors="ignore") + ellipsis


def _valid_ipv4(text: str) -> bool:
    host = text
    if ":" in text:
        host, port_s = text.rsplit(":", 1)
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            return False
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def _valid_cidr(text: str) -> bool:
    try:
        ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        return False
    return True


def _extract_assets(
    objective: str,
    *,
    targets: Sequence[str] = (),
    instruction: str = "",
) -> tuple[str, ...]:
    """从显式 targets 与自然语言文本中提取并去重目标资产(URL/CIDR/IP/域名)。"""
    ordered: list[str] = []
    seen: set[str] = set()
    url_hosts: set[str] = set()
    cidr_bases: set[str] = set()

    def _add(item: str) -> None:
        cleaned = item.strip().strip(_TRAILING_PUNCT)
        if not cleaned or cleaned in seen:
            return
        seen.add(cleaned)
        ordered.append(cleaned)

    for raw_t in targets:
        if raw_t and raw_t.strip():
            _add(raw_t)

    blob = f"{objective}\n{instruction}".strip()
    if not blob:
        return tuple(ordered)

    # 1. URLs
    for match in _URL_RE.finditer(blob):
        url = match.group(0).rstrip(_TRAILING_PUNCT)
        parsed = urlsplit(url)
        if parsed.hostname:
            url_hosts.add(parsed.hostname.lower())
            _add(url)

    # 2. IPv4 CIDRs
    for match in _CIDR_RE.finditer(blob):
        cidr = match.group(0)
        if _valid_cidr(cidr):
            cidr_bases.add(cidr.split("/", 1)[0])
            _add(cidr)

    # 3. IPv4[:port]
    for match in _IPV4_RE.finditer(blob):
        candidate = match.group(0)
        ip_part = candidate.split(":", 1)[0]
        if not _valid_ipv4(candidate):
            continue
        if ip_part in cidr_bases and ":" not in candidate:
            continue
        if ip_part in url_hosts and any(ip_part in u for u in ordered if "://" in u):
            continue
        _add(candidate)

    # 4. FQDNs / hostnames[:port]
    for match in _HOST_RE.finditer(blob):
        host = match.group(1)
        port_s = match.group(2)
        low_host = host.lower()
        labels = low_host.split(".")
        tld = labels[-1]
        if not tld.isalpha() or len(tld) < 2:
            continue
        if tld in _FILE_EXT_BLOCKLIST:
            continue
        if low_host in url_hosts:
            continue
        if port_s is not None:
            if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                continue
            _add(f"{host}:{port_s}")
        else:
            _add(host)

    return tuple(ordered)


def _is_greeting_only(
    objective: str,
    *,
    assets: Sequence[str],
    instruction: str,
) -> bool:
    if assets or instruction.strip():
        return False
    cleaned = re.sub(r"[\s!！?？。.,，~～]+", "", objective.strip().lower())
    if not cleaned:
        return True
    return cleaned in _GREETING_EXACT


def _classify_profile(
    blob: str,
    assets: Sequence[str],
) -> str:
    low = blob.lower()
    web_score = 0
    ad_score = 0
    has_http_url = False
    has_cidr = False

    for asset in assets:
        alow = asset.lower()
        if alow.startswith(("http://", "https://")):
            web_score += 3
            has_http_url = True
            try:
                port = urlsplit(asset).port
            except ValueError:
                port = None
            if port in _WEB_PORTS:
                web_score += 1
        elif "/" in asset and _valid_cidr(asset):
            ad_score += 2
            has_cidr = True
        else:
            if any(
                alow.endswith(suf)
                for suf in (".local", ".internal", ".lan", ".corp", ".ad")
            ) or re.match(r"^dc\d*\.", alow):
                ad_score += 3
            if ":" in asset:
                port_part = asset.rsplit(":", 1)[1]
                if port_part.isdigit():
                    p = int(port_part)
                    if p in _WEB_PORTS:
                        web_score += 2
                    elif p in _AD_PORTS:
                        ad_score += 2

    for kw in _WEB_KEYWORDS:
        if kw in low:
            web_score += 1
    strong_ad = frozenset(
        {
            "active directory",
            "域控",
            "域管",
            "内网",
            "kerberoasting",
            "kerberoast",
            "smb",
            "ldap",
            "bloodhound",
            "dcsync",
        }
    )
    for kw in _AD_KEYWORDS:
        if kw in low:
            ad_score += 2 if kw in strong_ad else 1

    if web_score > 0 and ad_score == 0:
        return PROFILE_WEB_API
    if ad_score > 0 and web_score == 0:
        return PROFILE_INTRANET_AD
    if ad_score >= web_score + 2 and not has_http_url:
        return PROFILE_INTRANET_AD
    if web_score >= ad_score + 2 and not has_cidr:
        return PROFILE_WEB_API
    return PROFILE_HYBRID


def _build_success_criteria(
    blob: str,
    profile: str,
    *,
    is_greeting_only: bool,
) -> tuple[str, ...]:
    if is_greeting_only:
        return ()
    low = blob.lower()
    criteria: list[str] = []
    if any(k in low for k in ("flag", "ctf", "夺旗")):
        criteria.append("获取目标 flag 或等价控制权证据并登记至 loot")
    if any(
        k in low
        for k in ("域管", "domain admin", "提权", "root", "getshell", "rce", "控制权")
    ):
        criteria.append("验证目标权限边界或控制路径并留存可复核证据")
    if any(
        k in low
        for k in ("凭据", "凭证", "口令", "密码", "hash", "哈希", "token", "jwt")
    ):
        criteria.append("提取并登记有效凭据/令牌线索(视图脱敏、完整值受控落盘)")
    if any(
        k in low
        for k in (
            "漏洞",
            "poc",
            "注入",
            "越权",
            "未授权",
            "xss",
            "sqli",
            "idor",
            "ssrf",
        )
    ):
        criteria.append("发现并整理可独立复验的漏洞证据(登记为 unverified 待复验)")

    if not criteria:
        if profile == PROFILE_WEB_API:
            criteria.append("摸清目标 Web/API 攻击面与关键缺陷并落盘可复核证据")
        elif profile == PROFILE_INTRANET_AD:
            criteria.append("梳理目标内网服务、身份关系与横向/提权风险并落盘证据")
        else:
            criteria.append("摸清目标暴露面与关键安全风险并形成可复核证据")

    criteria.append("完成共享看板核心任务并登记全部战利品与索引发现")
    return tuple(criteria[:4])


def _build_draft_cards(
    assets: Sequence[str],
    profile: str,
    *,
    is_greeting_only: bool,
) -> tuple[DraftTaskCard, ...]:
    if is_greeting_only:
        return ()
    cards: list[DraftTaskCard] = []
    primary_asset = assets[0] if assets else None
    if len(assets) >= 2:
        cards.append(
            DraftTaskCard(
                task_id="intent-surface-1",
                title=f"测绘核心资产 {assets[0]} 暴露面与入口",
                asset_ref=assets[0],
                priority=10,
                note="由启动前意图解析自动生成",
            )
        )
        extra_label = (
            assets[1]
            if len(assets) == 2
            else f"{assets[1]} 等 {len(assets) - 1} 项资产"
        )
        cards.append(
            DraftTaskCard(
                task_id="intent-surface-2",
                title=f"关联排查 {extra_label} 服务与可达路径",
                asset_ref=assets[1],
                priority=15,
                note="由启动前意图解析自动生成",
            )
        )
    elif primary_asset is not None:
        cards.append(
            DraftTaskCard(
                task_id="intent-surface-1",
                title=f"测绘目标 {primary_asset} 暴露面与服务指纹",
                asset_ref=primary_asset,
                priority=10,
                note="由启动前意图解析自动生成",
            )
        )
    else:
        cards.append(
            DraftTaskCard(
                task_id="intent-clarify-1",
                title="确认明确目标资产范围与可达入口",
                asset_ref=None,
                priority=10,
                note="启动输入未含具体资产地址,需先确认目标边界",
            )
        )

    if profile == PROFILE_WEB_API:
        cards.append(
            DraftTaskCard(
                task_id="intent-depth-web",
                title="深挖 Web/API 认证授权与输入处理缺陷",
                asset_ref=primary_asset,
                priority=20,
                note="围绕目标成功标准开展针对性验证",
            )
        )
    elif profile == PROFILE_INTRANET_AD:
        cards.append(
            DraftTaskCard(
                task_id="intent-depth-ad",
                title="排查内网服务、身份凭据与横向/域路径",
                asset_ref=primary_asset,
                priority=20,
                note="围绕内网拓扑与身份关系开展验证",
            )
        )
    else:
        cards.append(
            DraftTaskCard(
                task_id="intent-depth-hybrid",
                title="深挖高价值入口漏洞与关联内网路径",
                asset_ref=primary_asset,
                priority=20,
                note="按实测反馈动态聚焦核心攻击面",
            )
        )

    cards.append(
        DraftTaskCard(
            task_id="intent-close-evidence",
            title="核对成功标准、登记战利品并沉淀复现证据",
            asset_ref=primary_asset,
            priority=30,
            note="收尾前核验 loot/ 登记、索引发现与待复验项",
        )
    )
    return tuple(cards)


def parse_objective_intent(
    objective: str,
    *,
    targets: Sequence[str] = (),
    instruction: str = "",
    guard_enabled: bool = False,
    execution_mode: str = "legacy",
) -> ParsedIntent:
    """对启动目标与附加背景执行轻量结构化解析,判定场景画像与确认门条件。"""
    clean_obj = (objective or "").strip()
    clean_inst = (instruction or "").strip()
    blob = f"{clean_obj}\n{clean_inst}".strip()

    assets = _extract_assets(clean_obj, targets=targets, instruction=clean_inst)
    greeting_only = _is_greeting_only(
        clean_obj, assets=assets, instruction=clean_inst
    )
    profile = (
        PROFILE_HYBRID if greeting_only else _classify_profile(blob, assets)
    )
    success_criteria = _build_success_criteria(
        blob, profile, is_greeting_only=greeting_only
    )
    draft_cards = _build_draft_cards(
        assets, profile, is_greeting_only=greeting_only
    )

    reasons: list[str] = []
    ambiguities: list[str] = []
    high_risk_flags: list[str] = []

    if guard_enabled:
        reasons.append("scope_mode")
    if execution_mode == "protected":
        reasons.append("protected_mode")

    if not greeting_only:
        if not assets:
            ambiguities.append("未识别出明确目标资产(IP/网段/URL/域名)")
            reasons.append("missing_or_ambiguous_target")

        broad_notes: list[str] = []
        for asset in assets:
            if "/" in asset and _valid_cidr(asset):
                net = ipaddress.IPv4Network(asset, strict=False)
                if net.prefixlen <= 16:
                    broad_notes.append(f"超大网段 {asset}(/{net.prefixlen})")
        if len(assets) > 8:
            broad_notes.append(f"一次传入 {len(assets)} 项资产未分组排序")
        if broad_notes:
            ambiguities.extend(broad_notes)
            reasons.append("broad_target_scope")

        for pat in _UNCERTAIN_PATTERNS:
            if re.search(pat, blob, re.IGNORECASE):
                ambiguities.append("目标表述含不确定措辞,建议明确具体资产与边界")
                reasons.append("uncertain_objective")
                break

        for pat, desc in _HIGH_RISK_PATTERNS:
            if re.search(pat, blob, re.IGNORECASE):
                high_risk_flags.append(desc)
        if high_risk_flags:
            reasons.append("high_risk_intent")

    dedup_reasons = tuple(dict.fromkeys(reasons))
    return ParsedIntent(
        objective=clean_obj,
        assets=assets,
        profile=profile,
        success_criteria=success_criteria,
        draft_cards=draft_cards,
        confirmation_required=bool(dedup_reasons),
        confirmation_reasons=dedup_reasons,
        ambiguities=tuple(dict.fromkeys(ambiguities)),
        high_risk_flags=tuple(dict.fromkeys(high_risk_flags)),
        is_greeting_only=greeting_only,
    )


def seed_initial_task_board(
    index: Any,
    intent: ParsedIntent,
    *,
    include_unconfirmed_draft: bool = False,
) -> list[dict[str, Any]]:
    """将启动前意图解析产出的草案卡幂等写入 SQLite v5 task_board。

    - 若 ``index`` 为空、无 ``task_board`` 接口、看板已有卡片(如 resume)或无草案卡,
      直接返回空列表,绝不覆盖已有任务卡;
    - 未识别出具体目标资产(``intent.assets`` 为空)的纯草案默认仅作确认展示,
      须在操作员确认(``include_unconfirmed_draft=True``)或补充明确目标后才落盘。
    """
    if index is None or not intent.draft_cards:
        return []
    if not intent.assets and not include_unconfirmed_draft:
        return []
    if not (hasattr(index, "list_task_cards") and hasattr(index, "create_task_card")):
        return []
    try:
        existing = index.list_task_cards(limit=1)
    except (sqlite3.Error, AttributeError):
        return []
    if existing:
        return []

    created: list[dict[str, Any]] = []
    for card in intent.draft_cards:
        try:
            row = index.create_task_card(
                card.title,
                task_id=card.task_id,
                asset_ref=card.asset_ref,
                priority=card.priority,
                depends_on=card.depends_on,
                note=card.note,
                created_by="intent",
            )
            created.append(row)
        except (sqlite3.Error, ValueError):
            continue
    return created


def inspect_closing_gaps(
    index: Any,
    *,
    unregistered_loot_files: Sequence[str] = (),
    high_priority_threshold: int = HIGH_PRIORITY_THRESHOLD,
) -> ClosingGaps:
    """核对看板未完成高优卡、未登记 loot 文件与待复验漏洞。"""
    pending_tasks: list[dict[str, Any]] = []
    unverified_vulns: list[dict[str, Any]] = []
    loot_count = 0
    findings_count = 0

    if index is not None:
        if hasattr(index, "list_task_cards"):
            try:
                cards = index.list_task_cards(limit=200)
                for card in cards:
                    status = str(card.get("status") or "")
                    prio = int(card.get("priority", 50))
                    if (
                        status in ("todo", "in_progress", "blocked")
                        and prio <= high_priority_threshold
                    ):
                        pending_tasks.append(card)
            except (sqlite3.Error, ValueError, TypeError):
                pass
        if hasattr(index, "query"):
            try:
                page = index.query("vulns", limit=200)
                rows = page.get("rows") or []
                for row in rows:
                    vstatus = str(row.get("verification_status") or "unknown")
                    if vstatus != "verified":
                        unverified_vulns.append(row)
            except (sqlite3.Error, ValueError, KeyError):
                pass
        if hasattr(index, "counts"):
            try:
                c = index.counts()
                loot_count = int(c.get("loot", 0))
                findings_count = int(c.get("vulns", 0)) + int(c.get("creds", 0))
            except (sqlite3.Error, ValueError, TypeError):
                pass

    return ClosingGaps(
        pending_high_priority_tasks=tuple(pending_tasks),
        unregistered_loot_files=tuple(unregistered_loot_files),
        unverified_vulns=tuple(unverified_vulns),
        loot_count=loot_count,
        findings_count=findings_count,
    )


def render_closing_gate_reminder(
    gaps: ClosingGaps,
    *,
    trigger: str,
    budget_dimensions: Sequence[str] = (),
) -> str:
    """渲染有界(<= CLOSING_GATE_MAX_BYTES UTF-8)、零品牌字面量的结项自检提醒。"""
    prefix = (
        f"【结项自检·预算紧张({', '.join(budget_dimensions)})】"
        if budget_dimensions
        else "【结项自检】"
        if trigger == "premature_finish"
        else f"【结项自检·{trigger}】"
    )
    items: list[str] = []
    if gaps.pending_high_priority_tasks:
        titles = ", ".join(
            _truncate_utf8(str(t.get("title") or t.get("id") or "?"), 40)
            for t in gaps.pending_high_priority_tasks[:3]
        )
        more = (
            f" 等共 {len(gaps.pending_high_priority_tasks)} 项"
            if len(gaps.pending_high_priority_tasks) > 3
            else ""
        )
        items.append(f"看板未完成高优卡: {titles}{more}")
    if gaps.unregistered_loot_files:
        sample = ", ".join(
            _truncate_utf8(p, 40) for p in gaps.unregistered_loot_files[:2]
        )
        more = (
            f" 等共 {len(gaps.unregistered_loot_files)} 件"
            if len(gaps.unregistered_loot_files) > 2
            else ""
        )
        items.append(f"未登记 loot 文件: {sample}{more}")
    if gaps.unverified_vulns:
        titles = ", ".join(
            _truncate_utf8(str(v.get("title") or v.get("kind") or "?"), 36)
            for v in gaps.unverified_vulns[:2]
        )
        more = (
            f" 等共 {len(gaps.unverified_vulns)} 条"
            if len(gaps.unverified_vulns) > 2
            else ""
        )
        items.append(f"待独立复验漏洞: {titles}{more}")

    detail = "；".join(items) if items else "尚有未闭环证据项"
    text = (
        f"{prefix}在正式结束前检测到未闭环项（{detail}）。"
        "请优先收敛收尾: 完成或更新看板任务状态，"
        "将 loot/ 文件调用 state_add_loot 登记，"
        "补齐可复现证据路径与复现步骤（保持 unverified 交由独立复验），"
        "随后再给出最终总结。"
    )
    return _truncate_utf8(text, CLOSING_GATE_MAX_BYTES)


def _read_index_closure_state(
    index: Any,
) -> tuple[list[dict[str, Any]], dict[str, int], int, int, int]:
    """从 SQLite 索引提取看板卡片、计数与独立验真统计(异常时安全降级)。"""
    cards: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    verified_vulns = 0
    unverified_vulns = 0
    verified_creds = 0
    if index is None:
        return cards, counts, verified_vulns, unverified_vulns, verified_creds

    if hasattr(index, "list_task_cards"):
        try:
            cards = list(index.list_task_cards(limit=500))
        except (sqlite3.Error, AttributeError):
            cards = []
    if hasattr(index, "counts"):
        try:
            counts = dict(index.counts())
        except (sqlite3.Error, AttributeError):
            counts = {}
    if hasattr(index, "query"):
        try:
            vrows = (index.query("vulns", limit=500) or {}).get("rows") or []
            for row in vrows:
                if row.get("verification_status") == "verified":
                    verified_vulns += 1
                else:
                    unverified_vulns += 1
            crows = (index.query("creds", limit=500) or {}).get("rows") or []
            for row in crows:
                if row.get("verification_status") == "verified":
                    verified_creds += 1
        except (sqlite3.Error, ValueError, KeyError):
            pass
    return cards, counts, verified_vulns, unverified_vulns, verified_creds


def evaluate_goal_status(
    completion_status: str,
    *,
    index: Any = None,
    board_cards: Sequence[dict[str, Any]] | None = None,
    counts: dict[str, int] | None = None,
    unregistered_loot_files: Sequence[str] = (),
    verified_vulns: int | None = None,
    unverified_vulns: int | None = None,
    verified_creds: int | None = None,
    had_tool_calls: bool = False,
) -> str:
    """结合看板完成度与独立证据闭环判定真实 goal_status。

    输出域: ``achieved`` / ``partial`` / ``unfinished``。
    严守反自证红线:
    - 绝不返回 ``unknown``(终态恒落盘真实三态);
    - 非 ``finished`` 终态(stopped/killed/error/cancelled)绝不判定为 ``achieved``;
    - 存在未登记 ``loot/`` 文件或未独立验真漏洞(``unverified``)时,
      至多判定为 ``partial``;
    - 零工具调用且零完成卡/零证据的空跑判定为 ``unfinished``。
    """
    idx_cards, idx_counts, idx_vv, idx_uv, idx_vc = _read_index_closure_state(index)
    cards = list(idx_cards if board_cards is None else board_cards)
    eff_counts = dict(idx_counts if counts is None else counts)
    eff_vv = idx_vv if verified_vulns is None else int(verified_vulns)
    eff_uv = idx_uv if unverified_vulns is None else int(unverified_vulns)
    eff_vc = idx_vc if verified_creds is None else int(verified_creds)

    total_cards = len(cards)
    done_cards = sum(1 for c in cards if c.get("status") == "done")
    loot_count = int(eff_counts.get("loot", 0))
    hosts_count = int(eff_counts.get("hosts", 0))
    ports_count = int(eff_counts.get("ports", 0))
    creds_count = int(eff_counts.get("creds", 0))
    vulns_count = int(eff_counts.get("vulns", 0))
    notes_count = int(eff_counts.get("notes", 0))
    has_unreg_loot = bool(unregistered_loot_files)

    has_any_evidence = bool(
        loot_count
        or hosts_count
        or ports_count
        or creds_count
        or vulns_count
        or notes_count
    )
    has_card_evidence = any(
        bool(c.get("evidence_refs") or c.get("finding_refs"))
        for c in cards
        if c.get("status") == "done"
    )
    has_closed_evidence = (
        not has_unreg_loot
        and eff_uv == 0
        and (
            eff_vv > 0
            or eff_vc > 0
            or loot_count > 0
            or has_card_evidence
            or (hosts_count > 0 and vulns_count == 0)
        )
    )

    if completion_status != "finished":
        if done_cards > 0:
            return GOAL_STATUS_PARTIAL
        return GOAL_STATUS_UNFINISHED

    if total_cards > 0:
        if done_cards == total_cards and has_closed_evidence:
            return GOAL_STATUS_ACHIEVED
        if done_cards > 0 or has_any_evidence or had_tool_calls:
            return GOAL_STATUS_PARTIAL
        return GOAL_STATUS_UNFINISHED

    if has_closed_evidence and (eff_vv > 0 or eff_vc > 0 or loot_count > 0):
        return GOAL_STATUS_ACHIEVED
    if has_any_evidence or had_tool_calls:
        return GOAL_STATUS_PARTIAL
    return GOAL_STATUS_UNFINISHED
