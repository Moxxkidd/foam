"""轻量内置按需 Markdown Skill 加载器(R36-B Mini-Skillogy)。

设计原则:
- 零外部数据库/图库/构建步骤依赖:Markdown 技能卡片随 Python 包内 ``importlib.resources``
  直接打包进 wheel/sdist 并只读加载;
- 非固定攻击 playbook:卡片仅收录协议避坑、关键参数校验点与假阳性排雷参考;
- 按需注入干净上下文:仅在主代理派生特定领域子代理时按需加载进该子代理 system prompt,
  绝不膨胀主代理上下文。
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources

_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

#: 单次注入子代理上下文的默认技能文本体积上限(UTF-8 字节),防上下文膨胀。
DEFAULT_SKILLS_MAX_BYTES = 12 * 1024


@dataclass(frozen=True)
class SkillCardMeta:
    """技能卡片元信息(供列表与工具描述使用,不泄露全文)。"""

    name: str
    title: str
    summary: str
    size_bytes: int


@dataclass(frozen=True)
class SkillCard:
    """完整按需加载的 Markdown 技能卡片。"""

    name: str
    title: str
    summary: str
    content: str
    size_bytes: int


def _validate_skill_name(name: str) -> str:
    cleaned = str(name or "").strip().lower()
    if not _SKILL_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"非法 skill 名称: {name!r}(仅允许小写字母/数字开头的单段标识 [a-z0-9_-])"
        )
    return cleaned


def _extract_title_and_summary(name: str, text: str) -> tuple[str, str]:
    title = name
    summary = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("# "):
            title = line[2:].strip() or name
            continue
        if line.startswith(">"):
            summary = line.lstrip(">").strip()
            break
        if not line.startswith("#"):
            summary = line
            break
    return title, summary


def list_skills() -> list[SkillCardMeta]:
    """枚举内置 Markdown 技能卡片(按名称排序;兼容源码与 wheel 包内只读)。"""
    pkg_root = resources.files(__package__)
    items: list[SkillCardMeta] = []
    for entry in pkg_root.iterdir():
        entry_name = entry.name
        if not entry_name.endswith(".md"):
            continue
        stem = entry_name[:-3]
        if not _SKILL_NAME_RE.fullmatch(stem):
            continue
        raw = entry.read_bytes()
        text = raw.decode("utf-8")
        title, summary = _extract_title_and_summary(stem, text)
        items.append(
            SkillCardMeta(
                name=stem,
                title=title,
                summary=summary,
                size_bytes=len(raw),
            )
        )
    items.sort(key=lambda item: item.name)
    return items


def available_skill_names() -> tuple[str, ...]:
    """返回内置全部合法技能名元组(按字母序)。"""
    return tuple(meta.name for meta in list_skills())


def load_skill(name: str) -> SkillCard:
    """按名加载单张内置 Markdown 技能卡片;不存在或名称非法时显式报错。"""
    clean = _validate_skill_name(name)
    target = resources.files(__package__).joinpath(f"{clean}.md")
    if not target.is_file():
        available = ", ".join(available_skill_names())
        raise KeyError(f"未知内置 skill: {clean!r}(可用: {available})")
    raw = target.read_bytes()
    text = raw.decode("utf-8").strip()
    title, summary = _extract_title_and_summary(clean, text)
    return SkillCard(
        name=clean,
        title=title,
        summary=summary,
        content=text,
        size_bytes=len(raw),
    )


def render_skills_for_prompt(
    skill_names: Sequence[str],
    *,
    max_bytes: int = DEFAULT_SKILLS_MAX_BYTES,
) -> str:
    """按需加载并拼接多张技能卡片,仅供注入子代理干净上下文(有界防膨胀)。"""
    if not skill_names:
        return ""
    if max_bytes <= 0:
        raise ValueError("max_bytes 必须为正整数")
    deduped: list[str] = []
    for raw in skill_names:
        clean = _validate_skill_name(raw)
        if clean not in deduped:
            deduped.append(clean)

    header = (
        "# 领域参考技能卡片(按需注入 · 仅避坑与核对参考,非固定攻击 playbook)\n"
        "以下卡片供你在本次子任务中规避常见误判与工具参数陷阱,战术决策仍由你"
        "根据目标真实响应自主决定。\n"
    )
    parts = [header]
    used_bytes = len(header.encode("utf-8"))
    for skill_name in deduped:
        card = load_skill(skill_name)
        block = f"\n---\n<!-- skill:{card.name} -->\n{card.content}\n"
        block_bytes = len(block.encode("utf-8"))
        if used_bytes + block_bytes > max_bytes:
            remaining = max_bytes - used_bytes
            if remaining <= 64:
                break
            clipped = block.encode("utf-8")[: remaining - 24].decode(
                "utf-8", errors="ignore"
            )
            parts.append(clipped + "\n…(技能卡片超上限截断)\n")
            break
        parts.append(block)
        used_bytes += block_bytes
    return "".join(parts).strip()
