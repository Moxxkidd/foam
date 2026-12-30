"""共同任务看板工具面(R36-A):board_create / board_claim / board_update / board_list。

基于 R34-A ``Index`` ``task_board`` 表与 R34-B ``EventBus`` 4 级事件总线构建:
- 全部工具 schema 保持 provider 中立({name, description, parameters});
- 每次写操作绑定当前代理的受信任 ``agent_id``(不可由 LLM 参数伪造),原子操作
  ``Index`` 后同步向 ``EventBus`` 发布 ``board_update`` 事件,并可选写入单链审计;
- 代理路径严禁传入 ``operator_override``,仅操作员双向控制接口
  (:meth:`BoardTool.operator_create` / :meth:`BoardTool.operator_update`) 可覆盖
  任务持有权、优先级或强制重派;
- ``for_agent(agent_id)`` 返回共享同一底层 ``Index``/``EventBus``/``AuditLog``
  但绑定目标 ``agent_id`` 的轻量视图,供单进程多子代理并发安全协作。
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from foam.guard.audit import KIND_BOARD_OP
from foam.state.index import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_TASK_PRIORITY,
    MAX_QUERY_LIMIT,
    TASK_BOARD_STATUSES,
    Index,
)

if TYPE_CHECKING:
    from foam.events import EventBus

logger = logging.getLogger(__name__)

_UNSET: Any = object()

BOARD_TOOL_NAMES = frozenset(
    {"board_create", "board_claim", "board_update", "board_list"}
)

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "board_create",
        "description": (
            "在共同任务看板创建一条新任务卡(默认 status=todo, priority=50 越小越优先)。"
            "可用于拆解子任务、挂载资产引用(asset_ref)与前置依赖(depends_on),"
            "供主代理或并行子代理原子认领。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "任务标题(一句话说明目标动作或待查假设)。",
                },
                "asset_ref": {
                    "type": ["string", "null"],
                    "description": (
                        "关联资产标识(如 192.0.2.10:443 或目标 URL),可省略。"
                    ),
                },
                "priority": {
                    "type": "integer",
                    "default": DEFAULT_TASK_PRIORITY,
                    "description": "优先级整数(默认 50,数值越小优先级越高)。",
                },
                "depends_on": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "前置依赖 task_id 列表(全部 done 后本卡才就绪可认领)。"
                    ),
                },
                "finding_refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "关联发现引用列表(如 vulns/1、creds/2)。",
                },
                "evidence_refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "关联证据路径列表(如 outputs/xxx.log)。",
                },
                "note": {
                    "type": ["string", "null"],
                    "description": "补充上下文或交接说明。",
                },
                "task_id": {
                    "type": ["string", "null"],
                    "description": "可选自定义任务 ID(留空自动生成)。",
                },
            },
            "required": ["title"],
            "additionalProperties": False,
        },
    },
    {
        "name": "board_claim",
        "description": (
            "以当前代理身份原子认领一张就绪的 todo 任务卡(进入 in_progress,"
            "高并发下保证零双领)。可指定 task_id 精确认领,或省略 task_id "
            "按优先级自动认领首张依赖已满足的 todo 卡(可按 asset_ref 过滤)。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "task_id": {
                    "type": ["string", "null"],
                    "description": "指定要认领的任务卡 ID;留空则按优先级自动挑选。",
                },
                "asset_ref": {
                    "type": ["string", "null"],
                    "description": "自动挑选时仅认领匹配该 asset_ref 的任务卡。",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    {
        "name": "board_update",
        "description": (
            "更新任务卡状态、进度备注、发现引用或证据引用。受状态机与持有权保护:"
            "他人持有中的 in_progress 卡不可越权修改;设置 release=true 可释放"
            "自己持有的卡回 todo 或 blocked。验证发现仍须遵守反自证门,看板不能"
            "替代独立复验。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "string",
                    "description": "要更新的任务卡 ID。",
                },
                "status": {
                    "type": ["string", "null"],
                    "enum": [*sorted(TASK_BOARD_STATUSES), None],
                    "description": "目标状态(todo/in_progress/blocked/done/failed)。",
                },
                "title": {
                    "type": ["string", "null"],
                    "description": "更新后的标题(省略则不变)。",
                },
                "asset_ref": {
                    "type": ["string", "null"],
                    "description": "更新关联资产引用(传 null 清空,省略则不变)。",
                },
                "priority": {
                    "type": ["integer", "null"],
                    "description": "更新优先级整数(越小越优先)。",
                },
                "depends_on": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "覆盖前置依赖列表(自动拒绝自依赖与循环依赖)。",
                },
                "add_finding_refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "追加关联发现引用(并集去重)。",
                },
                "add_evidence_refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "追加关联证据路径(并集去重)。",
                },
                "note": {
                    "type": ["string", "null"],
                    "description": "更新备注或结论摘要。",
                },
                "release": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "为 true 时释放当前代理对该卡的 owner_agent_id 持有权。"
                    ),
                },
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "board_list",
        "description": (
            "按优先级升序列出共同任务看板任务卡。支持按 status / owner_agent_id / "
            "asset_ref / ready_only(仅依赖已全部 done 的 todo 卡) 过滤与分页。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "status": {
                    "type": ["string", "null"],
                    "enum": [*sorted(TASK_BOARD_STATUSES), None],
                    "description": "按任务状态过滤。",
                },
                "owner_agent_id": {
                    "type": ["string", "null"],
                    "description": "按持有者 agent_id 过滤。",
                },
                "asset_ref": {
                    "type": ["string", "null"],
                    "description": "按关联资产过滤。",
                },
                "ready_only": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "为 true 时仅列出依赖已全部 done、可立即认领的 todo 卡。"
                    ),
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_QUERY_LIMIT,
                    "default": DEFAULT_QUERY_LIMIT,
                    "description": "本页最多返回的任务卡数量。",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "分页偏移。",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
]


def _event_kind_for_update(
    card: dict[str, Any],
    *,
    previous_owner: str | None = None,
    operator_override: bool = False,
) -> str:
    if (
        operator_override
        and card.get("owner_agent_id") != previous_owner
        and card.get("owner_agent_id") is not None
    ):
        return "task_reassigned"
    status = str(card.get("status") or "")
    if status == "done":
        return "task_completed"
    if status == "failed":
        return "task_failed"
    if status == "blocked":
        return "task_blocked"
    return "task_updated"


class BoardTool:
    """共同任务看板工具入口(支持多代理绑定视图与操作员双向覆盖)。"""

    def __init__(
        self,
        index: Index,
        *,
        agent_id: str = "main",
        event_bus: EventBus | None = None,
        audit: Any | None = None,
    ) -> None:
        clean_agent = str(agent_id or "main").strip()
        if not clean_agent:
            raise ValueError("BoardTool agent_id 不能为空")
        self._index = index
        self._agent_id = clean_agent
        self._event_bus = event_bus
        self._audit = (
            audit.for_agent(clean_agent)
            if audit is not None and hasattr(audit, "for_agent")
            else audit
        )

    @property
    def agent_id(self) -> str:
        return self._agent_id

    @property
    def index(self) -> Index:
        return self._index

    def for_agent(self, agent_id: str) -> BoardTool:
        """返回绑定新 ``agent_id`` 的轻量看板视图(共享同一 Index/EventBus/Audit)。"""
        return BoardTool(
            self._index,
            agent_id=agent_id,
            event_bus=self._event_bus,
            audit=self._audit,
        )

    # ---------- ToolRegistry 统一入口 ----------

    async def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handlers = {
            "board_create": self.board_create,
            "board_claim": self.board_claim,
            "board_update": self.board_update,
            "board_list": self.board_list,
        }
        handler = handlers[name]  # 未知工具名属编程错误,直接 KeyError
        if not isinstance(arguments, dict):
            return {"error": "工具参数必须为 JSON 对象"}
        try:
            return handler(**arguments)
        except (ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            return {"error": str(exc)}

    # ---------- 内部事件与审计广播 ----------

    def _emit_board_event(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        agent_id: str | None = None,
    ) -> int | None:
        if self._event_bus is None:
            return None
        try:
            event = self._event_bus.emit_board_update(
                kind,
                payload,
                agent_id=agent_id or self._agent_id,
            )
            return event.seq
        except Exception as exc:
            logger.warning("BoardTool 发布 board_update 事件失败(不阻断操作):%s", exc)
            return None

    def _record_audit(
        self,
        op: str,
        payload: dict[str, Any],
        *,
        agent_id: str | None = None,
    ) -> None:
        if self._audit is None:
            return
        full_payload = {"op": op, **payload}
        if agent_id is not None:
            try:
                self._audit.append(KIND_BOARD_OP, full_payload, agent_id=agent_id)
                return
            except TypeError:
                pass
        self._audit.append(KIND_BOARD_OP, full_payload)

    # ---------- LLM 工具实现 ----------

    def board_create(
        self,
        title: str,
        *,
        asset_ref: str | None = None,
        priority: int = DEFAULT_TASK_PRIORITY,
        depends_on: Sequence[str] | None = None,
        finding_refs: Sequence[str] | None = None,
        evidence_refs: Sequence[str] | None = None,
        note: str | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        card = self._index.create_task_card(
            title,
            task_id=task_id,
            asset_ref=asset_ref,
            priority=priority,
            depends_on=depends_on,
            finding_refs=finding_refs,
            evidence_refs=evidence_refs,
            note=note,
            created_by=self._agent_id,
        )
        event_payload = {
            "task_id": card["id"],
            "title": card["title"],
            "status": card["status"],
            "priority": card["priority"],
            "asset_ref": card["asset_ref"],
            "owner_agent_id": card["owner_agent_id"],
            "created_by": card["created_by"],
            "depends_on": card["depends_on"],
        }
        event_seq = self._emit_board_event("task_created", event_payload)
        self._record_audit("board_create", event_payload)
        result: dict[str, Any] = {
            "created": True,
            "task_id": card["id"],
            "status": card["status"],
            "card": card,
        }
        if event_seq is not None:
            result["event_seq"] = event_seq
        return result

    def board_claim(
        self,
        *,
        task_id: str | None = None,
        asset_ref: str | None = None,
    ) -> dict[str, Any]:
        card = self._index.claim_task_card(
            self._agent_id,
            task_id=task_id,
            asset_ref=asset_ref,
        )
        if card is None:
            reason = "no_ready_task"
            message = "当前没有依赖已满足且处于 todo 状态的可认领任务卡"
            if task_id is not None:
                existing = self._index.get_task_card(task_id)
                if existing is None:
                    reason = "not_found"
                    message = f"任务卡 {task_id!r} 不存在"
                elif existing["status"] != "todo":
                    reason = "already_claimed_or_closed"
                    message = (
                        f"任务卡 {task_id!r} 当前状态为 {existing['status']!r}"
                        f"(owner={existing['owner_agent_id']!r}),无法认领"
                    )
                else:
                    unmet = self._index.unmet_task_dependencies(task_id)
                    reason = "unmet_dependencies"
                    message = f"任务卡 {task_id!r} 存在未完成前置依赖: {unmet}"
            return {
                "claimed": False,
                "task_id": task_id,
                "card": None,
                "reason": reason,
                "message": message,
            }
        event_payload = {
            "task_id": card["id"],
            "title": card["title"],
            "status": card["status"],
            "priority": card["priority"],
            "asset_ref": card["asset_ref"],
            "owner_agent_id": card["owner_agent_id"],
        }
        event_seq = self._emit_board_event("task_claimed", event_payload)
        self._record_audit("board_claim", event_payload)
        result: dict[str, Any] = {
            "claimed": True,
            "task_id": card["id"],
            "status": card["status"],
            "owner_agent_id": card["owner_agent_id"],
            "card": card,
        }
        if event_seq is not None:
            result["event_seq"] = event_seq
        return result

    def board_update(
        self,
        task_id: str,
        *,
        status: str | None = None,
        title: str | None = None,
        asset_ref: Any = _UNSET,
        priority: int | None = None,
        depends_on: Sequence[str] | None = None,
        add_finding_refs: Sequence[str] | None = None,
        add_evidence_refs: Sequence[str] | None = None,
        note: Any = _UNSET,
        release: bool = False,
    ) -> dict[str, Any]:
        update_kwargs: dict[str, Any] = {
            "status": status,
            "title": title,
            "priority": priority,
            "depends_on": depends_on,
            "add_finding_refs": add_finding_refs,
            "add_evidence_refs": add_evidence_refs,
            "actor_agent_id": self._agent_id,
            "operator_override": False,
        }
        if asset_ref is not _UNSET:
            update_kwargs["asset_ref"] = asset_ref
        if note is not _UNSET:
            update_kwargs["note"] = note
        if release:
            update_kwargs["owner_agent_id"] = None
        card = self._index.update_task_card(task_id, **update_kwargs)
        event_kind = _event_kind_for_update(card)
        event_payload = {
            "task_id": card["id"],
            "title": card["title"],
            "status": card["status"],
            "priority": card["priority"],
            "asset_ref": card["asset_ref"],
            "owner_agent_id": card["owner_agent_id"],
            "finding_refs": card["finding_refs"],
            "evidence_refs": card["evidence_refs"],
            "note": card["note"],
        }
        event_seq = self._emit_board_event(event_kind, event_payload)
        self._record_audit("board_update", {"event_kind": event_kind, **event_payload})
        result: dict[str, Any] = {
            "updated": True,
            "task_id": card["id"],
            "status": card["status"],
            "owner_agent_id": card["owner_agent_id"],
            "card": card,
        }
        if event_seq is not None:
            result["event_seq"] = event_seq
        return result

    def board_list(
        self,
        *,
        status: str | None = None,
        owner_agent_id: str | None = None,
        asset_ref: str | None = None,
        ready_only: bool = False,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        cards = self._index.list_task_cards(
            status=status,
            owner_agent_id=owner_agent_id,
            asset_ref=asset_ref,
            ready_only=bool(ready_only),
            limit=limit,
            offset=offset,
        )
        return {
            "cards": cards,
            "count": len(cards),
            "ready_only": bool(ready_only),
        }

    # ---------- 操作员双向协作接口(供 TUI / CLI 控制面调用,不对 LLM 开放) ----------

    def operator_create(
        self,
        title: str,
        *,
        operator: str = "operator",
        asset_ref: str | None = None,
        priority: int = DEFAULT_TASK_PRIORITY,
        owner_agent_id: str | None = None,
        depends_on: Sequence[str] | None = None,
        note: str | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        actor = str(operator or "operator").strip() or "operator"
        card = self._index.create_task_card(
            title,
            task_id=task_id,
            asset_ref=asset_ref,
            priority=priority,
            owner_agent_id=owner_agent_id,
            depends_on=depends_on,
            note=note,
            created_by=actor,
        )
        event_payload = {
            "task_id": card["id"],
            "title": card["title"],
            "status": card["status"],
            "priority": card["priority"],
            "asset_ref": card["asset_ref"],
            "owner_agent_id": card["owner_agent_id"],
            "created_by": actor,
            "operator": actor,
        }
        event_seq = self._emit_board_event(
            "task_created", event_payload, agent_id="operator"
        )
        self._record_audit("operator_create", event_payload, agent_id="operator")
        result: dict[str, Any] = {
            "created": True,
            "task_id": card["id"],
            "status": card["status"],
            "card": card,
        }
        if event_seq is not None:
            result["event_seq"] = event_seq
        return result

    def operator_update(
        self,
        task_id: str,
        *,
        operator: str = "operator",
        status: str | None = None,
        title: str | None = None,
        asset_ref: Any = _UNSET,
        priority: int | None = None,
        owner_agent_id: Any = _UNSET,
        depends_on: Sequence[str] | None = None,
        note: Any = _UNSET,
    ) -> dict[str, Any]:
        actor = str(operator or "operator").strip() or "operator"
        existing = self._index.get_task_card(task_id)
        prev_owner = existing["owner_agent_id"] if existing is not None else None
        update_kwargs: dict[str, Any] = {
            "status": status,
            "title": title,
            "priority": priority,
            "depends_on": depends_on,
            "actor_agent_id": actor,
            "operator_override": True,
        }
        if asset_ref is not _UNSET:
            update_kwargs["asset_ref"] = asset_ref
        if owner_agent_id is not _UNSET:
            update_kwargs["owner_agent_id"] = owner_agent_id
        if note is not _UNSET:
            update_kwargs["note"] = note
        card = self._index.update_task_card(task_id, **update_kwargs)
        event_kind = _event_kind_for_update(
            card, previous_owner=prev_owner, operator_override=True
        )
        event_payload = {
            "task_id": card["id"],
            "title": card["title"],
            "status": card["status"],
            "priority": card["priority"],
            "asset_ref": card["asset_ref"],
            "owner_agent_id": card["owner_agent_id"],
            "previous_owner_agent_id": prev_owner,
            "note": card["note"],
            "operator": actor,
            "operator_override": True,
        }
        event_seq = self._emit_board_event(
            event_kind, event_payload, agent_id="operator"
        )
        self._record_audit(
            "operator_update",
            {"event_kind": event_kind, **event_payload},
            agent_id="operator",
        )
        result: dict[str, Any] = {
            "updated": True,
            "task_id": card["id"],
            "status": card["status"],
            "owner_agent_id": card["owner_agent_id"],
            "card": card,
        }
        if event_seq is not None:
            result["event_seq"] = event_seq
        return result
