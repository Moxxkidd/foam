"""任务发现、CLI/TUI 共享恢复 preflight 与只读结果加载(R15)。

- R15-A:有界只读任务发现(:func:`discover_tasks`),复用 R13 :func:`collect_status`,
  绝不递归扫家目录,绝不创建或修改目录/锁/索引。
- R15-B:CLI 与 TUI 共用无终端副作用的 :func:`prepare_resume` 与
  :func:`validate_tui_workdir_args`,统一 ``--workdir`` 为精确 engagement 目录。
- R15-C:只读结果快照(:func:`load_task_result_ro`),凭证仅输出掩码、严格零写入。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from foam.agent.prompts import render_scope_section
from foam.diagnostics import StatusResult, collect_status
from foam.evidence import EXTERNAL_ANCHOR_NOTE
from foam.findings import query_findings_ro
from foam.guard.host_binding import extract_scope_hosts
from foam.guard.network_helper import BoundaryError
from foam.guard.scope import Scope, parse_scope
from foam.replay import (
    build_resume_briefing,
    chain_errors,
    find_chain_break,
    format_timeline,
    read_records,
    recover_host_bindings_record,
    recover_objective,
    recover_scope_record,
    recover_target_record,
)
from foam.state.files import (
    DEFAULT_ENGAGEMENTS_DIR,
    Engagement,
    EngagementLock,
    EngagementLockedError,
    acquire_engagement_lock,
)

#: resume 简报默认携带最近 N 轮(CLI 与 TUI 共用同一默认值)。
DEFAULT_RECENT_ROUNDS = 5

#: R15-AC07:恢复运行与只读查看均需明确告知旧 PTY/后台 job 已不复存在。
PRIOR_SESSIONS_GONE_NOTE = (
    "恢复说明:旧进程的 PTY 会话与后台 job 已不存在"
    "(已随上次进程结束而不复存在,不显示假在线);如需交互或后台任务请重新建立。"
)

_ENGAGEMENT_MARKERS = ("engagement.json", "audit.jsonl", "index.sqlite")
_HOME_SCAN_WARNING = (
    "安全边界拒绝:禁止扫描家目录或其文件系统根目录,"
    "请传入显式工作目录(--workdir 或 --workdir-parent)"
)


# ---------------------------------------------------------------------------
# R15-A: 有界只读任务发现
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskEntry:
    """单个发现到的任务摘要(只读,来自 R13 StatusResult)。"""

    root: Path
    name: str
    status: StatusResult | None
    corrupt: bool
    diagnostic: str
    last_activity_at: str

    @property
    def run_state(self) -> str:
        return self.status.run_state if self.status is not None else "unknown"

    @property
    def liveness(self) -> str:
        return self.status.liveness if self.status is not None else "unknown"

    @property
    def guard_mode(self) -> str | None:
        return self.status.guard_mode if self.status is not None else None

    @property
    def objective(self) -> str:
        if self.status is not None and self.status.objective:
            return self.status.objective
        return ""

    @property
    def targets(self) -> tuple[str, ...]:
        if self.status is not None and self.status.targets:
            return tuple(self.status.targets)
        return ()

    @property
    def scope(self) -> dict[str, Any] | None:
        return self.status.scope if self.status is not None else None

    @property
    def counts(self) -> dict[str, int | None]:
        if self.status is not None:
            return dict(self.status.counts)
        return {"vulns": None, "creds": None, "loot": None}

    @property
    def lock_held(self) -> bool | None:
        if self.status is None:
            return None
        lock_info = self.status.details.get("lock") or {}
        if lock_info.get("supported"):
            return lock_info.get("held")
        return None

    @property
    def is_running_hint(self) -> bool:
        return bool(self.lock_held) or self.liveness == "alive"


@dataclass(frozen=True)
class TaskDiscoveryResult:
    """只读任务扫描结果(有界深度,带单条诊断与拒绝告警)。"""

    roots_scanned: tuple[Path, ...]
    entries: tuple[TaskEntry, ...]
    warnings: tuple[str, ...] = ()


def _is_disallowed_scan_root(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    if resolved.parent == resolved:
        return True
    try:
        home = Path.home().resolve()
    except OSError:
        return False
    return resolved == home


def _has_engagement_marker(path: Path) -> tuple[bool, str | None]:
    for name in _ENGAGEMENT_MARKERS:
        candidate = path / name
        try:
            if candidate.exists() or candidate.is_symlink():
                return True, None
        except OSError as exc:
            return True, f"目录不可读:{exc}"
    return False, None


def inspect_task_entry(
    root: Path, *, access_error: str | None = None
) -> TaskEntry:
    """仅只读检查单个 engagement 目录并返回摘要(绝不打开写句柄或建锁)。"""
    try:
        status = collect_status(root)
    except OSError as exc:
        return TaskEntry(
            root=root,
            name=root.name or str(root),
            status=None,
            corrupt=True,
            diagnostic=f"目录读取失败:{exc}",
            last_activity_at="",
        )

    details = status.details
    meta_error = details.get("meta_error")
    tail_error = details.get("tail_error")
    try:
        has_audit = (root / "audit.jsonl").is_file()
    except OSError as exc:
        has_audit = False
        access_error = access_error or f"audit.jsonl 不可读:{exc}"

    corrupt = False
    diagnostic = ""
    if meta_error:
        corrupt = True
        diagnostic = f"元数据损坏:{meta_error}"
    elif tail_error:
        corrupt = True
        diagnostic = f"审计链损坏:{tail_error}"
    elif access_error:
        corrupt = True
        diagnostic = access_error
    elif not has_audit:
        corrupt = True
        diagnostic = "缺少 audit.jsonl(不可恢复)"
    elif status.liveness == "unknown":
        diagnostic = "心跳/活性未知(未锁定)"

    last_at = ""
    if status.last_activity and status.last_activity.get("at"):
        last_at = str(status.last_activity["at"])
    elif status.created_at:
        last_at = status.created_at

    return TaskEntry(
        root=root,
        name=root.name or str(root),
        status=status,
        corrupt=corrupt,
        diagnostic=diagnostic,
        last_activity_at=last_at,
    )


def discover_tasks(
    roots: Sequence[str | Path], *, max_entries: int = 200
) -> TaskDiscoveryResult:
    """仅扫描显式配置根目录的深度 ≤1 子目录;绝不递归、绝不扫 $HOME。"""
    scanned: list[Path] = []
    entries: list[TaskEntry] = []
    warnings: list[str] = []
    seen_roots: set[Path] = set()
    seen_entries: set[Path] = set()

    for raw_root in roots:
        if not raw_root:
            continue
        root = Path(raw_root)
        if _is_disallowed_scan_root(root):
            warnings.append(f"{_HOME_SCAN_WARNING}: {root}")
            continue
        try:
            resolved_root = root.resolve()
        except OSError as exc:
            warnings.append(f"目录路径不可解析 {root}: {exc}")
            continue
        if resolved_root in seen_roots:
            continue
        seen_roots.add(resolved_root)

        try:
            if not root.is_dir():
                continue
        except OSError as exc:
            warnings.append(f"目录不可访问 {root}: {exc}")
            continue

        scanned.append(root)
        is_self, self_err = _has_engagement_marker(root)
        if is_self:
            if resolved_root not in seen_entries:
                seen_entries.add(resolved_root)
                entries.append(inspect_task_entry(root, access_error=self_err))
                if len(entries) >= max_entries:
                    break
            continue

        try:
            with os.scandir(root) as it:
                candidates = list(it)
        except OSError as exc:
            warnings.append(f"目录读取失败 {root}: {exc}")
            continue

        for item in sorted(candidates, key=lambda d: d.name):
            try:
                if not item.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            child = Path(item.path)
            is_eng, child_err = _has_engagement_marker(child)
            if not is_eng:
                continue
            try:
                resolved_child = child.resolve()
            except OSError:
                resolved_child = child
            if resolved_child in seen_entries:
                continue
            seen_entries.add(resolved_child)
            entries.append(inspect_task_entry(child, access_error=child_err))
            if len(entries) >= max_entries:
                break
        if len(entries) >= max_entries:
            break

    entries.sort(
        key=lambda e: (e.last_activity_at, e.name),
        reverse=True,
    )
    return TaskDiscoveryResult(
        roots_scanned=tuple(scanned),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# R15-B: CLI/TUI 共享恢复 preflight 与 --workdir 语义校验
# ---------------------------------------------------------------------------


def scope_from_cidr_targets(
    targets: Sequence[str],
) -> tuple[Scope, str, bytes, str]:
    """protected 无 --scope 时,要求 targets 全为 IP/CIDR 并编译边界(fail-closed)。"""
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        raise ValueError(
            "protected 模式必须通过 --scope/--scope-text 或 IP/CIDR 类型的 -t/--target "
            "指定网络边界;拒绝启动且不回退 legacy"
        )
    cidr_lines: list[str] = []
    for item in cleaned:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(
                f"protected 模式仅接受 IP/CIDR 边界,无法将目标 {item!r} 转为 CIDR;"
                "请改用 --scope 指定 CIDR 文件或改用 default(legacy)模式,不回退 legacy"
            ) from None
        cidr_lines.append(str(net))
    canonical_text = "\n".join(cidr_lines) + "\n"
    data = canonical_text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return parse_scope(canonical_text), "<targets>", data, digest


def scope_from_protected_targets(
    targets: Sequence[str],
) -> tuple[Scope, str, bytes, str]:
    """protected 无 --scope 时,从 -t/--target 编译 IP/CIDR、精确主机名或精确 URL 边界。

    严禁通配域、localhost、非法主机名或禁止 IP；非法输入 fail-closed 且不回退 legacy。
    """
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        raise ValueError(
            "protected 模式必须通过 --scope/--scope-text 或 -t/--target "
            "指定授权目标(IP/CIDR、精确主机名或精确 URL);拒绝启动且不回退 legacy"
        )
    rule_lines: list[str] = []
    for item in cleaned:
        if "\n" in item or "\r" in item or item.startswith("#"):
            raise ValueError(
                f"protected 模式拒绝非法目标声明 {item!r};拒绝启动且不回退 legacy"
            )
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            try:
                single = parse_scope(item)
            except ValueError as exc:
                raise ValueError(
                    f"protected 模式无法解析目标 {item!r}: {exc};不回退 legacy"
                ) from None
            if len(single.rules) != 1:
                raise ValueError(
                    f"protected 模式无法识别目标 {item!r};拒绝启动且不回退 legacy"
                ) from None
            try:
                extract_scope_hosts(single)
            except BoundaryError as exc:
                raise ValueError(f"{exc};不回退 legacy") from None
            rule_lines.append(single.rules[0])
        else:
            rule_lines.append(str(net))
    canonical_text = "\n".join(rule_lines) + "\n"
    full_scope = parse_scope(canonical_text)
    try:
        extract_scope_hosts(full_scope)
    except BoundaryError as exc:
        raise ValueError(f"{exc};不回退 legacy") from None
    data = canonical_text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return full_scope, "<targets>", data, digest


def resolve_resume_objective(
    objective_override: str | None,
    meta: dict[str, Any],
    records: list[dict[str, Any]],
) -> str | None:
    """objective 恢复顺序:显式覆盖 > engagement.json > 审计链 run_started。"""
    if objective_override:
        return objective_override
    if meta.get("objective"):
        return str(meta["objective"])
    return recover_objective(records)


def resolve_resume_scope(
    *,
    scope_arg: str | None,
    execution_mode: str,
    meta: dict[str, Any],
    records: list[dict[str, Any]],
) -> tuple[Scope | None, str | None, bytes | None, str | None]:
    """scope 恢复:--scope > engagement.json(sha256 对账) > 审计链(摘要对账)
    > target_only(仅当显式为无 scope 的 Target 模式且非 protected 时放行)。
    """
    if scope_arg:
        data = Path(scope_arg).read_bytes()
        scope = parse_scope(data.decode("utf-8"))
        return scope, str(scope_arg), data, hashlib.sha256(data).hexdigest()

    scope_meta = meta.get("scope")
    if scope_meta:
        path = Path(scope_meta["path"])
        if not path.is_file():
            raise ValueError(
                f"engagement.json 记录的 scope 文件不存在:{path};"
                "请用 --scope 显式指定(将重新记审计)"
            )
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != scope_meta.get("sha256"):
            raise ValueError(
                f"scope 文件 {path} 与 engagement.json 记录的 sha256 不符"
                "(文件已变更);如确为重新授权,请用 --scope 显式指定"
            )
        return parse_scope(data.decode("utf-8")), str(path), data, digest

    record = recover_scope_record(records)
    if record is None:
        target_rec = recover_target_record(records)
        is_target_only = (
            meta.get("guard_mode") == "target_only" or target_rec is not None
        )
        if is_target_only:
            targets = list(
                meta.get("targets") or (target_rec or {}).get("targets") or []
            )
            if execution_mode == "protected":
                return scope_from_protected_targets(targets)
            return None, None, None, None
        raise ValueError(
            "无法确定 scope:无 engagement.json 记录且审计链无 scope 记录"
            "(链上回退兼容 scope_loaded/scope_confirmed/scope_updated);"
            "请用 --scope 显式指定"
        )
    path = Path(str(record.get("source") or ""))
    if not path.is_file():
        raise ValueError(f"审计链记录的 scope 文件不存在:{path};请用 --scope 显式指定")
    data = path.read_bytes()
    scope = parse_scope(data.decode("utf-8"))
    summary = scope.summary()
    mismatched = [
        key
        for key in ("cidrs", "hosts", "wildcards", "url_prefixes")
        if summary[key] != list(record.get(key) or [])
    ]
    if mismatched:
        raise ValueError(
            f"scope 文件 {path} 的解析结果与审计链记录不符(字段 {mismatched});"
            "如确为重新授权,请用 --scope 显式指定"
        )
    return scope, str(path), data, hashlib.sha256(data).hexdigest()


class ResumePreflightError(Exception):
    """共享 resume preflight 失败(无终端副作用,携带 CLI 退出码与语义分类)。"""

    def __init__(
        self,
        message: str,
        *,
        exit_code: int = 2,
        code: str = "usage",
        details: Sequence[str] = (),
    ) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.code = code
        self.details = tuple(details)


@dataclass(frozen=True)
class ResumeRequest:
    """CLI 与 TUI 共用的恢复请求契约。"""

    engagement_dir: str | Path
    scope: str | None = None
    objective: str | None = None
    execution_mode: str = "legacy"
    recent_rounds: int = DEFAULT_RECENT_ROUNDS


@dataclass
class ResumePlan:
    """共享恢复 preflight 产物(调用方持 lock 直至 close_run 释放)。"""

    engagement: Engagement
    lock: EngagementLock
    scope: Scope | None
    scope_source: str | None
    scope_bytes: bytes | None
    scope_digest: str | None
    guard_mode: str
    scope_frozen_via_nl: bool
    objective: str
    briefing: str
    records: list[dict[str, Any]]
    record_count: int
    targets: list[str]
    instruction: str
    recent_rounds: int
    prior_sessions_note: str = PRIOR_SESSIONS_GONE_NOTE
    prior_host_bindings: dict[str, Any] | None = None


def prepare_resume(request: ResumeRequest) -> ResumePlan:
    """无终端副作用的共享恢复前置(CLI resume 与 TUI 恢复唯一真源)。

    任何失败都会释放已获取的单写者锁并关闭 Engagement,再抛
    :class:`ResumePreflightError`。
    """
    root = Path(request.engagement_dir)
    if not root.is_dir():
        raise ResumePreflightError(
            f"engagement 目录不存在:{root}", exit_code=2, code="missing_dir"
        )
    audit_path = root / "audit.jsonl"
    if not audit_path.is_file():
        raise ResumePreflightError(
            f"缺 audit.jsonl:{root} 不是可恢复的 engagement 目录"
            "(审计链是 resume 的唯一可信史;缺它无法恢复)",
            exit_code=2,
            code="missing_audit",
        )

    problems = chain_errors(audit_path)
    if problems:
        brk = find_chain_break(audit_path)
        raise ResumePreflightError(
            "审计链校验未通过,拒绝 resume(完整性存疑的历史不能作为恢复基准):",
            exit_code=1,
            code="chain_broken",
            details=(
                f"  {brk.describe() if brk else problems[0]}",
                "  可用 `replay` 子命令查看断点前的记录。",
            ),
        )
    records = read_records(audit_path)

    engagement: Engagement | None = None
    lock: EngagementLock | None = None

    def _abort(err: ResumePreflightError) -> ResumePreflightError:
        if lock is not None:
            lock.release()
        if engagement is not None:
            engagement.close()
        return err

    meta: dict[str, Any] = {}
    metadata_path = root / "engagement.json"
    if metadata_path.is_file():
        try:
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ResumePreflightError(
                f"engagement.json 无法解析:{exc}", exit_code=2, code="corrupt_meta"
            ) from None
        if not isinstance(meta, dict):
            raise ResumePreflightError(
                "engagement.json 顶层不是对象", exit_code=2, code="corrupt_meta"
            )
        engagement = Engagement.open(root)
        layout_problems = engagement.validate()
        if layout_problems:
            raise _abort(
                ResumePreflightError(
                    "engagement 目录不完整:" + ";".join(layout_problems),
                    exit_code=2,
                    code="invalid_layout",
                )
            )
        try:
            lock = acquire_engagement_lock(engagement.paths.root)
        except EngagementLockedError as exc:
            raise _abort(
                ResumePreflightError(
                    f"{exc};并发写会破坏审计链与元数据,已拒绝。"
                    "请确认没有其他 run/resume 进程在跑该目录后重试",
                    exit_code=2,
                    code="locked",
                )
            ) from None
        try:
            meta = engagement.reconcile_with_chain(records)
        except ValueError as exc:
            raise _abort(
                ResumePreflightError(
                    str(exc), exit_code=1, code="reconcile_failed"
                )
            ) from None

    objective = resolve_resume_objective(request.objective, meta, records)
    if not objective:
        raise _abort(
            ResumePreflightError(
                "无法确定 objective(无 engagement.json 且审计链无 "
                "run_started);请用 --objective 显式给出",
                exit_code=2,
                code="missing_objective",
            )
        )
    try:
        scope, scope_source, scope_bytes, scope_digest = resolve_resume_scope(
            scope_arg=request.scope,
            execution_mode=request.execution_mode,
            meta=meta,
            records=records,
        )
    except (OSError, ValueError) as exc:
        raise _abort(
            ResumePreflightError(
                f"scope 恢复失败: {exc}", exit_code=2, code="scope_drift"
            )
        ) from None

    if engagement is None:
        try:
            engagement = Engagement.create(
                base_dir=root.parent if str(root.parent) else Path("."),
                objective=objective,
                scope_path=scope_source,
                engagement_id=root.name,
                scope_bytes=scope_bytes,
            )
        except (OSError, ValueError) as exc:
            raise _abort(
                ResumePreflightError(
                    f"legacy 目录修复失败: {exc}",
                    exit_code=2,
                    code="legacy_repair_failed",
                )
            ) from None
        try:
            lock = acquire_engagement_lock(engagement.paths.root)
        except EngagementLockedError as exc:
            raise _abort(
                ResumePreflightError(
                    f"{exc};并发写会破坏审计链与元数据,已拒绝。"
                    "请确认没有其他 run/resume 进程在跑该目录后重试",
                    exit_code=2,
                    code="locked",
                )
            ) from None
    else:
        engagement.backup_pre_r02()

    if lock is None:
        raise RuntimeError("单写者锁未获取")
    try:
        engagement.mark_active()
        if (
            scope is not None
            and scope_source is not None
            and scope_digest is not None
        ):
            engagement.update_scope_section(
                render_scope_section(
                    scope.rules,
                    source=scope_source,
                    sha256=scope_digest,
                    frozen_at=datetime.now(UTC).isoformat(timespec="seconds"),
                )
            )
        target_rec = recover_target_record(records)
        meta_after = engagement.metadata()
        targets = list(
            meta_after.get("targets") or (target_rec or {}).get("targets") or []
        )
        instruction = str(
            meta_after.get("instruction")
            or (target_rec or {}).get("instruction")
            or ""
        )
        scope_rec = recover_scope_record(records)
        scope_frozen_via_nl = (
            request.scope is None
            and scope is not None
            and (scope_rec or {}).get("source") == "nl"
        )
        briefing = build_resume_briefing(records, recent_rounds=request.recent_rounds)
        prior_host_bindings = recover_host_bindings_record(records)
        return ResumePlan(
            engagement=engagement,
            lock=lock,
            scope=scope,
            scope_source=scope_source,
            scope_bytes=scope_bytes,
            scope_digest=scope_digest,
            guard_mode="scope_guard" if scope is not None else "target_only",
            scope_frozen_via_nl=scope_frozen_via_nl,
            objective=objective,
            briefing=briefing,
            records=records,
            record_count=len(records),
            targets=targets,
            instruction=instruction,
            recent_rounds=request.recent_rounds,
            prior_host_bindings=prior_host_bindings,
        )
    except Exception as exc:
        raise _abort(
            ResumePreflightError(
                f"恢复准备失败:{exc}", exit_code=1, code="prepare_failed"
            )
        ) from exc


def validate_workdir_pair(
    workdir: str | Path | None, workdir_parent: str | Path | None
) -> None:
    """校验 --workdir 与 --workdir-parent 不得互斥共用或指向非目录。"""
    if workdir is not None and workdir_parent is not None:
        raise ValueError(
            "--workdir 与 --workdir-parent 不能同时指定;"
            "精确任务目录请用 --workdir,多任务父目录请用 --workdir-parent"
        )
    if workdir_parent is not None:
        parent = Path(workdir_parent)
        if parent.exists() and not parent.is_dir():
            raise ValueError(f"--workdir-parent 指向的不是目录:{parent}")


def validate_tui_workdir_args(
    workdir: str | Path | None, workdir_parent: str | Path | None
) -> tuple[Path | None, Path]:
    """统一 TUI 的 --workdir(精确目录)与 --workdir-parent(父目录)参数。

    对传入已有父目录的旧 TUI `--workdir` 用法给出明确中文迁移提示,绝不悄悄换路径。
    返回 ``(exact_workdir, engagements_parent_dir)``。
    """
    validate_workdir_pair(workdir, workdir_parent)
    if workdir_parent is not None:
        return None, Path(workdir_parent)
    if workdir is not None:
        path = Path(workdir)
        if path.exists() and not path.is_dir():
            raise ValueError(f"--workdir 指向的不是目录:{path}")
        if path.is_dir():
            is_self_eng = (path / "engagement.json").exists() or (
                path / "audit.jsonl"
            ).exists()
            if not is_self_eng:
                has_child_eng = False
                try:
                    with os.scandir(path) as it:
                        for entry in it:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                            child = Path(entry.path)
                            if (child / "engagement.json").exists() or (
                                child / "audit.jsonl"
                            ).exists():
                                has_child_eng = True
                                break
                except OSError:
                    has_child_eng = False
                if has_child_eng or path.name == DEFAULT_ENGAGEMENTS_DIR.name:
                    raise ValueError(
                        f"迁移提示:--workdir 现已统一为精确 engagement 目录"
                        f"(当前传入 {path} 为旧式父目录用法,已拒绝且未修改目录);"
                        f"请改用 `--workdir-parent {path}` 或 "
                        f"`--workdir {path}/<任务目录名>`"
                    )
        parent = path.parent if str(path.parent) else Path(".")
        return path, parent
    return None, DEFAULT_ENGAGEMENTS_DIR


# ---------------------------------------------------------------------------
# R15-C: 只读结果加载器(零写锁/零写入/凭证脱敏)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskResultSnapshot:
    """engagement 只读结果页快照(严格零副作用)。"""

    root: Path
    status: StatusResult
    chain_state: str
    chain_detail: str
    record_count: int
    anchor_note: str = EXTERNAL_ANCHOR_NOTE
    hosts: tuple[dict[str, Any], ...] = ()
    vulns: tuple[dict[str, Any], ...] = ()
    creds: tuple[dict[str, Any], ...] = ()
    loot: tuple[dict[str, Any], ...] = ()
    category_totals: dict[str, int] = field(default_factory=dict)
    verification_summary: dict[str, dict[str, int]] = field(default_factory=dict)
    index_available: bool = False
    summary_name: str = ""
    summary_text: str = ""
    notes_text: str = ""
    timeline_lines: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    prior_sessions_note: str = PRIOR_SESSIONS_GONE_NOTE


def _truncate_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...(已截断,共 {len(text)} 字符)"


def load_task_result_ro(
    root: str | Path, *, max_timeline: int = 40, max_text_chars: int = 12000
) -> TaskResultSnapshot:
    """严格只读加载 engagement 结果:统一复用 R17 只读查询底座,零写入/零写锁。"""
    eng_root = Path(root)
    status = collect_status(eng_root)
    warnings: list[str] = []

    records: list[dict[str, Any]] = []
    audit_path = eng_root / "audit.jsonl"
    if not audit_path.is_file():
        chain_state = "missing"
        chain_detail = "缺少 audit.jsonl(无审计链)"
    else:
        try:
            problems = chain_errors(audit_path)
            records = read_records(audit_path)
            if problems:
                brk = find_chain_break(audit_path)
                chain_state = "broken"
                chain_detail = brk.describe() if brk else problems[0]
            else:
                chain_state = "valid"
                chain_detail = f"审计链完整({len(records)} 条)"
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            chain_state = "unreadable"
            chain_detail = f"审计链不可读:{exc}"
            warnings.append(chain_detail)

    timeline_lines: list[str] = []
    if records:
        try:
            timeline_lines = format_timeline(records)[-max_timeline:]
        except (ValueError, KeyError, TypeError) as exc:
            warnings.append(f"时间线渲染失败:{exc}")

    # R17-A 反向收口:统一消费 foam.findings.query_findings_ro,去除重复手写 SQL
    vulns_page = query_findings_ro(eng_root, category="vulns", limit=100, offset=0)
    index_available = vulns_page.index_available
    hosts: list[dict[str, Any]] = []
    vulns: list[dict[str, Any]] = []
    creds: list[dict[str, Any]] = []
    loot: list[dict[str, Any]] = []
    category_totals = dict(vulns_page.category_totals)
    verification_summary: dict[str, dict[str, int]] = {}
    if index_available:
        hosts_page = query_findings_ro(eng_root, category="hosts", limit=100, offset=0)
        creds_page = query_findings_ro(eng_root, category="creds", limit=100, offset=0)
        loot_page = query_findings_ro(eng_root, category="loot", limit=100, offset=0)
        hosts = [dict(item.raw) for item in hosts_page.items]
        vulns = [dict(item.raw) for item in vulns_page.items]
        creds = [dict(item.raw) for item in creds_page.items]
        loot = [dict(item.raw) for item in loot_page.items]
        verification_summary = {
            "vulns": dict(vulns_page.verification_breakdown),
            "creds": dict(creds_page.verification_breakdown),
        }
        for page in (vulns_page, hosts_page, creds_page, loot_page):
            for warn in page.warnings:
                if warn not in warnings:
                    warnings.append(warn)
    else:
        for warn in vulns_page.warnings:
            if "只读索引不可用" not in warn and warn not in warnings:
                warnings.append(warn)

    summary_name = ""
    summary_text = ""
    evidence_dir = eng_root / "evidence"
    try:
        if evidence_dir.is_dir():
            summaries = sorted(evidence_dir.glob("summary-*.md"))
            if summaries:
                latest = summaries[-1]
                summary_name = latest.name
                summary_text = _truncate_text(
                    latest.read_text(encoding="utf-8"), max_text_chars
                )
    except (OSError, UnicodeError) as exc:
        warnings.append(f"结项摘要读取失败:{exc}")

    notes_text = ""
    progress_md = eng_root / "ENGAGEMENT.md"
    try:
        if progress_md.is_file():
            notes_text = _truncate_text(
                progress_md.read_text(encoding="utf-8"), max_text_chars
            )
    except (OSError, UnicodeError) as exc:
        warnings.append(f"ENGAGEMENT.md 读取失败:{exc}")

    return TaskResultSnapshot(
        root=eng_root,
        status=status,
        chain_state=chain_state,
        chain_detail=chain_detail,
        record_count=len(records),
        hosts=tuple(hosts),
        vulns=tuple(vulns),
        creds=tuple(creds),
        loot=tuple(loot),
        category_totals=category_totals,
        verification_summary=verification_summary,
        index_available=index_available,
        summary_name=summary_name,
        summary_text=summary_text,
        notes_text=notes_text,
        timeline_lines=tuple(timeline_lines),
        warnings=tuple(warnings),
        prior_sessions_note=PRIOR_SESSIONS_GONE_NOTE,
    )
