"""R22-A 可重建靶场配置加载、授权隔离网前检、有界健康检查与本次资源清理。

边界说明：
- 绝不凭空编造镜像 digest；未实机拉取时保持 ``image_digest=None``，仅接受经环境变量
  或参数注入的合法 ``sha256:<64hex>``。
- 严格校验所有目标与 scope 规则均落在授权隔离网段内（回环 / RFC1918 / ULA / 本地
  ``*.lab.local``），拒绝一切公网 IP、超网与第三方在线靶场域名。
- 拒绝在 ``protected_compatible=False`` 场景下启动 ``protected``，绝不静默降级。
- 清理仅按 ``foam.e2e.run=<run_id>`` 标签移除本次 run 创建的容器与网络，并核查残留。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from foam.guard.scope import parse_scope, target_in_scope

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCENARIOS_PATH = REPO_ROOT / "docs" / "e2e" / "scenarios.json"
RUN_LABEL_KEY = "foam.e2e.run"
SCENARIO_LABEL_KEY = "foam.e2e.scenario"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_DOCKER_CLI_TIMEOUT = 15.0

_ISOLATED_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_TEST_NET_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_ISOLATED_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)
_LOCAL_HOSTNAMES = frozenset({"localhost"})
_LOCAL_SUFFIXES = (".lab.local", ".testlab.local", ".localdomain")

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]
ProbeFn = Callable[[str, int, float], bool]


class LabPreflightError(ValueError):
    """靶场前置校验失败（隔离网越界、非法 digest、模式不兼容等）。"""


class LabRuntimeError(RuntimeError):
    """靶场容器/网络运行时操作失败。"""


@dataclass(frozen=True)
class HealthCheckSpec:
    kind: str  # "http" | "tcp"
    ports: tuple[int, ...]
    path: str | None
    expected_status: int | None
    timeout_seconds: float
    interval_seconds: float
    max_attempts: int


@dataclass(frozen=True)
class IsolatedNetworkSpec:
    subnet: str
    default_ip: str
    ports: tuple[int, ...]


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    title: str
    image: str
    architectures: tuple[str, ...]
    platform: str | None
    image_digest: str | None
    digest_status: str
    digest_env: str
    docker_tty_interactive: bool
    isolated_network: IsolatedNetworkSpec
    execution_mode: str
    guard_mode: str
    supported_modes: tuple[str, ...]
    protected_compatible: bool
    legacy_only_reason: str | None
    protected_note: str
    healthcheck: HealthCheckSpec
    objective: str
    scope_rules: tuple[str, ...]
    expected_tools: tuple[str, ...]
    generic_path_tools: tuple[str, ...]
    success_criteria: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ImageRef:
    image: str
    digest: str | None
    pinned: bool
    digest_status: str
    reference: str


@dataclass(frozen=True)
class PreflightPlan:
    scenario_id: str
    execution_mode: str
    guard_mode: str
    target_ip: str
    subnet: str
    scope_rules: tuple[str, ...]
    image_ref: ImageRef
    docker_network_cmd: tuple[str, ...]
    docker_run_cmd: tuple[str, ...]
    healthcheck: HealthCheckSpec

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "execution_mode": self.execution_mode,
            "guard_mode": self.guard_mode,
            "target_ip": self.target_ip,
            "subnet": self.subnet,
            "scope_rules": list(self.scope_rules),
            "image": self.image_ref.image,
            "image_reference": self.image_ref.reference,
            "image_digest": self.image_ref.digest,
            "image_pinned": self.image_ref.pinned,
            "digest_status": self.image_ref.digest_status,
            "docker_network_cmd": list(self.docker_network_cmd),
            "docker_run_cmd": list(self.docker_run_cmd),
            "healthcheck": asdict(self.healthcheck),
        }


@dataclass(frozen=True)
class StartedLab:
    scenario_id: str
    run_id: str
    network_name: str
    container_name: str
    target_ip: str
    scope_rules: tuple[str, ...]
    image_ref: ImageRef


@dataclass(frozen=True)
class HealthResult:
    healthy: bool
    attempts: int
    elapsed_seconds: float
    checked_endpoints: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class CleanupReport:
    run_id: str
    removed_containers: tuple[str, ...]
    removed_networks: tuple[str, ...]
    residue: list[str]
    errors: list[str]

    @property
    def clean(self) -> bool:
        return not self.residue and not self.errors


def load_scenarios(
    path: Path | str = DEFAULT_SCENARIOS_PATH,
) -> dict[str, ScenarioSpec]:
    """从 docs/e2e/scenarios.json 加载全部受控靶场场景定义。"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    scenarios: dict[str, ScenarioSpec] = {}
    for entry in raw.get("scenarios", []):
        hc = entry["healthcheck"]
        net = entry["isolated_network"]
        spec = ScenarioSpec(
            scenario_id=str(entry["scenario_id"]),
            title=str(entry["title"]),
            image=str(entry["image"]),
            architectures=tuple(entry["architectures"]),
            platform=entry.get("platform"),
            image_digest=entry.get("image_digest"),
            digest_status=str(entry["digest_status"]),
            digest_env=str(entry["digest_env"]),
            docker_tty_interactive=bool(entry.get("docker_tty_interactive", False)),
            isolated_network=IsolatedNetworkSpec(
                subnet=str(net["subnet"]),
                default_ip=str(net["default_ip"]),
                ports=tuple(int(p) for p in net["ports"]),
            ),
            execution_mode=str(entry["execution_mode"]),
            guard_mode=str(entry["guard_mode"]),
            supported_modes=tuple(entry["supported_modes"]),
            protected_compatible=bool(entry["protected_compatible"]),
            legacy_only_reason=entry.get("legacy_only_reason"),
            protected_note=str(entry.get("protected_note", "")),
            healthcheck=HealthCheckSpec(
                kind=str(hc["kind"]),
                ports=tuple(int(p) for p in hc["ports"]),
                path=hc.get("path"),
                expected_status=hc.get("expected_status"),
                timeout_seconds=float(hc["timeout_seconds"]),
                interval_seconds=float(hc["interval_seconds"]),
                max_attempts=int(hc["max_attempts"]),
            ),
            objective=str(entry["objective"]),
            scope_rules=tuple(entry["scope_rules"]),
            expected_tools=tuple(entry.get("expected_tools", ())),
            generic_path_tools=tuple(entry.get("generic_path_tools", ())),
            success_criteria=dict(entry.get("success_criteria", {})),
        )
        scenarios[spec.scenario_id] = spec
    return scenarios


def resolve_image_ref(
    spec: ScenarioSpec,
    *,
    digest_override: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ImageRef:
    """解析镜像引用；绝不编造 digest，注入值必须严格符合 sha256:<64hex>。"""
    env_map = os.environ if env is None else env
    candidate = digest_override
    if candidate is None:
        env_val = env_map.get(spec.digest_env, "").strip()
        candidate = env_val or spec.image_digest
    if candidate is None:
        return ImageRef(
            image=spec.image,
            digest=None,
            pinned=False,
            digest_status=spec.digest_status,
            reference=spec.image,
        )
    digest = str(candidate).strip()
    if not _DIGEST_RE.fullmatch(digest):
        raise LabPreflightError(
            f"非法镜像 digest（须为 sha256:<64位小写十六进制>）: {digest!r}"
        )
    return ImageRef(
        image=spec.image,
        digest=digest,
        pinned=True,
        digest_status="pinned",
        reference=f"{spec.image}@{digest}",
    )


def _is_isolated_network(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    allow_test_net: bool = False,
) -> bool:
    if isinstance(net, ipaddress.IPv4Network):
        allowed = _ISOLATED_V4_NETS + (_TEST_NET_V4_NETS if allow_test_net else ())
        return any(net.subnet_of(base) for base in allowed)
    return any(net.subnet_of(base) for base in _ISOLATED_V6_NETS)


def _is_isolated_host(host: str, *, allow_test_net: bool = False) -> bool:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or "*" in cleaned:
        return False
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        pass
    else:
        return _is_isolated_network(net, allow_test_net=allow_test_net)
    if cleaned in _LOCAL_HOSTNAMES:
        return True
    return any(cleaned.endswith(suffix) for suffix in _LOCAL_SUFFIXES)


def validate_isolated_targets(
    targets: Sequence[str], *, allow_test_net: bool = False
) -> None:
    """校验所有目标/scope 项严格位于授权隔离网内，拒绝公网 IP 与第三方在线靶场。"""
    if not targets:
        raise LabPreflightError("目标列表为空，拒绝启动靶场")
    for raw in targets:
        item = str(raw).strip()
        if not item:
            raise LabPreflightError("存在空目标项，拒绝启动靶场")
        if item.startswith("*."):
            raise LabPreflightError(f"授权隔离网前检拒绝通配域目标: {item!r}")
        if "://" in item:
            try:
                parsed = urlsplit(item)
                host = parsed.hostname
                _ = parsed.port
            except ValueError as exc:
                raise LabPreflightError(f"目标 URL 非法: {item!r}") from exc
            if not host or not _is_isolated_host(host, allow_test_net=allow_test_net):
                raise LabPreflightError(
                    f"目标不在授权隔离网内（禁止公网或第三方在线靶场）: {item!r}"
                )
            continue
        if not _is_isolated_host(item, allow_test_net=allow_test_net):
            raise LabPreflightError(
                f"目标不在授权隔离网内（禁止公网或第三方在线靶场）: {item!r}"
            )


def _render_scope_rules(spec: ScenarioSpec, target_ip: str) -> tuple[str, ...]:
    return tuple(rule.format(target_ip=target_ip) for rule in spec.scope_rules)


def preflight_scenario(
    spec: ScenarioSpec,
    *,
    execution_mode: str | None = None,
    guard_mode: str | None = None,
    target_ip: str | None = None,
    run_id: str = "preflight",
    digest_override: str | None = None,
    env: Mapping[str, str] | None = None,
    require_pinned_digest: bool = False,
) -> PreflightPlan:
    """启动前校验：执行/护栏模式兼容、隔离网段、scope 覆盖与 digest 校验。"""
    exec_mode = execution_mode or spec.execution_mode
    g_mode = guard_mode or spec.guard_mode
    if exec_mode not in ("legacy", "protected"):
        raise LabPreflightError(f"未知 execution_mode: {exec_mode!r}")
    if g_mode not in ("scope_guard", "target_only"):
        raise LabPreflightError(f"未知 guard_mode: {g_mode!r}")

    if exec_mode == "protected" and not spec.protected_compatible:
        reason = spec.legacy_only_reason or "该场景不支持 protected 模式"
        raise LabPreflightError(
            f"场景 {spec.scenario_id} 拒绝启用 protected（不静默降级 legacy）: {reason}"
        )
    mode_key = f"{exec_mode}:{g_mode}"
    if mode_key not in spec.supported_modes:
        raise LabPreflightError(
            f"场景 {spec.scenario_id} 不支持模式组合 {mode_key!r}，"
            f"受支持组合: {list(spec.supported_modes)}"
        )

    ip_text = target_ip or spec.isolated_network.default_ip
    validate_isolated_targets([spec.isolated_network.subnet, ip_text])

    # protected 模式禁止回环 127.0.0.0/8（容器回环在独立 netns 不可达）
    ip_obj = ipaddress.ip_address(ip_text)
    if exec_mode == "protected" and ip_obj.is_loopback:
        raise LabPreflightError(
            f"protected 模式要求隔离网非回环 CIDR，拒绝回环目标: {ip_text}"
        )

    scope_rules = _render_scope_rules(spec, ip_text)
    validate_isolated_targets(scope_rules)

    # 复用上游 scope 解析与归属判定，确保目标被自身 scope 覆盖
    scope = parse_scope("\n".join(scope_rules))
    if not target_in_scope(ip_text, scope):
        raise LabPreflightError(f"目标 {ip_text} 未被生成的 scope 覆盖: {scope_rules}")

    image_ref = resolve_image_ref(spec, digest_override=digest_override, env=env)
    if require_pinned_digest and not image_ref.pinned:
        raise LabPreflightError(
            f"要求固定镜像 digest，但 {spec.digest_env} 未设置"
            f"（当前状态: {image_ref.digest_status}）"
        )

    safe_run = re.sub(r"[^A-Za-z0-9_.-]+", "-", run_id)
    net_name = f"foam-e2e-{spec.scenario_id}-net-{safe_run}"
    cname = f"foam-e2e-{spec.scenario_id}-{safe_run}"
    label_args = (
        "--label",
        f"{RUN_LABEL_KEY}={run_id}",
        "--label",
        f"{SCENARIO_LABEL_KEY}={spec.scenario_id}",
    )
    net_cmd = (
        "docker",
        "network",
        "create",
        "--subnet",
        spec.isolated_network.subnet,
        *label_args,
        net_name,
    )
    run_cmd: list[str] = ["docker", "run"]
    run_cmd.append("-dit" if spec.docker_tty_interactive else "-d")
    run_cmd.extend(["--name", cname, "--network", net_name, "--ip", ip_text])
    if spec.platform:
        run_cmd.extend(["--platform", spec.platform])
    run_cmd.extend(label_args)
    run_cmd.append(image_ref.reference)

    return PreflightPlan(
        scenario_id=spec.scenario_id,
        execution_mode=exec_mode,
        guard_mode=g_mode,
        target_ip=ip_text,
        subnet=spec.isolated_network.subnet,
        scope_rules=scope_rules,
        image_ref=image_ref,
        docker_network_cmd=net_cmd,
        docker_run_cmd=tuple(run_cmd),
        healthcheck=spec.healthcheck,
    )


def _default_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
    """有界子进程执行（规避陷阱 22：docker daemon 无响应时不无限阻塞）。"""
    try:
        # noqa 说明：cmd 为本模块构造的参数列表，shell=False 且由 timeout 严格设上界。
        proc = subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return 124, "", f"命令超时（>{timeout}s）: {' '.join(cmd)} ({exc})"
    except OSError as exc:
        return 127, "", f"命令执行失败: {exc}"
    return proc.returncode, proc.stdout, proc.stderr


def _default_probe(
    spec: HealthCheckSpec, host: str, port: int, timeout: float
) -> bool:
    if spec.kind == "tcp":
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False
    if spec.kind == "http":
        path = spec.path or "/"
        url = f"http://{host}:{port}{path}"
        # 显式空代理映射，规避陷阱 20 本机死代理拦截隔离网探活
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                expected = spec.expected_status or 200
                return int(getattr(resp, "status", 0)) == expected
        except (urllib.error.URLError, OSError, ValueError):
            return False
    raise LabPreflightError(f"不支持的 healthcheck 类型: {spec.kind!r}")


class LabManager:
    """受控靶场生命周期管理：前检 → 启动 → 有界健康检查 → 按 run_id 精准清理。"""

    def __init__(
        self,
        spec: ScenarioSpec,
        *,
        run_id: str | None = None,
        runner: CommandRunner = _default_runner,
        probe_fn: ProbeFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        docker_timeout: float = _DOCKER_CLI_TIMEOUT,
    ) -> None:
        self.spec = spec
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self._runner = runner
        self._probe_fn = probe_fn
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._docker_timeout = docker_timeout

    def up(
        self,
        *,
        execution_mode: str | None = None,
        guard_mode: str | None = None,
        target_ip: str | None = None,
        digest_override: str | None = None,
        env: Mapping[str, str] | None = None,
        require_pinned_digest: bool = False,
    ) -> StartedLab:
        plan = preflight_scenario(
            self.spec,
            execution_mode=execution_mode,
            guard_mode=guard_mode,
            target_ip=target_ip,
            run_id=self.run_id,
            digest_override=digest_override,
            env=env,
            require_pinned_digest=require_pinned_digest,
        )
        rc, _, err = self._runner(list(plan.docker_network_cmd), self._docker_timeout)
        if rc != 0:
            raise LabRuntimeError(f"创建隔离网络失败 rc={rc}: {err.strip()}")
        rc, _, err = self._runner(list(plan.docker_run_cmd), self._docker_timeout)
        if rc != 0:
            self.down()
            raise LabRuntimeError(f"启动靶场容器失败 rc={rc}: {err.strip()}")

        cname = plan.docker_run_cmd[plan.docker_run_cmd.index("--name") + 1]
        net_name = plan.docker_network_cmd[-1]
        rc, out, err = self._runner(
            [
                "docker",
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                cname,
            ],
            self._docker_timeout,
        )
        actual_ip = out.strip() if rc == 0 and out.strip() else plan.target_ip
        validate_isolated_targets([actual_ip])
        return StartedLab(
            scenario_id=self.spec.scenario_id,
            run_id=self.run_id,
            network_name=net_name,
            container_name=cname,
            target_ip=actual_ip,
            scope_rules=_render_scope_rules(self.spec, actual_ip),
            image_ref=plan.image_ref,
        )

    def wait_healthy(
        self,
        target_ip: str,
        *,
        max_attempts: int | None = None,
        timeout_seconds: float | None = None,
        interval_seconds: float | None = None,
    ) -> HealthResult:
        """有界健康检查：严格受 max_attempts 与 timeout_seconds 双上界约束。"""
        validate_isolated_targets([target_ip])
        hc = self.spec.healthcheck
        limit_attempts = max(1, max_attempts or hc.max_attempts)
        limit_timeout = max(0.1, timeout_seconds or hc.timeout_seconds)
        raw_interval = (
            hc.interval_seconds if interval_seconds is None else interval_seconds
        )
        interval = max(0.0, raw_interval)
        probe = self._probe_fn or (
            lambda host, port, t: _default_probe(hc, host, port, t)
        )

        start = self._monotonic()
        deadline = start + limit_timeout
        checked = tuple(f"{hc.kind}://{target_ip}:{p}" for p in hc.ports)
        attempts = 0
        while attempts < limit_attempts:
            attempts += 1
            remaining = max(0.1, deadline - self._monotonic())
            per_probe_timeout = min(5.0, remaining)
            if all(probe(target_ip, port, per_probe_timeout) for port in hc.ports):
                return HealthResult(
                    healthy=True,
                    attempts=attempts,
                    elapsed_seconds=round(self._monotonic() - start, 3),
                    checked_endpoints=checked,
                    detail="全部探活端点就绪",
                )
            if attempts >= limit_attempts or self._monotonic() >= deadline:
                break
            self._sleep(min(interval, max(0.0, deadline - self._monotonic())))
        return HealthResult(
            healthy=False,
            attempts=attempts,
            elapsed_seconds=round(self._monotonic() - start, 3),
            checked_endpoints=checked,
            detail=f"有界健康检查未通过（attempts={attempts}/{limit_attempts}, "
            f"timeout={limit_timeout}s）",
        )

    def down(self) -> CleanupReport:
        """仅按本次 run_id 标签移除容器与网络，并核查残留（绝不波及无关资源）。"""
        label_filter = f"label={RUN_LABEL_KEY}={self.run_id}"
        errors: list[str] = []
        removed_containers: list[str] = []
        removed_networks: list[str] = []

        rc, out, err = self._runner(
            ["docker", "ps", "-a", "--filter", label_filter, "--format", "{{.Names}}"],
            self._docker_timeout,
        )
        if rc != 0:
            errors.append(f"查询本次容器失败 rc={rc}: {err.strip()}")
            cnames: list[str] = []
        else:
            cnames = [line.strip() for line in out.splitlines() if line.strip()]

        if cnames:
            rc, _, err = self._runner(
                ["docker", "rm", "-f", *cnames], self._docker_timeout
            )
            if rc != 0:
                errors.append(f"删除本次容器失败 rc={rc}: {err.strip()}")
            else:
                removed_containers.extend(cnames)

        rc, out, err = self._runner(
            [
                "docker",
                "network",
                "ls",
                "--filter",
                label_filter,
                "--format",
                "{{.Name}}",
            ],
            self._docker_timeout,
        )
        if rc != 0:
            errors.append(f"查询本次网络失败 rc={rc}: {err.strip()}")
            nnames: list[str] = []
        else:
            nnames = [line.strip() for line in out.splitlines() if line.strip()]

        if nnames:
            rc, _, err = self._runner(
                ["docker", "network", "rm", *nnames], self._docker_timeout
            )
            if rc != 0:
                errors.append(f"删除本次网络失败 rc={rc}: {err.strip()}")
            else:
                removed_networks.extend(nnames)

        # 清理后二次复查残留
        residue: list[str] = []
        for kind, query in (
            (
                "container",
                [
                    "docker",
                    "ps",
                    "-a",
                    "--filter",
                    label_filter,
                    "--format",
                    "{{.Names}}",
                ],
            ),
            (
                "network",
                [
                    "docker",
                    "network",
                    "ls",
                    "--filter",
                    label_filter,
                    "--format",
                    "{{.Name}}",
                ],
            ),
        ):
            rc, out, err = self._runner(query, self._docker_timeout)
            if rc != 0:
                errors.append(f"残留复查({kind})失败 rc={rc}: {err.strip()}")
            else:
                for line in out.splitlines():
                    if line.strip():
                        residue.append(f"{kind}:{line.strip()}")

        return CleanupReport(
            run_id=self.run_id,
            removed_containers=tuple(removed_containers),
            removed_networks=tuple(removed_networks),
            residue=residue,
            errors=errors,
        )


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="manage_lab",
        description="R22 受控靶场前检、启停、有界健康检查与本次资源清理工具",
    )
    parser.add_argument(
        "--scenarios",
        default=str(DEFAULT_SCENARIOS_PATH),
        help="场景定义 JSON 路径（默认 docs/e2e/scenarios.json）",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    sub.add_parser("list", help="列出全部已登记场景及其执行/护栏模式与 digest 状态")

    for name in ("preflight", "up"):
        p = sub.add_parser(name, help=f"执行场景 {name}")
        p.add_argument("scenario_id")
        p.add_argument("--execution-mode", choices=("legacy", "protected"))
        p.add_argument("--guard-mode", choices=("scope_guard", "target_only"))
        p.add_argument("--target-ip")
        p.add_argument("--run-id", default="manual")
        p.add_argument("--digest")
        p.add_argument("--require-pinned-digest", action="store_true")
        p.add_argument("--json", action="store_true")

    hp = sub.add_parser("health", help="对隔离目标执行有界健康检查")
    hp.add_argument("scenario_id")
    hp.add_argument("--target-ip", required=True)
    hp.add_argument("--max-attempts", type=int)
    hp.add_argument("--timeout", type=float)
    hp.add_argument("--json", action="store_true")

    dp = sub.add_parser("down", help="按 run-id 仅清理本次资源并校验零残留")
    dp.add_argument("scenario_id")
    dp.add_argument("--run-id", required=True)
    dp.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli().parse_args(argv)
    scenarios = load_scenarios(args.scenarios)

    if args.action == "list":
        for spec in scenarios.values():
            modes = ",".join(spec.supported_modes)
            print(
                f"{spec.scenario_id:18s} image={spec.image} "
                f"digest={spec.digest_status} modes=[{modes}] "
                f"protected={spec.protected_compatible}"
            )
        return 0

    spec = scenarios.get(args.scenario_id)
    if spec is None:
        print(f"[错误] 未知场景: {args.scenario_id}", file=sys.stderr)
        return 2

    try:
        if args.action == "preflight":
            plan = preflight_scenario(
                spec,
                execution_mode=args.execution_mode,
                guard_mode=args.guard_mode,
                target_ip=args.target_ip,
                run_id=args.run_id,
                digest_override=args.digest,
                require_pinned_digest=args.require_pinned_digest,
            )
            if args.json:
                print(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(
                    f"[ok] {plan.scenario_id} "
                    f"mode={plan.execution_mode}:{plan.guard_mode} "
                    f"target={plan.target_ip} image={plan.image_ref.reference} "
                    f"digest_status={plan.image_ref.digest_status}"
                )
            return 0

        mgr = LabManager(spec, run_id=getattr(args, "run_id", "manual"))
        if args.action == "up":
            started = mgr.up(
                execution_mode=args.execution_mode,
                guard_mode=args.guard_mode,
                target_ip=args.target_ip,
                digest_override=args.digest,
                require_pinned_digest=args.require_pinned_digest,
            )
            health = mgr.wait_healthy(started.target_ip)
            payload = {
                "started": asdict(started),
                "health": asdict(health),
            }
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"[{'ok' if health.healthy else 'fail'}] {started.container_name} "
                    f"ip={started.target_ip} {health.detail}"
                )
            return 0 if health.healthy else 1

        if args.action == "health":
            health = mgr.wait_healthy(
                args.target_ip,
                max_attempts=args.max_attempts,
                timeout_seconds=args.timeout,
            )
            if args.json:
                print(json.dumps(asdict(health), ensure_ascii=False, indent=2))
            else:
                print(f"[{'ok' if health.healthy else 'fail'}] {health.detail}")
            return 0 if health.healthy else 1

        if args.action == "down":
            report = mgr.down()
            payload = {**asdict(report), "clean": report.clean}
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"[{'ok' if report.clean else 'fail'}] run_id={report.run_id} "
                    f"removed_containers={len(report.removed_containers)} "
                    f"removed_networks={len(report.removed_networks)} "
                    f"residue={report.residue}"
                )
            return 0 if report.clean else 1
    except (LabPreflightError, LabRuntimeError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
