"""R11-A 网络边界离线契约测试；不在宿主执行特权网络操作。"""

from __future__ import annotations

import json
import os
import stat
from types import SimpleNamespace

import pytest

from foam.guard import network, network_helper
from foam.guard.network import (
    BoundaryError,
    ExecutionUnsupportedError,
    NetworkBoundary,
    NetworkPolicy,
)
from foam.guard.scope import parse_scope

REAL_HELPER_TRANSPORT = network._HelperTransport


class FakeTransport:
    """通过公开 client 接口驱动代际，不创建真实 namespace。"""

    instances: list[FakeTransport] = []
    create_error: Exception | None = None
    apply_error: Exception | None = None
    response_patch: dict = {}

    def __init__(self, boundary_id, state_dir, workdir, *, recover=False):
        self.boundary_id = boundary_id
        self.state_dir = state_dir
        self.workdir = workdir
        self.recover = recover
        self.requests = []
        self.close_calls = 0
        self.epoch = 0
        self.init_pid = 2000
        self.closed = False
        self.fds = []
        type(self).instances.append(self)

    @classmethod
    def reset(cls):
        cls.instances = []
        cls.create_error = None
        cls.apply_error = None
        cls.response_patch = {}

    def request(self, payload, *, fd_count=0):
        self.requests.append(payload)
        if payload["op"] == "create" and self.create_error is not None:
            raise self.create_error
        if payload["op"] == "apply" and self.apply_error is not None:
            raise self.apply_error
        if payload["op"] in {"create", "apply"}:
            self.epoch += 1
            self.init_pid += 1
            response = {
                "ok": True,
                "boundary_id": self.boundary_id,
                "epoch": self.epoch,
                "init_pid": self.init_pid,
                "init_start": "1234",
                "helper_pid": 4100,
                "netns": f"fn{self.boundary_id[-12:]}",
                "scope_digest": payload["policy"]["digest"],
                "capabilities": {
                    "helper": ["setgid", "setuid", "kill", "net_admin", "sys_admin"],
                    "tool": [],
                    "no_new_privs": True,
                },
            }
            response.update(self.response_patch)
            fds = [os.open("/dev/null", os.O_RDONLY) for _ in range(fd_count)]
            self.fds.extend(fds)
            return response, fds
        if payload["op"] == "retire":
            return {"ok": True}, []
        if payload["op"] == "close":
            self.closed = True
            return {
                "ok": True,
                "cleanup_status": "clean",
                "remaining_resources": [],
                "errors": [],
            }, []
        if payload["op"] == "recover":
            return {
                "ok": True,
                "cleanup_status": "clean",
                "remaining_resources": [],
                "errors": [],
            }, []
        return {"ok": True, "epoch": self.epoch}, []

    def close(self):
        self.close_calls += 1


@pytest.fixture(autouse=True)
def fake_transport(monkeypatch):
    FakeTransport.reset()
    monkeypatch.setattr(network, "_HelperTransport", FakeTransport)
    monkeypatch.setattr(network, "_require_supported", lambda: None)
    monkeypatch.setattr(network, "_private_workdir", network._private_directory)
    monkeypatch.setattr(network_helper, "_process_start", lambda pid: "1234")


def make_boundary(tmp_path, scope_text="192.0.2.0/24\n2001:db8::/32"):
    return NetworkBoundary.create(
        parse_scope(scope_text),
        dns="192.0.2.53",
        digest="sha256:TESTONLY",
        state_root=tmp_path / "state",
        work_root=tmp_path / "work",
    )


# ---------------------------------------------------------------- policy


def test_policy_accepts_only_normalized_cidrs_and_dns():
    policy = NetworkPolicy.from_scope(
        parse_scope("192.0.2.1\n2001:db8::/32"),
        dns="2001:db8::53",
        digest="abc",
    )
    assert [str(item) for item in policy.cidrs] == [
        "192.0.2.1/32",
        "2001:db8::/32",
    ]
    assert str(policy.dns) == "2001:db8::53"
    assert policy.digest == "abc"


@pytest.mark.parametrize(
    "scope_text",
    [
        "target.example.com",
        "*.example.com",
        "https://192.0.2.1/private",
        "192.0.2.0/24\ntarget.example.com",
        "192.0.2.0/24\n*.example.com",
        "192.0.2.0/24\nhttps://192.0.2.1/",
    ],
)
def test_policy_rejects_unsupported_and_mixed_scope_as_a_whole(scope_text):
    with pytest.raises(BoundaryError, match="仅支持 CIDR"):
        NetworkPolicy.from_scope(parse_scope(scope_text))


def test_empty_policy_is_valid_and_denies_all_destinations():
    policy = NetworkPolicy.from_scope(parse_scope(""))
    assert policy.cidrs == ()
    rules = network_helper.render_nft_rules(
        policy,
        table="fntest",
        interface="vtest",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
    )
    assert "meta l4proto" not in rules
    assert "echo-request accept" not in rules
    assert 'iifname "vtest" ip saddr 10.255.0.2 drop' in rules
    assert 'iifname "vtest" ip6 saddr fd11::2 drop' in rules


@pytest.mark.parametrize("dns", [None, "192.0.2.53", "2001:db8::53"])
def test_dns_must_be_an_address_inside_some_authorized_cidr(dns):
    if dns is None or dns == "192.0.2.53":
        policy = NetworkPolicy.from_scope(parse_scope("192.0.2.0/24"), dns=dns)
        assert policy.dns is None or str(policy.dns) == dns
    else:
        with pytest.raises(BoundaryError, match="DNS"):
            NetworkPolicy.from_scope(parse_scope("192.0.2.0/24"), dns=dns)


@pytest.mark.parametrize("dns", ["dns.example.com", "198.51.100.53", "not-an-ip"])
def test_policy_rejects_unauthorized_dns(dns):
    with pytest.raises(BoundaryError, match="DNS"):
        NetworkPolicy.from_scope(parse_scope("192.0.2.0/24"), dns=dns)


def test_dns_is_rejected_for_empty_scope():
    with pytest.raises(BoundaryError, match="DNS"):
        NetworkPolicy.from_scope(parse_scope(""), dns="192.0.2.53")


# ------------------------------------------------------------- strict JSON


@pytest.mark.parametrize(
    "op", ["create", "retire", "apply", "close", "status", "recover"]
)
def test_protocol_has_only_six_structured_operations(op):
    payload = {"op": op}
    if op in {"create", "apply"}:
        payload["policy"] = {"cidrs": [], "dns": None, "digest": ""}
    decoded = network_helper.decode_request(
        json.dumps(payload, separators=(",", ":")).encode()
    )
    assert decoded["op"] == op


@pytest.mark.parametrize(
    "payload",
    [
        {"op": "shell", "command": "id"},
        {"op": "status", "nft": "flush ruleset"},
        {"op": "close", "unknown": True},
        {"op": "create"},
        {"op": "apply", "policy": {"cidrs": [], "dns": None}},
        {"op": "retire", "argv": ["kill", "-9", "1"]},
        {"op": 1},
        [],
    ],
)
def test_protocol_rejects_unknown_commands_fields_and_shapes(payload):
    with pytest.raises(network_helper.ProtocolError):
        network_helper.decode_request(json.dumps(payload).encode())


def test_protocol_rejects_duplicate_keys_bad_json_and_oversized_input():
    for raw in (
        b'{"op":"status","op":"close"}',
        b'{"op":"status"',
        b'{"op":"status","x":NaN}',
        b" " * (network_helper.MAX_MESSAGE_SIZE + 1),
    ):
        with pytest.raises(network_helper.ProtocolError):
            network_helper.decode_request(raw)


# ----------------------------------------------------- privilege and nft


def capability_status(mask):
    value = f"{mask:016x}"
    return {
        "CapInh": "0000000000000000",
        "CapPrm": value,
        "CapEff": value,
        "CapBnd": value,
        "CapAmb": "0000000000000000",
        "NoNewPrivs": "1",
    }


def test_helper_requires_exact_five_capability_sets_securebits_and_nnp():
    mask = network_helper.required_capability_mask()
    report = network_helper.verify_security_status(
        capability_status(mask),
        securebits=network_helper.REQUIRED_SECUREBITS,
    )
    assert report["capabilities"] == [
        "setgid",
        "kill",
        "setuid",
        "net_admin",
        "sys_admin",
    ]
    assert report["no_new_privs"] is True


@pytest.mark.parametrize("field", ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"])
def test_helper_rejects_capability_leak(field):
    mask = network_helper.required_capability_mask()
    status = capability_status(mask)
    status[field] = f"{mask | (1 << 2):016x}"
    with pytest.raises(BoundaryError):
        network_helper.verify_security_status(
            status, securebits=network_helper.REQUIRED_SECUREBITS
        )


def test_helper_rejects_missing_nnp_or_securebits():
    mask = network_helper.required_capability_mask()
    with pytest.raises(BoundaryError, match="NoNewPrivs"):
        network_helper.verify_security_status(
            {**capability_status(mask), "NoNewPrivs": "0"},
            securebits=network_helper.REQUIRED_SECUREBITS,
        )
    with pytest.raises(BoundaryError, match="securebits"):
        network_helper.verify_security_status(capability_status(mask), securebits=0)


def test_nft_defaults_to_accept_for_bystanders_and_filters_only_run():
    policy = NetworkPolicy.from_scope(
        parse_scope("192.0.2.0/24\n2001:db8::/32"), dns="192.0.2.53"
    )
    rules = network_helper.render_nft_rules(
        policy,
        table="fnrun",
        interface="vrun",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
    )
    assert "type filter hook forward priority filter; policy accept;" in rules
    assert "type filter hook input priority filter; policy accept;" in rules
    assert "policy drop" not in rules
    assert "flush ruleset" not in rules
    assert 'iifname "vrun" ip saddr 10.255.0.2 ip daddr 192.0.2.0/24' in rules
    assert 'iifname "vrun" ip6 saddr fd11::2 ip6 daddr 2001:db8::/32' in rules
    assert "ip6 daddr 2001:db8::/32 meta l4proto { tcp, udp } accept" in rules
    assert "nd-neighbor-solicit" in rules
    assert "nd-neighbor-advert" in rules
    assert "masquerade" in rules
    assert (
        'iifname "vrun" ip saddr 10.255.0.2 oifname != "vrun" masquerade' in rules
    )
    assert (
        'iifname "vrun" ip6 saddr fd11::2 oifname != "vrun" masquerade' in rules
    )
    assert ' ip saddr fd11::2 ' not in rules


def test_nft_apply_replaces_only_the_per_run_table_atomically():
    rules = network_helper.render_nft_rules(
        NetworkPolicy.from_scope(parse_scope("")),
        table="fnrun",
        interface="vrun",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
        replace=True,
    )
    assert rules.startswith("delete table inet fnrun\ntable inet fnrun {")
    assert "flush ruleset" not in rules
    assert "delete table inet other" not in rules


class AbsentRunner:
    def __init__(self):
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        return SimpleNamespace(returncode=1, stdout="", stderr="not found")


def make_helper(tmp_path, runner=None):
    state = tmp_path / "state" / "fb0123456789ab"
    work = tmp_path / "work" / "fb0123456789ab"
    state.mkdir(parents=True)
    work.mkdir(parents=True)
    return network_helper.BoundaryHelper(
        "fb0123456789ab", state, work, runner=runner or AbsentRunner()
    )


def test_cleanup_never_deletes_resources_not_created_by_helper(tmp_path):
    runner = AbsentRunner()
    helper = make_helper(tmp_path, runner)
    result = helper.cleanup()
    assert result["cleanup_status"] == "clean"
    assert not any(
        argv[:3] in (["nft", "delete", "table"], ["ip", "netns", "del"])
        or argv[:3] == ["ip", "link", "del"]
        for argv in runner.calls
    )


def test_stop_generation_failure_preserves_recoverable_identity(tmp_path):
    helper = make_helper(tmp_path)
    generation = SimpleNamespace(
        close_fds=lambda: pytest.fail("失败代际不得提前关闭 FD"),
        launcher=SimpleNamespace(wait=lambda timeout: None),
    )
    helper.generation = generation
    writes = []
    monkeypatch = pytest.MonkeyPatch()
    def fail_signal(current):
        raise BoundaryError("injected")

    monkeypatch.setattr(helper, "_signal_generation", fail_signal)
    monkeypatch.setattr(helper, "_write_manifest", writes.append)
    try:
        with pytest.raises(BoundaryError, match="injected"):
            helper._stop_generation()
        assert helper.generation is generation
        assert writes == []
    finally:
        monkeypatch.undo()


def test_resolver_cleanup_failure_is_explicit(tmp_path, monkeypatch):
    helper = make_helper(tmp_path)
    helper._resolver_created = True
    helper._resolver_dir_created = True
    original_unlink = network_helper.Path.unlink
    resolver = network_helper.Path("/etc/netns") / helper.config.netns / "resolv.conf"

    def fail_resolver(path, *args, **kwargs):
        if path == resolver:
            raise OSError("injected resolver cleanup failure")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(network_helper.Path, "unlink", fail_resolver)
    result = helper.cleanup()
    assert result["cleanup_status"] == "failed"
    assert "injected resolver cleanup failure" in result["errors"][-1]


# ---------------------------------------------------------- manifest trust


def manifest_data(boundary_id="fb0123456789ab"):
    config = network_helper.resource_config(boundary_id)
    return {
        "version": 1,
        "boundary_id": boundary_id,
        **config.manifest_names,
        "helper_pid": 4100,
        "helper_start": "1234",
        "generation": None,
    }


def test_manifest_requires_exact_root_owned_per_run_identity(tmp_path):
    path = tmp_path / "manifest.json"
    expected = manifest_data()
    path.write_text(json.dumps(expected), encoding="utf-8")
    path.chmod(0o600)
    loaded = network_helper.read_manifest(
        path,
        expected_boundary_id=expected["boundary_id"],
        owner_uid=os.getuid(),
    )
    assert loaded == expected


@pytest.mark.parametrize(
    "change", [{"netns": "other"}, {"boundary_id": "fbabcdefabcdef"}]
)
def test_manifest_rejects_unknown_resource_ownership(tmp_path, change):
    path = tmp_path / "manifest.json"
    data = {**manifest_data(), **change}
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(BoundaryError, match="manifest"):
        network_helper.read_manifest(
            path,
            expected_boundary_id="fb0123456789ab",
            owner_uid=os.getuid(),
        )


def test_manifest_rejects_wrong_owner_or_permissions(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest_data()), encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(BoundaryError, match="manifest"):
        network_helper.read_manifest(
            path,
            expected_boundary_id="fb0123456789ab",
            owner_uid=os.getuid(),
        )
    path.chmod(0o600)
    with pytest.raises(BoundaryError, match="manifest"):
        network_helper.read_manifest(
            path,
            expected_boundary_id="fb0123456789ab",
            owner_uid=os.getuid() + 1,
        )


# ----------------------------------------------------------- public client


def test_create_exposes_generation_fds_workdir_and_capabilities(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        assert boundary.boundary_id.startswith("fb")
        assert boundary.epoch == 1
        assert boundary.init_pid == 2001
        assert boundary.helper_pid == 4100
        assert boundary.pid_namespace_fd >= 0
        assert boundary.mount_namespace_fd >= 0
        assert boundary.mount_namespace_fd != boundary.pid_namespace_fd
        assert boundary.workdir == tmp_path / "work" / boundary.boundary_id
        assert boundary.workdir.is_dir()
        assert boundary.capabilities()["no_new_privs"] is True
        assert FakeTransport.instances[0].requests[0]["op"] == "create"
    finally:
        boundary.aclose()


def test_tool_adapter_uses_fixed_namespace_and_nonroot_wrapper(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        argv = boundary.tool_argv(["bash", "-c", "id"])
        assert argv[0] == "nsenter"
        assert argv[argv.index("ip") : argv.index("ip") + 4] == [
            "ip",
            "netns",
            "exec",
            boundary._netns,
        ]
        assert f"--mount=/proc/self/fd/{boundary.mount_namespace_fd}" in argv
        assert f"--pid=/proc/self/fd/{boundary.pid_namespace_fd}" in argv
        assert f"--wdns={boundary.workdir}" in argv
        assert not any(arg.startswith("--wd=") for arg in argv)
        assert "-F" not in argv and "--no-fork" not in argv
        assert "setpriv" in argv
        assert "--reuid=65534" in argv
        assert "--regid=65534" in argv
        assert "--bounding-set=-all" in argv
        assert "--no-new-privs" in argv
        assert argv[-3:] == ["bash", "-c", "id"]
        spawned = boundary.spawn_kwargs()
        assert boundary.pid_namespace_fd in spawned["pass_fds"]
        assert boundary.mount_namespace_fd in spawned["pass_fds"]
        assert spawned["cwd"] == str(boundary.workdir)
        assert stat.S_IMODE((tmp_path / "state").lstat().st_mode) == 0o700
        assert (
            stat.S_IMODE((tmp_path / "state" / boundary.boundary_id).lstat().st_mode)
            == 0o700
        )
        assert stat.S_IMODE((tmp_path / "work").lstat().st_mode) == 0o711
        assert stat.S_IMODE(boundary.workdir.lstat().st_mode) == 0o700
    finally:
        boundary.aclose()


def test_tool_env_is_a_fixed_secret_and_proxy_free_allowlist(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        env = boundary.tool_env("xterm-256color")
        assert set(env) == {
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "USER",
            "LOGNAME",
            "TERM",
        }
        assert env["TERM"] == "xterm-256color"
        assert env["HOME"] == str(boundary.workdir)
        assert not (
            {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FOAM_LLM_API_KEY"} & set(env)
        )
        assert "TERM" not in boundary.tool_env()
    finally:
        boundary.aclose()


def test_retire_then_apply_replaces_fds_and_increments_epoch(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        boundary.retire_generation()
        with pytest.raises(BoundaryError, match="活动代际"):
            boundary.tool_argv(["id"])
        boundary.apply_scope(parse_scope("198.51.100.0/24"), digest="next")
        assert boundary.epoch == 2
        assert boundary.init_pid == 2002
        assert os.fstat(boundary.pid_namespace_fd).st_mode
        assert os.fstat(boundary.mount_namespace_fd).st_mode
        assert [request["op"] for request in FakeTransport.instances[0].requests] == [
            "create",
            "retire",
            "apply",
        ]
    finally:
        boundary.aclose()


def test_create_failure_never_returns_degraded_boundary(tmp_path):
    FakeTransport.create_error = BoundaryError("injected setup failure")
    with pytest.raises(BoundaryError, match="injected setup failure"):
        make_boundary(tmp_path)
    transport = FakeTransport.instances[0]
    assert transport.close_calls == 1
    assert list((tmp_path / "state").iterdir()) == []
    assert list((tmp_path / "work").iterdir()) == []


def test_create_permission_failure_is_unsupported_and_cleans(tmp_path, monkeypatch):
    def deny_chown(_path):
        raise PermissionError("TESTONLY chown denied")

    monkeypatch.setattr(network, "_private_workdir", deny_chown)
    with pytest.raises(ExecutionUnsupportedError, match="权限不足"):
        make_boundary(tmp_path)
    assert list((tmp_path / "state").iterdir()) == []
    assert list((tmp_path / "work").iterdir()) == []
    assert FakeTransport.instances == []


@pytest.mark.parametrize(
    "patch", [{"scope_digest": "sha256:WRONG"}, {"helper_pid": 0}]
)
def test_create_response_validation_closes_fds_and_directories(tmp_path, patch):
    FakeTransport.response_patch = patch
    with pytest.raises(BoundaryError):
        make_boundary(tmp_path)
    transport = FakeTransport.instances[0]
    assert len(transport.fds) == 2
    for fd in transport.fds:
        with pytest.raises(OSError):
            os.fstat(fd)
    assert transport.close_calls == 1
    assert list((tmp_path / "state").iterdir()) == []
    assert list((tmp_path / "work").iterdir()) == []


@pytest.mark.parametrize(
    "patch", [{"scope_digest": "sha256:WRONG"}, {"helper_pid": 0}]
)
def test_apply_response_validation_closes_new_fds_and_fails_closed(tmp_path, patch):
    boundary = make_boundary(tmp_path)
    transport = FakeTransport.instances[0]
    old_fds = transport.fds[:]
    try:
        FakeTransport.response_patch = patch
        with pytest.raises(BoundaryError):
            boundary.apply_scope(parse_scope("198.51.100.0/24"), digest="next")
        assert boundary.epoch == 1
        with pytest.raises(BoundaryError, match="失败"):
            boundary.tool_argv(["id"])
        assert len(transport.fds) == 4
        for fd in transport.fds[2:]:
            with pytest.raises(OSError):
                os.fstat(fd)
        for fd in old_fds:
            assert os.fstat(fd).st_mode
    finally:
        boundary.aclose()
    for fd in old_fds:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_apply_failure_keeps_epoch_and_fails_closed(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        FakeTransport.apply_error = BoundaryError("injected nft failure")
        with pytest.raises(BoundaryError, match="injected nft failure"):
            boundary.apply_scope(parse_scope("198.51.100.0/24"))
        assert boundary.epoch == 1
        with pytest.raises(BoundaryError, match="失败"):
            boundary.tool_argv(["id"])
    finally:
        result = boundary.aclose()
        assert result["cleanup_status"] == "clean"


def test_invalid_apply_scope_also_fails_closed(tmp_path):
    boundary = make_boundary(tmp_path)
    try:
        with pytest.raises(BoundaryError, match="仅支持 CIDR"):
            boundary.apply_scope(parse_scope("target.example.com"))
        with pytest.raises(BoundaryError, match="失败"):
            boundary.tool_argv(["id"])
        assert FakeTransport.instances[0].requests[-1]["op"] == "create"
    finally:
        boundary.aclose()


def test_close_is_idempotent_and_reports_cleanup(tmp_path):
    boundary = make_boundary(tmp_path)
    first = boundary.aclose()
    second = boundary.aclose()
    assert first == second
    assert first == {
        "cleanup_status": "clean",
        "remaining_resources": [],
        "errors": [],
    }
    assert not (tmp_path / "work" / boundary.boundary_id).exists()
    assert not (tmp_path / "state" / boundary.boundary_id).exists()
    transport = FakeTransport.instances[0]
    assert [request["op"] for request in transport.requests].count("close") == 1
    assert transport.close_calls == 1


def test_recover_stale_empty_root_is_bounded_and_honest(tmp_path):
    assert network.recover_stale(state_root=tmp_path / "state") == []


def test_recover_cleaned_marker_and_reject_unknown_directory(
    tmp_path, monkeypatch
):
    state_root = tmp_path / "state"
    cleaned_id = "fb0123456789ab"
    unknown_id = "fbabcdefabcdef"
    cleaned_dir = state_root / cleaned_id
    unknown_dir = state_root / unknown_id
    cleaned_dir.mkdir(parents=True, mode=0o700)
    unknown_dir.mkdir(mode=0o700)
    cleaned_dir.chmod(0o700)
    unknown_dir.chmod(0o700)
    network_helper.write_manifest(
        cleaned_dir / network_helper._CLEANED_MANIFEST,
        manifest_data(cleaned_id),
    )
    original_read = network_helper.read_manifest

    def read_owned(path, *, expected_boundary_id):
        return original_read(
            path, expected_boundary_id=expected_boundary_id, owner_uid=os.getuid()
        )

    monkeypatch.setattr(network_helper, "read_manifest", read_owned)
    monkeypatch.setattr(network, "_process_is_active", lambda _pid, _start: False)
    results = network.recover_stale(
        state_root=state_root, work_root=tmp_path / "work"
    )
    by_id = {item["boundary_id"]: item for item in results}
    assert by_id[cleaned_id]["cleanup_status"] == "clean"
    assert by_id[unknown_id]["cleanup_status"] == "rejected"
    assert not cleaned_dir.exists()
    assert unknown_dir.is_dir()
    assert FakeTransport.instances == []
    with pytest.raises(BoundaryError, match="拒绝新 run"):
        NetworkBoundary.create(
            parse_scope(""), state_root=state_root, work_root=tmp_path / "work"
        )
    assert unknown_dir.is_dir()
    assert FakeTransport.instances == []


@pytest.mark.parametrize(
    ("platform", "euid"),
    [("darwin", 0), ("linux", 1000)],
)
def test_protected_mode_requires_linux_root_without_sudo(
    monkeypatch, tmp_path, platform, euid
):
    monkeypatch.setattr(network, "_require_supported", network_helper.require_supported)
    monkeypatch.setattr(network_helper.sys, "platform", platform)
    monkeypatch.setattr(network_helper.os, "geteuid", lambda: euid)
    with pytest.raises(ExecutionUnsupportedError, match="Linux.*root"):
        NetworkBoundary.create(
            parse_scope(""), state_root=tmp_path / "s", work_root=tmp_path / "w"
        )


def test_probe_protected_reuses_existing_support_and_trust_checks(monkeypatch):
    """R13-B/R29-B:只读 probe 复用支持性、逐级受信路径与宿主机前置判据。"""
    checked = []
    monkeypatch.setattr(network_helper, "require_supported", lambda: None)
    monkeypatch.setattr(
        network, "_trusted_source", lambda path: checked.append(path) or path
    )
    monkeypatch.setattr(network, "_check_host_prerequisites", lambda: None)
    assert network.probe_protected()["available"] is True
    assert len(checked) == 2

    def unsupported():
        raise ExecutionUnsupportedError("TESTONLY unsupported")

    monkeypatch.setattr(network_helper, "require_supported", unsupported)
    result = network.probe_protected()
    assert result["available"] is False
    assert result["reason"] == "TESTONLY unsupported"

    monkeypatch.setattr(network_helper, "require_supported", lambda: None)
    monkeypatch.setattr(
        network,
        "_check_host_prerequisites",
        lambda: (_ for _ in ()).throw(
            ExecutionUnsupportedError("宿主机缺少 protected 必需命令: conntrack")
        ),
    )
    missing_result = network.probe_protected()
    assert missing_result["available"] is False
    assert "conntrack" in missing_result["reason"]


def test_check_host_prerequisites_validates_commands_and_forwarding(
    tmp_path, monkeypatch
):
    """R29-B:缺少 conntrack/必需命令或 forwarding!=1 必须显式失败。"""
    ip4 = tmp_path / "ip_forward"
    ip6 = tmp_path / "ip6_forward"
    ip4.write_text("1\n", encoding="utf-8")
    ip6.write_text("1\n", encoding="utf-8")
    sysctls = (
        ("net.ipv4.ip_forward", ip4),
        ("net.ipv6.conf.all.forwarding", ip6),
    )

    monkeypatch.setattr(
        network.shutil,
        "which",
        lambda cmd, path=None: None if cmd == "conntrack" else f"/usr/sbin/{cmd}",
    )
    with pytest.raises(ExecutionUnsupportedError, match="conntrack"):
        network._check_host_prerequisites(sysctl_paths=sysctls)

    monkeypatch.setattr(
        network.shutil,
        "which",
        lambda cmd, path=None: f"/usr/sbin/{cmd}",
    )
    ip6.write_text("0\n", encoding="utf-8")
    with pytest.raises(
        ExecutionUnsupportedError, match="net\\.ipv6\\.conf\\.all\\.forwarding=1"
    ):
        network._check_host_prerequisites(sysctl_paths=sysctls)

    ip6.write_text("1\n", encoding="utf-8")
    network._check_host_prerequisites(sysctl_paths=sysctls)

    ip4.unlink()
    with pytest.raises(ExecutionUnsupportedError, match="net\\.ipv4\\.ip_forward"):
        network._check_host_prerequisites(sysctl_paths=sysctls)


def test_protected_remediation_includes_host_guidance_when_prerequisites_missing():
    base = network.protected_remediation("helper 启动路径不可信: /home/u/foam")
    assert "/opt/foam" in base
    assert "conntrack" not in base

    for reason in (
        "宿主机缺少 protected 必需命令: conntrack",
        "宿主机未预置 net.ipv6.conf.all.forwarding=1，拒绝修改全局 forwarding",
    ):
        detailed = network.protected_remediation(reason)
        assert "/opt/foam" in detailed
        assert "conntrack" in detailed
        assert "net.ipv4.ip_forward=1" in detailed
        assert "net.ipv6.conf.all.forwarding=1" in detailed


def test_helper_transport_preflight_skips_prerequisites_only_on_recover(monkeypatch):
    """R29-B:recover 清理不得被关闭的 forwarding/缺少的前置阻断。"""
    calls = []
    monkeypatch.setattr(network, "_require_supported", lambda: None)
    monkeypatch.setattr(network, "_trusted_source", lambda path: path)
    monkeypatch.setattr(
        network, "_check_host_prerequisites", lambda: calls.append("checked")
    )
    REAL_HELPER_TRANSPORT.preflight(require_prerequisites=True)
    REAL_HELPER_TRANSPORT.preflight(require_prerequisites=False)
    assert calls == ["checked"]


def test_list_stale_boundaries_is_read_only_and_never_recovers(
    tmp_path, monkeypatch
):
    """R13-B:stale 仅列举匹配目录,不删除、不调用 recover_stale。"""
    state = tmp_path / "state"
    state.mkdir()
    matching = state / "fb0123456789ab"
    matching.mkdir()
    (matching / "manifest.json").write_text("TESTONLY\n", encoding="utf-8")
    (state / "not-a-boundary").mkdir()
    (state / "plain").write_text("TESTONLY\n", encoding="utf-8")

    def forbidden_recover(**_kwargs):
        raise AssertionError("status/doctor 不得 recover")

    monkeypatch.setattr(network, "recover_stale", forbidden_recover)
    before = {
        str(path.relative_to(state)): (
            path.is_dir(),
            path.read_bytes() if path.is_file() else None,
            path.lstat().st_mtime_ns,
        )
        for path in state.rglob("*")
    }
    assert network.list_stale_boundaries(state_root=state) == ["fb0123456789ab"]
    after = {
        str(path.relative_to(state)): (
            path.is_dir(),
            path.read_bytes() if path.is_file() else None,
            path.lstat().st_mtime_ns,
        )
        for path in state.rglob("*")
    }
    assert after == before


# ------------------------------------------------ R30-A controlled callbacks


def test_r30a_parse_callback_ports_valid_and_limits():
    parse = network.parse_callback_ports
    assert parse([]) == ()
    assert parse(["4444"]) == (4444,)
    assert parse(["8000,4444", "4444", "9001-9003"]) == (
        4444,
        8000,
        9001,
        9002,
        9003,
    )
    assert parse(["1024", "65535"]) == (1024, 65535)
    assert parse(["8000-8015"]) == tuple(range(8000, 8016))  # 16 ports exact cap

    for bad in (
        [""],
        ["   "],
        ["0"],
        ["80"],
        ["443"],
        ["1023"],
        ["65536"],
        ["04444"],
        ["-4444"],
        ["4444-4440"],
        ["8000-8016"],  # 17 ports > cap 16
        ["tcp:4444"],
        ["udp:4444"],
        ["4444/tcp"],
        ["4444:8444"],
        ["abc"],
        ["4444,"],
        ["4444,,8000"],
        [f"{p}" for p in range(8000, 8017)],  # 17 distinct ports
    ):
        with pytest.raises((ValueError, BoundaryError)):
            parse(bad)


def test_r30a_policy_and_protocol_validate_callback_ports():
    policy = NetworkPolicy.from_scope(
        parse_scope("192.0.2.0/24\n2001:db8::/32"),
        callback_ports=(8000, 4444),
        digest="sha256:r30a",
    )
    assert policy.callback_ports == (4444, 8000)
    payload = policy.as_payload()
    assert payload["callback_ports"] == [4444, 8000]

    decoded = network_helper.decode_request(
        json.dumps({"op": "create", "policy": payload}, separators=(",", ":")).encode()
    )
    assert decoded["policy"]["callback_ports"] == [4444, 8000]

    # Backward compat: omitted callback_ports defaults to []
    legacy_req = network_helper.decode_request(
        json.dumps(
            {
                "op": "create",
                "policy": {"cidrs": [], "dns": None, "digest": ""},
            }
        ).encode()
    )
    assert legacy_req["policy"]["callback_ports"] == []

    for bad_ports in (
        "4444",
        [True],
        [80],
        [1023],
        [65536],
        [4444, 4444],
        [8000, 4444],  # helper requires normalized sorted unique
        list(range(8000, 8017)),
    ):
        with pytest.raises(network_helper.ProtocolError):
            network_helper.decode_request(
                json.dumps(
                    {
                        "op": "create",
                        "policy": {
                            "cidrs": ["192.0.2.0/24"],
                            "dns": None,
                            "digest": "",
                            "callback_ports": bad_ports,
                        },
                    }
                ).encode()
            )


def test_r30a_nft_rules_bind_callback_dnat_and_forward_strictly_to_scope_cidrs():
    policy = NetworkPolicy.from_scope(
        parse_scope("192.0.2.0/24\n2001:db8::/32"),
        callback_ports=(4444, 8000),
    )
    rules = network_helper.render_nft_rules(
        policy,
        table="fnr30a",
        interface="vr30a",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
    )
    assert "flush ruleset" not in rules
    assert "policy drop" not in rules
    assert "related" not in rules
    assert "udp dport" not in rules
    # prerouting DNAT strictly bound to scope CIDRs + specified TCP ports
    assert "type nat hook prerouting priority dstnat; policy accept;" in rules
    assert (
        'iifname != "vr30a" iifname != "lo" fib daddr type local '
        "ip saddr 192.0.2.0/24 tcp dport { 4444, 8000 } dnat ip to 10.255.0.2"
        in rules
    )
    assert (
        'iifname != "vr30a" iifname != "lo" fib daddr type local '
        "ip6 saddr 2001:db8::/32 tcp dport { 4444, 8000 } dnat ip6 to fd11::2"
        in rules
    )
    # forward: per-CIDR established (never unscoped), per-CIDR ct status dnat + drops
    assert (
        'oifname "vr30a" ip saddr 192.0.2.0/24 ip daddr 10.255.0.2 '
        "ct state established accept" in rules
    )
    assert (
        'oifname "vr30a" ip daddr 10.255.0.2 ct state established accept' not in rules
    )
    assert (
        'iifname != "vr30a" oifname "vr30a" ip saddr 192.0.2.0/24 '
        "ip daddr 10.255.0.2 ct status dnat tcp dport { 4444, 8000 } accept"
        in rules
    )
    assert (
        'iifname != "vr30a" oifname "vr30a" ip6 saddr 2001:db8::/32 '
        "ip6 daddr fd11::2 ct status dnat tcp dport { 4444, 8000 } accept"
        in rules
    )
    assert 'oifname "vr30a" ip daddr 10.255.0.2 drop' in rules
    assert 'oifname "vr30a" ip6 daddr fd11::2 drop' in rules
    # input: unauthorized sources to callback ports silently dropped
    assert (
        'iifname != "vr30a" iifname != "lo" fib daddr type local '
        "tcp dport { 4444, 8000 } drop" in rules
    )

    # Narrowed to empty CIDRs with callback_ports still set -> zero DNAT / zero accept
    empty_rules = network_helper.render_nft_rules(
        NetworkPolicy.from_scope(parse_scope(""), callback_ports=(4444,)),
        table="fnr30a",
        interface="vr30a",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
        replace=True,
    )
    assert "chain prerouting" not in empty_rules
    assert "dnat" not in empty_rules
    assert "ct status dnat" not in empty_rules
    assert 'oifname "vr30a" ip daddr 10.255.0.2 drop' in empty_rules

    # Default protected (no callback_ports) -> no prerouting / no input port drop
    default_rules = network_helper.render_nft_rules(
        NetworkPolicy.from_scope(parse_scope("192.0.2.0/24")),
        table="fnr30a",
        interface="vr30a",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
    )
    assert "chain prerouting" not in default_rules
    assert "dnat" not in default_rules
    assert "tcp dport" not in default_rules


def test_r30a_conntrack_cleanup_deletes_both_outbound_and_inbound_dnat(tmp_path):
    class RecordingRunner:
        def __init__(self, rc=1):
            self.calls = []
            self.rc = rc

        def run(self, argv, **kwargs):
            self.calls.append(argv)
            return SimpleNamespace(
                returncode=self.rc, stdout="", stderr="0 flow entries"
            )

    runner = RecordingRunner(rc=1)
    helper = make_helper(tmp_path, runner)
    helper._delete_conntrack()
    ipv4 = helper.config.ipv4
    ipv6 = helper.config.ipv6
    assert ["conntrack", "-D", "-s", ipv4] in runner.calls
    assert ["conntrack", "-D", "-r", ipv4] in runner.calls
    assert ["conntrack", "-D", "-d", ipv4] in runner.calls
    assert ["conntrack", "-D", "-f", "ipv6", "-s", ipv6] in runner.calls
    assert ["conntrack", "-D", "-f", "ipv6", "-r", ipv6] in runner.calls
    assert ["conntrack", "-D", "-f", "ipv6", "-d", ipv6] in runner.calls
    assert ["conntrack", "-D", "-q", ipv4] not in runner.calls
    assert ["conntrack", "-D", "-f", "ipv6", "-q", ipv6] not in runner.calls

    fail_helper = make_helper(tmp_path / "fail", RecordingRunner(rc=2))
    with pytest.raises(BoundaryError, match="conntrack"):
        fail_helper._delete_conntrack()


def test_r30a_host_and_active_boundary_port_conflict_fails_closed(
    tmp_path, monkeypatch
):
    proc_tcp = tmp_path / "tcp"
    proc_tcp6 = tmp_path / "tcp6"
    # 0x115C = 4444 (LISTEN=0A), 0x2328 = 9000 (ESTABLISHED=01 -> ignored)
    proc_tcp.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:115C 00000000:0000 0A 00000000:00000000\n"
        "   1: 0100007F:2328 0100007F:C350 01 00000000:00000000\n",
        encoding="utf-8",
    )
    # 0x1F40 = 8000 (LISTEN=0A)
    zero_v6 = "0" * 32
    proc_tcp6.write_text(
        "  sl  local_address                         rem_address  st\n"
        f"   0: {zero_v6}:1F40 {zero_v6}:0000 0A\n",
        encoding="utf-8",
    )
    listening = network_helper.find_listening_tcp_ports(
        proc_paths=(proc_tcp, proc_tcp6)
    )
    assert listening == frozenset({4444, 8000})

    monkeypatch.setattr(
        network_helper, "find_listening_tcp_ports", lambda **_kw: frozenset({4444})
    )
    with pytest.raises(BoundaryError, match="4444"):
        NetworkBoundary.create(
            parse_scope("192.0.2.0/24"),
            callback_ports=(4444,),
            state_root=tmp_path / "state",
            work_root=tmp_path / "work",
        )
    assert FakeTransport.instances == []
    state_dir = tmp_path / "state"
    assert not state_dir.exists() or list(state_dir.iterdir()) == []

    # Active peer boundary manifest reserving port 8080 must also block new create
    monkeypatch.setattr(
        network_helper, "find_listening_tcp_ports", lambda **_kw: frozenset()
    )
    state_root = tmp_path / "state_peer"
    peer_id = "fb0123456789ab"
    peer_dir = state_root / peer_id
    peer_dir.mkdir(parents=True, mode=0o700)
    peer_dir.chmod(0o700)
    peer_manifest = {**manifest_data(peer_id), "callback_ports": [8080]}
    network_helper.write_manifest(peer_dir / "manifest.json", peer_manifest)
    orig_read = network_helper.read_manifest
    monkeypatch.setattr(
        network_helper,
        "read_manifest",
        lambda path, *, expected_boundary_id, owner_uid=0: orig_read(
            path, expected_boundary_id=expected_boundary_id, owner_uid=os.getuid()
        ),
    )
    monkeypatch.setattr(network, "_process_is_active", lambda _pid, _start: True)
    monkeypatch.setattr(network, "recover_stale", lambda **_kw: [])
    with pytest.raises(BoundaryError, match="8080"):
        NetworkBoundary.create(
            parse_scope("192.0.2.0/24"),
            callback_ports=(8080,),
            state_root=state_root,
            work_root=tmp_path / "work_peer",
        )
    assert FakeTransport.instances == []


def test_r30a_manifest_callback_ports_and_legacy_v1_compat(tmp_path):
    legacy_path = tmp_path / "legacy.json"
    legacy_data = manifest_data()
    legacy_path.write_text(json.dumps(legacy_data), encoding="utf-8")
    legacy_path.chmod(0o600)
    assert (
        network_helper.read_manifest(
            legacy_path,
            expected_boundary_id=legacy_data["boundary_id"],
            owner_uid=os.getuid(),
        )
        == legacy_data
    )

    new_path = tmp_path / "new.json"
    new_data = {**manifest_data(), "callback_ports": [4444, 8000]}
    new_path.write_text(json.dumps(new_data), encoding="utf-8")
    new_path.chmod(0o600)
    loaded = network_helper.read_manifest(
        new_path,
        expected_boundary_id=new_data["boundary_id"],
        owner_uid=os.getuid(),
    )
    assert loaded["callback_ports"] == [4444, 8000]

    for bad in ([80], [True], [8000, 4444], [4444, 4444], list(range(8000, 8017))):
        bad_path = tmp_path / "bad.json"
        bad_path.write_text(
            json.dumps({**manifest_data(), "callback_ports": bad}), encoding="utf-8"
        )
        bad_path.chmod(0o600)
        with pytest.raises(BoundaryError, match="manifest"):
            network_helper.read_manifest(
                bad_path,
                expected_boundary_id=new_data["boundary_id"],
                owner_uid=os.getuid(),
            )


def test_r30a_apply_scope_preserves_or_revokes_callback_ports(tmp_path, monkeypatch):
    monkeypatch.setattr(
        network_helper, "find_listening_tcp_ports", lambda **_kw: frozenset()
    )
    boundary = NetworkBoundary.create(
        parse_scope("192.0.2.0/24"),
        callback_ports=(4444, 8000),
        digest="d1",
        state_root=tmp_path / "state",
        work_root=tmp_path / "work",
    )
    try:
        assert boundary.callback_ports == (4444, 8000)
        boundary.retire_generation()
        boundary.apply_scope(parse_scope("192.0.2.10/32"), digest="d2")
        assert boundary.callback_ports == (4444, 8000)
        assert FakeTransport.instances[0].requests[-1]["policy"]["callback_ports"] == [
            4444,
            8000,
        ]
        boundary.retire_generation()
        boundary.apply_scope(
            parse_scope("192.0.2.10/32"), digest="d3", callback_ports=()
        )
        assert boundary.callback_ports == ()
        assert FakeTransport.instances[0].requests[-1]["policy"]["callback_ports"] == []
    finally:
        boundary.aclose()


def test_r30a_helper_create_port_conflict_fails_closed_with_clean_cleanup(
    tmp_path, monkeypatch
):
    class OkRunner:
        def __init__(self):
            self.calls = []

        def run(self, argv, **kwargs):
            self.calls.append(argv)
            if argv[:2] == ["sysctl", "-n"]:
                return SimpleNamespace(returncode=0, stdout="1\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

    runner = OkRunner()
    helper = make_helper(tmp_path, runner)
    monkeypatch.setattr(
        network_helper.shutil,
        "which",
        lambda *_a, **_kw: "/usr/sbin/conntrack",
    )
    monkeypatch.setattr(
        network_helper,
        "find_listening_tcp_ports",
        lambda **_kw: frozenset({4444}),
    )
    with pytest.raises(BoundaryError, match="4444"):
        helper.create(
            {
                "cidrs": ["192.0.2.0/24"],
                "dns": None,
                "digest": "d1",
                "callback_ports": [4444],
            }
        )
    # Conflict detected before creating netns/veth/nft
    assert not any(argv[:2] == ["ip", "netns"] for argv in runner.calls)
    assert not any(argv[:1] == ["nft"] for argv in runner.calls)
    assert (helper.state_dir / network_helper._CLEANED_MANIFEST).exists()


# ------------------------------------------- R30-B frozen hostname bindings


def test_r30b_bounded_dns_resolution_dedup_timeout_and_limits():
    import socket
    import threading
    import time

    from foam.guard.host_binding import (
        parse_pin_hosts,
        resolve_hostname_bounded,
        resolve_scope_host_bindings,
    )

    # 1) Deterministic dedup & v4-before-v6 sorting
    def fake_lookup(host: str):
        assert host == "app.example.com"
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::20", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::2", 0, 0, 0)),
        ]

    ips = resolve_hostname_bounded("app.example.com", lookup_fn=fake_lookup)
    assert [str(ip) for ip in ips] == [
        "192.0.2.2",
        "192.0.2.10",
        "2001:db8::2",
        "2001:db8::20",
    ]

    # 2) Hung DNS lookup times out quickly without blocking caller
    blocker = threading.Event()
    try:
        t0 = time.monotonic()
        with pytest.raises(BoundaryError, match="超时"):
            resolve_hostname_bounded(
                "slow.example.com",
                timeout=0.1,
                lookup_fn=lambda _h: (blocker.wait(5.0), [])[1],
            )
        assert time.monotonic() - t0 < 1.0
    finally:
        blocker.set()

    # 3) >8 unique IPs fails closed (never silently truncates CDN pool)
    too_many = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 0))
        for i in range(1, 10)
    ]
    with pytest.raises(BoundaryError, match="上限"):
        resolve_hostname_bounded("cdn.example.com", lookup_fn=lambda _h: too_many)

    # 4) Empty / NXDOMAIN fails closed
    with pytest.raises(BoundaryError):
        resolve_hostname_bounded("nx.example.com", lookup_fn=lambda _h: [])

    # 5) Forbidden IPs rejected (loopback, link-local, unspecified, multicast, mapped)
    import ipaddress

    for bad_ip in (
        "127.0.0.1",
        "::1",
        str(ipaddress.IPv4Address(0)),
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "::ffff:192.0.2.1",
    ):
        with pytest.raises(BoundaryError):
            resolve_hostname_bounded(
                "bad.example.com",
                lookup_fn=lambda _h, _ip=bad_ip: [
                    (
                        socket.AF_INET6 if ":" in _ip else socket.AF_INET,
                        socket.SOCK_STREAM,
                        6,
                        "",
                        (_ip, 0, 0, 0) if ":" in _ip else (_ip, 0),
                    )
                ],
            )
        with pytest.raises((ValueError, BoundaryError)):
            parse_pin_hosts([f"bad.example.com={bad_ip}"])

    # 6) localhost rejected even as a pinned host
    with pytest.raises((ValueError, BoundaryError)):
        parse_pin_hosts(["localhost=192.0.2.1"])

    # 7) Extra out-of-scope --pin-host rejected
    with pytest.raises(BoundaryError, match="不在当前 scope"):
        resolve_scope_host_bindings(
            parse_scope("app.example.com\n"),
            pinned_hosts=parse_pin_hosts(["other.example.com=192.0.2.9"]),
            lookup_fn=fake_lookup,
        )


def test_r30b_wildcard_and_wildcard_url_strictly_rejected():
    from foam.guard.host_binding import extract_scope_hosts, parse_pin_hosts

    for scope_text in (
        "*.example.com\n",
        "192.0.2.0/24\n*.example.com\n",
        "http://*.example.com:8080/api\n",
        "app.example.com\n*.sub.example.com\n",
    ):
        with pytest.raises(BoundaryError, match="通配"):
            extract_scope_hosts(parse_scope(scope_text))
        with pytest.raises(BoundaryError):
            NetworkPolicy.from_scope(parse_scope(scope_text))

    for bad_pin in (
        "*.example.com=192.0.2.1",
        "app.example.com=",
        "=192.0.2.1",
        "app.example.com=not-an-ip",
        "app.example.com=192.0.2.1/24",
        "app.example.com=fe80::1%eth0",
        "bad host=192.0.2.1",
    ):
        with pytest.raises((ValueError, BoundaryError)):
            parse_pin_hosts([bad_pin])


def test_r30b_policy_helper_protocol_and_netns_hosts_rendering():
    import ipaddress

    from foam.guard.host_binding import HostBinding

    scope = parse_scope(
        "192.0.2.0/24\napp.example.com\nhttp://api.example.com:8080/v1/\n"
    )
    # Parameter-level Scope.cidrs MUST NOT be mutated by R30-B
    assert [str(c) for c in scope.cidrs] == ["192.0.2.0/24"]

    # Without confirmed bindings -> still fail-closed
    with pytest.raises(BoundaryError, match="仅支持 CIDR"):
        NetworkPolicy.from_scope(scope)

    bindings = (
        HostBinding(
            hostname="api.example.com",
            ips=(ipaddress.IPv6Address("2001:db8::11"),),
            source="dns_confirmed",
            resolved_at="2026-12-21T02:00:00+00:00",
        ),
        HostBinding(
            hostname="app.example.com",
            ips=(ipaddress.IPv4Address("198.51.100.10"),),
            source="cli_pin",
            resolved_at="2026-12-21T02:00:00+00:00",
        ),
    )
    policy = NetworkPolicy.from_scope(
        scope,
        digest="sha256:r30b",
        callback_ports=(4444,),
        host_bindings=bindings,
    )
    assert [str(c) for c in policy.cidrs] == [
        "192.0.2.0/24",
        "2001:db8::11/128",
        "198.51.100.10/32",
    ]
    payload = policy.as_payload()
    assert payload["hosts"] == [
        {"hostname": "api.example.com", "ips": ["2001:db8::11"]},
        {"hostname": "app.example.com", "ips": ["198.51.100.10"]},
    ]
    decoded = network_helper.decode_request(
        json.dumps({"op": "create", "policy": payload}, separators=(",", ":")).encode()
    )
    assert decoded["policy"]["hosts"] == payload["hosts"]

    # Helper protocol rejects malformed/uncovered/injection hosts
    for bad_hosts in (
        [{"hostname": "app.example.com", "ips": ["203.0.113.99"]}],  # not in cidrs
        [{"hostname": "*.example.com", "ips": ["198.51.100.10"]}],
        [{"hostname": "app.example.com\n127.0.0.1 evil", "ips": ["198.51.100.10"]}],
        [{"hostname": "app.example.com", "ips": []}],
        [{"hostname": "localhost", "ips": ["198.51.100.10"]}],
        [
            {"hostname": "z.example.com", "ips": ["198.51.100.10"]},
            {"hostname": "a.example.com", "ips": ["198.51.100.10"]},
        ],  # unsorted
    ):
        with pytest.raises(network_helper.ProtocolError):
            network_helper.decode_request(
                json.dumps(
                    {
                        "op": "create",
                        "policy": {
                            "cidrs": ["198.51.100.10/32"],
                            "dns": None,
                            "digest": "d",
                            "hosts": bad_hosts,
                        },
                    }
                ).encode()
            )

    # render_netns_hosts includes loopback + sorted bindings; empty = loopback only
    hosts_text = network_helper.render_netns_hosts(
        network_helper._Policy.from_payload(decoded["policy"])
    )
    assert "127.0.0.1 localhost" in hosts_text
    assert "::1 localhost ip6-localhost ip6-loopback" in hosts_text
    assert "2001:db8::11 api.example.com" in hosts_text
    assert "198.51.100.10 app.example.com" in hosts_text

    empty_hosts_text = network_helper.render_netns_hosts(
        network_helper._Policy.from_payload(
            {"cidrs": [], "dns": None, "digest": "", "callback_ports": [], "hosts": []}
        )
    )
    assert "127.0.0.1 localhost" in empty_hosts_text
    assert "app.example.com" not in empty_hosts_text

    # nft rules bind both outbound and callback_ports to confirmed /32 and /128
    rules = network_helper.render_nft_rules(
        policy,
        table="fnr30b",
        interface="vr30b",
        ipv4="10.255.0.2",
        ipv6="fd11::2",
    )
    assert "ip daddr 198.51.100.10/32 meta l4proto { tcp, udp } accept" in rules
    assert "ip6 daddr 2001:db8::11/128 meta l4proto { tcp, udp } accept" in rules
    assert (
        'iifname != "vr30b" iifname != "lo" fib daddr type local '
        "ip saddr 198.51.100.10/32 tcp dport { 4444 } dnat ip to 10.255.0.2" in rules
    )
    assert (
        'iifname != "vr30b" iifname != "lo" fib daddr type local '
        "ip6 saddr 2001:db8::11/128 tcp dport { 4444 } dnat ip6 to fd11::2" in rules
    )

    # IP-literal URL requires explicit allow_url_ip_hosts=True confirmation
    url_ip_scope = parse_scope("http://198.51.100.5:8080/api/\n")
    with pytest.raises(BoundaryError, match="仅支持 CIDR"):
        NetworkPolicy.from_scope(url_ip_scope)
    url_ip_policy = NetworkPolicy.from_scope(url_ip_scope, allow_url_ip_hosts=True)
    assert [str(c) for c in url_ip_policy.cidrs] == ["198.51.100.5/32"]


def test_r30b_helper_veth_collision_and_hosts_write_cleanup_and_recover(
    tmp_path, monkeypatch
):
    netns_root = tmp_path / "etc_netns"
    monkeypatch.setattr(network_helper, "_NETNS_ETC_ROOT", netns_root)

    helper = make_helper(tmp_path)
    veth_ip = helper.config.host_ipv4
    pol_collide = network_helper._Policy.from_payload(
        {
            "cidrs": [f"{veth_ip}/32"],
            "dns": None,
            "digest": "d",
            "callback_ports": [],
            "hosts": [{"hostname": "gw.example.com", "ips": [veth_ip]}],
        }
    )
    with pytest.raises(BoundaryError, match="veth"):
        helper._validate_policy_for_boundary(pol_collide)

    # Write resolver + hosts -> 0644, no .tmp files inside /etc/netns/<netns>
    pol_ok = network_helper._Policy.from_payload(
        {
            "cidrs": ["198.51.100.10/32"],
            "dns": None,
            "digest": "d1",
            "callback_ports": [],
            "hosts": [{"hostname": "app.example.com", "ips": ["198.51.100.10"]}],
        }
    )
    helper._write_resolver(pol_ok)
    ns_dir = netns_root / helper.config.netns
    entries = sorted(p.name for p in ns_dir.iterdir())
    assert entries == ["hosts", "resolv.conf"]
    assert (ns_dir / "hosts").stat().st_mode & 0o777 == 0o644
    assert "198.51.100.10 app.example.com" in (ns_dir / "hosts").read_text(
        encoding="utf-8"
    )

    # Hot-narrow to empty rewrites hosts to loopback-only (never falls back to host)
    pol_empty = network_helper._Policy.from_payload(
        {"cidrs": [], "dns": None, "digest": "d2", "callback_ports": [], "hosts": []}
    )
    helper._write_resolver(pol_empty)
    narrowed_hosts = (ns_dir / "hosts").read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in narrowed_hosts
    assert "app.example.com" not in narrowed_hosts

    # Cleanup removes both resolv.conf, hosts, and directory cleanly
    result = helper.cleanup()
    assert result["cleanup_status"] == "clean", result
    assert not ns_dir.exists()

    # Recover mode also removes leftover hosts + resolv.conf + directory
    ns_dir.mkdir(parents=True, mode=0o700)
    (ns_dir / "resolv.conf").write_text("options ndots:0\n", encoding="utf-8")
    (ns_dir / "hosts").write_text("198.51.100.10 app.example.com\n", encoding="utf-8")
    rec_state = tmp_path / "rec_state" / "fb0123456789ab"
    rec_work = tmp_path / "rec_work" / "fb0123456789ab"
    rec_state.mkdir(parents=True)
    rec_work.mkdir(parents=True)
    network_helper.write_manifest(rec_state / "manifest.json", manifest_data())
    orig_read = network_helper.read_manifest
    monkeypatch.setattr(
        network_helper,
        "read_manifest",
        lambda path, *, expected_boundary_id, owner_uid=0: orig_read(
            path, expected_boundary_id=expected_boundary_id, owner_uid=os.getuid()
        ),
    )
    class _RecoverAbsentRunner(AbsentRunner):
        def run(self, argv, **kwargs):
            if argv == ["ip", "netns", "list"]:
                self.calls.append(argv)
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return super().run(argv, **kwargs)

    rec_helper = network_helper.BoundaryHelper(
        "fb0123456789ab",
        rec_state,
        rec_work,
        runner=_RecoverAbsentRunner(),
        recover=True,
    )
    rec_res = rec_helper.cleanup()
    assert rec_res["cleanup_status"] == "clean", rec_res
    assert not ns_dir.exists()
