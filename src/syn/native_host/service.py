"""Native workspace-controller service using existing Syn leaf/group custody."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import sys
import threading
from uuid import UUID

from syn.agent.service import AgentServer
from syn.operator.custody import credential_transport
from syn_client.agent import CHALLENGE_PROFILE as AGENT_CHALLENGE
from syn_client.native_host import CHALLENGE_PROFILE, STATUS_DOMAIN, STATUS_PROFILE, observed_scope, policy
from syn_client.operator_protocol import SynProtocolError, canonical, exact, parse


def _same_file(before, after):
    # Reading may update atime (including relatime on a fresh scope witness).
    # Retain inode, ownership and content-change checks without mistaking that
    # legitimate access-time update for replacement of the protected file.
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    return all(getattr(before, field) == getattr(after, field) for field in fields)


def load_policy(config_path, *, check_owner=True):
    # Keep the policy outside the account-owned identity directory. Initial
    # enrollment still requires an empty identity directory, and its owner
    # cannot rename a new policy into the controller-owned parent directory.
    path = config_path.parent.parent / (config_path.parent.name + ".native-host.json")
    parent = path.parent.stat()
    before = path.lstat()
    if (path.resolve() != path or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_mode & 0o022 or not stat.S_ISREG(before.st_mode) or before.st_uid != 0
            or before.st_mode & 0o022 or before.st_nlink != 1 or not 0 < before.st_size <= 4096):
        raise SynProtocolError("Native execution policy requires a bounded controller-installed root-owned file")
    raw = path.read_bytes()
    if not _same_file(before, path.lstat()):
        raise SynProtocolError("Native execution policy changed while reading")
    value = policy(parse(raw))
    if (check_owner and value["owner_uid"] != os.getuid()) or canonical(value) != raw:
        raise SynProtocolError("Native execution policy differs from the actual process owner or canonical bytes")
    return value


def _namespace_witness(config_path):
    selected = load_policy(config_path)
    path = Path("/run/potbot-native-hosts") / selected["node_id"] / "host-scope.json"
    before, parent = path.lstat(), path.parent.stat()
    if (path.resolve() != path or not stat.S_ISREG(before.st_mode) or before.st_uid != 0
            or before.st_mode & 0o022 or before.st_nlink != 1 or before.st_size > 4096
            or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022):
        raise SynProtocolError("Native scope has no protected root witness")
    raw = path.read_bytes()
    value = exact(parse(raw), {"profile", "boot_id", "namespaces", "policy_sha256"}, "native scope witness")
    names = {"pid", "mnt", "net", "user", "ipc", "uts", "cgroup"}
    if (not _same_file(before, path.lstat()) or canonical(value) != raw or value["profile"] != "syn.native-host-root-scope/1"
            or value["policy_sha256"] != hashlib.sha256(canonical(selected)).hexdigest()
            or value["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or type(value["namespaces"]) is not dict or set(value["namespaces"]) != names):
        raise SynProtocolError("Native root witness differs from the current host boot or selected policy")
    return value["namespaces"]


def write_scope(config_path):
    """Root-only ExecStartPre observation; it carries no identity or grant."""
    if sys.platform != "linux" or os.getuid() != 0:
        raise SynProtocolError("Only the native root launcher can record the host scope")
    selected = load_policy(config_path, check_owner=False)
    names = ("pid", "mnt", "net", "user", "ipc", "uts", "cgroup")
    observed = {name: os.readlink(f"/proc/1/ns/{name}") for name in names}
    if any(os.readlink(f"/proc/self/ns/{name}") != value for name, value in observed.items()):
        raise SynProtocolError("Native root launcher is outside the base host namespaces")
    path = Path("/run/potbot-native-hosts") / selected["node_id"]
    for folder in (path.parent, path):
        folder.mkdir(mode=0o755, exist_ok=True)
        info = folder.lstat()
        if folder.resolve() != folder or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SynProtocolError("Native host runtime directory has unsafe ownership")
    boot = str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    value = {"profile": "syn.native-host-root-scope/1", "boot_id": boot, "namespaces": observed,
             "policy_sha256": hashlib.sha256(canonical(selected)).hexdigest()}
    from syn.operator.state import sync_directory, write_new
    pending = path / ("scope-" + secrets.token_hex(16) + ".json")
    write_new(pending, canonical(value))
    pending.chmod(0o644)
    pending.replace(path / "host-scope.json")
    sync_directory(path)


def require_scope(config_path):
    if sys.platform != "linux" or os.getuid() == 0:
        raise SynProtocolError("Native host requires Linux and a separate non-root controller account")
    status = Path("/proc/self/status").read_text()
    root = [row.split() for row in Path("/proc/self/mountinfo").read_text().splitlines() if row.split()[4] == "/"]
    allowed = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family, socket.SOCK_STREAM):
                allowed.append(True)
        except OSError:
            allowed.append(False)
    value = {"profile": "syn.native-host-scope/1", "uid": os.getuid(), "gid": os.getgid(),
        "effective_capabilities_zero": "CapEff:\t0000000000000000\n" in status,
        "host_namespaces": all(os.readlink(f"/proc/self/ns/{name}") == expected
            for name, expected in _namespace_witness(config_path).items()),
        "initial_uid_map": [list(map(int, row.split())) for row in Path("/proc/self/uid_map").read_text().splitlines()]
            == [[0, 0, 4294967295]], "internet_socket_creation_allowed": all(allowed),
        "root_read_write": len(root) == 1 and "rw" in root[0][5].split(",")}
    return observed_scope(value, os.getuid())


class NativeHostServer(AgentServer):
    def __init__(self, config_path):
        self.native_policy = load_policy(config_path)
        require_scope(config_path)
        super().__init__(config_path)
        if self.native_policy["expected_operator"] != self.config["expected_operator"]:
            raise SynProtocolError("Native controller belongs to another operator")

    def health_request(self):
        return {"profile": CHALLENGE_PROFILE, "challenge": secrets.token_hex(32),
            "expected_public_key_hash": self.expected_hash, "configuration_sha256": self.config_sha,
            "policy_sha256": hashlib.sha256(canonical(self.native_policy)).hexdigest()}

    @credential_transport()
    def status(self, request):
        if request.get("profile") != CHALLENGE_PROFILE:
            # Pub-sub health and existing public identity verification retain
            # their exact profile. Neither authorizes native effect execution.
            return super().status(request)
        exact(request, {"profile", "challenge", "expected_public_key_hash", "configuration_sha256",
                        "policy_sha256"}, "native host challenge")
        selected = load_policy(self.config_path)
        digest = hashlib.sha256(canonical(selected)).hexdigest()
        if selected != self.native_policy or request["policy_sha256"] != digest:
            raise SynProtocolError("Native controller policy changed or differs from its independent pin")
        agent_request = {key: value for key, value in request.items() if key != "policy_sha256"}
        agent_request["profile"] = AGENT_CHALLENGE
        agent = super().status(agent_request)
        body = {"profile": STATUS_PROFILE, "challenge": request["challenge"], "pid": agent["status"]["pid"],
            "boot_id": self.boot_id, "policy": selected, "policy_sha256": digest, "scope": require_scope(self.config_path),
            "agent": agent, "execution_authorized": False}
        return {"status": body, "signature": self.signer.sign(STATUS_DOMAIN + canonical(body)).hex()}


def run(config_path, *, stopped=None):
    server = NativeHostServer(config_path)
    if stopped is None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: server.stopped.set())
    else:
        server.stopped = stopped
    server.serve()


def daemon(config_path):
    """Wait for an explicit native unlock; never create/replace an identity."""
    from syn.agent.session import _start_keyring, _stop
    from syn.operator.custody import _agent_key_lock, _native_backend
    from syn.agent.device import load_config
    require_scope(config_path)
    selected = load_policy(config_path)
    config, _ = load_config(config_path)
    if config["expected_operator"] != selected["expected_operator"]:
        raise SynProtocolError("Native daemon policy and identity belong to different operators")
    stopped = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    with _agent_key_lock(config_path.parent, config["keyring_service"], config["keyring_account"] + ".session"):
        credential_service = _start_keyring(unlock_native=False)
        try:
            while not stopped.is_set():
                if credential_service.poll() is not None:
                    raise SynProtocolError("Owned native credential service exited")
                try:
                    _native_backend().get_password("syn.operator.readiness", "absent-probe")
                except Exception:
                    stopped.wait(0.5)
                    continue
                # On transport/custody failure the service exits and the native
                # supervisor restarts it locked. It never silently reenrolls.
                run(config_path, stopped=stopped)
                return
        finally:
            _stop(credential_service)


def custody(config_path):
    """Start locked native custody before first enrollment; no implicit unlock."""
    from syn.agent.session import _start_keyring, _stop
    require_scope(config_path)
    stopped = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    credential_service = _start_keyring(unlock_native=False)
    try:
        while not stopped.wait(0.25):
            if credential_service.poll() is not None:
                raise SynProtocolError("Owned native credential service exited")
    finally:
        _stop(credential_service)
