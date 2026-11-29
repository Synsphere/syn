"""Disposable native base-OS custody/launch acceptance, never a user identity.

Run only on the ephemeral Linux CI host, outside any unshare/bwrap wrapper.
Passwords belong solely to the disposable fixture and are never retained.
This single-host gate does not claim two-physical-machine acceptance.
"""
from __future__ import annotations

from contextlib import ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import subprocess
import sys
import termios
import time
from uuid import UUID, uuid4

from syn.agent.enrollment import reserve_offer
from syn.agent.group import seal_group_key
from syn.native_host.service import write_scope
from syn.operator.adoption_cli import operate
from syn.operator.adoption_state import EnrollmentJournal
from syn.operator.custody import _agent_key_lock
from syn.operator.service import OperatorServer, initialize
from syn_client.native_host import native_host_status
from syn_client.operator_protocol import canonical

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_operator_native import native_fixture


class Session:
    def __init__(self, python, root, uid, operator, group, workspace, *, existing=False, password=None):
        self.root, self.uid = root, uid
        self.master, slave = pty.openpty()
        os.fchown(slave, uid, uid)
        os.fchmod(slave, 0o600)
        self.password = password or secrets.token_urlsafe(32)
        self.output, self.terminal, self.answered = bytearray(), bytearray(), set()
        self.closed = False
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "LANG": "C.UTF-8",
                       "GITHUB_ACTIONS": "true", "SYN_NATIVE_TEST_DIAGNOSTICS": "1",
                       "XDG_RUNTIME_DIR": str(root / ("runtime-" + secrets.token_hex(4))),
                       "XDG_DATA_HOME": str(root / "home/.local/share")}
        runtime = Path(environment["XDG_RUNTIME_DIR"])
        runtime.mkdir(mode=0o700)
        os.chown(runtime, uid, uid)
        argv = ["/usr/bin/setpriv", "--reuid=" + str(uid), "--regid=" + str(uid), "--clear-groups", "--",
            "/usr/bin/dbus-run-session", "--", str(python), "-I", "-B", "-m", "syn.native_host", "session",
            "--state-dir", str(root / "identity"), "--keyring-service", "syn.native.fixture", "--keyring-account", "primary",
            "--expected-operator", operator, "--network-id", "native-fixture", "--group-id", group, "--group-epoch", "1",
            "--approved-device-profile", "syn.host-bound-virtual-device/1"]
        if not existing:
            argv.append("--new-identity")

        def terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.tcsetpgrp(slave, os.getpgrp())

        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment, pass_fds=(slave,), preexec_fn=terminal)
        os.close(slave)
        try:
            self.initial = self.read()
        except BaseException:
            self.close()
            raise

    def read(self):
        deadline = time.monotonic() + 30
        prompts = (b"Native keystore password (private, no echo): ", b"Confirm new native keystore password: ")
        while time.monotonic() < deadline:
            if b"\n" in self.output:
                raw, _, remaining = self.output.partition(b"\n")
                self.output[:] = remaining
                assert self.password.encode() not in raw
                return json.loads(raw)
            ready, _, _ = select.select([self.master, self.process.stdout], [], [], 0.1)
            for channel in ready:
                try:
                    part = os.read(channel if isinstance(channel, int) else channel.fileno(), 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    part = b""
                if channel == self.master:
                    self.terminal.extend(part)
                    assert len(self.terminal) < 16384 and self.password.encode() not in self.terminal
                    for index, prompt in enumerate(prompts):
                        if index not in self.answered and prompt in self.terminal:
                            os.write(self.master, self.password.encode() + b"\n")
                            self.answered.add(index)
                else:
                    self.output.extend(part)
                    assert len(self.output) <= 65537
            if self.process.poll() is not None:
                # No terminal/password/argv capture enters CI diagnostics.
                diagnostic = self.process.stderr.read(4096)
                assert self.password.encode() not in diagnostic
                for line in diagnostic.splitlines():
                    if line.startswith(b'{"profile": "syn.native-host-fixture-diagnostic/1"'):
                        print(line.decode("ascii"), flush=True)
                raise AssertionError("Native fixture exited before its bounded public response")
        raise AssertionError("Native fixture public response deadline exceeded")

    def command(self, operation, payload=None):
        self.process.stdin.write(canonical({"operation": operation, "payload": payload}) + b"\n")
        self.process.stdin.flush()
        return self.read()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass  # Still reap/close all owned resources after an observed fence.
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=10)
        self.process.stdout.close()
        self.process.stderr.close()
        os.close(self.master)


def main(*, workspace_id=None, node_ids=None, request_handler=None, exercise=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or sys.platform != "linux" or os.getuid() != 0:
        raise SystemExit("This acceptance owns disposable resources on the ephemeral Linux CI host only")
    python = args.python.absolute()
    assert python.is_file() and python.parent.resolve() == python.parent
    group, workspace = str(uuid4()), str(uuid4())
    # Optional composition belongs only to this disposable CI harness. It does
    # not add a production enrollment flag or share an operator identity.
    if workspace_id is not None:
        assert type(workspace_id) is str and str(UUID(workspace_id)) == workspace_id
        workspace = workspace_id
    if node_ids is not None:
        assert len(node_ids) == 2 and node_ids[0] != node_ids[1]
        assert all(type(node) is str and str(UUID(node)) == node for node in node_ids)
    root = Path("/var/lib/syn-native-ci")
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    accounts, evidence, sessions = [], [], []
    try:
        with ExitStack() as stack:
            custody = root / "custody"
            custody.mkdir(mode=0o700)
            stack.enter_context(native_fixture(custody))
            operator = root / "operator"
            operator.mkdir(mode=0o700)
            created = initialize(operator, service="syn.fixture.native." + secrets.token_hex(8), account="operator", network_id="native-fixture")
            operator_pin = created["identity"]["base_public_key_hash"]
            config = operator / "operator.json"
            operate(config, "adoption-init")
            for index, uid in enumerate((53110, 53111)):
                node = str(uuid4()) if node_ids is None else node_ids[index]
                base = root / node
                base.mkdir(mode=0o755)
                home = base / "home"
                home.mkdir(mode=0o700)
                os.chown(home, uid, uid)
                name = "synnative" + str(index)
                subprocess.run(["/usr/sbin/useradd", "--uid", str(uid), "--user-group", "--no-create-home", "--home-dir", str(home), "--shell", "/usr/sbin/nologin", name], check=True)
                accounts.append((name, uid, base))
                selected = {"profile": "syn.native-host-policy/1", "workspace_id": workspace, "node_id": node,
                    "expected_operator": operator_pin, "execution_profile": "base_os", "role": "workspace-controller", "owner_uid": uid}
                (base / "identity.native-host.json").write_bytes(canonical(selected))
                # Policy's parent must be root-controlled, while the separate
                # identity child belongs to the non-root controller account.
                state = base / "identity"
                state.mkdir(mode=0o700)
                os.chown(state, uid, uid)
                write_scope(state / "agent.json")
                session = Session(python, base, uid, operator_pin, group, workspace)
                sessions.append(session)
                stack.callback(session.close)
                assert session.initial["profile"] == "syn.native-host-session/1"
                assert session.answered == {0, 1}
                assert session.initial["scope"]["host_namespaces"] is True
                offer = session.command("offer", operate(config, "agent-pulse"))
                candidates = reserve_offer(config, offer, uid % 256, approve=lambda _: True)
                choice = session.command("choose", candidates)
                grant = operate(config, "agent-grant", {"offer": offer, "candidates": candidates, "selection": choice}, approve=lambda _: True)
                request = session.command("prepare", grant)
                sealed = operate(config, "agent-seal", {"grant": grant, "request": request})
                adopted = session.command("adopt", {"grant": grant, "request": request, "envelope": sealed})
                receipt = operate(config, "agent-confirm", {"grant": grant, "key_proof": adopted["key_proof"]})
                server = OperatorServer(config)
                journal = EnrollmentJournal(server.directory, server.signer.service, server.signer.account, server.expected_hash)
                with _agent_key_lock(server.directory, server.signer.service, server.signer.account + ".operator"):
                    group_packet = seal_group_key(server=server, journal=journal, grant_packet=grant, request_packet=request,
                        identifier=group, epoch=1, now=int(time.time()), approve=lambda _: True)
                session.command("adopt-group", {"grant": grant, "request": request, "group": group_packet})
                session.command("activate", receipt)
                first = session.command("serve")
                second = session.command("restart")
                agent = second["status"]["agent"]["status"]
                verified = native_host_status(socket_path=state / "agent.sock", owner_uid=uid, expected_policy=selected,
                    expected_hash=hashlib.sha256(bytes.fromhex(agent["selected_public_key"])).hexdigest(), expected_operator=operator_pin,
                    expected_version=agent["runtime"]["runtime_version"], configuration_sha256=agent["configuration_sha256"],
                    assignment_sha256=agent["assignment_sha256"], expected_group=group, expected_epoch=1)
                assert verified["status"]["boot_id"] == second["status"]["boot_id"]
                assert first["status"]["boot_id"] != second["status"]["boot_id"]
                pid = second["status"]["pid"]
                proc = Path("/proc") / str(pid)
                status = dict(row.split(":", 1) for row in (proc / "status").read_text().splitlines())
                assert list(map(int, status["Uid"].split())) == [uid] * 4
                assert all(os.readlink(proc / ("ns/" + kind)) == os.readlink("/proc/1/ns/" + kind) for kind in ("pid", "mnt", "net", "user"))
                evidence.append({"node_id": node, "uid": uid, "readiness": verified,
                    "native_base_os_measured": True, "restart_retained_identity": True, "locked_custody_fenced": False})
                session.command("lock")
                session.process.wait(timeout=12)
                assert session.process.returncode == 2 and not (session.root / "identity/agent.sock").exists()
                evidence[-1]["locked_custody_fenced"] = True
            # Each lifecycle above proves explicit lock before networking. A
            # subsequent genuine unlock reuses the retained account/keyring;
            # transport teardown itself fences both connected native servers.
            active = []
            for item, previous in zip(evidence, sessions, strict=True):
                session = Session(python, previous.root, item["uid"], operator_pin, group, workspace,
                    existing=True, password=previous.password)
                stack.callback(session.close)
                fresh = session.command("serve")
                assert fresh["status"]["agent"]["status"]["selected_public_key"] == item["readiness"]["status"]["agent"]["status"]["selected_public_key"]
                assert fresh["status"]["boot_id"] != item["readiness"]["status"]["boot_id"]
                item["readiness"] = fresh
                active.append(session)
            from ci_native_route import qualify
            transport = qualify(python, root, evidence, active, workspace, group,
                request_handler=request_handler, exercise=exercise,
                poll_interval=0.001 if exercise is not None else 0.02)
            for item, session in zip(evidence, active, strict=True):
                session.process.wait(timeout=12)
                assert session.process.returncode == 2 and not (session.root / "identity/agent.sock").exists()
                item["transport_loss_fenced"] = True
        destination = Path("artifacts/native-host")
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "acceptance.json").write_bytes(canonical({"profile": "syn.native-host-source-acceptance/1",
            "result": "passed", "fixture": "two_native_accounts_one_ephemeral_ci_host", "physical_two_host_acceptance": False,
            "hardware_attested": False, "nodes": evidence, "transport": transport}))
    finally:
        for name, uid, base in reversed(accounts):
            assert base.parent == root
            running = subprocess.run(["/usr/bin/pgrep", "-u", str(uid)], capture_output=True)
            assert running.returncode == 1, "Native fixture still owns processes; cleanup refused"
            subprocess.run(["/usr/sbin/userdel", name], check=True)
            witness = Path("/run/potbot-native-hosts") / base.name
            assert witness.name == base.name and witness.parent == Path("/run/potbot-native-hosts")
            shutil.rmtree(witness)
        if root.exists():
            shutil.rmtree(root)


if __name__ == "__main__":
    main()
