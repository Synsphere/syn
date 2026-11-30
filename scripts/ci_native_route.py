"""Loopback transport between genuinely enrolled native CI nodes.

This exercises actual TCP/Noise/Yamux/GossipSub with native keystores. Both
nodes still share one ephemeral CI kernel; it is not physical-host acceptance.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import threading
import time

from syn.mesh_gossipsub import LEGACY_PROFILE, peer_id
from syn_client.native_host import native_host_status, verify_status
from syn_client.operator_protocol import canonical
from syn_client.pubsub import scope
from syn_client.relay_status import relay_status
from syn_client.remote_rpc import Endpoint, NativeCarrier


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


def qualify(python, root, nodes, sessions, workspace, group, *, transport_exercise=None):
    assert os.getuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"
    folder = root / "transport"
    folder.mkdir(mode=0o700)
    agent_statuses = [row["readiness"]["status"]["agent"]["status"] for row in nodes]
    operator = agent_statuses[0]["operator_public_key_hash"]
    selected = scope({"profile": "syn.private-pubsub-scope/1", "operator": operator,
        "workspace_id": workspace, "session_id": secrets.token_hex(16), "network_id": "native-fixture",
        "group_id": group, "group_epoch": 1, "members": [agent["group_certificate"] for agent in agent_statuses]})
    node_hashes = [hashlib.sha256(bytes.fromhex(agent["selected_public_key"])).hexdigest() for agent in agent_statuses]
    directories, peers, addresses = [], [], []
    for index in range(2):
        directory = folder / str(index)
        directory.mkdir(mode=0o700)
        key = directory / "relay.seed"
        with os.fdopen(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(secrets.token_bytes(32))
        peers.append(peer_id(key))
        directories.append(directory)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            addresses.append("/ip4/127.0.0.1/tcp/" + str(listener.getsockname()[1]))
    with ExitStack() as stack:
        configs, processes = [], []
        for index in range(2):
            other = 1 - index
            value = {"profile": LEGACY_PROFILE, "scope": selected, "identity_path": str(directories[index] / "relay.seed"),
                "listen": addresses[index], "peers": [{"peer_id": peers[other], "address": addresses[other], "nodes": [node_hashes[other]]}],
                "endpoints": [{"node": node_hashes[index], "socket": str(sessions[index].root / "identity/agent.sock"), "owner_uid": nodes[index]["uid"]}]}
            raw = canonical(value)
            config = directories[index] / "relay.json"
            with os.fdopen(os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
                stream.write(raw)
            configs.append(hashlib.sha256(raw).hexdigest())
            process = subprocess.Popen([str(python), "-I", "-B", "-m", "syn.native_host.relay", "--config", str(config),
                "--status-socket", str(directories[index] / "status.sock")], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(process)
            stack.callback(stop, process)
        proofs = []
        for index in range(2):
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                assert all(process.poll() is None for process in processes), "Native fixture relay exited before qualification"
                try:
                    proof = relay_status(socket_path=directories[index] / "status.sock", selected_scope=selected,
                        expected_peer=peers[index], configuration_sha256=configs[index],
                        peer_nodes={peers[1 - index]: [node_hashes[1 - index]]})
                    proofs.append(proof)
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            else:
                raise AssertionError("Actual native fixture relay did not qualify its live transport")
        endpoints, pins, carriers = [], [], []
        boots = {node_hashes[i]: nodes[i]["readiness"]["status"]["boot_id"] for i in range(2)}
        for index, agent in enumerate(agent_statuses):
            options = dict(socket_path=sessions[index].root / "identity/agent.sock", owner_uid=nodes[index]["uid"],
                expected_node=node_hashes[index], configuration_sha256=agent["configuration_sha256"],
                selected_scope=selected, expected_boot=boots[node_hashes[index]])
            carriers.append({**options, "socket_path": str(options["socket_path"])})
            carrier = NativeCarrier(**options)
            carrier.exchange("status")
            endpoints.append(Endpoint(carrier, peer_boots=boots))
            pins.append(dict(socket_path=options["socket_path"], owner_uid=options["owner_uid"],
                expected_policy=nodes[index]["readiness"]["status"]["policy"], expected_hash=node_hashes[index],
                expected_operator=operator, expected_version=agent["runtime"]["runtime_version"],
                configuration_sha256=agent["configuration_sha256"], assignment_sha256=agent["assignment_sha256"],
                expected_group=group, expected_epoch=1))
        stopped = threading.Event()
        errors = []

        def handler(method, params, receipt):
            assert receipt["envelope"]["header"]["node"] == node_hashes[0]
            if method == "host.qualify":
                assert set(params) == {"challenge"}
                return {"nativeStatus": native_host_status(challenge=params["challenge"], **pins[1])}
            raise AssertionError("No additional native fixture operation is installed")

        def serve():
            try:
                while not stopped.is_set():
                    endpoints[1].serve_once(handler)
                    stopped.wait(0.02)
            except Exception as error:
                errors.append(type(error).__name__)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            challenge = secrets.token_hex(32)
            reply = endpoints[0].call(node_hashes[1], "host.qualify", {"challenge": challenge}, timeout=5)
            assert reply.packet["ok"] is True
            selected_pins = {key: value for key, value in pins[1].items() if key not in {"socket_path", "owner_uid"}}
            fresh = verify_status(reply.result["nativeStatus"], challenge=challenge, **selected_pins)
            assert fresh["boot_id"] == boots[node_hashes[1]]
            assert not fresh["execution_authorized"]
            assert reply.native_receipt["envelope"]["header"]["node"] == node_hashes[1]
            result = {"fixture": "native_keystores_two_accounts_one_ci_kernel_loopback", "physical_two_host_acceptance": False,
                "routes": proofs, "fresh_native_reply": reply.result["nativeStatus"], "rpc_reply": reply.packet}
        finally:
            stopped.set()
            worker.join(5)
            assert not worker.is_alive() and not errors, errors
        # Hand off only public pins after the qualification consumer retires.
        # Relays and genuinely enrolled sessions remain alive in this stack;
        # a composed fixture may become the single RPC consumer for each node.
        if transport_exercise is not None:
            result["application"] = transport_exercise({
                "profile": "syn.native-route-fixture/1", "workspace_id": workspace,
                "node_ids": [node["node_id"] for node in nodes], "node_hashes": node_hashes,
                "node_pids": [node["readiness"]["status"]["pid"] for node in nodes],
                "carriers": carriers, "peer_boots": boots, "scope": selected,
                "physical_two_host_acceptance": False,
            })
        return result
