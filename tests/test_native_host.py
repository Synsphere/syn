"""Public cryptographic contract tests; fixtures do not claim native custody."""
import copy
import hashlib
import time
from uuid import uuid4

import pytest

from syn_client.agent import STATUS_DOMAIN as AGENT_DOMAIN, STATUS_PROFILE as AGENT_PROFILE
from syn_client.native_host import STATUS_DOMAIN, STATUS_PROFILE, observed_scope, policy, verify_status
from syn_client.operator_protocol import SynProtocolError, canonical
from syn_client.releases import RuntimeContract
from test_pubsub import fixture  # noqa: F401 - explicit synthetic crypto fixture


def proof(fixture):
    servers, selected = fixture
    server = servers[0]
    owner = 1001
    picked = policy({"profile": "syn.native-host-policy/1", "workspace_id": str(uuid4()),
        "node_id": str(uuid4()), "expected_operator": selected["operator"], "execution_profile": "base_os",
        "role": "workspace-controller", "owner_uid": owner})
    challenge = "11" * 32
    runtime = RuntimeContract("0.11.2", "0.11.2", ("3.12",), ("linux-x86_64",), ("linux-x86_64",),
        ("agent",), ("syn.agent-local/1", "syn.native-host-local/1"), ("authenticated-agent-ipc",), "20261118_0021")
    agent = {"profile": AGENT_PROFILE, "challenge": challenge, "mode": "agent",
        "selected_public_key": server.signer.public_key.hex(), "operator_public_key_hash": selected["operator"],
        "runtime": runtime.to_dict(), "configuration_sha256": server.config_sha, "assignment_sha256": "22" * 32,
        "pid": 1234, "boot_id": server.boot_id, "boot": 1, "issued_at": int(time.time()),
        "state_sha256": "33" * 32, "custody": "linux-secret-service", "network_id": selected["network_id"],
        "device_profile": "syn.host-bound-virtual-device/1", "hardware_attested": False,
        "cog_execution_authorized": False, "group_certificate": selected["members"][0]}
    scope = {"profile": "syn.native-host-scope/1", "uid": owner, "gid": owner,
        "effective_capabilities_zero": True, "host_namespaces": True, "initial_uid_map": True,
        "internet_socket_creation_allowed": True, "root_read_write": True}
    body = {"profile": STATUS_PROFILE, "challenge": challenge, "pid": agent["pid"], "boot_id": server.boot_id,
        "policy": picked, "policy_sha256": hashlib.sha256(canonical(picked)).hexdigest(), "scope": scope,
        "agent": {"status": agent, "signature": server.signer.sign(AGENT_DOMAIN + canonical(agent)).hex()},
        "execution_authorized": False}
    packet = {"status": body, "signature": server.signer.sign(STATUS_DOMAIN + canonical(body)).hex()}
    pins = dict(challenge=challenge, expected_policy=picked, expected_hash=server.expected_hash,
        expected_operator=selected["operator"], expected_version="0.11.2", configuration_sha256=server.config_sha,
        assignment_sha256="22" * 32, expected_group=selected["group_id"], expected_epoch=selected["group_epoch"])
    return server, packet, pins


def test_native_profile_retains_real_identity_and_does_not_grant_execution(fixture):
    _server, packet, pins = proof(fixture)
    checked = verify_status(packet, **pins)
    assert checked["policy"]["execution_profile"] == "base_os"
    assert checked["execution_authorized"] is False
    assert checked["agent"]["status"]["cog_execution_authorized"] is False


@pytest.mark.parametrize("change", ["wrong_workspace", "wrong_boot", "sandbox_scope", "wrong_challenge",
                                   "wrong_operator", "execution_permission", "unsigned_policy"])
def test_even_signed_native_status_cannot_change_selected_role_or_scope(fixture, change):
    server, packet, pins = proof(fixture)
    packet = copy.deepcopy(packet)
    body = packet["status"]
    if change == "wrong_workspace":
        body["policy"]["workspace_id"] = str(uuid4())
    elif change == "wrong_boot":
        body["boot_id"] = "00" * 16
    elif change == "sandbox_scope":
        body["scope"]["host_namespaces"] = False
    elif change == "wrong_challenge":
        body["challenge"] = "44" * 32
    elif change == "wrong_operator":
        body["policy"]["expected_operator"] = "55" * 32
    elif change == "execution_permission":
        body["execution_authorized"] = True
    else:
        body["policy_sha256"] = "66" * 32
    packet["signature"] = server.signer.sign(STATUS_DOMAIN + canonical(body)).hex()
    with pytest.raises(SynProtocolError):
        verify_status(packet, **pins)


def test_native_profile_refuses_root_and_unknown_scope_fields():
    with pytest.raises(SynProtocolError):
        policy({"profile": "syn.native-host-policy/1", "workspace_id": str(uuid4()), "node_id": str(uuid4()),
            "expected_operator": "11" * 32, "execution_profile": "base_os", "role": "workspace-controller", "owner_uid": 0})
    with pytest.raises(SynProtocolError):
        observed_scope({"profile": "sandbox", "uid": 1001}, 1001)
