"""Public verification of the explicit base-OS workspace-controller profile."""
from __future__ import annotations

import hashlib
import secrets

from .agent import verify_status as verify_agent_status
from .custody import verify_ed25519
from .operator_protocol import SynProtocolError, canonical, exact, hex_bytes, receive, send, uuid
from .pubsub_client import private_connect

CHALLENGE_PROFILE = "syn.native-host-challenge/1"
STATUS_PROFILE = "syn.native-host-status/1"
STATUS_DOMAIN = b"syn.native-host-status/1\0"
POLICY_PROFILE = "syn.native-host-policy/1"


def policy(value):
    value = exact(value, {"profile", "workspace_id", "node_id", "expected_operator", "execution_profile",
                         "role", "owner_uid"}, "native host policy")
    uuid(value["workspace_id"])
    uuid(value["node_id"])
    hex_bytes(value["expected_operator"], 32, "native host operator")
    if (value["profile"] != POLICY_PROFILE or value["execution_profile"] != "base_os"
            or value["role"] != "workspace-controller" or type(value["owner_uid"]) is not int
            or not 1 <= value["owner_uid"] < 2**31):
        raise SynProtocolError("Native host requires an explicit non-root base-OS controller policy")
    return value


def observed_scope(value, owner_uid):
    value = exact(value, {"profile", "uid", "gid", "effective_capabilities_zero", "host_namespaces",
                         "initial_uid_map", "internet_socket_creation_allowed", "root_read_write"}, "native host scope")
    if (value["profile"] != "syn.native-host-scope/1" or value["uid"] != owner_uid
            or type(value["uid"]) is not int or type(value["gid"]) is not int or value["gid"] < 1
            or any(value[name] is not True for name in ("effective_capabilities_zero", "host_namespaces",
                "initial_uid_map", "internet_socket_creation_allowed", "root_read_write"))):
        raise SynProtocolError("Process does not have the selected native base-OS scope")
    return value


def verify_status(value, *, challenge, expected_policy, expected_hash, expected_operator, expected_version,
                  configuration_sha256, assignment_sha256, expected_group, expected_epoch, now=None):
    outer = exact(value, {"status", "signature"}, "native host status envelope")
    body = exact(outer["status"], {"profile", "challenge", "pid", "boot_id", "policy", "policy_sha256",
                                  "scope", "agent", "execution_authorized"}, "native host status")
    selected = policy(expected_policy)
    if (body["profile"] != STATUS_PROFILE or body["challenge"] != challenge or body["policy"] != selected
            or body["policy_sha256"] != hashlib.sha256(canonical(selected)).hexdigest()
            or selected["expected_operator"] != expected_operator or body["execution_authorized"] is not False):
        raise SynProtocolError("Native host reply differs from the independently selected deployment policy")
    agent = verify_agent_status(body["agent"], challenge=challenge, expected_hash=expected_hash,
        expected_operator=expected_operator, expected_version=expected_version, configuration_sha256=configuration_sha256,
        assignment_sha256=assignment_sha256, expected_group=expected_group, expected_epoch=expected_epoch, now=now)
    if body["pid"] != agent["pid"] or body["boot_id"] != agent["boot_id"]:
        raise SynProtocolError("Native host and retained identity refer to different processes")
    if "syn.native-host-local/1" not in agent["runtime"]["api_profiles"]:
        raise SynProtocolError("The selected runtime does not support the native host profile")
    observed_scope(body["scope"], selected["owner_uid"])
    verify_ed25519(hex_bytes(agent["selected_public_key"], 32, "native host public key"),
        hex_bytes(outer["signature"], 64, "native host signature"), STATUS_DOMAIN + canonical(body))
    return body


def native_host_status(*, socket_path, owner_uid, expected_policy, challenge=None, **pins):
    selected = policy(expected_policy)
    if selected["owner_uid"] != owner_uid:
        raise SynProtocolError("Native host IPC owner differs from selected policy")
    challenge = secrets.token_hex(32) if challenge is None else challenge
    if hex_bytes(challenge, 32, "native host challenge") == bytes(32):
        raise SynProtocolError("Native host challenge must be fresh and nonzero")
    request = {"profile": CHALLENGE_PROFILE, "challenge": challenge,
        "expected_public_key_hash": pins["expected_hash"], "configuration_sha256": pins["configuration_sha256"],
        "policy_sha256": hashlib.sha256(canonical(selected)).hexdigest()}
    with private_connect(socket_path, owner_uid) as connection:
        send(connection, request)
        result = receive(connection)
    verify_status(result, challenge=challenge, expected_policy=selected, **pins)
    return result
