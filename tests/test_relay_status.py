"""Cryptographic relay observation contract; this fixture is not a live route."""
import copy
import secrets
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from syn_client.operator_protocol import SynProtocolError, canonical
from syn_client.pubsub import group_hash, relay_peer_id
from syn_client.relay_status import DOMAIN, PROFILE, verify_status
from test_pubsub import connected, fixture, public  # noqa: F401


def observation(native_fixture):
    key = Ed25519PrivateKey.generate()
    raw = public(key)
    local_peer = relay_peer_id(raw)
    with connected(native_fixture) as (nodes, _relay, _captured, selected):
        remote = relay_peer_id(public(Ed25519PrivateKey.generate()))
        body = {"profile": PROFILE, "challenge": secrets.token_hex(32), "pid": 1234, "boot_id": secrets.token_hex(16),
            "issued_at": int(time.time()), "configuration_sha256": "12" * 32, "group_hash": group_hash(selected),
            "local_peer_id": local_peer, "active": True, "peers": [{"peer_id": remote,
                "transport": "tcp/noise/yamux/gossipsub", "remote_address": ["192.0.2.2", 45121], "hellos": [nodes[1].hello()]}]}
        packet = {"status": body, "public_key": raw.hex(), "signature": key.sign(DOMAIN + canonical(body)).hex()}
        pins = dict(challenge=body["challenge"], selected_scope=selected, expected_peer=local_peer,
            configuration_sha256=body["configuration_sha256"], peer_nodes={remote: [nodes[1].server.expected_hash]})
        return key, packet, pins


def test_fresh_relay_observation_binds_exact_peer_assignments_and_native_boots(fixture):
    _key, packet, pins = observation(fixture)
    checked = verify_status(packet, **pins)
    assert checked["peers"][0]["transport"] == "tcp/noise/yamux/gossipsub"
    assert checked["peers"][0]["hellos"][0]["body"]["node"] in next(iter(pins["peer_nodes"].values()))


@pytest.mark.parametrize("change", ["stale", "wrong_peer", "fallback", "wrong_group", "challenge", "duplicate_node"])
def test_signed_observations_cannot_substitute_route_scope_or_transport(fixture, change):
    key, packet, pins = observation(fixture)
    packet = copy.deepcopy(packet)
    body = packet["status"]
    if change == "stale":
        body["issued_at"] -= 30
    elif change == "wrong_peer":
        body["peers"][0]["peer_id"] = body["local_peer_id"]
    elif change == "fallback":
        body["peers"][0]["transport"] = "ssh"
    elif change == "wrong_group":
        body["group_hash"] = "34" * 32
    elif change == "challenge":
        body["challenge"] = "56" * 32
    else:
        body["peers"][0]["hellos"] *= 2
    packet["signature"] = key.sign(DOMAIN + canonical(body)).hex()
    with pytest.raises(SynProtocolError):
        verify_status(packet, **pins)
