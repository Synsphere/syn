"""Public verification of a live, root-owned GossipSub transport observation."""
from __future__ import annotations

import hashlib
import os
import secrets
import socket
import stat
import time

from .custody import verify_ed25519
from .operator_protocol import SynProtocolError, canonical, exact, hex_bytes, peer_uid, receive, send
from .pubsub import group_hash, relay_peer_id, scope, verify_hello

PROFILE = "syn.relay-live-status/1"
DOMAIN = b"syn.relay-live-status/1\0"


def verify_status(packet, *, challenge, selected_scope, expected_peer, configuration_sha256, peer_nodes, now=None):
    selected = scope(selected_scope)
    outer = exact(packet, {"status", "public_key", "signature"}, "live relay envelope")
    body = exact(outer["status"], {"profile", "challenge", "pid", "boot_id", "issued_at", "configuration_sha256",
        "group_hash", "local_peer_id", "active", "peers"}, "live relay observation")
    public = hex_bytes(outer["public_key"], 32, "relay public key")
    at = int(time.time()) if now is None else now
    if (body["profile"] != PROFILE or body["challenge"] != challenge or challenge == "00" * 32
            or body["local_peer_id"] != expected_peer or relay_peer_id(public) != expected_peer
            or body["configuration_sha256"] != configuration_sha256 or body["group_hash"] != group_hash(selected)
            or body["active"] is not True or type(body["pid"]) is not int or body["pid"] < 1
            or type(body["issued_at"]) is not int or not at - 5 <= body["issued_at"] <= at + 5
            or type(body["peers"]) is not list or len(body["peers"]) != len(peer_nodes)):
        raise SynProtocolError("Relay proof differs from the selected live native route")
    hex_bytes(challenge, 32, "relay fresh challenge")
    hex_bytes(body["boot_id"], 16, "relay live boot")
    hex_bytes(configuration_sha256, 32, "relay configuration")
    seen = set()
    for entry in body["peers"]:
        exact(entry, {"peer_id", "transport", "remote_address", "hellos"}, "live relay peer")
        peer = entry["peer_id"]
        if (peer in seen or peer not in peer_nodes or entry["transport"] != "tcp/noise/yamux/gossipsub"
                or type(entry["hellos"]) is not list or len(entry["hellos"]) != len(peer_nodes[peer])
                or type(entry["remote_address"]) is not list or len(entry["remote_address"]) != 2
                or type(entry["remote_address"][1]) is not int or not 1 <= entry["remote_address"][1] <= 65535):
            raise SynProtocolError("Live relay cohort or negotiated transport differs")
        import ipaddress
        ipaddress.ip_address(entry["remote_address"][0])
        nodes = set()
        for hello in entry["hellos"]:
            node = hello.get("body", {}).get("node")
            # Roster hellos are frozen for the mesh session. The fresh relay
            # challenge attests the currently open transport; a separate fresh
            # application round trip proves that the remote node responds now.
            verify_hello(hello, selected, expected_node=node, now=hello["body"]["issued_at"])
            nodes.add(node)
        if nodes != set(peer_nodes[peer]) or len(nodes) != len(entry["hellos"]):
            raise SynProtocolError("Live transport's native nodes differ from independently pinned assignments")
        seen.add(peer)
    verify_ed25519(public, hex_bytes(outer["signature"], 64, "relay signature"), DOMAIN + canonical(body))
    return body


def relay_status(*, socket_path, selected_scope, expected_peer, configuration_sha256, peer_nodes):
    if os.name != "posix" or os.getuid() != 0 or socket_path.resolve() != socket_path or not socket_path.is_absolute():
        raise SynProtocolError("Native relay observation requires its privileged local controller")
    parent, entry = socket_path.parent.stat(), socket_path.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o077
            or not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o077):
        raise SynProtocolError("Relay observation endpoint is not private to the root controller")
    challenge = secrets.token_hex(32)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(str(socket_path))
        after = socket_path.lstat()
        if peer_uid(connection) != 0 or (entry.st_dev, entry.st_ino) != (after.st_dev, after.st_ino):
            raise SynProtocolError("Relay observation endpoint changed its native owner")
        send(connection, {"profile": PROFILE, "challenge": challenge, "configuration_sha256": configuration_sha256})
        result = receive(connection)
    verify_status(result, challenge=challenge, selected_scope=selected_scope, expected_peer=expected_peer,
        configuration_sha256=configuration_sha256, peer_nodes=peer_nodes)
    return result
