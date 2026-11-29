"""Explicit recovery of initial group delivery to an already adopted Agent.

The old adoption grant remains expired and its one-use fence is retained. A
fresh proof from that same native selected key authorizes a bounded delivery
to the existing receiver. No identity, receiver or group epoch is replaced.
"""
from __future__ import annotations

import hashlib
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from syn.operator.custody import _agent_key_lock, _native_backend
from syn_client.adoption import verify_adoption
from syn_client.custody import verify_ed25519
from syn_client.group import COMMIT_DOMAIN, group_id, group_epoch, verify_group
from syn_client.operator_protocol import SynProtocolError, canonical, exact, hex_bytes, parse
from .adoption import _read_keyring, _x25519_public, _verify_grant, _verify_request
from .group import SEAL_DOMAIN, _derive_group_key, _transfer_key, group_certificate

REQUEST_DOMAIN = b"syn.agent.initial-group-recovery.v1\0"
REQUEST_PROFILE = "syn.agent-initial-group-recovery/1"
TRANSFER_PROFILE = "syn.agent-group-recovery-transfer/1"
SLOT = ".agent.initial-group-recovery.v1"
MAX_ATTEMPTS = 4


def _saved_request(backend, config):
    value = backend.get_password(config["keyring_service"], config["keyring_account"] + SLOT)
    if value is not None and (not isinstance(value, str) or len(value) > 8192):
        raise SynProtocolError("Invalid bounded native group recovery request")
    return value


def _save_request(backend, config, packet):
    value = canonical(packet).decode("ascii")
    if len(value) > 8192:
        raise SynProtocolError("Native group recovery request exceeds its bound")
    backend.set_password(config["keyring_service"], config["keyring_account"] + SLOT, value)
    if _saved_request(backend, config) != value:
        raise SynProtocolError("Native group recovery request readback failed")


def _receipt(packet, operator):
    if not isinstance(packet, dict) or not isinstance(packet.get("receipt"), dict):
        raise SynProtocolError("Group recovery requires the retained adoption receipt")
    body = packet["receipt"]
    # Historical assignment is evidence only. Fresh selected-key possession and
    # explicit current authorization below are required for secret delivery.
    verify_adoption(packet, expected_master_hash=bytes.fromhex(operator), now=body.get("adopted_at"))
    return body, hashlib.sha256(canonical(packet)).hexdigest()


def _absent(backend, config):
    service, account = config["keyring_service"], config["keyring_account"]
    if any(backend.get_password(service, account + suffix) is not None for suffix in
           (".agent.group-key.v1", ".agent.group-certificate.v1", ".agent.group-rollover.v1")):
        raise SynProtocolError("Group custody exists or is incomplete; recovery cannot replace it")


def _receiver(backend, config):
    encoded = _read_keyring(backend, config["keyring_service"], config["keyring_account"], "transfer_private")
    return X25519PrivateKey.from_private_bytes(hex_bytes(encoded, 32, "retained group receiver"))


def _request(packet, receipt, operator, *, now):
    adopted, receipt_hash = _receipt(receipt, operator)
    outer = exact(packet, {"request", "selected_public_key", "signature"}, "group recovery proof")
    body = exact(outer["request"], {"profile", "receipt_sha256", "operator_public_key_hash",
        "network_id", "group_id", "group_epoch", "selected_public_key_hash", "transfer_public_key",
        "challenge", "issued_at", "expires_at"}, "group recovery request")
    issued, expires = body["issued_at"], body["expires_at"]
    if (body["profile"] != REQUEST_PROFILE or body["receipt_sha256"] != receipt_hash
            or body["operator_public_key_hash"] != operator
            or body["selected_public_key_hash"] != adopted["selected_public_key_hash"]
            or type(now) is not int or type(issued) is not int or type(expires) is not int
            or not 1 <= issued <= now <= expires or not 1 <= expires - issued <= 300):
        raise SynProtocolError("Group recovery request differs from assignment or its fresh validity window")
    group_id(body["group_id"]); group_epoch(body["group_epoch"])
    public = hex_bytes(outer["selected_public_key"], 32, "selected Agent key")
    if (hashlib.sha256(public).hexdigest() != adopted["selected_public_key_hash"]
            or outer["selected_public_key"] != receipt["key_proof"]["proof"]["selected_public_key"]
            or hex_bytes(body["challenge"], 32, "recovery challenge") == bytes(32)
            or hex_bytes(body["transfer_public_key"], 32, "retained receiver") == bytes(32)):
        raise SynProtocolError("Group recovery changes the selected Agent or its receiver proof")
    verify_ed25519(public, hex_bytes(outer["signature"], 64, "selected Agent signature"),
                   REQUEST_DOMAIN + canonical(body))
    return body, hashlib.sha256(canonical(packet)).hexdigest(), adopted


def prepare(config, directory, receipt, *, now):
    from .service import AgentSigner
    adopted, receipt_hash = _receipt(receipt, config["expected_operator"])
    if type(now) is not int or not 1 <= now < 2**63 - 300:
        raise SynProtocolError("Invalid group recovery clock")
    with _agent_key_lock(directory, config["keyring_service"], config["keyring_account"] + ".adoption"):
        backend = _native_backend(); _absent(backend, config)
        receiver = _receiver(backend, config)
        signer = AgentSigner(config, adopted["selected_public_key_hash"])
        saved = _saved_request(backend, config)
        if saved is not None:
            prior = parse(saved.encode("ascii"))
            # A retained request is never silently transplanted to another scope.
            old = prior.get("request", {})
            if (old.get("receipt_sha256") != receipt_hash
                    or old.get("transfer_public_key") != _x25519_public(receiver).hex()
                    or old.get("network_id") != config["network_id"]
                    or old.get("group_id") != config["group_id"]
                    or old.get("group_epoch") != config["group_epoch"]):
                raise SynProtocolError("Retained group recovery request changed scope")
            if type(old.get("expires_at")) is int and now <= old["expires_at"]:
                _request(prior, receipt, config["expected_operator"], now=now)
                signer.sign(REQUEST_DOMAIN + canonical(old))
                return prior
        body = {"profile": REQUEST_PROFILE, "receipt_sha256": receipt_hash,
            "operator_public_key_hash": config["expected_operator"], "network_id": config["network_id"],
            "group_id": config["group_id"], "group_epoch": config["group_epoch"],
            "selected_public_key_hash": adopted["selected_public_key_hash"],
            "transfer_public_key": _x25519_public(receiver).hex(), "challenge": os.urandom(32).hex(),
            "issued_at": now, "expires_at": now + 300}
        packet = {"request": body, "selected_public_key": signer.public_key.hex(),
                  "signature": signer.sign(REQUEST_DOMAIN + canonical(body)).hex()}
        _request(packet, receipt, config["expected_operator"], now=now)
        _save_request(backend, config, packet)
        return packet


def seal(server, journal, receipt, request, *, grant_packet, original_request, now, approve):
    body, request_hash, adopted = _request(request, receipt, server.expected_hash, now=now)
    historical_clock = adopted["adopted_at"]
    original_grant, grant_hash = _verify_grant(grant_packet, server.signer.expected_public_hash, historical_clock)
    old_request, old_request_hash = _verify_request(original_request, original_grant, grant_hash, historical_clock)
    if (original_grant["offer_sha256"] != adopted["offer_sha256"]
            or original_grant["selected_public_key_hash"] != adopted["selected_public_key_hash"]
            or old_request["transfer_public_key"] != body["transfer_public_key"]):
        raise SynProtocolError("Group recovery cannot change the original selected-key receiver")
    offer = adopted["offer_sha256"]
    retained = journal.inspect(bytes.fromhex(offer))
    selected = journal._events(offer, "selected")
    sealed = journal._events(offer, "groupsealed")
    confirmed = journal._events(offer, "confirmed")
    if (retained != receipt or len(selected) != 1 or len(confirmed) != 1 or len(sealed) != 1
            or body["network_id"] != server.config["network_id"]
            or body["selected_public_key_hash"] != selected[0]["body"]["commitment"]["selected_public_key_hash"]
            or sealed[0]["body"]["group_id"] != body["group_id"]
            or sealed[0]["body"]["epoch"] != body["group_epoch"]
            or sealed[0]["body"]["grant"] != grant_hash.hex()
            or sealed[0]["body"]["request"] != old_request_hash.hex()
            or confirmed[0]["body"]["grant"] != grant_hash.hex()
            or confirmed[0]["body"]["receipt"] != body["receipt_sha256"]):
        raise SynProtocolError("Group recovery requires the same confirmed assignment and original delivery fence")
    from .group_rollover import group_history
    if group_history(journal, body["group_id"]):
        raise SynProtocolError("Initial group recovery is closed after group rollover")
    completed = [event["body"] for event in journal._events(offer, "grouprecovered")
                 if event["body"]["request_sha256"] == request_hash]
    if completed:
        if len(completed) != 1:
            raise SynProtocolError("Conflicting retained group recovery response")
        return completed[0]["packet"]
    attempts = journal._events(offer, "grouprecovery")
    if any(event["body"]["request_sha256"] == request_hash for event in attempts):
        raise SynProtocolError("Group recovery response is unconfirmed; this request cannot be replayed")
    if len(attempts) >= MAX_ATTEMPTS:
        raise SynProtocolError("Bounded initial group recovery capacity reached")
    decision = {"operator": server.expected_hash, "selected_public_key_hash": body["selected_public_key_hash"],
        "group_id": body["group_id"], "group_epoch": body["group_epoch"], "recovery": True}
    if approve(decision) is not True:
        raise SynProtocolError("Explicit initial group recovery was declined")
    _request(request, receipt, server.expected_hash, now=max(now, int(time.time())))
    journal._append("grouprecovery", offer, {"request_sha256": request_hash,
        "receipt_sha256": body["receipt_sha256"], "group_id": body["group_id"], "epoch": body["group_epoch"]})
    key = _derive_group_key(server.signer, body["network_id"], body["group_id"], body["group_epoch"])
    certificate = group_certificate(server, body["selected_public_key_hash"], body["group_id"], body["group_epoch"], key)
    sender = X25519PrivateKey.generate(); salt, nonce = os.urandom(32), os.urandom(12)
    header = {"profile": TRANSFER_PROFILE, "request_sha256": request_hash,
        "receipt_sha256": body["receipt_sha256"], "sender_public_key": _x25519_public(sender).hex(),
        "salt": salt.hex(), "nonce": nonce.hex()}
    cipher = AESGCM(_transfer_key(sender, body["transfer_public_key"], salt, header, certificate)).encrypt(
        nonce, key, canonical(header) + canonical(certificate))
    packet = {"header": header, "certificate": certificate, "ciphertext": cipher.hex(),
        "signature": server.signer.sign(SEAL_DOMAIN + canonical(header) + canonical(certificate) + cipher).hex()}
    # Retain the exact encrypted response before acknowledging its delivery.
    journal._append("grouprecovered", offer, {"request_sha256": request_hash, "packet": packet})
    return packet


def adopt(config, directory, receipt, request, envelope, *, now):
    from .service import AgentSigner
    body, request_hash, adopted = _request(request, receipt, config["expected_operator"], now=now)
    if any(body[field] != config[field] for field in ("network_id", "group_id", "group_epoch")):
        raise SynProtocolError("Group recovery targets another configured network or epoch")
    packet = exact(envelope, {"header", "certificate", "ciphertext", "signature"}, "recovered group envelope")
    header = exact(packet["header"], {"profile", "request_sha256", "receipt_sha256", "sender_public_key", "salt", "nonce"}, "recovered group header")
    if (header["profile"] != TRANSFER_PROFILE or header["request_sha256"] != request_hash
            or header["receipt_sha256"] != body["receipt_sha256"]):
        raise SynProtocolError("Group recovery envelope differs from the exact fresh request")
    certificate = verify_group(packet["certificate"], expected_operator=config["expected_operator"],
        expected_node=adopted["selected_public_key_hash"], expected_group=config["group_id"], expected_epoch=config["group_epoch"])
    if certificate["network_id"] != config["network_id"]:
        raise SynProtocolError("Recovered group certificate belongs to another network")
    cipher = hex_bytes(packet["ciphertext"], 48, "recovered group secret")
    verify_ed25519(hex_bytes(packet["certificate"]["operator_public_key"], 32, "group issuer"),
        hex_bytes(packet["signature"], 64, "group recovery signature"),
        SEAL_DOMAIN + canonical(header) + canonical(packet["certificate"]) + cipher)
    with _agent_key_lock(directory, config["keyring_service"], config["keyring_account"] + ".adoption"):
        backend = _native_backend(); _absent(backend, config)
        saved = _saved_request(backend, config)
        if saved is None or parse(saved.encode("ascii")) != request:
            raise SynProtocolError("Group recovery request is absent or superseded in native custody")
        receiver = _receiver(backend, config)
        if _x25519_public(receiver).hex() != body["transfer_public_key"]:
            raise SynProtocolError("Group recovery receiver changed")
        AgentSigner(config, adopted["selected_public_key_hash"]).sign(REQUEST_DOMAIN + canonical(body))
        try:
            secret = AESGCM(_transfer_key(receiver, header["sender_public_key"], hex_bytes(header["salt"], 32, "group salt"),
                header, packet["certificate"])).decrypt(hex_bytes(header["nonce"], 12, "group nonce"), cipher,
                    canonical(header) + canonical(packet["certificate"]))
        except InvalidTag:
            raise SynProtocolError("Recovered group envelope failed authentication") from None
        if len(secret) != 32 or hashlib.sha256(COMMIT_DOMAIN + secret).hexdigest() != certificate["group_key_commitment"]:
            raise SynProtocolError("Recovered group key differs from the operator commitment")
        for suffix, value in ((".agent.group-key.v1", secret.hex()),
                              (".agent.group-certificate.v1", canonical(packet["certificate"]).decode("ascii"))):
            slot = config["keyring_account"] + suffix
            backend.set_password(config["keyring_service"], slot, value)
            if backend.get_password(config["keyring_service"], slot) != value:
                raise SynProtocolError("Recovered native group custody readback failed")
        return {"profile": "syn.agent-group-adopted/1", "group_id": config["group_id"],
                "group_epoch": config["group_epoch"], "cog_execution_authorized": False}
