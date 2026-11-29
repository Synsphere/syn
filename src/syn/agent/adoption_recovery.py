"""Explicit recovery of an expired handoff, preserving the selected identity.

The operator retains the original fences and waits out every possible v1 grant
lifetime. The Agent reuses its private receiver and refuses recovery once any
selected leaf credential exists. Public retry frames are retained before a
credential digest changes, so an interrupted retry remains reconcilable.
"""
from __future__ import annotations

import hashlib
import os
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from syn_client.operator_protocol import SynProtocolError, canonical, exact, hex_bytes, parse
from syn.operator.custody import _agent_key_lock, _native_backend
from . import adoption
from .temporary import AgentTemporaryOsSigner

DOMAIN = b"syn.agent.inheritance.recovery.v1\0"
TYPE = "synny://type/syn-inherited-key-recovery-v1"
WAIT_PROFILE = "syn.adoption-recovery-wait/1"
HISTORY_PROFILE = "syn.agent-adoption-recoveries/1"


def _unconfirmed(journal, offer):
    selected = journal._events(offer, "selected")
    if (len(selected) != 1 or any(journal._events(offer, kind)
            for kind in ("receipt", "confirmed", "groupsealed", "grouprolled"))):
        raise SynProtocolError("Recovery requires an unconfirmed original selection")
    commitment = selected[0]["body"]["commitment"]
    journal.require_selected(commitment)
    grant = journal.active_grant(offer)
    sealed = [event for event in journal._events(offer, "sealed")
              if event["body"]["grant"] == grant]
    if len(sealed) != 1:
        raise SynProtocolError("Recovery requires the original fenced receiver request")
    return commitment, grant, sealed[0]["body"]["request"]


def start_recovery(server, journal, offer, *, now, approve):
    """Native owner consent precedes a durable 301-second quarantine."""
    hex_bytes(offer, 32, "recovery pledge")
    selected, grant, request = _unconfirmed(journal, offer)
    prior = [event["body"] for event in journal._events(offer, "recoverywait")
             if event["body"]["grant_sha256"] == grant]
    if prior:
        if len(prior) != 1:
            raise SynProtocolError("Conflicting recovery quarantine")
        return prior[0]
    if approve({**selected, "previous_grant_sha256": grant, "previous_request_sha256": request}) is not True:
        raise SynProtocolError("Explicit handoff recovery was declined")
    now = max(now, int(time.time()))
    if type(now) is not int or not 1 <= now < 2**63 - 301:
        raise SynProtocolError("Invalid recovery clock")
    body = {"profile": WAIT_PROFILE, "offer_sha256": offer, "grant_sha256": grant,
            "request_sha256": request, "selection_sha256": selected["selection_sha256"],
            "started_at": now, "not_before": now + adoption.MAX_LIFETIME + 1}
    journal._append("recoverywait", offer, body)
    return body


def reissue_grant(server, journal, offer, *, now, approve):
    """Retain the complete new grant and signed recovery ticket atomically."""
    hex_bytes(offer, 32, "recovery pledge")
    # A lost public response may be retrieved verbatim, never minted twice.
    issued = journal._events(offer, "reissued")
    current = journal.active_grant(offer)
    restarting = any(event["body"]["grant_sha256"] == current for event in journal._events(offer, "recoverywait"))
    if issued and current == issued[-1]["body"]["grant"] and not restarting:
        result = issued[-1]["body"]["packet"]
        adoption._verify_grant(result["grant"], server.signer.expected_public_hash, now)
        return result
    selected, old_grant, old_request = _unconfirmed(journal, offer)
    waits = [event["body"] for event in journal._events(offer, "recoverywait")
             if event["body"]["grant_sha256"] == old_grant]
    if len(waits) != 1:
        raise SynProtocolError("Recovery needs an independently retained quarantine")
    wait = waits[0]
    exact(wait, {"profile", "offer_sha256", "grant_sha256", "request_sha256", "selection_sha256", "started_at", "not_before"}, "recovery quarantine")
    if (wait["profile"] != WAIT_PROFILE or wait["request_sha256"] != old_request
            or wait["selection_sha256"] != selected["selection_sha256"]
            or type(wait["started_at"]) is not int or type(wait["not_before"]) is not int
            or wait["not_before"] != wait["started_at"] + adoption.MAX_LIFETIME + 1
            or type(now) is not int or now < wait["not_before"]):
        raise SynProtocolError("Recovery quarantine has not expired or differs from the original handoff")
    if approve(selected) is not True:
        raise SynProtocolError("Explicit recovery grant acceptance was declined")
    now = max(now, int(time.time()))
    grant, digest = adoption._new_grant_packet(selection=selected, authorizer=journal,
        signer=server.signer, ledger=journal, now=now, lifetime=300)
    body = {"schema_version": 1, "type_ref": TYPE, "master_public_key_hash": server.expected_hash,
        "offer_sha256": offer, "selection_sha256": selected["selection_sha256"],
        "previous_grant_sha256": old_grant, "previous_request_sha256": old_request,
        "grant_sha256": digest.hex(), "started_at": wait["started_at"], "not_before": wait["not_before"],
        "issued_at": now, "expires_at": grant["grant"]["expires_at"]}
    ticket = {"recovery": body, "operator_public_key": server.signer.public_key.hex(),
              "signature": server.signer.sign(DOMAIN + canonical(body)).hex()}
    result = {"grant": grant, "recovery": ticket}
    verify_recovery(result, server.signer.expected_public_hash, max(now, int(time.time())))
    # Re-check the complete original selection/fence immediately before commit.
    if _unconfirmed(journal, offer) != (selected, old_grant, old_request):
        raise SynProtocolError("Recovery handoff changed before commit")
    journal._append("reissued", offer, {"grant": digest.hex(), "previous_grant": old_grant,
        "previous_request": old_request, "packet": result})
    return result


def verify_recovery(packet, expected_master, now):
    value = exact(packet, {"grant", "recovery"}, "recovery handoff")
    grant, grant_hash = adoption._verify_grant(value["grant"], expected_master, now)
    outer = exact(value["recovery"], {"recovery", "operator_public_key", "signature"}, "recovery ticket")
    body = exact(outer["recovery"], {"schema_version", "type_ref", "master_public_key_hash", "offer_sha256",
        "selection_sha256", "previous_grant_sha256", "previous_request_sha256", "grant_sha256",
        "started_at", "not_before", "issued_at", "expires_at"}, "recovery ticket fields")
    if (type(body["schema_version"]) is not int or body["schema_version"] != 1 or body["type_ref"] != TYPE
            or outer["operator_public_key"] != value["grant"]["operator_public_key"]
            or body["master_public_key_hash"] != grant["master_public_key_hash"]
            or body["offer_sha256"] != grant["offer_sha256"] or body["selection_sha256"] != grant["selection_sha256"]
            or body["grant_sha256"] != grant_hash.hex() or body["expires_at"] != grant["expires_at"]
            or body["issued_at"] != grant["issued_at"] or type(body["started_at"]) is not int
            or type(body["not_before"]) is not int or not 1 <= body["started_at"]
            or body["not_before"] != body["started_at"] + adoption.MAX_LIFETIME + 1
            or not body["not_before"] <= body["issued_at"] <= now):
        raise SynProtocolError("Recovery ticket changes the identity, grant or expiry quarantine")
    for name in ("previous_grant_sha256", "previous_request_sha256"):
        if hex_bytes(body[name], 32, name) == bytes(32):
            raise SynProtocolError("Recovery ticket lacks the original handoff commitment")
    if body["previous_grant_sha256"] == body["grant_sha256"]:
        raise SynProtocolError("Recovery must replace an expired grant")
    signature = hex_bytes(outer["signature"], 64, "recovery signature")
    adoption._verify(hex_bytes(outer["operator_public_key"], 32, "recovery issuer"), signature, DOMAIN + canonical(body))
    return grant, grant_hash, body, hashlib.sha256(DOMAIN + canonical(body) + signature).hexdigest()


def prepare_request(*, packet, service, account, lock_dir, expected_master_hash, now):
    """Keep all Agent keys, and change only the explicitly superseded digest."""
    grant, grant_hash, ticket, ticket_hash = verify_recovery(packet, expected_master_hash, now)
    adoption._entry(service, account)
    with _agent_key_lock(lock_dir, service, account + ".adoption"):
        store = _native_backend()
        if any(adoption._read_keyring(store, service, account, name) is not None for name in adoption.ADOPTED_SLOTS):
            raise SynProtocolError("An adopted or partial selected leaf cannot be recovered this way")
        encoded = adoption._read_keyring(store, service, account, "transfer_private")
        old_digest = adoption._read_keyring(store, service, account, "request_digest")
        if encoded is None:
            raise SynProtocolError("Recovery cannot recreate a missing Agent receiver")
        receiver = X25519PrivateKey.from_private_bytes(hex_bytes(encoded, 32, "retained receiver"))
        saved = adoption._read_keyring(store, service, account, "recovery")
        history = {"profile": HISTORY_PROFILE, "recoveries": []} if saved is None else parse(saved.encode("ascii"))
        exact(history, {"profile", "recoveries"}, "Agent recovery history")
        if history["profile"] != HISTORY_PROFILE or not isinstance(history["recoveries"], list) or len(history["recoveries"]) > 8:
            raise SynProtocolError("Invalid bounded Agent recovery history")
        prior = [entry for entry in history["recoveries"] if entry["ticket_sha256"] == ticket_hash]
        if prior:
            if len(prior) != 1 or prior[0] != history["recoveries"][-1]:
                raise SynProtocolError("Recovery cannot replay an earlier superseded ticket")
            request = prior[0]["request"]
        else:
            if old_digest != ticket["previous_request_sha256"] or len(history["recoveries"]) >= 8:
                raise SynProtocolError("Recovery ticket differs from the retained request or exceeds capacity")
            signer = AgentTemporaryOsSigner(service, account, adoption._sha(bytes.fromhex(grant["temporary_public_key"])))
            body = {"schema_version": 1, "type_ref": adoption.REQUEST_TYPE, "grant_sha256": grant_hash.hex(),
                "transfer_public_key": adoption._x25519_public(receiver).hex(), "request_nonce": os.urandom(32).hex(), "requested_at": now}
            request = {"request": body, "temporary_signature": signer.sign(adoption.REQUEST_DOMAIN + canonical(body)).hex()}
            history["recoveries"].append({"ticket_sha256": ticket_hash, "request": request})
            # Retain exact public retry data before changing the request digest.
            adoption._write_keyring(store, service, account, "recovery", canonical(history).decode("ascii"))
        body, digest = adoption._verify_request(request, grant, grant_hash, now)
        if (body["transfer_public_key"] != adoption._x25519_public(receiver).hex()
                or old_digest not in {ticket["previous_request_sha256"], digest.hex()}):
            raise SynProtocolError("Recovery receiver or digest changed unexpectedly")
        adoption._write_keyring(store, service, account, "request_digest", digest.hex())
        return request
