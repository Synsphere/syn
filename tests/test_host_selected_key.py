"""Synthetic keys only: Windows custody must interoperate with the real Agent codec."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host-custody"))
from syn_host_custody import core, selected_key
from syn.agent import adoption
from tests.test_windows_host_custody import FakeVault


@pytest.fixture
def sealed_request():
    seed = bytes(range(32))  # Public synthetic test entropy, never deployment identity.
    identity = core.public_identity(seed)
    temporary = Ed25519PrivateKey.generate()
    receiver = X25519PrivateKey.generate()
    now = int(time.time())
    grant = {"schema_version": 1, "type_ref": adoption.GRANT_TYPE,
        "offer_sha256": "12" * 32, "master_public_key_hash": identity["base_public_key_hash"],
        "temporary_public_key": temporary.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "inheritance": 12345, "independence": 3,
        "selected_public_key_hash": core.candidate_hashes(seed, 12345)[2],
        "selection_sha256": "34" * 32, "challenge": "56" * 32,
        "issued_at": now, "expires_at": now + 240}
    signature = core.sign_operator(seed, adoption.GRANT_DOMAIN + core.canonical(grant))
    packet = {"grant": grant, "operator_public_key": identity["base_public_key"], "signature": signature.hex()}
    _, digest = adoption._verify_grant(packet, bytes.fromhex(identity["base_public_key_hash"]), now)
    request = {"schema_version": 1, "type_ref": adoption.REQUEST_TYPE,
        "grant_sha256": digest.hex(), "transfer_public_key": receiver.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "request_nonce": os.urandom(32).hex(), "requested_at": now}
    request_packet = {"request": request, "temporary_signature": temporary.sign(adoption.REQUEST_DOMAIN + core.canonical(request)).hex()}
    vault = FakeVault()
    vault.create_identity("syn.operator/synthetic-test", seed, identity)
    broker = core.Authority(vault, approve=lambda _: True)
    call = {"op": "seal_selected_key", "service": "syn.operator", "account": "synthetic-test", "pin": identity["base_public_key_hash"], "grant": packet, "request": request_packet}
    return broker, vault, call, receiver, seed


def test_host_ciphertext_opens_only_with_the_original_agent_receiver(sealed_request):
    broker, vault, call, receiver, seed = sealed_request
    envelope = broker.request(call)
    grant, grant_hash = adoption._verify_grant(call["grant"], bytes.fromhex(call["pin"]), int(time.time()))
    request, request_hash = adoption._verify_request(call["request"], grant, grant_hash, int(time.time()))
    key = adoption._unseal(grant, grant_hash, request, request_hash, envelope, receiver, bytes.fromhex(call["grant"]["operator_public_key"]), int(time.time()))
    assert hashlib.sha256(key["public"]).hexdigest() == grant["selected_public_key_hash"]
    assert set(envelope) == {"header", "ciphertext", "operator_signature"}
    assert seed.hex() not in json.dumps(envelope) and key["xprivate"].hex() not in json.dumps(envelope)
    with pytest.raises(adoption.SynProtocolError):
        adoption._unseal(grant, grant_hash, request, request_hash, envelope, X25519PrivateKey.generate(), bytes.fromhex(call["grant"]["operator_public_key"]), int(time.time()))
    broker.approve = lambda _: False
    assert broker.request(call) == envelope  # Exact cached ciphertext, no new release.
    assert len(vault.secrets) == 1


@pytest.mark.parametrize("field", ["grant_signature", "receiver_signature", "grant_body", "receiver_body", "operator_pin", "extra_field"])
def test_host_refuses_tampering_before_retaining_any_release(sealed_request, field):
    broker, vault, original, _, _ = sealed_request
    call = copy.deepcopy(original)
    if field == "grant_signature":
        call["grant"]["signature"] = "00" * 64
    elif field == "receiver_signature":
        call["request"]["temporary_signature"] = "00" * 64
    elif field == "grant_body":
        call["grant"]["grant"]["independence"] = 4
    elif field == "receiver_body":
        call["request"]["request"]["transfer_public_key"] = "88" * 32
    elif field == "operator_pin":
        call["pin"] = "00" * 32
    else:
        call["approved"] = True
    with pytest.raises(ValueError):
        broker.request(call)
    assert not vault.secrets


def test_host_decline_and_late_approval_do_not_consume_a_seal(sealed_request, monkeypatch):
    broker, vault, call, _, _ = sealed_request
    broker.approve = lambda _: False
    with pytest.raises(ValueError, match="declined"):
        broker.request(call)
    assert not vault.secrets
    def late_approval(_message):
        monkeypatch.setattr(selected_key.time, "time", lambda: call["grant"]["grant"]["expires_at"] + 1)
        return True
    broker.approve = late_approval
    with pytest.raises(ValueError, match="stale"):
        broker.request(call)
    assert not vault.secrets


def test_host_seal_fence_is_not_generic_secret_storage(sealed_request):
    broker, vault, call, _, _ = sealed_request
    broker.request(call)
    slot = call["account"] + selected_key.SEAL_CACHE_SUFFIX
    for operation in ("get", "set"):
        with pytest.raises(ValueError):
            broker.request({"op": operation, "service": "syn.operator", "account": "slot", "slot": slot, "value": "rollback"})


def test_native_operator_delegates_without_reading_root_credentials(sealed_request, monkeypatch):
    broker, _, call, receiver, _ = sealed_request
    recorded = []
    class Signer:
        expected_public_hash = bytes.fromhex(call["pin"])
        public_key = bytes.fromhex(call["grant"]["operator_public_key"])
        def seal_selected_key(self, grant, request):
            assert recorded and recorded[-1][0] == "fenced"
            return broker.request({**call, "grant": grant, "request": request})
    class Journal:
        master_hash = Signer.expected_public_hash
        def require_selected(self, selected):
            assert selected == adoption._selection(call["grant"]["grant"])
            recorded.append(("selected", selected))
        def reserve_seal(self, **binding):
            recorded.append(("fenced", binding))
    def forbidden(*args, **kwargs):
        pytest.fail("Windows custody must never read Root HD slots through WSL")
    monkeypatch.setattr(adoption, "_seal_node", forbidden)
    journal = Journal()
    envelope = adoption.seal_selected_key(grant_packet=call["grant"], request_packet=call["request"],
        signer=Signer(), authorizer=journal, ledger=journal, now=int(time.time()))
    grant, gh = adoption._verify_grant(call["grant"], Signer.expected_public_hash, int(time.time()))
    request, rh = adoption._verify_request(call["request"], grant, gh, int(time.time()))
    assert adoption._unseal(grant, gh, request, rh, envelope, receiver, Signer.public_key,
        int(time.time()))["public"]


def test_pending_windows_seal_cannot_derive_twice(sealed_request, monkeypatch):
    broker, vault, call, _, _ = sealed_request
    def interrupted(*args, **kwargs):
        raise RuntimeError("synthetic interruption after the host fence")
    monkeypatch.setattr(selected_key, "AESGCM", interrupted)
    with pytest.raises(RuntimeError):
        broker.request(call)
    assert len(vault.secrets) == 1
    with pytest.raises(ValueError, match="fenced"):
        broker.request(call)


@pytest.mark.parametrize("capabilities", [None, [], "syn.host-selected-key-seal/1"])
def test_old_or_malformed_host_capability_fails_before_enrollment(sealed_request, monkeypatch, capabilities):
    from syn.operator import host_custody
    broker, _, call, _, _ = sealed_request
    def request(body):
        if body["op"] == "health":
            return {"profile": "syn.host-custody/1", "ready": True, "capabilities": capabilities}
        assert body["op"] == "identity"
        return broker.request(body)
    monkeypatch.setattr(host_custody, "request", request)
    signer = host_custody.HostHdOperatorSigner(call["service"], call["account"], bytes.fromhex(call["pin"]))
    with pytest.raises(adoption.SynProtocolError, match="Upgrade Windows custody"):
        adoption._new_grant_packet(selection={}, signer=signer, authorizer=object(), ledger=object(), now=int(time.time()))
