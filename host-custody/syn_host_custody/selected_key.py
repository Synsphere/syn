"""Windows-authority sealing of one approved leaf; only ciphertext leaves custody.

The wire format matches syn.agent.adoption. Cross-platform interop tests use
the Agent's independent verifier/decryptor, rather than a second host decoder.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .core import ROOT_PATH, canonical, sign_operator

GRANT_DOMAIN = b"syn.agent.inheritance.grant.v1\0"
REQUEST_DOMAIN = b"syn.agent.inheritance.request.v1\0"
SEAL_DOMAIN = b"syn.agent.inheritance.seal.v1\0"
KDF_DOMAIN = b"syn.agent.inheritance.aes256gcm.v1\0"
SEAL_CACHE_SUFFIX = ".operator.selected-key-seals.v1"


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Selected-key custody fields differ from the fixed protocol")
    return value


def hex_value(value, size):
    if not isinstance(value, str) or re.fullmatch("[0-9a-f]{" + str(size * 2) + "}", value) is None:
        raise ValueError("Invalid selected-key custody cryptographic field")
    return bytes.fromhex(value)


def verify(public, signature, payload):
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, payload)
    except (InvalidSignature, ValueError) as error:
        raise ValueError("Selected-key custody signature verification failed") from error


def verify_request(grant_packet, request_packet, identity, *, now):
    grant_packet = exact(grant_packet, {"grant", "operator_public_key", "signature"})
    grant = exact(grant_packet["grant"], {"schema_version", "type_ref", "offer_sha256",
        "master_public_key_hash", "temporary_public_key", "inheritance", "independence",
        "selected_public_key_hash", "selection_sha256", "challenge", "issued_at", "expires_at"})
    public = hex_value(grant_packet["operator_public_key"], 32)
    if (type(grant["schema_version"]) is not int or grant["schema_version"] != 1
            or grant["type_ref"] != "synny://type/syn-inherited-key-grant-v1"
            or public.hex() != identity["base_public_key"]
            or grant["master_public_key_hash"] != identity["base_public_key_hash"]
            or type(grant["inheritance"]) is not int or not 0 <= grant["inheritance"] <= 0xFFFFFF
            or type(grant["independence"]) is not int or not 1 <= grant["independence"] <= 8
            or type(grant["issued_at"]) is not int or type(grant["expires_at"]) is not int
            or not 1 <= grant["issued_at"] <= now <= grant["expires_at"] < 2**63
            or not 1 <= grant["expires_at"] - grant["issued_at"] <= 300):
        raise ValueError("Selected-key custody grant is stale or outside its pinned scope")
    for field in ("offer_sha256", "temporary_public_key", "selected_public_key_hash", "selection_sha256", "challenge"):
        if hex_value(grant[field], 32) == bytes(32):
            raise ValueError("Selected-key custody grant contains an empty identity")
    signature = hex_value(grant_packet["signature"], 64)
    verify(public, signature, GRANT_DOMAIN + canonical(grant))
    grant_hash = hashlib.sha256(GRANT_DOMAIN + canonical(grant) + signature).digest()
    packet = exact(request_packet, {"request", "temporary_signature"})
    request = exact(packet["request"], {"schema_version", "type_ref", "grant_sha256", "transfer_public_key", "request_nonce", "requested_at"})
    if (type(request["schema_version"]) is not int or request["schema_version"] != 1
            or request["type_ref"] != "synny://type/syn-inherited-key-request-v1"
            or hex_value(request["grant_sha256"], 32) != grant_hash
            or type(request["requested_at"]) is not int
            or not grant["issued_at"] <= request["requested_at"] <= now
            or hex_value(request["transfer_public_key"], 32) == bytes(32)
            or hex_value(request["request_nonce"], 32) == bytes(32)):
        raise ValueError("Selected-key custody receiver differs from the approved grant")
    signature = hex_value(packet["temporary_signature"], 64)
    verify(hex_value(grant["temporary_public_key"], 32), signature, REQUEST_DOMAIN + canonical(request))
    request_hash = hashlib.sha256(REQUEST_DOMAIN + canonical(request) + signature).digest()
    return grant, grant_hash, request, request_hash


def seal(authority, service, account, seed, identity, grant_packet, request_packet):
    """Require host consent, fence durably, derive and encrypt inside this process."""
    grant, grant_hash, request, request_hash = verify_request(
        grant_packet, request_packet, identity, now=int(time.time()))
    slot = account + SEAL_CACHE_SUFFIX
    saved = authority.store.get_slot(service, slot)
    record = {"profile": "syn.host-selected-key-seals/1", "operator": identity["base_public_key_hash"], "grants": {}} if saved is None else json.loads(saved)
    exact(record, {"profile", "operator", "grants"})
    if (record["profile"] != "syn.host-selected-key-seals/1"
            or record["operator"] != identity["base_public_key_hash"]
            or not isinstance(record["grants"], dict) or len(record["grants"]) > 64):
        raise ValueError("Selected-key custody cache differs from the retained authority")
    key = grant_hash.hex()
    existing = record["grants"].get(key)
    if existing is not None:
        exact(existing, {"request", "envelope"})
        if existing["request"] != request_hash.hex() or existing["envelope"] is None:
            raise ValueError("Selected-key custody release is fenced or changes its receiver")
        return existing["envelope"]
    if len(record["grants"]) >= 64:
        raise ValueError("Selected-key custody grant capacity reached")
    if not authority.approve("Seal this one Syn Agent key inside Windows custody? Selected public-key hash: " + grant["selected_public_key_hash"] + "; receiver request: " + request_hash.hex()):
        raise ValueError("Windows selected-key sealing was declined")
    # A consent dialog can outlive the grant. Revalidate before the first write.
    verify_request(grant_packet, request_packet, identity, now=int(time.time()))
    record["grants"][key] = {"request": request_hash.hex(), "envelope": None}
    authority.store.set_slot(service, slot, canonical(record).decode("ascii"))
    from pycardano.crypto.bip32 import HDWallet
    node = HDWallet.from_entropy(seed.hex(), passphrase="").derive_from_path(
        f"{ROOT_PATH}/{grant['inheritance']}'/{grant['independence']}/0")
    private, public, chain = bytes(node.xprivate_key), bytes(node.public_key), bytes(node.chain_code)
    if len(private) != 64 or len(public) != 32 or len(chain) != 32 or hashlib.sha256(public).hexdigest() != grant["selected_public_key_hash"]:
        raise ValueError("Selected-key custody derivation differs from the approved public key")
    sender = X25519PrivateKey.generate()
    salt, nonce = os.urandom(32), os.urandom(12)
    header = {"schema_version": 1, "type_ref": "synny://type/syn-inherited-key-envelope-v1",
        "grant_sha256": key, "request_sha256": request_hash.hex(),
        "operator_transfer_public_key": sender.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "salt": salt.hex(), "nonce": nonce.hex(), "expires_at": grant["expires_at"]}
    secret = canonical({"schema_version": 1, "xprivate": private.hex(), "public": public.hex(), "chain": chain.hex(), "grant_sha256": key})
    shared = sender.exchange(X25519PublicKey.from_public_bytes(hex_value(request["transfer_public_key"], 32)))
    if shared == bytes(32):
        raise ValueError("Selected-key custody rejected the receiver agreement")
    encryption = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=KDF_DOMAIN + grant_hash + request_hash).derive(shared)
    ciphertext = AESGCM(encryption).encrypt(nonce, secret, canonical(header))
    envelope = {"header": header, "ciphertext": ciphertext.hex(), "operator_signature": sign_operator(seed, SEAL_DOMAIN + canonical(header) + ciphertext).hex()}
    record["grants"][key] = {"request": request_hash.hex(), "envelope": envelope}
    authority.store.set_slot(service, slot, canonical(record).decode("ascii"))
    return envelope
