"""One native unlock for a bounded enrollment scope in one broker lifetime.

The bearer token stays in the private Operator controller. It is never a durable
approval, an Agent credential, a generic signing grant or an export capability.
"""
from __future__ import annotations
import copy
import hashlib
import hmac
import json
import os
import re
import time
from uuid import UUID

PROFILE = "syn.enrollment-session/1"
SCOPE_PROFILE = "syn.enrollment-session-scope/1"
GRANT_DOMAIN = b"syn.agent.inheritance.grant.v1\0"
CANDIDATE_DOMAIN = b"syn.agent.candidates.v2\0"
GROUP_CERT_DOMAIN = b"syn.agent.group-certificate.v1\0"
GROUP_SEAL_DOMAIN = b"syn.agent.group-seal.v1\0"
RECOVERY_DOMAIN = b"syn.agent.inheritance.recovery.v1\0"
RECEIPT_DOMAIN = b"syn.operator.agent-adoption.v1\0"
PULSE_DOMAIN = b"syn.operator.confidential-enrollment.v1\0"
DOMAINS = (GRANT_DOMAIN, CANDIDATE_DOMAIN, GROUP_CERT_DOMAIN, GROUP_SEAL_DOMAIN,
           RECOVERY_DOMAIN, RECEIPT_DOMAIN, PULSE_DOMAIN)


def _hex(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None and value != "00" * 32


def validate_scope(value):
    if not isinstance(value, dict) or set(value) != {
            "profile", "network_id", "group_id", "group_epoch", "targets", "duration_seconds"}:
        raise ValueError("Enrollment session scope has unknown fields")
    if (value["profile"] != SCOPE_PROFILE
            or not isinstance(value["network_id"], str)
            or re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value["network_id"]) is None
            or not isinstance(value["group_id"], str)
            or str(UUID(value["group_id"])) != value["group_id"] or UUID(value["group_id"]).int == 0
            or type(value["group_epoch"]) is not int or not 1 <= value["group_epoch"] < 2**31
            or type(value["duration_seconds"]) is not int or not 1 <= value["duration_seconds"] <= 1800
            or not isinstance(value["targets"], list) or not 1 <= len(value["targets"]) <= 8):
        raise ValueError("Invalid bounded enrollment session scope")
    temporary, offers = set(), set()
    for target in value["targets"]:
        if (not isinstance(target, dict) or set(target) != {"temporary_public_key", "offer_sha256", "selected_public_key_hash"}
                or not _hex(target["temporary_public_key"]) or not _hex(target["offer_sha256"])
                or target["selected_public_key_hash"] is not None and not _hex(target["selected_public_key_hash"])
                or target["temporary_public_key"] in temporary or target["offer_sha256"] in offers):
            raise ValueError("Enrollment session targets must be distinct exact native pledges")
        temporary.add(target["temporary_public_key"]); offers.add(target["offer_sha256"])
    return copy.deepcopy(value)


class EnrollmentSession:
    def __init__(self, service, account, pin, scope):
        self.service, self.account, self.pin = service, account, pin
        self.scope = validate_scope(scope)
        self.targets = {target["offer_sha256"]: copy.deepcopy(target) for target in self.scope["targets"]}
        if any(target["selected_public_key_hash"] == pin for target in self.targets.values()):
            raise ValueError("Enrollment cannot assign the operator base identity")
        self.token = os.urandom(32).hex()
        self.started = int(time.time()); self.deadline = time.monotonic() + self.scope["duration_seconds"]
        self.expires = self.started + self.scope["duration_seconds"]
        self.closed = False; self.requests = 0

    def live(self):
        return (not self.closed and self.started <= time.time() <= self.expires
                and time.monotonic() <= self.deadline and self.requests < 256)

    def matches(self, req):
        return (self.live() and req.get("service") == self.service and req.get("account") == self.account
                and req.get("pin") == self.pin and isinstance(req.get("enrollment_token"), str)
                and hmac.compare_digest(req["enrollment_token"], self.token))

    def result(self):
        # This result contains a private bearer token. Callers must not log it.
        return {"profile": PROFILE, "operator_public_key_hash": self.pin, "scope": copy.deepcopy(self.scope),
                "token": self.token, "expires_at": self.expires}

    def _target(self, offer, temporary=None, selected=None):
        target = self.targets.get(offer)
        if (target is None or temporary is not None and temporary != target["temporary_public_key"]
                or selected is not None and target["selected_public_key_hash"] != selected):
            raise ValueError("Enrollment request changes the approved native target")
        return target

    def _group(self, body):
        if (body.get("network_id", self.scope["network_id"]) != self.scope["network_id"]
                or body.get("group_id") != self.scope["group_id"]
                or body.get("group_epoch", body.get("epoch")) != self.scope["group_epoch"]):
            raise ValueError("Enrollment request changes the approved network or group epoch")

    def _certificate(self, packet):
        body = packet.get("body")
        if not isinstance(body, dict):
            raise ValueError("Missing typed group certificate")
        self._group(body)
        if (body.get("operator_public_key_hash") != self.pin
                or body.get("node_public_key_hash") not in
                    {target["selected_public_key_hash"] for target in self.targets.values() if target["selected_public_key_hash"]}):
            raise ValueError("Group certificate changes the approved selected identity")

    def authorize(self, req, seed, identity):
        from .core import canonical, candidate_hashes
        if not self.matches(req):
            raise ValueError("Enrollment session is locked, expired or belongs to another owner")
        op = req.get("op"); bind = None
        if op == "group_key":
            if set(req) != {"op", "service", "account", "pin", "network_id", "group_id", "epoch", "enrollment_token"}:
                raise ValueError("Unknown scoped group request fields")
            self._group(req)
        elif op == "seal_selected_key":
            from .selected_key import verify_request
            if set(req) != {"op", "service", "account", "pin", "grant", "request", "enrollment_token"}:
                raise ValueError("Unknown scoped selected-key request fields")
            grant, _, _, _ = verify_request(req["grant"], req["request"], identity, now=int(time.time()))
            self._target(grant["offer_sha256"], grant["temporary_public_key"], grant["selected_public_key_hash"])
        elif op == "sign":
            if set(req) != {"op", "service", "account", "pin", "payload", "enrollment_token"}:
                raise ValueError("Unknown scoped signature fields")
            payload = bytes.fromhex(req["payload"])
            domain = next((domain for domain in DOMAINS if payload.startswith(domain)), None)
            if domain is None:
                raise ValueError("Signature domain is outside the enrollment session")
            raw = payload[len(domain):]
            if domain == GROUP_SEAL_DOMAIN:
                # Header and certificate are canonical JSON followed by exactly
                # 48 ciphertext bytes. Decode only the bounded public prefix.
                decoder = json.JSONDecoder(); text = raw.decode("ascii", errors="replace")
                header, end = decoder.raw_decode(text); certificate, finish = decoder.raw_decode(text, end)
                if (raw[:end] != canonical(header) or raw[end:finish] != canonical(certificate)
                        or len(raw) - finish != 48 or not isinstance(header, dict)
                        or header.get("profile") not in {"syn.agent-group-transfer/1", "syn.agent-group-recovery-transfer/1"}):
                    raise ValueError("Invalid bounded group transfer signature")
                self._certificate(certificate)
            else:
                body = json.loads(raw)
                if not isinstance(body, dict) or raw != canonical(body):
                    raise ValueError("Enrollment signatures require canonical typed objects")
                if domain == GROUP_CERT_DOMAIN:
                    self._certificate({"body": body})
                elif domain == PULSE_DOMAIN:
                    pulse = body.get("signed_pulse", {}).get("pulse", {})
                    if (body.get("profile") != "syn.confidential-enrollment-pulse/1"
                            or pulse.get("network_id") != self.scope["network_id"]
                            or pulse.get("master_public_key_hash") != self.pin):
                        raise ValueError("Confidential enrollment pulse changes session scope")
                else:
                    offer = body.get("offer_sha256", body.get("pledge_offer_sha256"))
                    target = self._target(offer)
                    operator = body.get("master_public_key_hash", body.get("target_master_public_key_hash"))
                    if operator != self.pin:
                        raise ValueError("Enrollment signature changes the pinned operator")
                    if domain == GRANT_DOMAIN:
                        expected = {"schema_version", "type_ref", "offer_sha256", "master_public_key_hash", "temporary_public_key",
                            "inheritance", "independence", "selected_public_key_hash", "selection_sha256", "challenge", "issued_at", "expires_at"}
                        if (set(body) != expected or type(body["schema_version"]) is not int or body["schema_version"] != 1
                                or body["type_ref"] != "synny://type/syn-inherited-key-grant-v1"
                                or body["temporary_public_key"] != target["temporary_public_key"]
                                or type(body["independence"]) is not int or not 1 <= body["independence"] <= 8
                                or type(body["issued_at"]) is not int or type(body["expires_at"]) is not int
                                or not 1 <= body["issued_at"] <= int(time.time()) <= body["expires_at"]
                                or not 1 <= body["expires_at"] - body["issued_at"] <= 300
                                or not _hex(body["challenge"]) or not _hex(body["selection_sha256"])):
                            raise ValueError("Invalid scoped selected-key grant")
                        selected = candidate_hashes(seed, body["inheritance"])[body["independence"] - 1]
                        if body["selected_public_key_hash"] != selected or target["selected_public_key_hash"] not in {None, selected}:
                            raise ValueError("Scoped grant differs from actual HD selection")
                        bind = target, selected
                    elif domain in {RECOVERY_DOMAIN, RECEIPT_DOMAIN}:
                        selected = body.get("selected_public_key_hash")
                        # Recovery tickets carry the immutable selection digest,
                        # while receipts name the actual selected key.
                        if selected is not None:
                            self._target(offer, selected=selected)
        else:
            raise ValueError("Operation is outside the enrollment session")
        return bind

    def consume(self, bind):
        if not self.live():
            raise ValueError("Enrollment session expired before the operation")
        self.requests += 1
        if bind is not None:
            target, selected = bind; target["selected_public_key_hash"] = selected
