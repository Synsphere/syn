"""Synthetic custody fixtures exercise real HD keys and the complete Agent codec."""
from __future__ import annotations

import copy
import time

import pytest

from syn.agent import adoption, adoption_recovery as recovery, enrollment
from syn.operator import adoption_state
from syn.operator import service as operator_service
from syn.operator.adoption_cli import operate
from syn_client.operator_protocol import SynProtocolError
from tests.test_agent import scenario as scenario, grant, adopt


@pytest.fixture
def interrupted(scenario, monkeypatch):
    monkeypatch.setattr(recovery, "_native_backend", lambda: scenario["backend"])
    granted = grant(scenario)
    requested = enrollment.prepare(scenario["config"], scenario["agent"], granted, now=int(time.time()))
    with monkeypatch.context() as failure:
        def no_root_export(*args, **kwargs):
            raise RuntimeError("synthetic host adapter refused Root export")
        failure.setattr(adoption, "_seal_node", no_root_export)
        with pytest.raises(RuntimeError):
            operate(scenario["operator"], "agent-seal", {"grant": granted, "request": requested})
    server = operator_service.OperatorServer(scenario["operator"])
    journal = adoption_state.EnrollmentJournal(server.directory, server.signer.service, server.signer.account, server.expected_hash)
    return scenario, server, journal, granted, requested


def fresh_recovery(interrupted, monkeypatch):
    scenario, server, journal, granted, requested = interrupted
    offer = granted["grant"]["offer_sha256"]
    wait = recovery.start_recovery(server, journal, offer, now=int(time.time()), approve=lambda _: True)
    monkeypatch.setattr(time, "time", lambda: wait["not_before"])
    packet = recovery.reissue_grant(server, journal, offer, now=int(time.time()), approve=lambda _: True)
    return scenario, server, journal, packet, wait


def test_expired_handoff_recovers_same_leaf_receiver_and_temporary_identity(interrupted, monkeypatch):
    scenario, server, journal, original, old_request = interrupted
    retained = copy.deepcopy(scenario["backend"].values)
    prefix = copy.deepcopy(journal.read()["events"])
    scenario, server, journal, packet, wait = fresh_recovery(interrupted, monkeypatch)
    new = packet["grant"]["grant"]
    assert adoption._selection(new) == adoption._selection(original["grant"])
    assert new["expires_at"] > original["grant"]["expires_at"]
    assert wait["not_before"] > original["grant"]["expires_at"]
    assert recovery.reissue_grant(server, journal, new["offer_sha256"], now=int(time.time()), approve=lambda _: False) == packet
    request = enrollment.prepare_recovery(scenario["config"], scenario["agent"], packet, now=int(time.time()))
    assert request["request"]["transfer_public_key"] == old_request["request"]["transfer_public_key"]
    assert enrollment.prepare_recovery(scenario["config"], scenario["agent"], packet, now=int(time.time())) == request
    for key, value in retained.items():
        if not key[1].endswith((".adoption.request_digest.v1", ".operator.adoption-state.v1")):
            assert scenario["backend"].values[key] == value
    envelope = operate(scenario["operator"], "agent-seal", {"grant": packet["grant"], "request": request})
    result = adopt(scenario, packet["grant"], request, envelope)
    receipt = operate(scenario["operator"], "agent-confirm", {"grant": packet["grant"], "key_proof": result["key_proof"]})
    assert receipt["receipt"]["selected_public_key_hash"] == original["grant"]["selected_public_key_hash"]
    assert journal.read()["events"][:len(prefix)] == prefix
    assert [e["kind"] for e in journal.read()["events"]] == ["selected", "granted", "sealed", "recoverywait", "reissued", "sealed", "receipt", "confirmed"]
    with pytest.raises(SynProtocolError, match="unconfirmed"):
        recovery.start_recovery(server, journal, new["offer_sha256"], now=int(time.time()), approve=lambda _: True)


def test_native_owner_denial_and_full_expiry_quarantine_are_mandatory(interrupted, monkeypatch):
    scenario, server, journal, original, _ = interrupted
    offer = original["grant"]["offer_sha256"]
    before = journal.path.read_bytes()
    with pytest.raises(SynProtocolError, match="declined"):
        recovery.start_recovery(server, journal, offer, now=int(time.time()), approve=lambda _: False)
    assert journal.path.read_bytes() == before
    wait = recovery.start_recovery(server, journal, offer, now=int(time.time()), approve=lambda _: True)
    before = journal.path.read_bytes()
    for clock in (wait["started_at"] - 1, wait["not_before"] - 1):
        monkeypatch.setattr(time, "time", lambda: clock)
        with pytest.raises(SynProtocolError, match="quarantine"):
            recovery.reissue_grant(server, journal, offer, now=clock, approve=lambda _: True)
        assert journal.path.read_bytes() == before
    with pytest.raises(SynProtocolError, match="recovery"):
        journal.active_seal(offer)
    monkeypatch.setattr(time, "time", lambda: wait["not_before"])
    with pytest.raises(SynProtocolError, match="declined"):
        recovery.reissue_grant(server, journal, offer, now=int(time.time()), approve=lambda _: False)
    assert journal.path.read_bytes() == before


@pytest.mark.parametrize("field", ["previous_request_sha256", "selection_sha256", "not_before", "signature", "extra"])
def test_changed_recovery_ticket_never_mutates_agent_keys(interrupted, monkeypatch, field):
    scenario, _, _, packet, _ = fresh_recovery(interrupted, monkeypatch)
    before = dict(scenario["backend"].values)
    packet = copy.deepcopy(packet)
    if field == "signature":
        packet["recovery"]["signature"] = "00" * 64
    elif field == "extra":
        packet["approved"] = True
    elif field == "not_before":
        packet["recovery"]["recovery"][field] -= 1
    else:
        packet["recovery"]["recovery"][field] = "00" * 32
    with pytest.raises(SynProtocolError):
        enrollment.prepare_recovery(scenario["config"], scenario["agent"], packet, now=int(time.time()))
    assert scenario["backend"].values == before


def test_interrupted_digest_update_resumes_exact_public_request(interrupted, monkeypatch):
    scenario, _, _, packet, _ = fresh_recovery(interrupted, monkeypatch)
    config = scenario["config"]
    before = dict(scenario["backend"].values)
    real_write = adoption._write_keyring
    with monkeypatch.context() as failure:
        def interrupted_write(store, service, account, name, value):
            if name == "request_digest":
                raise RuntimeError("synthetic interruption before digest update")
            return real_write(store, service, account, name, value)
        failure.setattr(adoption, "_write_keyring", interrupted_write)
        with pytest.raises(RuntimeError):
            enrollment.prepare_recovery(config, scenario["agent"], packet, now=int(time.time()))
    request = enrollment.prepare_recovery(config, scenario["agent"], packet, now=int(time.time()))
    assert enrollment.prepare_recovery(config, scenario["agent"], packet, now=int(time.time())) == request
    slot = (config["keyring_service"], adoption._credential_slot(config["keyring_account"], "transfer_private"))
    assert scenario["backend"].values[slot] == before[slot]


def test_partial_leaf_credentials_block_receiver_recovery(interrupted, monkeypatch):
    scenario, _, _, packet, _ = fresh_recovery(interrupted, monkeypatch)
    config = scenario["config"]
    slot = (config["keyring_service"], adoption._credential_slot(config["keyring_account"], "public"))
    scenario["backend"].values[slot] = "incomplete retained leaf"
    before = dict(scenario["backend"].values)
    with pytest.raises(SynProtocolError, match="partial"):
        enrollment.prepare_recovery(config, scenario["agent"], packet, now=int(time.time()))
    assert scenario["backend"].values == before


def test_second_interrupted_recovery_preserves_the_entire_grant_chain(interrupted, monkeypatch):
    case, server, journal, packet, _ = fresh_recovery(interrupted, monkeypatch)
    request = enrollment.prepare_recovery(case["config"], case["agent"], packet, now=int(time.time()))
    with monkeypatch.context() as failure:
        def interrupted_seal(*args, **kwargs):
            raise RuntimeError("second synthetic handoff failure")
        failure.setattr(adoption, "_seal_node", interrupted_seal)
        with pytest.raises(RuntimeError):
            operate(case["operator"], "agent-seal", {"grant": packet["grant"], "request": request})
    offer = packet["grant"]["grant"]["offer_sha256"]
    wait = recovery.start_recovery(server, journal, offer, now=int(time.time()), approve=lambda _: True)
    monkeypatch.setattr(time, "time", lambda: wait["not_before"])
    again = recovery.reissue_grant(server, journal, offer, now=int(time.time()), approve=lambda _: True)
    next_request = enrollment.prepare_recovery(case["config"], case["agent"], again, now=int(time.time()))
    assert next_request["request"]["transfer_public_key"] == request["request"]["transfer_public_key"]
    assert len(journal._events(offer, "reissued")) == 2
    assert again["grant"]["grant"]["selected_public_key_hash"] == packet["grant"]["grant"]["selected_public_key_hash"]
