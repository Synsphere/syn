"""Real HD/envelope codecs with explicit synthetic credential/host fixtures.

These tests never establish native custody, human consent or production authority.
"""
from __future__ import annotations
import copy
import time
import pytest

from syn.agent import group, group_recovery as recovery, service
from syn.operator import adoption_state
from syn.operator import service as operator_service
from syn.operator.adoption_cli import operate
from syn_client.consensus import PolicyError
from syn_client.operator_protocol import SynProtocolError, canonical
from tests.test_agent import scenario as scenario, handoff, adopt, GROUP_ID


@pytest.fixture
def interrupted_group(scenario, monkeypatch):
    monkeypatch.setattr(recovery, "_native_backend", lambda: scenario["backend"])
    granted, request, envelope = handoff(scenario)
    adopted = adopt(scenario, granted, request, envelope)
    receipt = operate(scenario["operator"], "agent-confirm", {"grant": granted, "key_proof": adopted["key_proof"]})
    server = operator_service.OperatorServer(scenario["operator"])
    journal = adoption_state.EnrollmentJournal(server.directory, server.signer.service, server.signer.account, server.expected_hash)
    with monkeypatch.context() as failure:
        def denied(*args, **kwargs):
            raise RuntimeError("explicit synthetic Windows custody denial")
        failure.setattr(group, "_derive_group_key", denied)
        with pytest.raises(RuntimeError):
            group.seal_group_key(server=server, journal=journal, grant_packet=granted, request_packet=request,
                identifier=GROUP_ID, epoch=1, now=int(time.time()), approve=lambda _: True)
    original = {"keys": copy.deepcopy(scenario["backend"].values), "events": copy.deepcopy(journal.read()["events"])}
    assert original["events"][-1]["kind"] == "groupsealed"
    return scenario, server, journal, granted, request, receipt, original


def prepare(case):
    fixture, _, _, _, _, receipt, _ = case
    return recovery.prepare(fixture["config"], fixture["agent"], receipt, now=int(time.time()))


def seal(case, request, *, approve=lambda _: True):
    _, server, journal, grant, original_request, receipt, _ = case
    return recovery.seal(server, journal, receipt, request, grant_packet=grant,
        original_request=original_request, now=int(time.time()), approve=approve)


def accept(case, request, envelope):
    fixture, _, _, _, _, receipt, _ = case
    return recovery.adopt(fixture["config"], fixture["agent"], receipt, request, envelope, now=int(time.time()))


def test_expired_original_grant_recovers_same_selected_key_receiver_and_epoch(interrupted_group, monkeypatch):
    fixture, server, journal, grant, original_request, receipt, original = interrupted_group
    monkeypatch.setattr(time, "time", lambda: grant["grant"]["expires_at"] + 500)
    with pytest.raises(SynProtocolError):
        group.seal_group_key(server=server, journal=journal, grant_packet=grant, request_packet=original_request,
            identifier=GROUP_ID, epoch=1, now=int(time.time()), approve=lambda _: True)
    request = prepare(interrupted_group)
    assert request["request"]["transfer_public_key"] == original_request["request"]["transfer_public_key"]
    assert prepare(interrupted_group) == request
    envelope = seal(interrupted_group, request)
    assert seal(interrupted_group, request, approve=lambda _: False) == envelope
    assert accept(interrupted_group, request, envelope)["cog_execution_authorized"] is False
    activated = service.activate(fixture["agent"] / "agent.json", receipt)
    assert activated["selected_public_key_hash"] == grant["grant"]["selected_public_key_hash"]
    assert group.load_group(fixture["config"], activated["selected_public_key_hash"])["body"]["group_epoch"] == 1
    assert journal.read()["events"][:len(original["events"])] == original["events"]
    for key, value in original["keys"].items():
        # Only the append-only operator journal anchor changes; every existing
        # Agent secret, selected leaf, temporary identity and receiver is retained.
        if not key[1].endswith(".operator.adoption-state.v1"):
            assert fixture["backend"].values[key] == value
    with pytest.raises(SynProtocolError, match="exists or is incomplete"):
        prepare(interrupted_group)


def test_owner_denial_does_not_reserve_a_recovery_or_change_existing_keys(interrupted_group):
    fixture, _, journal, _, _, _, _ = interrupted_group
    request = prepare(interrupted_group)
    before = journal.path.read_bytes(), copy.deepcopy(fixture["backend"].values)
    with pytest.raises(SynProtocolError, match="declined"):
        seal(interrupted_group, request, approve=lambda _: False)
    assert (journal.path.read_bytes(), fixture["backend"].values) == before


@pytest.mark.parametrize("field", ["group_id", "group_epoch", "network_id", "selected_public_key", "signature", "receipt_sha256", "expires_at", "extra"])
def test_tampered_fresh_request_never_changes_operator_journal(interrupted_group, field):
    _, _, journal, _, _, _, _ = interrupted_group
    request = copy.deepcopy(prepare(interrupted_group)); before = journal.path.read_bytes()
    if field == "extra": request["approved"] = True
    elif field == "signature": request["signature"] = "00" * 64
    elif field == "selected_public_key": request[field] = "00" * 32
    elif field == "group_epoch": request["request"][field] += 1
    elif field == "expires_at": request["request"][field] += 301
    elif field == "network_id": request["request"][field] = "another-network"
    elif field == "group_id": request["request"][field] = "11111111-1111-4111-8111-111111111111"
    else: request["request"][field] = "00" * 32
    with pytest.raises((SynProtocolError, PolicyError)): seal(interrupted_group, request)
    assert journal.path.read_bytes() == before


def test_even_selected_agent_cannot_rotate_original_receiver(interrupted_group):
    fixture, _, journal, _, _, _, _ = interrupted_group
    request = copy.deepcopy(prepare(interrupted_group))
    request["request"]["transfer_public_key"] = "12" * 32
    signer = service.AgentSigner(fixture["config"], request["request"]["selected_public_key_hash"])
    request["signature"] = signer.sign(recovery.REQUEST_DOMAIN + canonical(request["request"])).hex()
    before = journal.path.read_bytes()
    with pytest.raises(SynProtocolError, match="original selected-key receiver"):
        seal(interrupted_group, request)
    assert journal.path.read_bytes() == before


def test_interrupted_recovery_is_fenced_and_never_automatically_replayed(interrupted_group, monkeypatch):
    _, _, journal, _, _, _, _ = interrupted_group
    request = prepare(interrupted_group)
    calls = []
    def unavailable(*args, **kwargs):
        calls.append(1); raise RuntimeError("explicit synthetic lost derivation result")
    monkeypatch.setattr(recovery, "_derive_group_key", unavailable)
    with pytest.raises(RuntimeError): seal(interrupted_group, request)
    prefix = journal.path.read_bytes()
    with pytest.raises(SynProtocolError, match="cannot be replayed"):
        seal(interrupted_group, request)
    assert calls == [1] and journal.path.read_bytes() == prefix


def test_expired_selected_key_proof_cannot_release_group_secret(interrupted_group, monkeypatch):
    _, _, journal, _, _, _, _ = interrupted_group
    request = prepare(interrupted_group); before = journal.path.read_bytes()
    monkeypatch.setattr(time, "time", lambda: request["request"]["expires_at"] + 1)
    with pytest.raises(SynProtocolError, match="fresh validity window"):
        seal(interrupted_group, request)
    assert journal.path.read_bytes() == before


def test_partial_group_custody_is_not_overwritten(interrupted_group):
    fixture = interrupted_group[0]; config=fixture["config"]
    slot=(config["keyring_service"], config["keyring_account"] + ".agent.group-key.v1")
    fixture["backend"].values[slot] = "12" * 32
    before=copy.deepcopy(fixture["backend"].values)
    with pytest.raises(SynProtocolError, match="exists or is incomplete"):
        prepare(interrupted_group)
    assert fixture["backend"].values == before


def test_missing_or_locked_native_leaf_cannot_prepare_recovery(interrupted_group):
    fixture=interrupted_group[0]; fixture["backend"].locked=True
    with pytest.raises(OSError): prepare(interrupted_group)


def test_changed_encrypted_response_cannot_write_group_credentials(interrupted_group):
    fixture=interrupted_group[0]; request=prepare(interrupted_group); envelope=seal(interrupted_group,request)
    before=copy.deepcopy(fixture["backend"].values); envelope=copy.deepcopy(envelope)
    envelope["ciphertext"]="00" * 48
    with pytest.raises((SynProtocolError, PolicyError)): accept(interrupted_group,request,envelope)
    assert fixture["backend"].values == before
