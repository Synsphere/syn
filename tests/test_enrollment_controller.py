"""Public controller protocol fixture; never a native approval or custody proof."""
from __future__ import annotations
import io
import json
import pytest
from syn.operator import enrollment_session as controller
from syn.operator import adoption_cli
from syn_client.operator_protocol import SynProtocolError, canonical


@pytest.fixture
def owner(monkeypatch):
    calls = []
    class Authorization:
        def public_status(self):
            return {"profile": "syn.operator-enrollment-controller/1", "scope": {"fixture": True}}
        def close(self, config):
            calls.append(("close", config))
    authorization = Authorization()
    def begin(config, scope):
        calls.append(("begin", config, scope)); return authorization
    monkeypatch.setattr(controller.EnrollmentAuthorization, "begin", begin)
    def operate(config, operation, payload, **options):
        assert options == {"authorization": authorization}
        calls.append((operation, config, payload)); return {"public_fixture": True}
    monkeypatch.setattr(adoption_cli, "operate", operate)
    return calls


def frames(*values):
    return io.BytesIO(b"".join(canonical(value) + b"\n" for value in values))


def test_public_pipe_retains_one_owner_and_closes_on_eof(owner):
    sink = io.BytesIO()
    controller._serve("fixture-config", frames({"scope": {"fixture": True}},
        {"operation": "agent-reserve", "payload": {"encrypted_fixture": True}}), sink)
    assert [call[0] for call in owner] == ["begin", "agent-reserve", "close"]
    assert [json.loads(line) for line in sink.getvalue().splitlines()] == [
        {"profile": "syn.operator-enrollment-controller/1", "scope": {"fixture": True}},
        {"public_fixture": True}]
    assert b"token" not in sink.getvalue()


@pytest.mark.parametrize("operation", ["exec", "sign", "adoption-init", "agent-group-rollover", "enrollment_begin"])
def test_other_operations_close_before_dispatch(owner, operation):
    with pytest.raises(SynProtocolError, match="outside"):
        controller._serve("fixture-config", frames({"scope": {}}, {"operation": operation, "payload": None}), io.BytesIO())
    assert [call[0] for call in owner] == ["begin", "close"]


def test_oversized_scope_never_requests_unlock(owner):
    with pytest.raises(SynProtocolError, match="bound"):
        controller._serve("fixture-config", io.BytesIO(b"x" * 65538), io.BytesIO())
    assert owner == []


def test_controller_capacity_never_dispatches_extra_frames(owner):
    operation = {"operation": "agent-reserve", "payload": {}}
    controller._serve("fixture-config", frames({"scope": {}}, *([operation] * 65)), io.BytesIO())
    assert len([call for call in owner if call[0] == "agent-reserve"]) == 64
    assert owner[-1][0] == "close"
