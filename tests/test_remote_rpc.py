"""Real encrypted-message RPC tests with explicit synthetic custody fixtures."""
import copy
import threading
import time

import pytest

from syn_client.operator_protocol import SynProtocolError
from syn_client.remote_rpc import Endpoint, OutcomeUnknown, PROFILE, TOPIC
from test_pubsub import connected, control, fixture  # noqa: F401 - shared crypto fixture


class FixtureCarrier:
    def __init__(self, native):
        self.native = native
        self.node = native.server.expected_hash
        self.boot = native.server.boot_id
        self.selected = native.selected

    def exchange(self, operation, payload=None):
        return control(self.native, operation, payload)[0]["result"]


def endpoints(nodes):
    pins = {node.server.expected_hash: node.server.boot_id for node in nodes}
    return [Endpoint(FixtureCarrier(node), peer_boots=pins) for node in nodes]


def test_real_encrypted_request_reply_binds_both_native_identities_and_current_boots(fixture):
    with connected(fixture) as (nodes, _relay, captured, _selected):
        left, right = endpoints(nodes)
        stopped = threading.Event()
        errors = []
        seen = []

        def serve():
            try:
                while not stopped.is_set():
                    right.serve_once(lambda method, params, receipt:
                        seen.append((method, params, receipt)) or {"state": "admitted"})
                    stopped.wait(0.01)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            reply = left.call(right.node, "workspace.inspect", {"effect_id": "fixture-only"}, timeout=3)
            assert reply.packet["ok"] is True
            assert reply.result == {"state": "admitted"}
            assert reply.native_receipt["envelope"]["header"]["node"] == right.node
            assert reply.request["target_boot"] == right.boot
            assert seen[0][2]["envelope"]["header"]["node"] == left.node
            assert "fixture-only" not in str(captured)
        finally:
            stopped.set()
            worker.join(3)
        assert not worker.is_alive()
        assert not errors


def test_dropped_reply_is_unknown_and_never_reexecutes_automatically(fixture):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, right = endpoints(nodes)
        errors = []

        def call():
            try:
                left.call(right.node, "tool.admit", {"effect_id": "durable-id"}, timeout=1)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=call)
        worker.start()
        deadline = time.monotonic() + 2
        while not nodes[1].messages and time.monotonic() < deadline:
            time.sleep(0.01)
        executions = []
        # Drop the application reply after accepting the effect. Publication is
        # not a receipt, and the caller must not infer failure or launch again.
        right._send = lambda _: None
        right.serve_once(lambda _method, params, _receipt: executions.append(params) or {"state": "running"})
        worker.join(3)
        assert not worker.is_alive()
        assert len(errors) == 1 and isinstance(errors[0], OutcomeUnknown)
        assert executions == [{"effect_id": "durable-id"}]
        assert errors[0].request["params"]["effect_id"] == "durable-id"
        assert left.fenced


@pytest.mark.parametrize("field,value", [("target_boot", "00" * 16), ("challenge", "00" * 32),
    ("source", "00" * 32), ("deadline", 1), ("issued_at", True), ("session_id", "00" * 16)])
def test_signed_but_misbound_or_expired_application_packets_are_rejected(fixture, field, value):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, right = endpoints(nodes)
        from syn_client.remote_rpc import PROFILE
        from uuid import uuid4
        now = int(time.time())
        packet = {"profile": PROFILE, "kind": "request", "id": str(uuid4()), "challenge": "12" * 32,
            "source": left.node, "source_boot": left.boot, "target": right.node, "target_boot": right.boot,
            "workspace_id": left.selected["workspace_id"], "session_id": left.selected["session_id"],
            "issued_at": now, "deadline": now + 15, "method": "workspace.inspect", "params": {}}
        packet[field] = value
        left.carrier.exchange("publish", {"topic": TOPIC, "value": packet})
        deadline = time.monotonic() + 2
        while not nodes[1].messages and time.monotonic() < deadline:
            time.sleep(0.01)
        called = []
        with pytest.raises(SynProtocolError):
            right.serve_once(lambda *_: called.append(True) or {})
        assert called == []
        assert right.fenced


def test_boot_roster_is_not_learned_from_untrusted_first_packet(fixture):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, right = endpoints(nodes)
        changed = copy.deepcopy(left.peer_boots)
        del changed[right.node]
        with pytest.raises(SynProtocolError):
            Endpoint(left.carrier, peer_boots=changed)


def test_handler_refusal_does_not_expose_private_exception(fixture):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, right = endpoints(nodes)
        stopped = threading.Event()

        def refuse(*_):
            raise RuntimeError("private-custody-details")

        def serve():
            while not stopped.is_set():
                right.serve_once(refuse)
                stopped.wait(0.01)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            reply = left.call(right.node, "workspace.inspect", {}, timeout=3)
            assert reply.packet["ok"] is False
            assert reply.result == {"code": "remote_admission_refused"}
            assert "private-custody" not in str(reply)
        finally:
            stopped.set()
            worker.join(3)


def test_response_cache_retains_duplicates_backpressures_and_expires(fixture, monkeypatch):
    from uuid import uuid4
    import syn_client.remote_rpc as rpc
    monkeypatch.setattr(rpc, "MAX_COMPLETED", 1)
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, right = endpoints(nodes)
        now = int(time.time())
        right.clock = lambda: now
        packet = {"profile": PROFILE, "kind": "request", "id": str(uuid4()), "challenge": "12" * 32,
            "source": left.node, "source_boot": left.boot, "target": right.node, "target_boot": right.boot,
            "workspace_id": left.selected["workspace_id"], "session_id": left.selected["session_id"],
            "issued_at": now, "deadline": now + 15, "method": "workspace.inspect", "params": {}}
        # Ciphertext/signature acceptance has separate tests above. Isolate the
        # bounded completion cache after verified-message delivery here.
        sent, executed = [], []
        right._send = sent.append
        right._receive = lambda: [(packet, {})]
        handler = lambda *_: executed.append(True) or {"state": "observed"}
        assert right.serve_once(handler) == 1
        assert right.serve_once(handler) == 1
        assert len(executed) == 1 and sent[0] == sent[1] and len(right.completed) == 1
        packet = {**packet, "id": str(uuid4())}
        with pytest.raises(SynProtocolError, match="backpressured"):
            right.serve_once(handler)
        assert len(executed) == 1
        now += 16
        packet.update(issued_at=now, deadline=now + 15)
        assert right.serve_once(handler) == 1
        assert len(executed) == 2 and len(right.completed) == 1


@pytest.mark.parametrize("interval", [True, 0, 0.0001, 1, float("inf"), float("nan"), "fast"])
def test_native_polling_interval_is_bounded_and_not_a_boolean(fixture, interval):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, _right = endpoints(nodes)
        with pytest.raises(SynProtocolError, match="polling interval"):
            Endpoint(left.carrier, peer_boots=left.peer_boots, poll_interval=interval)


def test_fast_native_polling_retains_scope_and_does_not_change_the_default(fixture):
    with connected(fixture) as (nodes, _relay, _captured, _selected):
        left, _right = endpoints(nodes)
        assert left.poll_interval == 0.02
        fast = Endpoint(left.carrier, peer_boots=left.peer_boots, poll_interval=0.001)
        assert fast.poll_interval == 0.001 and fast.peer_boots == left.peer_boots
