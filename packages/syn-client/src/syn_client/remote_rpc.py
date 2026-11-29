"""Bounded cross-host RPC over independently verified native Syn pub-sub.

This adapter transports admissions and receipts. It grants no execution authority
and is not an effect journal. A timed-out request can have executed remotely;
reconciliation must use the application's durable effect identifier. One endpoint
owns its native receive queue. Large inputs and outputs use artifact references.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import re
import secrets
import threading
import time
from uuid import uuid4

from .operator_protocol import SynProtocolError, canonical, exact, hex_bytes, uuid
from .pubsub import scope, verify_message
from .pubsub_client import request as native_request

TOPIC = "syn://type/remote-workspace-rpc-v1"
PROFILE = "syn.remote-workspace-rpc/1"
MAX_PACKET = 7168
MAX_TTL = 30
MAX_COMPLETED = 256


class OutcomeUnknown(SynProtocolError):
    """Publication may have reached the peer; do not retry an effect blindly."""

    def __init__(self, request):
        self.request = request
        self.request_sha256 = hashlib.sha256(canonical(request)).hexdigest()
        super().__init__("Remote outcome is unknown; reconcile the durable effect identifier")


@dataclass(frozen=True)
class Reply:
    request: dict
    packet: dict
    native_receipt: dict

    @property
    def result(self):
        return self.packet["result"]


class NativeCarrier:
    """Root-owned client of an existing, natively enrolled Syn endpoint."""

    def __init__(self, *, socket_path, owner_uid, expected_node, configuration_sha256,
                 selected_scope, expected_boot):
        self.selected = scope(selected_scope)
        self.node = expected_node
        self.boot = expected_boot
        self.options = dict(socket_path=socket_path, owner_uid=owner_uid,
            expected_node=expected_node, configuration_sha256=configuration_sha256,
            selected_scope=self.selected, expected_boot=expected_boot)

    def exchange(self, operation, payload=None):
        # native_request verifies the fresh signed local reply AND every remote
        # sender signature/plaintext commitment before returning these entries.
        return native_request(operation=operation, payload=payload, **self.options)["reply"]["result"]


class Endpoint:
    """Single-owner, single-flight request/reply pump with bounded replay state.

    Peer boot pins come from independent live qualification, not the first
    received message. Reboots require reconnecting and requalifying the route.
    ``carrier`` is injectable for protocol tests; fixture carriers do not qualify
    native custody, a network transport, or application execution permission.
    """

    def __init__(self, carrier, *, peer_boots, clock=time.time, monotonic=time.monotonic,
                 poll_interval=0.02):
        self.carrier = carrier
        self.selected = scope(carrier.selected)
        self.node, self.boot = carrier.node, carrier.boot
        self.peer_boots = dict(peer_boots)
        members = {item["body"]["node_public_key_hash"] for item in self.selected["members"]}
        if set(self.peer_boots) != members or self.peer_boots.get(self.node) != self.boot:
            raise SynProtocolError("RPC boot pins must cover the independently selected live roster")
        for node, boot in self.peer_boots.items():
            hex_bytes(node, 32, "RPC peer")
            hex_bytes(boot, 16, "RPC peer boot")
        if type(poll_interval) not in (int, float) or not 0.001 <= poll_interval <= 0.1:
            raise SynProtocolError("RPC polling interval exceeds its bounded native range")
        self.poll_interval = float(poll_interval)
        self.clock, self.monotonic = clock, monotonic
        self.sequences = {}
        self.completed = OrderedDict()
        self.lock = threading.Lock()
        self.fenced = False

    def _send(self, packet):
        if self.fenced or len(canonical(packet)) > MAX_PACKET:
            raise SynProtocolError("RPC endpoint is fenced or its packet exceeds the bound")
        self.carrier.exchange("publish", {"topic": TOPIC, "value": packet})

    def _receive(self):
        if self.fenced:
            raise SynProtocolError("RPC endpoint is fenced; requalify the native route")
        try:
            result = self.carrier.exchange("receive")
            packets = []
            for entry in result["messages"]:
                header = verify_message(entry["envelope"], self.selected, now=int(self.clock()))
                node = header["node"]
                if (header["boot_id"] != self.peer_boots[node]
                        or header["sequence"] <= self.sequences.get(node, 0)):
                    raise SynProtocolError("RPC sender rebooted or replayed a native message")
                self.sequences[node] = header["sequence"]
                payload = entry["payload"]
                if hashlib.sha256(canonical(payload)).hexdigest() != header["plaintext_sha256"]:
                    raise SynProtocolError("RPC plaintext differs from the native sender commitment")
                if header["topic"] != TOPIC:
                    raise SynProtocolError("The dedicated RPC receiver consumed another protocol's message")
                self._packet(payload, node)
                if payload["target"] == self.node:
                    packets.append((payload, entry))
            return packets
        except Exception:
            self.fenced = True
            raise

    def _packet(self, value, sender):
        if not isinstance(value, dict) or len(canonical(value)) > MAX_PACKET:
            raise SynProtocolError("RPC packet is absent or exceeds the bound")
        common = {"profile", "kind", "id", "challenge", "source", "source_boot", "target", "target_boot",
                  "workspace_id", "session_id", "issued_at", "deadline"}
        kind = value.get("kind")
        extra = {"method", "params"} if kind == "request" else {"request_sha256", "ok", "result"}
        exact(value, common | extra, "remote workspace RPC")
        uuid(value["id"])
        challenge = hex_bytes(value["challenge"], 32, "RPC fresh challenge")
        now = int(self.clock())
        if (value["profile"] != PROFILE or kind not in {"request", "reply"} or challenge == bytes(32)
                or value["source"] != sender or value["source_boot"] != self.peer_boots.get(sender)
                or value["target"] not in self.peer_boots or value["target"] == sender
                or value["target_boot"] != self.peer_boots[value["target"]]
                or value["workspace_id"] != self.selected["workspace_id"]
                or value["session_id"] != self.selected["session_id"]
                or type(value["issued_at"]) is not int or type(value["deadline"]) is not int
                or not now - MAX_TTL <= value["issued_at"] <= now + 5
                or not value["issued_at"] < value["deadline"] <= value["issued_at"] + MAX_TTL
                or value["deadline"] < now):
            raise SynProtocolError("RPC scope, sender, boot, challenge or deadline differs")
        if kind == "request":
            if (not isinstance(value["method"], str)
                    or re.fullmatch(r"[a-z][a-z0-9_.]{0,63}", value["method"]) is None
                    or not isinstance(value["params"], dict)):
                raise SynProtocolError("RPC requires a bounded named method and object parameters")
        else:
            hex_bytes(value["request_sha256"], 32, "RPC request commitment")
            if type(value["ok"]) is not bool or not isinstance(value["result"], dict):
                raise SynProtocolError("RPC reply has no bounded result")

    def call(self, target, method, params, *, timeout=15):
        if type(timeout) is not int or not 1 <= timeout <= MAX_TTL:
            raise SynProtocolError("RPC timeout exceeds the fresh request bound")
        with self.lock:
            issued = int(self.clock())
            packet = {"profile": PROFILE, "kind": "request", "id": str(uuid4()),
                "challenge": secrets.token_hex(32), "source": self.node, "source_boot": self.boot,
                "target": target, "target_boot": self.peer_boots.get(target),
                "workspace_id": self.selected["workspace_id"], "session_id": self.selected["session_id"],
                "issued_at": issued, "deadline": issued + timeout, "method": method, "params": params}
            self._packet(packet, self.node)
            commitment = hashlib.sha256(canonical(packet)).hexdigest()
            deadline = self.monotonic() + timeout
            try:
                self._send(packet)
                while self.monotonic() < deadline:
                    for reply, receipt in self._receive():
                        if reply["kind"] != "reply" or reply["id"] != packet["id"]:
                            raise SynProtocolError("RPC endpoint received an unexpected concurrent operation")
                        if (reply["source"] != target or reply["challenge"] != packet["challenge"]
                                or reply["request_sha256"] != commitment or reply["deadline"] != packet["deadline"]):
                            raise SynProtocolError("RPC reply differs from the exact fresh request")
                        return Reply(packet, reply, receipt)
                    time.sleep(self.poll_interval)
            except Exception as error:
                self.fenced = True
                raise OutcomeUnknown(packet) from error
            self.fenced = True
            raise OutcomeUnknown(packet)

    def serve_once(self, handler):
        """Handle fast admission/status methods; long work belongs in a journal."""
        with self.lock:
            now = int(self.clock())
            for key in list(self.completed):
                if self.completed[key][1]["deadline"] < now:
                    del self.completed[key]
            count = 0
            for packet, receipt in self._receive():
                if packet["kind"] != "request":
                    raise SynProtocolError("RPC server received an unsolicited reply")
                key = (packet["source"], packet["id"])
                commitment = hashlib.sha256(canonical(packet)).hexdigest()
                if key in self.completed:
                    previous, reply = self.completed[key]
                    if previous != commitment:
                        self.fenced = True
                        raise SynProtocolError("RPC identifier was reused with different content")
                else:
                    if len(self.completed) >= MAX_COMPLETED:
                        raise SynProtocolError("RPC response retention is full; admission is backpressured")
                    try:
                        result = handler(packet["method"], packet["params"], receipt)
                        if not isinstance(result, dict):
                            raise SynProtocolError("RPC handler did not return an object")
                        ok = True
                    except Exception:
                        result, ok = {"code": "remote_admission_refused"}, False
                    reply = {name: value for name, value in packet.items() if name not in {"method", "params"}}
                    reply.update(kind="reply", source=self.node, source_boot=self.boot,
                        target=packet["source"], target_boot=packet["source_boot"], issued_at=now,
                        request_sha256=commitment, ok=ok, result=result)
                    if len(canonical(reply)) > MAX_PACKET:
                        reply.update(ok=False, result={"code": "remote_result_requires_artifact"})
                    self.completed[key] = (commitment, reply)
                self._send(reply)
                count += 1
            return count
