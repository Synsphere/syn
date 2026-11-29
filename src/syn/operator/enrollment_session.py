"""Use one live Windows custody unlock for an exact enrollment scope.

The private bearer is validated against the currently owned native broker on
every maintenance call. A file or fixture cannot establish a live authorization.
"""
from __future__ import annotations
import copy
import hashlib
import time
from contextlib import contextmanager

from syn_client.operator_protocol import SynProtocolError, canonical
from .host_custody import HostHdOperatorSigner, _ENROLLMENT_TOKEN


class EnrollmentAuthorization:
    def __init__(self, packet):
        if (not isinstance(packet, dict) or set(packet) != {
                "profile", "operator_public_key_hash", "scope", "token", "expires_at"}
                or packet["profile"] != "syn.enrollment-session/1"
                or not isinstance(packet["scope"], dict) or not isinstance(packet["token"], str)):
            raise SynProtocolError("Invalid private enrollment-session handle")
        self._packet = copy.deepcopy(packet)
        self._scope = self._packet["scope"]
        self._server = None

    @classmethod
    def begin(cls, config_path, scope):
        from .service import OperatorServer
        server = OperatorServer(config_path)
        if not isinstance(server.signer, HostHdOperatorSigner):
            raise SynProtocolError("This enrollment session requires the live Windows custody owner")
        if scope.get("network_id") != server.config["network_id"]:
            raise SynProtocolError("Enrollment scope differs from the configured operator network")
        return cls(server.signer._call("enrollment_begin", scope=scope))

    def private_packet(self):
        """Return only for a mode-0600 controller handoff; never log this bearer."""
        return copy.deepcopy(self._packet)

    def public_status(self):
        return {"profile": "syn.operator-enrollment-controller/1",
                "operator_public_key_hash": self._packet["operator_public_key_hash"],
                "scope": copy.deepcopy(self._scope), "expires_at": self._packet["expires_at"]}

    def _fresh(self):
        expiry = self._packet["expires_at"]
        if type(expiry) not in (int, float) or time.time() > expiry:
            raise SynProtocolError("Enrollment session is locked or expired")

    @contextmanager
    def unlocked(self, server):
        if (not isinstance(server.signer, HostHdOperatorSigner)
                or server.expected_hash != self._packet["operator_public_key_hash"]
                or server.config["network_id"] != self._scope.get("network_id")):
            raise SynProtocolError("Enrollment session belongs to another native operator or network")
        self._fresh()
        current = server.signer._call("enrollment_check", enrollment_token=self._packet["token"])
        if (not isinstance(current, dict) or current.get("profile") != "syn.enrollment-session/1"
                or current.get("active") is not True or current.get("scope") != self._scope
                or current.get("operator_public_key_hash") != server.expected_hash):
            raise SynProtocolError("Native custody owner did not confirm the exact live session")
        self._server = server
        marker = _ENROLLMENT_TOKEN.set(self._packet["token"])
        try:
            yield self
        finally:
            _ENROLLMENT_TOKEN.reset(marker); self._server = None

    def _target(self, offer):
        self._fresh()
        found = [entry for entry in self._scope.get("targets", []) if entry.get("offer_sha256") == offer]
        if self._server is None or len(found) != 1:
            raise SynProtocolError("Enrollment action is outside the current native session")
        return found[0]

    def reserve_request(self, packet):
        from syn.agent.enrollment import open_offer
        from .enrollment import OFFER_DOMAIN
        _, pledge = open_offer(self._server, packet, now=int(time.time()))
        target = self._target(hashlib.sha256(OFFER_DOMAIN + canonical(pledge["offer"])).hexdigest())
        if pledge["temporary_public_key"] != target["temporary_public_key"]:
            raise SynProtocolError("Reservation changes the approved native temporary identity")

    def reservation(self, decision):
        self._target(decision.get("pledge_offer_sha256"))
        return decision.get("operator") == self._packet["operator_public_key_hash"]

    def selection(self, decision):
        target = self._target(decision.get("offer_sha256"))
        return (decision.get("master_public_key_hash") == self._packet["operator_public_key_hash"]
                and decision.get("temporary_public_key") == target["temporary_public_key"]
                and target["selected_public_key_hash"] in {None, decision.get("selected_public_key_hash")})

    def group(self, decision, journal):
        self._fresh()
        if (decision.get("operator") != self._packet["operator_public_key_hash"]
                or decision.get("group_id") != self._scope.get("group_id")
                or decision.get("group_epoch") != self._scope.get("group_epoch")):
            return False
        selected = [event["body"]["commitment"] for event in journal.read()["events"]
                    if event["kind"] == "selected" and event["body"]["commitment"]["selected_public_key_hash"] == decision.get("selected_public_key_hash")]
        return len(selected) == 1 and self.selection(selected[0])

    def close(self, config_path):
        from .service import OperatorServer
        server = OperatorServer(config_path)
        if not isinstance(server.signer, HostHdOperatorSigner):
            raise SynProtocolError("Enrollment session has no native Windows custody owner")
        return server.signer._call("enrollment_end", enrollment_token=self._packet["token"])


# Only public/encrypted maintenance frames cross this inherited parent pipe.
# The private bearer remains inside this verified Syn process for its lifetime.
CONTROLLER_OPERATIONS = frozenset({
    "agent-reserve", "agent-grant", "agent-recovery-start", "agent-recovery-grant",
    "agent-seal", "agent-confirm", "agent-group", "agent-group-recover",
})


def _frame(source):
    from syn_client.operator_protocol import parse
    raw = source.readline(65538)
    if not raw:
        return None
    if len(raw) > 65537 or not raw.endswith(b"\n"):
        raise SynProtocolError("Enrollment controller input exceeds its bound")
    return parse(raw[:-1])


def _emit(value, sink):
    raw = canonical(value)
    if len(raw) > 65536:
        raise SynProtocolError("Enrollment controller public output exceeds its bound")
    sink.write(raw + b"\n"); sink.flush()


def _serve(config_path, source, sink):
    from syn_client.operator_protocol import exact
    from .adoption_cli import operate
    first = exact(_frame(source), {"scope"}, "enrollment controller scope")
    authorization = EnrollmentAuthorization.begin(config_path, first["scope"])
    try:
        _emit(authorization.public_status(), sink)
        for _ in range(64):
            frame = _frame(source)
            if frame is None:
                return
            request = exact(frame, {"operation", "payload"}, "enrollment controller operation")
            if request["operation"] not in CONTROLLER_OPERATIONS:
                raise SynProtocolError("Operation is outside the enrollment controller")
            value = operate(config_path, request["operation"], request["payload"], authorization=authorization)
            _emit(value, sink)
        # Reaching the bound ends the session; no operation is retried.
    finally:
        authorization.close(config_path)


def main():
    import argparse
    import sys
    from pathlib import Path
    parser = argparse.ArgumentParser(description="One scoped native Syn enrollment controller; public/encrypted pipe only")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        _serve(args.config, sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except Exception:
        print("Syn enrollment controller refused; reconcile retained custody and state", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
