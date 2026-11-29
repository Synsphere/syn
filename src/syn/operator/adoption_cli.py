"""Explicit, exclusive operator maintenance for canonical Agent enrollment."""
from __future__ import annotations

import time

from syn_client.operator_protocol import SynProtocolError, exact
from .adoption_state import EnrollmentJournal
from .custody import _agent_key_lock
from .service import OperatorServer


def approve_selection(selected):
    from .unlock import _private_terminal
    with _private_terminal() as terminal:
        terminal.write("Assign one selected leaf to an independently provisioned Agent.\n")
        terminal.write("Device policy: host-bound virtual device; no hardware attestation.\n")
        terminal.write("Selected public-key hash: " + selected["selected_public_key_hash"] + "\n")
        phrase = "ADOPT " + selected["offer_sha256"][:12] + " " + str(selected["independence"])
        terminal.write("Type " + phrase + " to authorize this one assignment: ")
        terminal.flush()
        return terminal.readline(128).strip() == phrase


def operate(config_path, operation, payload=None, *, approve=approve_selection, authorization=None):
    if authorization is None:
        return _operate(config_path, operation, payload, approve=approve)
    from .enrollment_session import EnrollmentAuthorization
    if not isinstance(authorization, EnrollmentAuthorization):
        raise SynProtocolError("Enrollment requires a live native session handle")
    server = OperatorServer(config_path)
    with authorization.unlocked(server):
        if operation == "agent-reserve":
            request = exact(payload, {"offer", "operator_byte"}, "reservation request")
            authorization.reserve_request(request["offer"])
        return _operate(config_path, operation, payload, approve=authorization.selection, session=authorization)


def _operate(config_path, operation, payload=None, *, approve=approve_selection, session=None):
    from syn.agent.enrollment import initialize_operator_enrollment, operator_pulse, open_offer, reserve_offer
    from .enrollment import terminal_approval
    server = OperatorServer(config_path)
    if operation == "adoption-init":
        return initialize_operator_enrollment(server)
    if operation == "agent-pulse":
        return operator_pulse(config_path)
    if operation == "agent-reserve":
        request = exact(payload, {"offer", "operator_byte"}, "reservation request")
        return reserve_offer(config_path, request["offer"], request["operator_byte"], approve=terminal_approval if session is None else session.reservation)
    with _agent_key_lock(server.directory, server.signer.service, server.signer.account + ".operator"):
        server.state.read(recover=True)
        journal = EnrollmentJournal(server.directory, server.signer.service, server.signer.account, server.expected_hash)
        journal.read(recover=True)
        now = int(time.time())
        group_approval = approve_group if session is None else lambda decision: session.group(decision, journal)
        from syn.agent.adoption import seal_selected_key, confirm_selected_key
        if operation == "agent-grant":
            request = exact(payload, {"offer", "candidates", "selection"}, "selected enrollment")
            signed_pulse, pledge = open_offer(server, request["offer"], now=now)
            return _grant_locked(server, journal, signed_pulse, pledge, request, now=now, approve=approve)
        if operation in {"agent-recovery-start", "agent-recovery-grant"}:
            from syn.agent.adoption_recovery import start_recovery, reissue_grant
            request = exact(payload, {"offer_sha256"}, "existing handoff recovery")
            action = start_recovery if operation == "agent-recovery-start" else reissue_grant
            approval = (approve_recovery if session is None else session.selection) if operation == "agent-recovery-start" else approve
            return action(server, journal, request["offer_sha256"], now=now, approve=approval)
        if operation == "agent-seal":
            request = exact(payload, {"grant", "request"}, "selected key transfer")
            return seal_selected_key(grant_packet=request["grant"], request_packet=request["request"], signer=server.signer,
                                     authorizer=journal, ledger=journal, now=now)
        if operation == "agent-confirm":
            request = exact(payload, {"grant", "key_proof"}, "selected key confirmation")
            return confirm_selected_key(grant_packet=request["grant"], key_proof=request["key_proof"], signer=server.signer,
                authorizer=journal, ledger=journal, journal=journal, now=now)
        if operation == "agent-group-recover":
            from syn.agent.group_recovery import seal
            request = exact(payload, {"receipt", "request", "grant", "original_request"}, "initial group recovery")
            return seal(server, journal, request["receipt"], request["request"],
                grant_packet=request["grant"], original_request=request["original_request"], now=now, approve=group_approval)
        if operation == "agent-group-rollover":
            from syn.agent.group_rollover import roll_group
            return roll_group(server, journal, payload, approve=approve_rollover)
        if operation == "agent-group":
            from syn.agent.group import seal_group_key
            request = exact(payload, {"grant", "request", "group_id", "group_epoch"}, "initial group assignment")
            return seal_group_key(server=server, journal=journal, grant_packet=request["grant"], request_packet=request["request"],
                identifier=request["group_id"], epoch=request["group_epoch"], now=now, approve=group_approval)
    raise SynProtocolError("Unknown canonical Agent enrollment operation")


def _grant_locked(server, journal, pulse, pledge, request, *, now, approve):
    from syn.agent.adoption import grant_selected_key, _require_sealing_custody

    _require_sealing_custody(server.signer)
    selected = journal.select(
        server=server, signed_pulse=pulse, signed_offer=pledge,
        signed_candidates=request["candidates"], signed_selection=request["selection"],
        now=now, approve=approve,
    )
    return grant_selected_key(
        selection=selected, authorizer=journal, signer=server.signer, ledger=journal, now=now
    )


def approve_recovery(selected):
    from .unlock import _private_terminal
    with _private_terminal() as terminal:
        terminal.write("Recover an interrupted handoff for the SAME selected Agent key.\n")
        terminal.write("Existing keys and original one-use fences will be retained.\n")
        terminal.write("Selected public-key hash: " + selected["selected_public_key_hash"] + "\n")
        phrase = "RECOVER " + selected["offer_sha256"][:12]
        terminal.write("Type " + phrase + " to start a 301-second expiry quarantine: ")
        terminal.flush()
        return terminal.readline(128).strip() == phrase


def approve_group(decision):
    from .unlock import _private_terminal
    with _private_terminal() as terminal:
        terminal.write("Assign only the current group epoch key; no parent derivation authority.\n")
        phrase = "GROUP " + decision["group_id"] + " " + str(decision["group_epoch"]) + " " + decision["selected_public_key_hash"][:12]
        terminal.write("Type " + phrase + " to authorize: ")
        terminal.flush()
        return terminal.readline(128).strip() == phrase


def approve_rollover(decision):
    from .unlock import _private_terminal
    with _private_terminal() as terminal:
        terminal.write("Group " + decision["group_id"] + "\n")
        terminal.write("Revoked selected Agent hashes:\n" + "\n".join(decision["revoked"]) + "\n")
        terminal.write("Retained selected Agent hashes:\n" + "\n".join(decision["retained"]) + "\n")
        phrase = "ROLL " + decision["group_id"] + " " + str(decision["epoch"])
        terminal.write("Type " + phrase + " to authorize the next group key: ")
        terminal.flush()
        return terminal.readline(128).strip() == phrase
