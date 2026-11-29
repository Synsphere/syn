# One unlock for a scoped enrollment session

This source implementation adds an optional session for a Windows-owned Syn
Operator controlling separate Linux Agent keystores. It is separate from the
legacy per-operation terminal workflow. A signed release, installed host and
actual deployment acceptance must be verified independently.

![Scoped authorization and retained recovery boundaries](media/syn-enrollment-session.svg)

Generated protocol illustration, not a capture of a running deployment. Private
password and permission windows are excluded from screenshots and recordings.
The real-code fixtures use synthetic credentials; their results establish codec
and policy behavior, never human consent or production custody.

The Windows owner approves one bounded scope. That scope names its existing
operator, network, group UUID and epoch, one to eight exact temporary Agent keys
and pledge digests, and a lifetime of at most 30 minutes. An already selected key
can be pinned explicitly. A new target with `selected_public_key_hash=null`
delegates one native Agent choice from its actual HD candidates; the host checks
the derived key before it binds that choice to the session. The operator base
identity is never an eligible Agent assignment.

Within this scope, reservation, selected-key acceptance, sealing, confirmation
and initial group delivery do not ask the owner to copy `RESERVE`, `ADOPT`,
`RECOVER` or `GROUP` phrases. A changed target, group, epoch, operator or network
does not inherit approval. Group rollover, root creation/import/export, peer
trust and arbitrary signing remain outside this session. A caller-provided
approval boolean is not a session credential.

The private session bearer is checked against the live custody broker on every
maintenance call. It is limited by wall time, a monotonic deadline, request count
and the Windows owner's process lifetime. Closing or losing the broker, explicit
relock, expiry and clock rollback fence it. Reopening the identical active scope
does not extend its deadline. The session does not persist a broader group-key
approval in the vault.

Each independent Agent's native encrypted keystore still owns its own initial
password setup/unlock. Syn retains that unlock for the Agent session's lifetime;
the controller sees public documents and encrypted transfers. This feature does
not merge Agent keystores, reuse an operator password or export root material.

## Controller integration

Prepare native Agent sessions and their authenticated pledges first. Public
receiver discovery is unattended only when its canonical object, pinned issuer,
inner signature, type and short validity window verify. It does not reserve
candidates or authorize any assignment.

For a process boundary, the installed
`python -I -B -m syn.operator.enrollment_session --config <operator.json>`
controller accepts one `{"scope": ...}` line and then at most 64
`{"operation": ..., "payload": ...}` lines on its inherited parent pipe.
It emits bounded public/encrypted replies. The native session bearer stays in
Syn's memory and never crosses this pipe. EOF closes the authorization; unknown
operations, oversized frames and native refusals end the owned process without
replay. Its `syn.operator-enrollment-controller/1` profile must be required by
the consumer's signed release policy before launch.

Construct the exact scope from independently retained native configuration and
verified pledge data. An in-process consumer can use the installed API:

```python
from syn.operator.adoption_cli import operate
from syn.operator.enrollment_session import EnrollmentAuthorization

# config_path and scope come from the owner's verified deployment selection.
authorization = EnrollmentAuthorization.begin(config_path, scope)
try:
    candidates = operate(
        config_path, "agent-reserve",
        {"offer": encrypted_offer, "operator_byte": operator_byte},
        authorization=authorization,
    )
    # Relay the ordinary signed choice, grant, encrypted adoption and group
    # frames through the existing restricted native Agent session.
finally:
    authorization.close(config_path)
```

The full flow is exercised in `tests/test_enrollment_session_flow.py`, including
the interrupted-group variant. The controller must retain the same owned broker
throughout enrollment. If a private handle must cross an owned process boundary,
use `private_packet()` only in a bounded owner-private mode-0600 handoff. Never
print it, place it in argv, include it in an artifact/report, or give it to an
Agent. A saved handle does not restore a closed broker's authority.

## Interrupted initial group delivery

Selected-key adoption can complete before initial group delivery fails. Its
one-use `groupsealed` journal event remains a fence even if the owner declines a
later Windows request. Expired adoption grants are not revived, and no existing
Agent identity or receiver is regenerated.

The optional `syn.agent-initial-group-recovery/1` path requires all of:

- The exact historical adoption receipt, original grant and original receiver
  request, independently verified against the pinned operator and canonical
  confirmed journal.
- A fresh, short-lived signature made by that same native selected key over
  the receipt, original receiver, network, group and epoch.
- Current owner authorization for that exact target and group, supplied by the
  live scoped session or the standalone native confirmation.
- Absent group credentials at the Agent. Existing, partial, superseded or
  rolled-over group custody is refused.

The private Agent session exposes `prepare-group-recovery` and
`adopt-group-recovery`; the operator uses `agent-group-recover`. The operator
retains an append-only recovery fence before derivation and the exact encrypted
response before acknowledgement. Retrieving that completed response returns the
same ciphertext. An uncertain reserved request is not automatically replayed.
Recovery attempts remain bounded, and no Cog execution authority follows from
successful adoption or group readiness.

## Verification boundaries

The focused tests use real HD derivation, signatures, encryption and the complete
enrollment controller, with explicitly synthetic stores and native-decision
fixtures. They check one unlock, exact scope, denial, expiry, relock, broker loss,
clock rollback, the original receiver, append-only recovery and no automatic
replay. Required release CI, immutable package verification, real private unlock
and native two-Agent acceptance remain separate gates.

Group-recovery events extend the anchored journal vocabulary. Preserve the old
signed packages, policy and backups, but do not run an older journal reader after
the new recovery events have been committed. Reconcile upgrades through the
existing release-transition path; never remove journal events to downgrade.
