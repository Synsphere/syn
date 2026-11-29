# Native Windows sealing and interrupted Agent enrollment

Syn 0.11.1 seals a selected Agent leaf inside Windows DPAPI custody. Windows
returns an authenticated, receiver-bound envelope; the operator's root seed and
the selected private leaf never pass through the WSL custody bridge as plaintext.
The independently retained Agent receiver opens the envelope inside its own
native credential service.

```mermaid
sequenceDiagram
    participant O as Native operator
    participant W as Windows custody
    participant A as Restricted Agent
    O->>O: Verify original selection and reserve one-use handoff
    O->>W: Signed grant and signed receiver request
    W->>W: Native owner consent, durable fence, derive and encrypt
    W-->>O: Signed encrypted envelope
    O->>A: Public grant, receiver request and envelope
    A->>A: Verify, decrypt, retain leaf and prove possession
    A-->>O: Signed selected-key proof
    O->>O: Retain adoption receipt and confirmation
```

The diagram describes the implemented process boundaries. Private password and
consent windows are deliberately excluded from documentation screenshots.

The Windows broker advertises `syn.host-selected-key-seal/1`. A new runtime
refuses enrollment against an older or malformed broker before consuming a
grant. Generic credential RPCs cannot read or overwrite the host's seal cache.
Declined or expired consent does not release a key. A partially written host
seal remains fenced; an exact completed host response may be retrieved verbatim.

An interrupted enrollment is never repaired by deleting its journal, replacing
its device, choosing another leaf or resetting its receiver. Syn instead offers
two explicit operator maintenance operations, under the existing authority lock:

```console
syn-operator agent-recovery-start --config /private/operator.json --request /private/recovery-request.json
syn-operator agent-recovery-grant --config /private/operator.json --request /private/recovery-request.json
```

The request is a bounded JSON object containing the original `offer_sha256`.
The first command asks the native owner to type `RECOVER` followed by the
displayed offer prefix. It appends a recovery quarantine to the anchored journal
and fences the old handoff. Wait until its returned `not_before` time. The
301-second quarantine exceeds every possible original v1 grant lifetime, even
when the original public transfer frames were lost.

The second command requires renewed acceptance of the same selected identity.
It retains a fresh grant and a signed recovery ticket together. The ticket binds
the old grant, old receiver-request digest, original independent selection, new
grant and quarantine. An identical retry retrieves these retained public frames.
Use the private Agent session's `recover` operation to produce a new signed
request with its existing receiver key, then continue normal seal, adopt,
confirm, group assignment and activation.

The Agent refuses recovery if any adopted leaf credential is already present,
if its receiver is missing, or if the old digest or selection differs. It retains
the exact new public request before updating its digest. A crash between those
writes resumes that same request. Earlier tickets cannot replace a later
request. Repeated failed transfers preserve their entire grant chain, with a
fresh quarantine and explicit owner acceptance for each recovery.

| Evidence | Scope |
| --- | --- |
| `tests/test_host_selected_key.py` | Real HD derivation, independent Agent decryption, tampering, expiry, host fencing, capability refusal and no WSL root reads. |
| `tests/test_adoption_recovery.py` | Same leaf and receiver through interrupted recovery, quarantine boundaries, refusal, changed tickets, partial credentials and repeated failures. |
| Native Agent acceptance workflow | Existing real Linux credential-service, isolation and restart qualification plus the new protocol regressions. |

Synthetic credential fixtures establish cryptographic and transition behavior;
they do not establish a particular deployment's native identity, live node,
hardware attestation, task grant or Cog execution. Retain those independent
deployment receipts before describing a tool as activated.
