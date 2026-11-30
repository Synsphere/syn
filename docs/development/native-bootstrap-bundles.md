# Offline native bootstrap bundles

Potbot's Python GUI Prepare stage installs pinned Syn and runner software from a
flat, signed wheel cache. An ordinary seven-asset Syn release is a different
format. This factory composes the existing published releases into the exact
cache contract, using the existing Syn authority and a separate paired tag.
It does not replace either project's immutable version or enroll an operator.

![Actual disposable Syn and Xpra application windows](https://raw.githubusercontent.com/Synsphere/Potbot/v0.5.0.dev24/docs/images/native-remote-syn-xpra-ci.png)

Actual disposable Syn/Xpra/Qt CI capture from Potbot's native Connect/Use guide.
Home admission and grant replication are synthetic in that fixture. This image
shows the destination interface; it is not physical-host or frame-rate evidence.
The [illustrated Prepare guide](https://github.com/Synsphere/Potbot/blob/v0.5.0.dev26/docs/implementation/rw03-authenticated-ssh-prepare.md)
retains actual widget captures and a captioned control demonstration. No new
screen recording is claimed here: this factory runs in headless CI. A generated
illustration would add no evidence beyond the contract diagram below.

```mermaid
flowchart TD
  P[Reviewed source and hash pins] --> R[Verify published Syn and Potbot bytes]
  R --> B[Build three admitted dependencies in CI]
  B --> O[Install both complete components offline]
  O --> C[Actual Potbot cache reader with public fixture authority]
  C --> A[Closed unsigned material and acceptance receipts]
  A --> S[Separate master-only signing job]
  S --> D[New paired draft and independent byte readback]
  D --> V[Publish and verify immutable paired release]
```

The Ubuntu24.04 x86_64 CPython3.12 build lane downloads complete dependency
contents and verifies the exact source-lock hashes and sizes. The selected
Syn0.11.4 lock has127 binary wheels totaling156,493,722 bytes before its three
source builds. Only fastecdsa2.3.2, python-baseconv1.2.2 and varint1.0.2 may be
built from source. Source builds are offline, run without release, GitHub,
custody or database tokens, and retain their input/output hashes. The target
installs wheels only. No models, Torch or GUI extras are downloaded by this
factory. Wheel licences, attribution and data files remain in their original
packages.

Each component is installed into a fresh environment with no index, exact
hashes and binary-only installation. Dependency checks, exact primary/client
versions, imports and Syn's declared runtime descriptor must pass. The complete
installed tree must fit512MiB and30,000 files. Prepare separately bounds each
component to256 files, combined decoded material to256MiB, and an individual
bootstrap wheel's expansion to256MiB; the ordinary Syn capsule retains128MiB.
Static geodata in the locked187MB expanded wheel are package assets, not model
weights. Actual successful CI receipts, rather than these size estimates,
determine whether a pair is installable.

Wheel identity uses exactly one top-level `.dist-info/METADATA` record, bounded
to256KiB before reading. Pydantic2.13.4's109,397-byte record and Setuptools84.2.1's
twelve nested vendored records exposed the former assumptions. The
[exact dependency reference](../../tests/fixtures/native-bootstrap-wheel-metadata.json)
retains independently verified wheel hashes and observed shapes. Vendored
metadata, licences, data and the original wheel bytes remain intact; ambiguous,
missing or oversized identities still fail. The factory now selects independently
verified Potbot 0.5.0.dev26, whose cache reader includes the same correction. The
earlier published dev24/dev25 readers cannot qualify the complete pair.

`release/native-bootstrap-inputs.json` selects complete source SHAs and independent
manifest/wheel digests. A pull request exercises the full build and real Potbot
cache reader. The cache test uses a deliberately public fixture authority and
labels its copied report accordingly. It cannot authorize production material.
No signing capability is exposed to source builds or package import probes.

After review and all mandatory checks, dispatch **Native bootstrap bundles** on
master with operation `stage`. The signer verifies fresh canonical releases,
exact tag commits, the original Syn signature, dependency provenance, the
full-material consumer receipt and every wheel hash before accessing the
existing CI key. It imports no artifact code. A pre-existing paired release or
tag is refused; failed or uncertain staging must be inspected, never clobbered.

The new tag is `native-bootstrap-syn-VERSION-potbot-VERSION-linux-py312` and has
exactly three assets: the cache ZIP, `native-bootstrap-release.json`, and
`native-bootstrap-release.sig.json`. The outer manifest retains the source,
build and offline-install evidence. Component manifests use the existing
`potbot.native-bootstrap-release/1` domain; the outer publication has its own
`potbot.native-bootstrap-artifact/1` domain. Retain the outer manifest SHA and
authority fingerprint independently, verify all draft bytes, publish without
replacement, and dispatch `verify-published` with the retained factory source
and outer digest. The signed staging and published reports identify both
component manifest/payload pins for the Python GUI deployment plan.

Bundle acceptance qualifies these exact offline software bytes. Enrollment,
private custody, the installed Windows/WSL bridge, physical SSH hosts, model
execution, multiple workspaces, accessibility and at least60fps remain separate
acceptance work. No factory job starts, restarts, unlocks or migrates a live node.

Blogworthiness: PASS. The real dependency-capacity failure and independently
checked offline installation form a useful technical story. The source fixtures,
build/consumer receipts and actual native capture are the evidence. This extends
the existing remote-workspace draft; refresh current posts and pending drafts at
story handoff. `finish-potbot-native-remote-story` owns that check, artwork and
a captioned deployed demonstration. No WordPress save or publication is implied.
