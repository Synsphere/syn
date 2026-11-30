"""Exercise Potbot's real cache against full built bytes with a public fixture key.

No production signing key is available here. The copied fixture report changes
only its explicitly synthetic authority; it cannot become publication evidence.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from scripts.native_bootstrap_format import (
    BootstrapError,
    canonical,
    load,
    regular,
    sha,
    sign,
    verify,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--syn-directory", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    if "SYN_RELEASE_SIGNING_KEY_BASE64" in os.environ or args.work.exists():
        raise BootstrapError("Consumer acceptance needs a fresh fixture and no production key")
    report = load(regular(args.directory / "build-report.json", 1024**2))
    original_report_sha256 = sha(args.directory / "build-report.json")
    seed = bytes(range(32))  # Public test fixture, never the publication authority.
    public = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    authority = SimpleNamespace(public_key=public, fingerprint=hashlib.sha256(public).hexdigest())
    fixture = args.work / "fixture-only"
    fixture.mkdir(parents=True)
    copied_report = copy.deepcopy(report)
    copied_report["syn"]["release_key_sha256"] = authority.fingerprint
    for component in ("syn", "potbot-runner"):
        shutil.copytree(args.directory / component, fixture / component)
        shutil.copyfile(
            args.directory / (component + "-manifest.json"),
            fixture / (component + "-manifest.json"),
        )
    (fixture / "build-report.json").write_bytes(canonical(copied_report))
    version = report["syn"]["version"]
    selection = {
        "syn": copied_report["syn"],
        "potbot": copied_report["potbot"],
        "syn_payloads": {
            "runtime-wheel": sha(args.syn_directory / f"syn-{version}-py3-none-any.whl"),
            "client-wheel": sha(args.syn_directory / f"syn_client-{version}-py3-none-any.whl"),
        },
    }
    signed = args.work / "fixture-signed"
    outer = sign(fixture, selection, "e" * 40, authority, seed, signed)
    verify(signed, sha(signed / "native-bootstrap-release.json"), authority, selection, "e" * 40)
    from potbot.tools.remote_preflight import ReleasePin
    from potbot.tools.remote_release_material import NativeReleaseCache

    components = []
    for pin in outer["releases"]:
        accepted = NativeReleaseCache(signed / "cache").verified(ReleasePin(**pin))
        components.append(
            {
                "component": pin["component"],
                "verified_files": len(accepted["files"]),
                "decoded_bytes": sum(row["bytes"] for row in accepted["files"]),
            }
        )
        del accepted
    record = {
        "profile": "potbot.native-bootstrap-consumer-evidence/1",
        "source_build_report_sha256": original_report_sha256,
        "fixture_authority_only": True,
        "production_signed": False,
        "actual_potbot_cache": "passed",
        "components": components,
        "runtime_qualified": False,
        "blogworthiness": {
            "assessment": "PASS",
            "angle": "Exact offline dependencies admitted by the real Prepare cache",
            "evidence": "Full build report and consumer file/hash checks",
            "duplicate_check": "Extends the existing remote-workspace draft; public post review remains at story handoff",
            "next_action": "finish-potbot-native-remote-story: retain production readback and physical demonstration",
        },
    }
    (args.directory / "consumer-report.json").write_bytes(canonical(record))
    print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
