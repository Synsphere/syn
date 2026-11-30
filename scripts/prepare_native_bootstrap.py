"""Retrieve exact published inputs as data; never execute or sign them."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from scripts.native_bootstrap_format import BootstrapError, canonical, regular
from scripts.stage_native_bootstrap import COMMIT, DIGEST, POTBOT, source_selection
from scripts.stage_release import GitHub, load_authority
from syn_client.releases import artifact_names


def inputs(path: Path) -> SimpleNamespace:
    raw = json.loads(regular(path, 65536))
    fields = {
        "syn_version",
        "syn_source",
        "syn_manifest_sha256",
        "potbot_version",
        "potbot_source",
        "potbot_manifest_sha256",
        "potbot_wheel_sha256",
    }
    if (
        type(raw) is not dict
        or set(raw) != fields
        or any(type(value) is not str for value in raw.values())
    ):
        raise BootstrapError("Select the closed public release input fields")
    for key in ("syn_source", "potbot_source"):
        if not COMMIT.fullmatch(raw[key]):
            raise BootstrapError("Select full source revisions")
    for key in ("syn_manifest_sha256", "potbot_manifest_sha256", "potbot_wheel_sha256"):
        if not DIGEST.fullmatch(raw[key]):
            raise BootstrapError("Select independent full manifest and wheel digests")
    import re

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", raw["syn_version"]) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?", raw["potbot_version"]
    ):
        raise BootstrapError("Select exact supported package versions")
    return SimpleNamespace(**raw)


def retrieve(options: Any, authority: Any, github: GitHub, output: Path) -> dict[str, Any]:
    # All canonical release/tag/signature checks run before keeping material.
    selection, _dependencies, sources = source_selection(options, authority, github)
    if output.exists():
        raise BootstrapError("Use a fresh input directory")
    output.mkdir(parents=True)
    syn_directory, potbot_directory = output / "syn", output / "potbot"
    syn_directory.mkdir()
    potbot_directory.mkdir()
    names = set(artifact_names(options.syn_version).values()) | {
        f"syn-release-{options.syn_version}.json",
        f"syn-release-{options.syn_version}.sig.json",
    }
    github.download("v" + options.syn_version, names, syn_directory)
    for name in (
        f"potbot-{options.potbot_version}-py3-none-any.whl",
        f"potbot-{options.potbot_version}.tar.gz",
        "release-manifest.json",
        "SHA256SUMS.txt",
    ):
        github.run(
            [
                "release",
                "download",
                "v" + options.potbot_version,
                "--repo",
                POTBOT,
                "--pattern",
                name,
                "--dir",
                str(potbot_directory),
            ]
        )
    # The builder verifies these independently after source checkout.
    receipt = {
        "profile": "potbot.native-bootstrap-inputs/1",
        "selection": selection,
        "sources": sources,
        "runtime_qualified": False,
    }
    (output / "verified-inputs.json").write_bytes(canonical(receipt))
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if "SYN_RELEASE_SIGNING_KEY_BASE64" in os.environ:
        raise BootstrapError("Input retrieval must not receive signing capability")
    selected = inputs(args.inputs)
    result = retrieve(selected, load_authority(args.authority), GitHub(), args.output)
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as target:
            for key, value in vars(selected).items():
                target.write(key + "=" + value + "\n")
    print(
        json.dumps(
            {
                "sources_verified": True,
                "selection": result["selection"],
                "runtime_qualified": False,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
