"""Stage native bootstrap bytes after fresh official-source and build admission.

The key stays in the existing master-only release environment. This program
inspects data only; source builds and installed-package probes run elsewhere.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts.native_bootstrap_format import (
    BootstrapError,
    canonical,
    load,
    records,
    regular,
    sha,
    sign,
    validate_build,
    verify,
)
from scripts.native_bootstrap_selection import (
    Artifact,
    runner_selection,
    signed_runtime_selection,
    tag_ranks,
)
from scripts.stage_release import (
    KEY_ENV,
    ROOT,
    Authority,
    GitHub,
    decode_seed,
    load_authority,
    require_workflow_context,
    verify_bundle,
    verify_published,
)
from syn_client.releases import ReleasePin

DIGEST = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SOURCE_BUILDS = {"fastecdsa==2.3.2", "python-baseconv==1.2.2", "varint==1.0.2"}
POTBOT = "Synsphere/Potbot"


def published_source(github: GitHub, repository: str, tag: str, source: str) -> dict[str, Any]:
    if repository not in {"Synsphere/syn", POTBOT} or not COMMIT.fullmatch(source):
        raise BootstrapError("Unknown source repository or revision")
    raw = github.run(["api", f"repos/{repository}/releases/tags/{tag}"])
    release = json.loads(raw)
    if release.get("draft") is not False or release.get("tag_name") != tag:
        raise BootstrapError("Release is not published under the selected tag")
    reference = json.loads(github.run(["api", f"repos/{repository}/git/ref/tags/{tag}"]))
    if reference.get("object") != {
        "sha": source,
        "type": "commit",
        "url": reference.get("object", {}).get("url"),
    }:
        raise BootstrapError("Published tag does not name the exact selected source commit")
    return release


def source_lock(github: GitHub, repository: str, source: str) -> dict[str, Any]:
    if repository not in {"Synsphere/syn", POTBOT} or not COMMIT.fullmatch(source):
        raise BootstrapError("Unknown source-lock selection")
    value = json.loads(github.run(["api", f"repos/{repository}/contents/uv.lock?ref={source}"]))
    if (
        value.get("type") != "file"
        or value.get("path") != "uv.lock"
        or value.get("encoding") != "base64"
        or type(value.get("size")) is not int
        or not 0 < value["size"] <= 1024**2
        or not isinstance(value.get("content"), str)
        or len(value["content"]) > 2 * 1024**2
    ):
        raise BootstrapError("Published source lock is missing or oversized")
    raw = base64.b64decode("".join(value["content"].splitlines()), validate=True)
    if len(raw) != value["size"]:
        raise BootstrapError("Published source lock size differs")
    return tomllib.loads(raw.decode())


def source_selection(
    options: Any, authority: Authority, github: GitHub
) -> tuple[dict[str, Any], dict[str, list[Artifact]], dict[str, Any]]:
    if Version(options.syn_version) < Version("0.11.4") or Version(
        options.potbot_version
    ) < Version("0.5.0.dev24"):
        raise BootstrapError("Release pair predates the native production-capacity contract")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", options.syn_version) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?", options.potbot_version
    ):
        raise BootstrapError("Select exact stable Syn and stable/preview Potbot versions")
    if any(
        not COMMIT.fullmatch(value) for value in (options.syn_source, options.potbot_source)
    ) or any(
        not DIGEST.fullmatch(value)
        for value in (
            options.syn_manifest_sha256,
            options.potbot_manifest_sha256,
            options.potbot_wheel_sha256,
        )
    ):
        raise BootstrapError("Select full source and independent package/manifest digests")
    pin = ReleasePin(
        options.syn_version, options.syn_source, options.syn_manifest_sha256, authority.fingerprint
    )
    syn_receipt = verify_published("v" + options.syn_version, pin, authority, github)
    with tempfile.TemporaryDirectory(prefix="native-bootstrap-sources-") as temporary:
        directory = Path(temporary)
        syn_dir = directory / "syn"
        syn_dir.mkdir()
        from syn_client.releases import artifact_names

        names = set(artifact_names(options.syn_version).values()) | {
            f"syn-release-{options.syn_version}.json",
            f"syn-release-{options.syn_version}.sig.json",
        }
        github.download("v" + options.syn_version, names, syn_dir)
        manifest = verify_bundle(syn_dir, pin, authority)
        selected_runtime = signed_runtime_selection(
            source_lock(github, "Synsphere/syn", options.syn_source),
            regular(syn_dir / f"syn-runtime-requirements-{options.syn_version}.txt", 1024**2),
        )
        published = published_source(
            github, POTBOT, "v" + options.potbot_version, options.potbot_source
        )
        wheel_name = f"potbot-{options.potbot_version}-py3-none-any.whl"
        expected = {
            wheel_name,
            f"potbot-{options.potbot_version}.tar.gz",
            "release-manifest.json",
            "SHA256SUMS.txt",
        }
        assets = published.get("assets")
        if (
            type(assets) is not list
            or len(assets) != 4
            or {row.get("name") for row in assets} != expected
        ):
            raise BootstrapError("Potbot release does not contain the exact tested four assets")
        potbot_dir = directory / "potbot"
        potbot_dir.mkdir()
        for name in ("release-manifest.json", wheel_name):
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
                    str(potbot_dir),
                ]
            )
        raw = regular(potbot_dir / "release-manifest.json", 65536)
        if hashlib.sha256(raw).hexdigest() != options.potbot_manifest_sha256:
            raise BootstrapError("Potbot manifest differs from its independent digest")
        value = json.loads(raw)
        if (
            set(value)
            != {
                "version",
                "tag",
                "source_commit",
                "assets",
                "clean_wheel_smoke",
                "source_state",
                "registry_acceptance",
            }
            or value["version"] != options.potbot_version
            or value["tag"] != "v" + options.potbot_version
            or value["source_commit"] != options.potbot_source
            or value["clean_wheel_smoke"] != "passed"
            or value["source_state"] != "clean_commit"
            or value["assets"].get(wheel_name) != options.potbot_wheel_sha256
            or sha(potbot_dir / wheel_name) != options.potbot_wheel_sha256
        ):
            raise BootstrapError("Potbot source, smoke result or primary wheel differs")
        selected_runner = runner_selection(
            source_lock(github, POTBOT, options.potbot_source), options.potbot_version
        )
        if not any(row.distribution == "dbus-next" for row in selected_runner):
            selected_runner.append(
                next(row for row in selected_runtime if row.distribution == "dbus-next")
            )
    selection = {
        "syn": {
            "version": options.syn_version,
            "source_commit": options.syn_source,
            "manifest_sha256": options.syn_manifest_sha256,
            "release_key_sha256": authority.fingerprint,
        },
        "potbot": {
            "version": options.potbot_version,
            "source_commit": options.potbot_source,
            "wheel_sha256": options.potbot_wheel_sha256,
            "manifest_sha256": options.potbot_manifest_sha256,
        },
        "syn_payloads": {
            row.role: row.sha256
            for row in manifest.artifacts
            if row.role in {"client-wheel", "runtime-wheel"}
        },
    }
    return (
        selection,
        {"syn": selected_runtime, "potbot-runner": selected_runner},
        {"syn": syn_receipt, "potbot_release_id": published["id"], "potbot_source_verified": True},
    )


def admit_provenance(
    directory: Path, selection: dict[str, Any], dependencies: dict[str, list[Artifact]]
) -> None:
    report, components = validate_build(directory, selection)
    consumer = load(regular(directory / "consumer-report.json", 65536))
    expected_consumer = {
        "profile",
        "source_build_report_sha256",
        "fixture_authority_only",
        "production_signed",
        "actual_potbot_cache",
        "components",
        "runtime_qualified",
        "blogworthiness",
    }
    expected_components = [
        {
            "component": name,
            "verified_files": len(value[1]["files"]),
            "decoded_bytes": sum(row["bytes"] for row in value[1]["files"]),
        }
        for name, value in sorted(components.items())
    ]
    if (
        set(consumer) != expected_consumer
        or consumer["profile"] != "potbot.native-bootstrap-consumer-evidence/1"
        or consumer["source_build_report_sha256"] != sha(directory / "build-report.json")
        or consumer["fixture_authority_only"] is not True
        or consumer["production_signed"] is not False
        or consumer["actual_potbot_cache"] != "passed"
        or consumer["components"] != expected_components
        or consumer["runtime_qualified"] is not False
        or type(consumer["blogworthiness"]) is not dict
        or consumer["blogworthiness"].get("assessment") not in {"PASS", "FAIL"}
    ):
        raise BootstrapError("Missing exact full-material Potbot consumer acceptance")
    if type(report["dependency_builds"]) is not dict or set(report["dependency_builds"]) != {
        "syn",
        "potbot-runner",
    }:
        raise BootstrapError("Dependency build provenance has unknown component fields")
    for component, artifacts in dependencies.items():
        expected = {artifact.distribution: artifact for artifact in artifacts}
        evidence = report["dependency_builds"][component]
        if type(evidence) is not list or len(evidence) != len(expected) or len(evidence) > 254:
            raise BootstrapError("Dependency build provenance is incomplete")
        manifest = components[component][1]
        files = records(manifest)
        identities = {}
        seen = set()
        for row in evidence:
            if type(row) is not dict or set(row) != {
                "distribution",
                "version",
                "source_build",
                "input_name",
                "input_sha256",
                "wheel_name",
                "wheel_sha256",
                "wheel_bytes",
            }:
                raise BootstrapError("Unknown dependency build-provenance fields")
            name = row["distribution"]
            if name in seen or name not in expected:
                raise BootstrapError("Foreign or duplicated dependency build")
            seen.add(name)
            artifact = expected[name]
            if (
                row["version"] != artifact.version
                or type(row["source_build"]) is not bool
                or row["source_build"] != artifact.source_build
                or row["input_name"] != artifact.name
                or row["input_sha256"] != artifact.sha256
            ):
                raise BootstrapError(
                    "Dependency input differs from the published/signed source lock"
                )
            if artifact.source_build:
                if name + "==" + artifact.version not in SOURCE_BUILDS:
                    raise BootstrapError("A source build lacks an explicit reviewed CI admission")
            elif (
                row["wheel_name"] != artifact.name
                or row["wheel_sha256"] != artifact.sha256
                or row["wheel_bytes"] != artifact.size
            ):
                raise BootstrapError("Binary dependency bytes differ from their upstream pins")
            distribution, version, _build, tags = parse_wheel_filename(row["wheel_name"])
            if (
                canonicalize_name(distribution) != name
                or str(version) != artifact.version
                or not tags & tag_ranks().keys()
            ):
                raise BootstrapError("Built/downloaded wheel does not match the native ABI/version")
            record = files.get(row["wheel_name"])
            if (
                record is None
                or record["sha256"] != row["wheel_sha256"]
                or record["bytes"] != row["wheel_bytes"]
            ):
                raise BootstrapError("Component wheel differs from admitted dependency output")
            identities[row["wheel_name"]] = (name, artifact.version)
        client = f"syn_client-{selection['syn']['version']}-py3-none-any.whl"
        identities[client] = ("syn-client", selection["syn"]["version"])
        primary = "syn" if component == "syn" else "potbot"
        version = selection["syn" if component == "syn" else "potbot"]["version"]
        identities[f"{primary}-{version}-py3-none-any.whl"] = (primary, version)
        if set(files) != {*identities, "requirements.txt"}:
            raise BootstrapError("Component contains an undeclared dependency")
        exact_lock = "".join(
            f"{identities[name][0]}=={identities[name][1]} \\\n    --hash=sha256:{files[name]['sha256']}\n"
            for name in sorted(identities)
        ).encode()
        if regular(directory / component / "requirements.txt", 1024**2) != exact_lock:
            raise BootstrapError(
                "Component requirement lock differs from its exact admitted wheels"
            )


def artifact_tag(selection: dict[str, Any]) -> str:
    return f"native-bootstrap-syn-{selection['syn']['version']}-potbot-{selection['potbot']['version']}-linux-py312"


def readback(
    tag: str,
    manifest_sha256: str,
    authority: Authority,
    selection: dict[str, Any],
    factory_source: str,
    github: GitHub,
    *,
    published: bool,
) -> dict[str, Any]:
    release = github.release(tag)
    if (
        not isinstance(release, dict)
        or release.get("draft") is not (not published)
        or release.get("target_commitish") != factory_source
    ):
        raise BootstrapError("Paired release state or exact factory source differs")
    if published and release.get("immutable") is not True:
        raise BootstrapError("Published native bootstrap release is not immutable")
    archive_name = f"native-bootstrap-syn-{selection['syn']['version']}-potbot-{selection['potbot']['version']}-linux-py312.zip"
    expected = {archive_name, "native-bootstrap-release.json", "native-bootstrap-release.sig.json"}
    assets = release.get("assets")
    if (
        type(assets) is not list
        or len(assets) != 3
        or {row.get("name") for row in assets} != expected
    ):
        raise BootstrapError("Paired release asset set differs")
    with tempfile.TemporaryDirectory(prefix="native-bootstrap-readback-") as temporary:
        directory = Path(temporary)
        github.download(tag, expected, directory)
        artifact = verify(directory, manifest_sha256, authority, selection, factory_source)
        sizes = {path.name: path.stat().st_size for path in directory.iterdir()}
        if any(row.get("size") != sizes.get(row.get("name")) for row in assets):
            raise BootstrapError("Paired release asset size differs from its verified bytes")
    if published:
        reference = github.tag(tag)
        if (
            reference.get("object", {}).get("type") != "commit"
            or reference["object"]["sha"] != factory_source
        ):
            raise BootstrapError("Published paired tag differs from its exact factory source")
    return {
        "profile": "potbot.native-bootstrap-publication-evidence/1",
        "tag": tag,
        "factory_source_commit": factory_source,
        "manifest_sha256": manifest_sha256,
        "release_key_sha256": authority.fingerprint,
        "release_id": release["id"],
        "release_url": release["html_url"],
        "assets": sorted(expected),
        "releases": artifact["releases"],
        "published": published,
        "immutable": release.get("immutable") is True,
        "runtime_qualified": False,
    }


def main() -> None:
    private_value = os.environ.pop(KEY_ENV, None)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("stage", "verify-draft", "verify-published"))
    parser.add_argument("--syn-version", required=True)
    parser.add_argument("--syn-source", required=True)
    parser.add_argument("--syn-manifest-sha256", required=True)
    parser.add_argument("--potbot-version", required=True)
    parser.add_argument("--potbot-source", required=True)
    parser.add_argument("--potbot-manifest-sha256", required=True)
    parser.add_argument("--potbot-wheel-sha256", required=True)
    parser.add_argument("--authority", type=Path, default=ROOT / "release/authority.json")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--factory-source")
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--record", type=Path, required=True)
    options = parser.parse_args()
    execution_source = os.environ.get("GITHUB_SHA", "")
    require_workflow_context(execution_source)
    authority = load_authority(options.authority)
    github = GitHub()
    selection, dependencies, _sources = source_selection(options, authority, github)
    factory_source = options.factory_source or execution_source
    if not COMMIT.fullmatch(factory_source):
        raise BootstrapError("Select a full exact factory source SHA")
    tag = artifact_tag(selection)
    if options.operation == "stage":
        if (
            factory_source != execution_source
            or options.directory is None
            or options.output is None
        ):
            raise BootstrapError(
                "Staging needs exact current master and prepared input/output directories"
            )
        if github.release(tag) is not None or github.tag(tag) is not None:
            raise BootstrapError(
                "A paired release/tag already exists; verify it without replacing any bytes"
            )
        admit_provenance(options.directory, selection, dependencies)
        artifact = sign(
            options.directory,
            selection,
            factory_source,
            authority,
            decode_seed(private_value),
            options.output,
        )
        manifest_sha256 = sha(options.output / "native-bootstrap-release.json")
        verify(options.output, manifest_sha256, authority, selection, factory_source)
        names = [
            artifact["archive"]["name"],
            "native-bootstrap-release.json",
            "native-bootstrap-release.sig.json",
        ]
        with tempfile.TemporaryDirectory(prefix="native-bootstrap-notes-") as temporary:
            notes = Path(temporary) / "notes.md"
            notes.write_text(
                "Verified offline native bootstrap cache for the explicitly selected Syn/Potbot releases.\n\nManifest SHA256: "
                + manifest_sha256
                + "\nAuthority SHA256: "
                + authority.fingerprint
                + "\n\nThe retained build evidence qualifies exact wheel/offline-install bytes only. Enrollment, custody, physical hosts, models, GUI performance and at least60fps remain separately unqualified. Original wheel licences and attribution files are preserved.\n",
                encoding="utf-8",
            )
            github.run(
                [
                    "release",
                    "create",
                    tag,
                    *[str(options.output / name) for name in names],
                    "--repo",
                    "Synsphere/syn",
                    "--target",
                    factory_source,
                    "--title",
                    "Native bootstrap: Syn"
                    + options.syn_version
                    + " / Potbot"
                    + options.potbot_version,
                    "--notes-file",
                    str(notes),
                    "--draft",
                    "--prerelease",
                ]
            )
        result = readback(
            tag, manifest_sha256, authority, selection, factory_source, github, published=False
        )
    else:
        if not isinstance(options.manifest_sha256, str) or not DIGEST.fullmatch(
            options.manifest_sha256
        ):
            raise BootstrapError(
                "Verification needs the independently retained outer manifest digest"
            )
        result = readback(
            tag,
            options.manifest_sha256,
            authority,
            selection,
            factory_source,
            github,
            published=options.operation == "verify-published",
        )
    options.record.parent.mkdir(parents=True, exist_ok=True)
    with options.record.open("xb") as output:
        output.write(canonical(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
