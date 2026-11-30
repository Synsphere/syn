"""Data-only native bootstrap envelopes; publication admission lives in its separate CLI.

This module never imports or executes an artifact package. The explicit caller
selects the existing release authority; runtime enrollment is never implied.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_FILES = 256
MAX_EXPANDED_WHEEL = 256 * 1024**2
MAX_PAYLOAD = 256 * 1024**2
MAX_DOCUMENT = 1024**2
DOMAIN = b"potbot.native-bootstrap-release/1\0"
OUTER_DOMAIN = b"potbot.native-bootstrap-artifact/1\0"
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class BootstrapError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def load(raw: bytes, maximum: int = MAX_DOCUMENT) -> dict[str, Any]:
    if not 0 < len(raw) <= maximum:
        raise BootstrapError("Document exceeds its bound")

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise BootstrapError("Duplicate document key")
            value[key] = item
        return value

    value = json.loads(
        raw.decode(),
        object_pairs_hook=unique,
        parse_constant=lambda _value: (_ for _ in ()).throw(
            BootstrapError("Nonfinite document number")
        ),
    )
    if type(value) is not dict or canonical(value) != raw:
        raise BootstrapError("Expected exact canonical object bytes")
    return value


def regular(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
        raise BootstrapError("Missing, linked or oversized selected file")
    raw = path.read_bytes()
    if len(raw) != info.st_size:
        raise BootstrapError("Selected file changed")
    return raw


def sha(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def records(value: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if (
        set(value) != {"schema", "component", "version", "distribution", "files"}
        or value["schema"] != "potbot.native-bootstrap-release/1"
        or value["component"] not in {"syn", "potbot-runner"}
        or value["distribution"] != {"syn": "syn", "potbot-runner": "potbot"}[value["component"]]
        or type(value["files"]) is not list
        or not 2 <= len(value["files"]) <= MAX_FILES
    ):
        raise BootstrapError("Unsupported component manifest")
    output = {}
    for row in value["files"]:
        if (
            type(row) is not dict
            or set(row) != {"name", "sha256", "bytes"}
            or not isinstance(row["name"], str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+\-]{0,180}", row["name"])
            or row["name"] in output
            or not (row["name"].endswith(".whl") or row["name"] == "requirements.txt")
            or not isinstance(row["sha256"], str)
            or not DIGEST.fullmatch(row["sha256"])
            or type(row["bytes"]) is not int
            or not 0 < row["bytes"] <= MAX_PAYLOAD
        ):
            raise BootstrapError("Unsupported component file record")
        output[row["name"]] = row
    if (
        "requirements.txt" not in output
        or sum(row["bytes"] for row in output.values()) > MAX_PAYLOAD
    ):
        raise BootstrapError("Component exceeds the exact file bound")
    return output


def selection_fields(selection: dict[str, Any]) -> None:
    """Require independent fixed source/hash choices before deriving any filename."""
    if type(selection) is not dict or set(selection) != {"syn", "potbot", "syn_payloads"}:
        raise BootstrapError("Unknown native source-selection fields")
    for component, hashes in (
        ("syn", {"manifest_sha256", "release_key_sha256"}),
        ("potbot", {"wheel_sha256", "manifest_sha256"}),
    ):
        value = selection[component]
        if type(value) is not dict or set(value) != {"version", "source_commit", *hashes}:
            raise BootstrapError("Unknown component selection fields")
        if not isinstance(value["source_commit"], str) or not re.fullmatch(
            "[0-9a-f]{40}", value["source_commit"]
        ):
            raise BootstrapError("Expected a full selected source SHA")
        if any(
            not isinstance(value[key], str) or not DIGEST.fullmatch(value[key]) for key in hashes
        ):
            raise BootstrapError("Expected independent component digests")
    syn_version, potbot_version = selection["syn"]["version"], selection["potbot"]["version"]
    if (
        not isinstance(syn_version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", syn_version)
        or not isinstance(potbot_version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?", potbot_version)
    ):
        raise BootstrapError("Unsupported selected release version")
    payloads = selection["syn_payloads"]
    if (
        type(payloads) is not dict
        or set(payloads) != {"runtime-wheel", "client-wheel"}
        or any(
            not isinstance(value, str) or not DIGEST.fullmatch(value) for value in payloads.values()
        )
    ):
        raise BootstrapError("Missing independent official Syn wheel pins")


def validate_build(
    directory: Path, selection: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, tuple[bytes, dict[str, Any]]]]:
    selection_fields(selection)
    report = load(regular(directory / "build-report.json", MAX_DOCUMENT))
    expected = {
        "profile",
        "platform",
        "source_state",
        "syn",
        "potbot",
        "components",
        "combined_file_bytes",
        "dependency_builds",
        "offline_installations",
        "python",
        "uv",
        "signed",
        "runtime_qualified",
    }
    if (
        set(report) != expected
        or report["profile"] != "potbot.native-bootstrap-build/1"
        or report["platform"] != "linux-x86_64-py312"
        or report["source_state"] != "pinned_release_bytes"
        or report["signed"] is not False
        or report["runtime_qualified"] is not False
        or report["uv"] != "0.12.23"
        or report["syn"] != selection["syn"]
        or report["potbot"] != selection["potbot"]
        or type(report["components"]) is not list
        or len(report["components"]) != 2
    ):
        raise BootstrapError("Build report differs from the independent release selections")
    components = {}
    total = 0
    for manifest in report["components"]:
        admitted = records(manifest)
        component = manifest["component"]
        number = selection["syn" if component == "syn" else "potbot"]["version"]
        if component in components or manifest["version"] != number:
            raise BootstrapError("Ambiguous or substituted component")
        raw = regular(directory / (component + "-manifest.json"), 65536)
        if canonical(manifest) != raw:
            raise BootstrapError("Manifest differs from the exact tested build report")
        files = directory / component
        if files.is_symlink() or {path.name for path in files.iterdir()} != set(admitted):
            raise BootstrapError("Component is not the exact tested flat file set")
        for name, record in admitted.items():
            path = files / name
            info = path.lstat()
            if (
                path.is_symlink()
                or not stat.S_ISREG(info.st_mode)
                or info.st_size != record["bytes"]
                or sha(path) != record["sha256"]
            ):
                raise BootstrapError("Component bytes differ from the tested hashes")
        primary = (
            f"syn-{number}-py3-none-any.whl"
            if component == "syn"
            else f"potbot-{number}-py3-none-any.whl"
        )
        client = f"syn_client-{selection['syn']['version']}-py3-none-any.whl"
        expected_primary = (
            selection["syn_payloads"]["runtime-wheel"]
            if component == "syn"
            else selection["potbot"]["wheel_sha256"]
        )
        if (
            admitted.get(primary, {}).get("sha256") != expected_primary
            or admitted.get(client, {}).get("sha256") != selection["syn_payloads"]["client-wheel"]
        ):
            raise BootstrapError("Primary or SDK wheel differs from the independent official bytes")
        installed = report["offline_installations"].get(component)
        if (
            type(installed) is not dict
            or set(installed)
            != {
                "offline_install",
                "dependency_check",
                "imports",
                "installed_bytes",
                "installed_files",
                "runtime_qualified",
            }
            or any(
                installed[key] != "passed"
                for key in ("offline_install", "dependency_check", "imports")
            )
            or installed["runtime_qualified"] is not False
            or type(installed["installed_bytes"]) is not int
            or not 0 < installed["installed_bytes"] <= 512 * 1024**2
            or type(installed["installed_files"]) is not int
            or not 0 < installed["installed_files"] <= 30000
        ):
            raise BootstrapError("Missing bounded complete offline-install acceptance")
        total += sum(row["bytes"] for row in admitted.values())
        components[component] = (raw, manifest)
    if (
        set(components) != {"syn", "potbot-runner"}
        or total > MAX_PAYLOAD
        or report["combined_file_bytes"] != total
    ):
        raise BootstrapError("Combined components differ from the Root installer bound")
    return report, components


def signature(raw: bytes, domain: bytes, key: Ed25519PrivateKey) -> bytes:
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return canonical(
        {
            "schema": "potbot.native-bootstrap-signature/1"
            if domain == DOMAIN
            else "potbot.native-bootstrap-artifact-signature/1",
            "publicKey": public.hex(),
            "signature": key.sign(domain + raw).hex(),
        }
    )


def stored_entry(
    archive: zipfile.ZipFile, name: str, source: Path, expected_sha256: str | None = None
) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = zipfile.ZIP_STORED
    digest = hashlib.sha256()
    with source.open("rb") as input_file, archive.open(info, "w", force_zip64=True) as output:
        while block := input_file.read(65536):
            digest.update(block)
            output.write(block)
    if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
        raise BootstrapError("Source bytes changed while packaging")


def sign(
    directory: Path,
    selection: dict[str, Any],
    factory_source: str,
    authority: Any,
    seed: bytes,
    output: Path,
) -> dict[str, Any]:
    report, components = validate_build(directory, selection)
    if not re.fullmatch("[0-9a-f]{40}", factory_source):
        raise BootstrapError("Expected an exact factory source SHA")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    fingerprint = hashlib.sha256(public).hexdigest()
    if public != authority.public_key or fingerprint != authority.fingerprint:
        raise BootstrapError("Key differs from the existing source-controlled authority")
    if selection["syn"]["release_key_sha256"] != fingerprint:
        raise BootstrapError("Bootstrap and selected Syn release authorities differ")
    if output.exists():
        raise BootstrapError("Use a fresh signing output; never replace previous bytes")
    output.mkdir(parents=True)
    cache = output / "cache"
    pins = []
    for component in sorted(components):
        raw, manifest = components[component]
        manifest_sha256 = hashlib.sha256(raw).hexdigest()
        target = cache / component / manifest_sha256
        target.mkdir(parents=True)
        payload = target / "payload.zip"
        with zipfile.ZipFile(payload, "w") as archive:
            for row in manifest["files"]:
                stored_entry(
                    archive, row["name"], directory / component / row["name"], row["sha256"]
                )
        if payload.stat().st_size > MAX_PAYLOAD:
            raise BootstrapError("Packaged component exceeds its bound")
        (target / "manifest.json").write_bytes(raw)
        (target / "signature.json").write_bytes(signature(raw, DOMAIN, key))
        pins.append(
            {
                "component": component,
                "version": manifest["version"],
                "manifest_sha256": manifest_sha256,
                "payload_sha256": sha(payload),
                "signer_root_sha256": fingerprint,
            }
        )
    name = f"native-bootstrap-syn-{selection['syn']['version']}-potbot-{selection['potbot']['version']}-linux-py312.zip"
    artifact = output / name
    with zipfile.ZipFile(artifact, "w") as archive:
        for pin in pins:
            relative = pin["component"] + "/" + pin["manifest_sha256"]
            for leaf in ("manifest.json", "payload.zip", "signature.json"):
                stored_entry(archive, relative + "/" + leaf, cache / relative / leaf)
    outer = {
        "profile": "potbot.native-bootstrap-artifact/1",
        "platform": "linux-x86_64-py312",
        "factory_source_commit": factory_source,
        "syn": selection["syn"],
        "potbot": selection["potbot"],
        "archive": {"name": name, "sha256": sha(artifact), "bytes": artifact.stat().st_size},
        "releases": pins,
        "build_report": report,
        "release_key_sha256": fingerprint,
        "runtime_qualified": False,
    }
    raw = canonical(outer)
    if len(raw) > MAX_DOCUMENT:
        raise BootstrapError("Signed provenance document exceeds its bound")
    (output / "native-bootstrap-release.json").write_bytes(raw)
    (output / "native-bootstrap-release.sig.json").write_bytes(signature(raw, OUTER_DOMAIN, key))
    return outer


def verify(
    directory: Path,
    expected_manifest_sha256: str,
    authority: Any,
    selection: dict[str, Any],
    factory_source: str,
) -> dict[str, Any]:
    selection_fields(selection)
    raw = regular(directory / "native-bootstrap-release.json", MAX_DOCUMENT)
    if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
        raise BootstrapError("Outer manifest differs from the independent pin")
    envelope = load(regular(directory / "native-bootstrap-release.sig.json", 4096))
    if (
        set(envelope) != {"schema", "publicKey", "signature"}
        or envelope["schema"] != "potbot.native-bootstrap-artifact-signature/1"
        or envelope["publicKey"] != authority.public_key.hex()
    ):
        raise BootstrapError("Outer signature authority differs")
    Ed25519PublicKey.from_public_bytes(authority.public_key).verify(
        bytes.fromhex(envelope["signature"]), OUTER_DOMAIN + raw
    )
    outer = load(raw)
    if (
        set(outer)
        != {
            "profile",
            "platform",
            "factory_source_commit",
            "syn",
            "potbot",
            "archive",
            "releases",
            "build_report",
            "release_key_sha256",
            "runtime_qualified",
        }
        or outer["profile"] != "potbot.native-bootstrap-artifact/1"
        or outer["platform"] != "linux-x86_64-py312"
        or outer["factory_source_commit"] != factory_source
        or outer["syn"] != selection["syn"]
        or outer["potbot"] != selection["potbot"]
        or outer["release_key_sha256"] != authority.fingerprint
        or outer["runtime_qualified"] is not False
        or type(outer["releases"]) is not list
        or len(outer["releases"]) != 2
    ):
        raise BootstrapError("Outer artifact differs from independent source selections")
    archive_record = outer["archive"]
    if (
        type(archive_record) is not dict
        or set(archive_record) != {"name", "sha256", "bytes"}
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+\-]{0,180}", archive_record["name"])
        or not archive_record["name"].endswith(".zip")
        or type(archive_record["bytes"]) is not int
        or not 0 < archive_record["bytes"] <= MAX_PAYLOAD + 16 * 1024**2
    ):
        raise BootstrapError("Outer archive record exceeds its bound")
    artifact = directory / archive_record["name"]
    if (
        artifact.is_symlink()
        or artifact.stat().st_size != archive_record["bytes"]
        or sha(artifact) != archive_record["sha256"]
    ):
        raise BootstrapError("Outer archive differs from its signed hash")
    expected = {}
    for pin in outer["releases"]:
        if set(pin) != {
            "component",
            "version",
            "manifest_sha256",
            "payload_sha256",
            "signer_root_sha256",
        } or pin["component"] not in {"syn", "potbot-runner"}:
            raise BootstrapError("Invalid component selection")
        if (
            any(
                not isinstance(pin[key], str) or not DIGEST.fullmatch(pin[key])
                for key in ("manifest_sha256", "payload_sha256", "signer_root_sha256")
            )
            or pin["signer_root_sha256"] != authority.fingerprint
        ):
            raise BootstrapError("Component pins differ from the authority")
        prefix = pin["component"] + "/" + pin["manifest_sha256"] + "/"
        for leaf in ("manifest.json", "payload.zip", "signature.json"):
            expected[prefix + leaf] = pin
    if len(expected) != 6:
        raise BootstrapError("Duplicated component selection")
    with zipfile.ZipFile(artifact) as archive:
        entries = archive.infolist()
        if len(entries) != 6 or {row.filename for row in entries} != set(expected):
            raise BootstrapError("Artifact contains unknown or missing cache files")
        for row in entries:
            leaf_limit = (
                65536
                if row.filename.endswith("manifest.json")
                else 4096
                if row.filename.endswith("signature.json")
                else MAX_PAYLOAD
            )
            if not 0 < row.file_size <= leaf_limit:
                raise BootstrapError("Cache metadata or payload exceeds its leaf bound")
            if (
                row.flag_bits & 1
                or stat.S_ISLNK(row.external_attr >> 16)
                or PurePosixPath(row.filename).is_absolute()
                or ".." in PurePosixPath(row.filename).parts
                or not 0 < row.file_size <= MAX_PAYLOAD
            ):
                raise BootstrapError("Unsafe cache archive entry")
        # Manifests reference sibling signatures; bound the complete directory
        # before any member can be decompressed through such a reference.
        for row in entries:
            pin = expected[row.filename]
            if row.filename.endswith("payload.zip"):
                with archive.open(row) as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != pin["payload_sha256"]:
                    raise BootstrapError("Inner payload differs from its component pin")
            elif row.filename.endswith("manifest.json"):
                manifest_raw = archive.read(row)
                if (
                    len(manifest_raw) > 65536
                    or hashlib.sha256(manifest_raw).hexdigest() != pin["manifest_sha256"]
                ):
                    raise BootstrapError("Inner manifest differs from its component pin")
                manifest = load(manifest_raw, 65536)
                records(manifest)
                if (
                    manifest["component"] != pin["component"]
                    or manifest["version"] != pin["version"]
                ):
                    raise BootstrapError("Inner component identity differs")
                prefix = row.filename.removesuffix("manifest.json")
                inner = load(archive.read(prefix + "signature.json"), 4096)
                if (
                    set(inner) != {"schema", "publicKey", "signature"}
                    or inner["schema"] != "potbot.native-bootstrap-signature/1"
                    or inner["publicKey"] != authority.public_key.hex()
                ):
                    raise BootstrapError("Inner signature authority differs")
                Ed25519PublicKey.from_public_bytes(authority.public_key).verify(
                    bytes.fromhex(inner["signature"]), DOMAIN + manifest_raw
                )
    return outer


def inspect_wheel(path: Path, *, maximum_expanded_bytes: int = MAX_EXPANDED_WHEEL) -> None:
    """Inspect complete archive metadata without importing or unpacking code."""
    if (
        type(maximum_expanded_bytes) is not int
        or not 0 < maximum_expanded_bytes <= MAX_EXPANDED_WHEEL
    ):
        raise BootstrapError("Unsupported bootstrap wheel expansion bound")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > 30000:
            raise BootstrapError("Bootstrap wheel member count exceeds its bound")
        seen, total = set(), 0
        for entry in entries:
            name = entry.orig_filename
            parts = PurePosixPath(name).parts
            total += entry.file_size
            if (
                not parts
                or name.startswith("/")
                or "\\" in name
                or "\0" in name
                or any(part in {".", ".."} or ":" in part for part in parts)
                or PurePosixPath(name).as_posix() != name.rstrip("/")
                or name in seen
                or entry.flag_bits & 1
                or stat.S_ISLNK(entry.external_attr >> 16)
                or total > maximum_expanded_bytes
            ):
                raise BootstrapError("Unsafe bootstrap wheel path, type or expansion")
            seen.add(name)
