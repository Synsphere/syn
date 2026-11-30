"""Data-only signer fixtures; these keys and install reports are synthetic."""

from __future__ import annotations

import copy
import hashlib
import io
import zipfile
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from scripts import native_bootstrap_format as signer


def fake_wheel(name, version):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(
            f"{name}-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        )
    return output.getvalue()


@pytest.fixture
def fixture(tmp_path):
    seed = bytes(range(32))
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    authority = SimpleNamespace(public_key=public, fingerprint=hashlib.sha256(public).hexdigest())
    client = fake_wheel("syn_client", "1.2.3")
    runtime = fake_wheel("syn", "1.2.3")
    runner = fake_wheel("potbot", "0.5.0.dev24")
    selection = {
        "syn": {
            "version": "1.2.3",
            "source_commit": "a" * 40,
            "manifest_sha256": "b" * 64,
            "release_key_sha256": authority.fingerprint,
        },
        "potbot": {
            "version": "0.5.0.dev24",
            "source_commit": "c" * 40,
            "wheel_sha256": hashlib.sha256(runner).hexdigest(),
            "manifest_sha256": "d" * 64,
        },
        "syn_payloads": {
            "runtime-wheel": hashlib.sha256(runtime).hexdigest(),
            "client-wheel": hashlib.sha256(client).hexdigest(),
        },
    }
    source = tmp_path / "unsigned"
    source.mkdir()
    manifests = []
    for component, version, primary, data in [
        ("syn", "1.2.3", "syn", runtime),
        ("potbot-runner", "0.5.0.dev24", "potbot", runner),
    ]:
        directory = source / component
        directory.mkdir()
        files = {
            f"{primary}-{version}-py3-none-any.whl": data,
            "syn_client-1.2.3-py3-none-any.whl": client,
            "requirements.txt": (
                f"{primary}=={version} \\\n --hash=sha256:{hashlib.sha256(data).hexdigest()}\n"
            ).encode(),
        }
        for name, value in files.items():
            (directory / name).write_bytes(value)
        manifest = {
            "schema": "potbot.native-bootstrap-release/1",
            "component": component,
            "version": version,
            "distribution": primary,
            "files": [
                {"name": name, "sha256": hashlib.sha256(value).hexdigest(), "bytes": len(value)}
                for name, value in sorted(files.items())
            ],
        }
        (source / (component + "-manifest.json")).write_bytes(signer.canonical(manifest))
        manifests.append(manifest)
    report = {
        "profile": "potbot.native-bootstrap-build/1",
        "platform": "linux-x86_64-py312",
        "source_state": "pinned_release_bytes",
        "syn": selection["syn"],
        "potbot": selection["potbot"],
        "components": manifests,
        "combined_file_bytes": sum(
            row["bytes"] for manifest in manifests for row in manifest["files"]
        ),
        "dependency_builds": {"syn": [], "potbot-runner": []},
        "offline_installations": {
            component: {
                "offline_install": "passed",
                "dependency_check": "passed",
                "imports": "passed",
                "installed_bytes": 8,
                "installed_files": 3,
                "runtime_qualified": False,
            }
            for component in ("syn", "potbot-runner")
        },
        "python": "3.12.13",
        "uv": "0.12.23",
        "signed": False,
        "runtime_qualified": False,
    }
    (source / "build-report.json").write_bytes(signer.canonical(report))
    return source, selection, authority, seed, report


def test_complete_signed_components_match_the_exact_cache_protocol(fixture, tmp_path):
    source, selection, authority, seed, _report = fixture
    output = tmp_path / "signed"
    manifest = signer.sign(source, selection, "e" * 40, authority, seed, output)
    digest = signer.sha(output / "native-bootstrap-release.json")
    assert signer.verify(output, digest, authority, selection, "e" * 40) == manifest
    for selected in manifest["releases"]:
        cache = output / "cache" / selected["component"] / selected["manifest_sha256"]
        assert {path.name for path in cache.iterdir()} == {
            "manifest.json",
            "signature.json",
            "payload.zip",
        }
        assert signer.sha(cache / "manifest.json") == selected["manifest_sha256"]
        assert signer.sha(cache / "payload.zip") == selected["payload_sha256"]
    assert manifest["runtime_qualified"] is False


def test_signature_and_payload_are_deterministic_without_rebuilding(fixture, tmp_path):
    source, selection, authority, seed, _report = fixture
    a, b = tmp_path / "signed-a", tmp_path / "signed-b"
    first = signer.sign(source, selection, "e" * 40, authority, seed, a)
    second = signer.sign(source, selection, "e" * 40, authority, seed, b)
    assert first == second
    for name in (
        "native-bootstrap-release.json",
        "native-bootstrap-release.sig.json",
        first["archive"]["name"],
    ):
        assert (a / name).read_bytes() == (b / name).read_bytes()


@pytest.mark.parametrize(
    "fault", ["candidate", "runtime", "unknown", "foreign-primary", "incomplete", "unknown-file"]
)
def test_build_report_and_independent_primary_pins_are_required(fault, fixture, tmp_path):
    source, selection, authority, seed, report = fixture
    if fault == "candidate":
        report["source_state"] = "clean_ci_potbot_candidate"
    elif fault == "runtime":
        report["runtime_qualified"] = True
    elif fault == "unknown":
        report["privateKey"] = "unapproved-field"
    elif fault == "foreign-primary":
        selection["potbot"]["wheel_sha256"] = "f" * 64
    elif fault == "incomplete":
        report["offline_installations"]["syn"]["offline_install"] = "unavailable"
    else:
        (source / "syn/foreign.whl").write_bytes(b"not-admitted")
    (source / "build-report.json").write_bytes(signer.canonical(report))
    with pytest.raises(signer.BootstrapError):
        signer.sign(source, selection, "e" * 40, authority, seed, tmp_path / "refused")


def test_different_signing_key_and_late_file_changes_fail_closed(fixture, tmp_path):
    source, selection, authority, seed, _report = fixture
    with pytest.raises(signer.BootstrapError):
        signer.sign(source, selection, "e" * 40, authority, b"1" * 32, tmp_path / "wrong-authority")
    path = source / "syn/requirements.txt"
    path.write_bytes(path.read_bytes() + b"tampered")
    with pytest.raises(signer.BootstrapError):
        signer.sign(source, selection, "e" * 40, authority, seed, tmp_path / "changed")


def test_outer_archive_and_independent_selection_cannot_be_substituted(fixture, tmp_path):
    source, selection, authority, seed, _report = fixture
    output = tmp_path / "signed"
    outer = signer.sign(source, selection, "e" * 40, authority, seed, output)
    digest = signer.sha(output / "native-bootstrap-release.json")
    other = copy.deepcopy(selection)
    other["syn"]["source_commit"] = "f" * 40
    with pytest.raises(signer.BootstrapError):
        signer.verify(output, digest, authority, other, "e" * 40)
    artifact = output / outer["archive"]["name"]
    artifact.write_bytes(artifact.read_bytes() + b"changed")
    with pytest.raises(signer.BootstrapError):
        signer.verify(output, digest, authority, selection, "e" * 40)


def test_duplicate_or_noncanonical_source_documents_are_refused():
    for raw in (b'{"a":1,"a":2}', b'{ "a": 1 }', b'{"a":NaN}'):
        with pytest.raises(ValueError):
            signer.load(raw)


def test_every_cache_entry_is_bounded_before_reading_a_referenced_signature(
    fixture, tmp_path, monkeypatch
):
    source, selection, authority, seed, _report = fixture
    output = tmp_path / "signed"
    outer = signer.sign(source, selection, "e" * 40, authority, seed, output)
    artifact = output / outer["archive"]["name"]
    with zipfile.ZipFile(artifact) as archive:
        entries = [(row, archive.read(row)) for row in archive.infolist()]
    # A manifest precedes its signature. Even authenticated malformed metadata
    # must fail its size check before any sibling is decompressed.
    signature_name = next(
        row.filename for row, _data in entries if row.filename.endswith("signature.json")
    )
    rebuilt = io.BytesIO()
    with zipfile.ZipFile(rebuilt, "w") as archive:
        for row, data in entries:
            archive.writestr(row, b"x" * 4097 if row.filename == signature_name else data)
    artifact.write_bytes(rebuilt.getvalue())
    outer["archive"].update(sha256=signer.sha(artifact), bytes=artifact.stat().st_size)
    raw = signer.canonical(outer)
    (output / "native-bootstrap-release.json").write_bytes(raw)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    (output / "native-bootstrap-release.sig.json").write_bytes(
        signer.signature(raw, signer.OUTER_DOMAIN, key)
    )
    monkeypatch.setattr(
        zipfile.ZipFile,
        "read",
        lambda *_args, **_kwargs: pytest.fail(
            "A member was read before all metadata bounds passed"
        ),
    )
    with pytest.raises(signer.BootstrapError, match="leaf bound"):
        signer.verify(output, hashlib.sha256(raw).hexdigest(), authority, selection, "e" * 40)
