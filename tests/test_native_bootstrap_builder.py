"""Unsigned builder contracts; actual full Linux builds/installations have a separate required lane."""

from __future__ import annotations

import copy
import io
import json
import os
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from scripts import build_native_bootstrap as factory
from scripts import native_bootstrap_selection as selection

ROOT = Path(__file__).resolve().parents[1]


def test_complete_signed_runtime_selection_matches_actual_retained_source():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    raw = (ROOT / "tests/fixtures/native-bootstrap-syn-0.11.4-requirements.txt").read_bytes()
    selected = selection.signed_runtime_selection(lock, raw)
    assert len(selected) == 130
    wheels = [row for row in selected if not row.source_build]
    assert len(wheels) == 127
    assert sum(row.size for row in wheels) == 156493722
    assert {row.distribution for row in selected if row.source_build} == {
        "fastecdsa",
        "python-baseconv",
        "varint",
    }
    reference = json.loads(
        (ROOT / "tests/fixtures/native-bootstrap-syn-0.11.4-material.json").read_bytes()
    )
    assert {row.name: (row.sha256, row.size) for row in wheels} == {
        row["name"]: (row["sha256"], row["bytes"]) for row in reference["files"]
    }


def test_runner_uses_only_native_security_semantics_dependencies():
    lock = tomllib.loads(
        (ROOT / "tests/fixtures/native-bootstrap-potbot-0.5.0.dev24.lock").read_text(
            encoding="utf-8"
        )
    )
    selected = selection.runner_selection(lock, "0.5.0.dev24")
    names = {row.distribution for row in selected}
    assert {"cryptography", "jsonschema"} <= names
    assert not {"torch", "transformers", "pyside6-essentials", "pyside6-webengine"} & names
    assert not any(row.source_build for row in selected)


@pytest.mark.parametrize(
    "raw",
    [
        b"fixture==1.0\n",
        b"fixture>=1.0\n --hash=sha256:" + b"a" * 64,
        b"fixture @ https://example.invalid/file.whl\n --hash=sha256:" + b"a" * 64,
        b"--hash=sha256:" + b"a" * 64,
        b"fixture==1.0\n --hash=sha256:unknown",
    ],
)
def test_exact_dependency_lock_refuses_unhashed_unpinned_or_redirected_records(raw):
    with pytest.raises(ValueError):
        selection.exact_pins(raw)


def test_lock_url_and_independent_hash_cannot_be_replaced():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    package = next(row for row in lock["package"] if row["name"] == "cryptography")
    with pytest.raises(factory.BuildRefused):
        selection.selected_artifact(package, {"0" * 64})
    changed = copy.deepcopy(package)
    for row in changed["wheels"]:
        row["url"] = row["url"].replace("files.pythonhosted.org", "foreign.invalid")
    with pytest.raises(factory.BuildRefused):
        selection.selected_artifact(changed)


def wheel(
    directory,
    name,
    version,
    *,
    size=0,
    vendors=0,
    root=True,
    second_root=False,
    duplicate_header=False,
):
    metadata = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        + ("Name: foreign\n" if duplicate_header else "")
        + "\n"
    ).encode()
    if size:
        assert size >= len(metadata)
        metadata += b"x" * (size - len(metadata))
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        if root:
            archive.writestr(f"{name}-{version}.dist-info/METADATA", metadata)
        if second_root:
            archive.writestr("foreign-1.0.dist-info/METADATA", b"Name: foreign\nVersion: 1.0\n")
        for index in range(vendors):
            archive.writestr(
                f"{name}/_vendor/library{index}-1.0.dist-info/METADATA",
                b"Name: syn\nVersion: 0.11.4\n",
            )
    path = directory / f"{name}-{version}-py3-none-any.whl"
    path.write_bytes(output.getvalue())
    return path


@pytest.mark.parametrize("shape", ["pydantic", "setuptools"])
def test_real_dependency_metadata_is_bounded_and_kept(tmp_path, shape):
    selected = json.loads(
        (ROOT / "tests/fixtures/native-bootstrap-wheel-metadata.json").read_bytes()
    )["dependencies"][shape]
    path = wheel(
        tmp_path,
        selected["distribution"],
        selected["version"],
        size=selected["top_level_metadata_bytes"],
        vendors=selected["nested_records"],
    )
    original = path.read_bytes()
    assert factory.wheel_identity(path) == (
        selected["distribution"],
        selected["version"],
    )
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "fault", ["nested-only", "multiple-roots", "duplicate-header", "oversized"]
)
def test_dependency_identity_cannot_be_ambiguous_or_unbounded(tmp_path, fault):
    arguments = (
        {"root": False, "vendors": 1}
        if fault == "nested-only"
        else {"second_root": True}
        if fault == "multiple-roots"
        else {"duplicate_header": True}
        if fault == "duplicate-header"
        else {"size": 256 * 1024 + 1}
    )
    path = wheel(tmp_path, "fixturedep", "1.0", **arguments)
    with pytest.raises(factory.BuildRefused):
        factory.wheel_identity(path)


def test_dependency_metadata_limit_is_checked_before_member_read(tmp_path, monkeypatch):
    path = wheel(tmp_path, "fixturedep", "1.0", size=256 * 1024 + 1)
    original = zipfile.ZipFile.read
    oversized_read = []

    def read(archive, name, *args, **kwargs):
        entry = archive.getinfo(name) if isinstance(name, str) else name
        if entry.filename.endswith(".dist-info/METADATA") and entry.file_size > 256 * 1024:
            oversized_read.append(entry.filename)
        return original(archive, name, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "read", read)
    with pytest.raises(factory.BuildRefused):
        factory.wheel_identity(path)
    assert not oversized_read


def test_component_is_closed_hashed_and_keeps_primary_version(tmp_path):
    wheel_dir = tmp_path / "inputs"
    wheel_dir.mkdir()
    primary = wheel(wheel_dir, "potbot", "0.5.0.dev23")
    client = wheel(wheel_dir, "syn_client", "0.11.4")
    manifest = factory.write_component(tmp_path, "potbot-runner", "0.5.0.dev23", [primary, client])
    assert manifest["distribution"] == "potbot" and len(manifest["files"]) == 3
    assert {row["name"] for row in manifest["files"]} == {
        primary.name,
        client.name,
        "requirements.txt",
    }
    exact = selection.exact_pins((tmp_path / "potbot-runner/requirements.txt").read_bytes())
    assert len(exact) == 2 and all(hashes for _pin, hashes in exact)
    other = tmp_path / "wrong"
    other.mkdir()
    with pytest.raises(factory.BuildRefused):
        factory.write_component(other, "potbot-runner", "0.5.0.dev24", [primary, client])


def test_uv_generated_ignore_metadata_is_not_a_second_distribution(tmp_path):
    primary = wheel(tmp_path, "fixturedep", "1.0")
    (tmp_path / ".gitignore").write_bytes(b"*")
    assert factory.built_wheel(tmp_path) == primary
    assert factory.wheel_identity(primary) == ("fixturedep", "1.0")


@pytest.mark.parametrize(
    "fault", ["empty", "two-wheels", "foreign-file", "changed-ignore", "ignore-directory"]
)
def test_source_build_output_remains_closed(fault, tmp_path):
    if fault != "empty":
        wheel(tmp_path, "fixturedep", "1.0")
    if fault == "two-wheels":
        wheel(tmp_path, "foreign", "1.0")
    elif fault == "foreign-file":
        (tmp_path / "unreviewed.py").write_bytes(b"no")
    elif fault == "changed-ignore":
        (tmp_path / ".gitignore").write_bytes(b"*\n")
    elif fault == "ignore-directory":
        (tmp_path / ".gitignore").mkdir()
    with pytest.raises(factory.BuildRefused):
        factory.built_wheel(tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="Native source build symlink refusal requires POSIX")
def test_source_build_cannot_return_a_linked_wheel(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    primary = wheel(outside, "fixturedep", "1.0")
    output = tmp_path / "output"
    output.mkdir()
    (output / primary.name).symlink_to(primary)
    with pytest.raises(factory.BuildRefused):
        factory.built_wheel(output)


def test_build_children_do_not_receive_secrets_or_other_project_caches(tmp_path, monkeypatch):
    for name in (
        "SYN_RELEASE_SIGNING_KEY_BASE64",
        "POTBOT_PROVIDER_TOKEN",
        "DATABASE_URL",
        "GH_TOKEN",
        "SYN_CUSTODY_BRIDGE_TOKEN",
    ):
        monkeypatch.setenv(name, "PRIVATE-SYNTHETIC-DO-NOT-PASS")
    environment = factory.dependency_environment(tmp_path)
    assert not any("PRIVATE-SYNTHETIC" in value for value in environment.values())
    assert environment["UV_OFFLINE"] == "1"
    assert Path(environment["HOME"]).is_relative_to(tmp_path)
    assert Path(environment["UV_CACHE_DIR"]).is_relative_to(tmp_path)


def test_build_command_retains_separate_bounded_output(tmp_path):
    result = factory.command(
        [
            sys.executable,
            "-c",
            'import sys; print("fixture-output"); print("fixture-diagnostic",file=sys.stderr)',
        ],
        factory.dependency_environment(tmp_path),
        tmp_path,
        "fixture-command",
    )
    assert result.strip() == b"fixture-output"
    assert (tmp_path / "fixture-command.err.log").read_bytes().strip() == b"fixture-diagnostic"


@pytest.mark.parametrize(
    "code,timeout", [("import time; time.sleep(10)", 0.2), ('print("x"*3000000)', 5)]
)
def test_build_command_owns_timeout_and_output_limit(code, timeout, tmp_path):
    with pytest.raises(factory.BuildRefused):
        factory.command(
            [sys.executable, "-c", code],
            factory.dependency_environment(tmp_path),
            tmp_path,
            "fixture-bounded",
            timeout=timeout,
        )
    assert (
        sum(path.stat().st_size for path in tmp_path.glob("fixture-bounded.*.log"))
        <= factory.MAX_COMMAND_LOG + 1
    )


def test_exact_source_lock_observation_refuses_another_revision(tmp_path):
    import subprocess

    root = tmp_path / "source"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "--quiet"], check=True)
    (root / "uv.lock").write_bytes(b'version = 1\n[[package]]\nname = "fixture"\nversion = "1.0"\n')
    subprocess.run(["git", "-C", str(root), "add", "uv.lock"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "fixture",
        ],
        check=True,
    )
    current = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    assert factory.source_lock(root, current)["package"]
    with pytest.raises(factory.BuildRefused):
        factory.source_lock(root, "0" * 40)
    (root / "uv.lock").write_bytes(b"changed")
    with pytest.raises(factory.BuildRefused):
        factory.source_lock(root, current)
