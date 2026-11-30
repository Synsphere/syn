"""Publication admission is separate from fixture signatures and package execution."""

from __future__ import annotations

import base64
import io
import json
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import build_native_bootstrap as builder
from scripts import native_bootstrap_format as fmt
from scripts import stage_native_bootstrap as stage
from scripts.native_bootstrap_selection import Artifact
from syn_client.releases import ReleaseError


def wheel(directory: Path, name: str, version: str) -> Path:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(
            f"{name}-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        )
    target = directory / f"{name}-{version}-py3-none-any.whl"
    target.write_bytes(output.getvalue())
    return target


@pytest.fixture
def admitted(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    client = wheel(inputs, "syn_client", "1.2.3")
    runtime = wheel(inputs, "syn", "1.2.3")
    runner = wheel(inputs, "potbot", "0.5.0.dev24")
    dependency = wheel(inputs, "fixturedep", "1.0")
    root = tmp_path / "unsigned"
    root.mkdir()
    components = [
        builder.write_component(root, "syn", "1.2.3", [runtime, client, dependency]),
        builder.write_component(root, "potbot-runner", "0.5.0.dev24", [runner, client, dependency]),
    ]
    selection = {
        "syn": {
            "version": "1.2.3",
            "source_commit": "a" * 40,
            "manifest_sha256": "b" * 64,
            "release_key_sha256": "c" * 64,
        },
        "potbot": {
            "version": "0.5.0.dev24",
            "source_commit": "d" * 40,
            "manifest_sha256": "e" * 64,
            "wheel_sha256": fmt.sha(runner),
        },
        "syn_payloads": {"runtime-wheel": fmt.sha(runtime), "client-wheel": fmt.sha(client)},
    }
    artifact = Artifact(
        "fixturedep",
        "1.0",
        dependency.name,
        fmt.sha(dependency),
        dependency.stat().st_size,
        "https://files.pythonhosted.org/fixture/" + dependency.name,
        False,
    )
    row = {
        "distribution": artifact.distribution,
        "version": artifact.version,
        "source_build": False,
        "input_name": artifact.name,
        "input_sha256": artifact.sha256,
        "wheel_name": artifact.name,
        "wheel_sha256": artifact.sha256,
        "wheel_bytes": artifact.size,
    }
    report = {
        "profile": "potbot.native-bootstrap-build/1",
        "platform": "linux-x86_64-py312",
        "source_state": "pinned_release_bytes",
        "syn": selection["syn"],
        "potbot": selection["potbot"],
        "components": components,
        "combined_file_bytes": sum(
            item["bytes"] for component in components for item in component["files"]
        ),
        "dependency_builds": {"syn": [dict(row)], "potbot-runner": [dict(row)]},
        "offline_installations": {
            component: {
                "offline_install": "passed",
                "dependency_check": "passed",
                "imports": "passed",
                "installed_bytes": 12,
                "installed_files": 4,
                "runtime_qualified": False,
            }
            for component in ("syn", "potbot-runner")
        },
        "python": "3.12.13",
        "uv": "0.12.23",
        "signed": False,
        "runtime_qualified": False,
    }
    (root / "build-report.json").write_bytes(fmt.canonical(report))
    consumer = {
        "profile": "potbot.native-bootstrap-consumer-evidence/1",
        "source_build_report_sha256": fmt.sha(root / "build-report.json"),
        "fixture_authority_only": True,
        "production_signed": False,
        "actual_potbot_cache": "passed",
        "runtime_qualified": False,
        "components": [
            {
                "component": row["component"],
                "verified_files": len(row["files"]),
                "decoded_bytes": sum(item["bytes"] for item in row["files"]),
            }
            for row in sorted(components, key=lambda value: value["component"])
        ],
        "blogworthiness": {"assessment": "PASS", "evidence": "Synthetic test fixture only"},
    }
    (root / "consumer-report.json").write_bytes(fmt.canonical(consumer))
    return root, selection, {"syn": [artifact], "potbot-runner": [artifact]}, report


def test_exact_dependency_inputs_outputs_and_locks_are_admitted(admitted):
    root, selection, dependencies, _report = admitted
    stage.admit_provenance(root, selection, dependencies)


@pytest.mark.parametrize(
    "fault", ["input-hash", "output-hash", "build-mode", "duplicate", "unknown-field", "missing"]
)
def test_dependency_provenance_cannot_be_self_declared_or_extended(fault, admitted):
    root, selection, dependencies, report = admitted
    row = report["dependency_builds"]["syn"][0]
    if fault == "input-hash":
        row["input_sha256"] = "f" * 64
    elif fault == "output-hash":
        row["wheel_sha256"] = "f" * 64
    elif fault == "build-mode":
        row["source_build"] = True
    elif fault == "duplicate":
        report["dependency_builds"]["syn"].append(dict(row))
    elif fault == "unknown-field":
        row["source_command"] = "unreviewed"
    else:
        report["dependency_builds"]["syn"].clear()
    (root / "build-report.json").write_bytes(fmt.canonical(report))
    consumer = fmt.load((root / "consumer-report.json").read_bytes())
    consumer["source_build_report_sha256"] = fmt.sha(root / "build-report.json")
    (root / "consumer-report.json").write_bytes(fmt.canonical(consumer))
    with pytest.raises(fmt.BootstrapError):
        stage.admit_provenance(root, selection, dependencies)


@pytest.mark.parametrize(
    "fault", ["missing", "report-hash", "claimed-production-key", "wrong-files"]
)
def test_full_material_consumer_acceptance_is_required(fault, admitted):
    root, selection, dependencies, _report = admitted
    path = root / "consumer-report.json"
    value = fmt.load(path.read_bytes())
    if fault == "missing":
        path.unlink()
    else:
        if fault == "report-hash":
            value["source_build_report_sha256"] = "f" * 64
        elif fault == "claimed-production-key":
            value["production_signed"] = True
        else:
            value["components"][0]["verified_files"] += 1
        path.write_bytes(fmt.canonical(value))
    with pytest.raises((fmt.BootstrapError, FileNotFoundError)):
        stage.admit_provenance(root, selection, dependencies)


def test_master_gate_consumes_inherited_key_before_any_child_or_network(tmp_path, monkeypatch):
    monkeypatch.setenv(stage.KEY_ENV, base64.b64encode(bytes(range(32))).decode())
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.setattr(stage, "GitHub", lambda: pytest.fail("No network before context admission"))
    monkeypatch.setattr(
        stage, "decode_seed", lambda _value: pytest.fail("No key use before context admission")
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "stage-native-bootstrap",
            "stage",
            "--syn-version",
            "1.2.3",
            "--syn-source",
            "a" * 40,
            "--syn-manifest-sha256",
            "b" * 64,
            "--potbot-version",
            "0.5.0.dev24",
            "--potbot-source",
            "c" * 40,
            "--potbot-manifest-sha256",
            "d" * 64,
            "--potbot-wheel-sha256",
            "e" * 64,
            "--record",
            str(tmp_path / "not-written.json"),
        ],
    )
    with pytest.raises(ReleaseError):
        stage.main()
    assert stage.KEY_ENV not in stage.os.environ
    assert not (tmp_path / "not-written.json").exists()


@pytest.mark.parametrize("fault", ["draft", "source", "repository"])
def test_published_source_must_be_the_exact_canonical_release(fault):
    source = "a" * 40
    release = {"draft": fault == "draft", "tag_name": "v0.5.0.dev24"}
    target = {
        "object": {
            "type": "commit",
            "sha": "b" * 40 if fault == "source" else source,
            "url": "https://api.github.com/fixture",
        }
    }
    github = SimpleNamespace(
        run=lambda args: json.dumps(release if "/releases/" in args[-1] else target)
    )
    with pytest.raises(fmt.BootstrapError):
        stage.published_source(
            github,
            "foreign/repo" if fault == "repository" else stage.POTBOT,
            "v0.5.0.dev24",
            source,
        )


def test_source_lock_uses_only_bounded_inline_data_from_the_selected_source():
    raw = b'version = 1\n[[package]]\nname = "fixture"\nversion = "1.0"\n'
    value = {
        "type": "file",
        "path": "uv.lock",
        "encoding": "base64",
        "size": len(raw),
        "content": base64.b64encode(raw).decode(),
    }
    calls = []

    def run(args):
        calls.append(args)
        return json.dumps(value)

    github = SimpleNamespace(run=run)
    assert stage.source_lock(github, stage.POTBOT, "a" * 40)["package"][0]["name"] == "fixture"
    assert calls == [["api", "repos/Synsphere/Potbot/contents/uv.lock?ref=" + "a" * 40]]
    value["path"] = "unreviewed"
    with pytest.raises(fmt.BootstrapError):
        stage.source_lock(github, stage.POTBOT, "a" * 40)
