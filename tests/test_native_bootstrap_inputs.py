"""Release source pins cannot become shell output or foreign input selections."""

import json

import pytest

from scripts.native_bootstrap_format import BootstrapError
from scripts.prepare_native_bootstrap import inputs


@pytest.mark.parametrize("fault", [None, "field", "source", "manifest", "version", "type"])
def test_inputs_are_closed_exact_versions_and_independent_digests(tmp_path, fault):
    value = {
        "syn_version": "0.11.4",
        "syn_source": "a" * 40,
        "syn_manifest_sha256": "b" * 64,
        "potbot_version": "0.5.0.dev24",
        "potbot_source": "c" * 40,
        "potbot_manifest_sha256": "d" * 64,
        "potbot_wheel_sha256": "e" * 64,
    }
    if fault == "field":
        value["command"] = "unreviewed"
    elif fault == "source":
        value["syn_source"] = "master"
    elif fault == "manifest":
        value["potbot_manifest_sha256"] = "unknown"
    elif fault == "version":
        value["potbot_version"] = "0.5.0.dev24\nforeign=value"
    elif fault == "type":
        value["syn_version"] = 14
    path = tmp_path / "inputs.json"
    path.write_bytes(json.dumps(value).encode())
    if fault is None:
        assert vars(inputs(path)) == value
    else:
        with pytest.raises(BootstrapError):
            inputs(path)
