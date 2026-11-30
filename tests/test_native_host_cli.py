"""Native CLI keeps creation explicit and delegates private prompts to Syn."""
import pytest

from syn.native_host import service
from syn.native_host.__main__ import main
from syn.operator import unlock as unlock_module


@pytest.mark.parametrize("arguments, expected", [([], False), (["--create-keystore"], True)])
def test_native_unlock_requires_scope_and_explicit_collection_creation(monkeypatch, arguments, expected):
    calls = []
    monkeypatch.setattr(service, "require_scope", lambda path: calls.append(("scope", path)))
    monkeypatch.setattr(service, "load_policy", lambda path: calls.append(("policy", path)))
    monkeypatch.setattr(unlock_module, "unlock", lambda **kwargs: calls.append(("private-unlock", kwargs)))
    assert main(["unlock", "--config", "/retained-native/identity/agent.json", *arguments]) == 0
    assert [row[0] for row in calls] == ["scope", "policy", "private-unlock"]
    assert calls[-1][1] == {"create": expected}


def test_failed_native_scope_never_opens_a_password_prompt(monkeypatch):
    def refused(_):
        raise ValueError("fixture scope refusal")
    monkeypatch.setattr(service, "require_scope", refused)
    monkeypatch.setattr(unlock_module, "unlock", lambda **kwargs: pytest.fail("prompt reached"))
    assert main(["unlock", "--config", "/retained-native/identity/agent.json"]) == 2
