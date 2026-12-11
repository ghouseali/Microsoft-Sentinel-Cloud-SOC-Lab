"""Static checks for the Logic App playbook templates."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

PLAYBOOKS = sorted((Path(__file__).resolve().parent.parent / "playbooks").glob("*/azuredeploy.json"))
SECRET_PATTERNS = [
    re.compile(r"[0-9a-f]{80}"),                          # AbuseIPDB-style API key
    re.compile(r"https://[\w.-]+\.webhook\.office\.com"),  # Teams webhook
    re.compile(r"hooks\.slack\.com/services/"),
    re.compile(r"(?i)client_?secret\"\s*:\s*\"[^\[@]"),
]


def _workflow(template: dict) -> dict:
    return next(r for r in template["resources"] if r["type"] == "Microsoft.Logic/workflows")


def _walk_actions(actions: dict):
    """Yield (scope_actions, name, action) for every action, including nested ones."""
    for name, action in actions.items():
        yield actions, name, action
        for key in ("actions",):
            if isinstance(action.get(key), dict):
                yield from _walk_actions(action[key])
        if isinstance(action.get("else"), dict):
            yield from _walk_actions(action["else"].get("actions", {}))


@pytest.fixture(params=PLAYBOOKS, ids=[p.parent.name for p in PLAYBOOKS])
def template(request):
    return json.loads(request.param.read_text(encoding="utf-8"))


def test_uses_managed_identity(template):
    assert _workflow(template)["identity"]["type"] == "SystemAssigned"
    conn = next(r for r in template["resources"] if r["type"] == "Microsoft.Web/connections")
    assert conn["properties"]["parameterValueType"] == "Alternative"


def test_triggered_by_sentinel_incident(template):
    triggers = _workflow(template)["properties"]["definition"]["triggers"]
    assert [t["inputs"]["path"] for t in triggers.values()] == ["/incident-creation"]


def test_run_after_references_exist(template):
    actions = _workflow(template)["properties"]["definition"]["actions"]
    for scope, name, action in _walk_actions(actions):
        for dep in action.get("runAfter", {}):
            assert dep in scope, f"{name} runs after unknown action {dep}"


def test_http_calls_use_managed_identity_or_parameters(template):
    actions = _workflow(template)["properties"]["definition"]["actions"]
    for _, name, action in _walk_actions(actions):
        if action.get("type") != "Http":
            continue
        inputs = action["inputs"]
        uses_mi = inputs.get("authentication", {}).get("type") == "ManagedServiceIdentity"
        uses_param_or_vault_key = "parameters(" in inputs["uri"] or "Get_AbuseIPDB_key" in json.dumps(inputs)
        assert uses_mi or uses_param_or_vault_key, f"{name} calls out without managed identity"


def test_no_hardcoded_secrets(template):
    text = json.dumps(template)
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(text), f"looks like a hard-coded secret: {pattern.pattern}"


def test_secret_handling_actions_hide_run_history(template):
    actions = _workflow(template)["properties"]["definition"]["actions"]
    for _, name, action in _walk_actions(actions):
        text = json.dumps(action.get("inputs", {}))
        if "Get_AbuseIPDB_key" in text or "WebhookUrl" in text or "vault.azure.net" in text:
            assert action.get("runtimeConfiguration", {}).get("secureData"), f"{name} leaks a secret into run history"
