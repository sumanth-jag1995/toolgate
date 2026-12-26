"""Toolgate's own logins and env keys, added on top of insurer-stack's.

The generator itself is tested in insurer-stack.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLIENTS = ROOT / "infra" / "keycloak" / "clients.json"


GATEWAY_CLIENTS = ("servicing", "claims-intake", "fraud-triage", "toolgate-gateway")


def _clients() -> dict[str, dict]:
    return {c["clientId"]: c for c in json.loads(CLIENTS.read_text("utf-8"))}


def _audiences(client: dict) -> set[str]:
    return {
        m["config"]["included.custom.audience"]
        for m in client.get("protocolMappers", [])
        if m["protocolMapper"] == "oidc-audience-mapper"
    }


def test_committed_template_gateway_clients_have_no_scopes():
    clients = _clients()
    for cid in GATEWAY_CLIENTS:
        c = clients[cid]
        assert c["defaultClientScopes"] == [], cid
        assert c["optionalClientScopes"] == [], cid
        assert c["fullScopeAllowed"] is False, cid
        assert c["publicClient"] is False, cid
        assert c["serviceAccountsEnabled"] is True, cid
        assert c["standardFlowEnabled"] is False, cid
        assert c["directAccessGrantsEnabled"] is False, cid
        assert c["implicitFlowEnabled"] is False, cid


def test_committed_template_gateway_client_audiences():
    clients = _clients()
    for cid in ("servicing", "claims-intake", "fraud-triage"):
        assert _audiences(clients[cid]) == {"toolgate-gateway"}, cid
    assert _audiences(clients["toolgate-gateway"]) == {
        "core-read",
        "core-write",
        "comms",
    }


def test_committed_template_gateway_client_secrets_are_placeholders():
    clients = _clients()
    expected = {
        "servicing": "${SERVICING_CLIENT_SECRET}",
        "claims-intake": "${CLAIMS_INTAKE_CLIENT_SECRET}",
        "fraud-triage": "${FRAUD_TRIAGE_CLIENT_SECRET}",
        "toolgate-gateway": "${GATEWAY_CLIENT_SECRET}",
    }
    assert {cid: clients[cid]["secret"] for cid in expected} == expected


def test_env_example_has_gateway_keys_as_placeholders():
    pairs = dict(
        line.split("=", 1)
        for line in (ROOT / ".env.example").read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )
    for key in (
        "SERVICING_CLIENT_SECRET",
        "CLAIMS_INTAKE_CLIENT_SECRET",
        "FRAUD_TRIAGE_CLIENT_SECRET",
        "GATEWAY_CLIENT_SECRET",
        "GATEWAY_DB_PASSWORD",
        "AUDIT_HMAC_KEY",
    ):
        assert pairs.get(key) == "change-me", key


def test_clients_file_has_no_literal_secrets():
    secrets_ = [c["secret"] for c in _clients().values() if "secret" in c]
    assert secrets_ and all(s.startswith("${") and s.endswith("}") for s in secrets_)
