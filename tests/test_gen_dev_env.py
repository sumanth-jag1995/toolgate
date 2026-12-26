"""Toolgate's own logins and env keys, added on top of insurer-stack's.

The generator itself is tested in insurer-stack.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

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


def _stub_repo(tmp_path: Path, fetch_code: int) -> Path:
    """A copy of the wrapper next to stub fetch and generator scripts."""
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / ".stack" / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "gen_dev_env.py", root / "scripts")
    (root / "scripts" / "fetch_stack.py").write_text(
        f"raise SystemExit({fetch_code})\n"
    )
    (root / ".stack" / "scripts" / "gen_dev_env.py").write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "Path(__file__).with_name('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
    )
    return root


def _wrapper(root: Path, *args: str) -> subprocess.CompletedProcess:
    # Run from elsewhere, so the paths cannot depend on the working directory.
    return subprocess.run(
        [sys.executable, str(root / "scripts" / "gen_dev_env.py"), *args],
        cwd=root.parent,
        check=False,
    )


def test_failed_stack_check_stops_before_the_generator(tmp_path):
    root = _stub_repo(tmp_path, fetch_code=3)
    assert _wrapper(root).returncode == 3
    assert not (root / ".stack" / "scripts" / "argv.json").exists()


@pytest.mark.parametrize("extra", [[], ["--add-missing"]])
def test_generator_gets_toolgate_paths(tmp_path, extra):
    root = _stub_repo(tmp_path, fetch_code=0)
    assert _wrapper(root, *extra).returncode == 0
    argv = json.loads((root / ".stack" / "scripts" / "argv.json").read_text())
    assert argv == [
        "--extra-env-example",
        str(root / ".env.example"),
        "--extra-clients",
        str(root / "infra" / "keycloak" / "clients.json"),
        "--env-out",
        str(root / ".env"),
        *extra,
    ]
