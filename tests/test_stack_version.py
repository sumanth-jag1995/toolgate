"""Toolgate consumes insurer-stack at one pinned tag."""

import os
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from scripts.fetch_stack import REPO, StackError, read_version, verify

ROOT = Path(__file__).resolve().parent.parent


def test_every_stack_dependency_uses_the_pinned_tag():
    version = read_version(ROOT / "stack.version")
    found = {}
    for f in ("eval/pyproject.toml", "packages/toolgate-gateway/pyproject.toml"):
        sources = tomllib.loads((ROOT / f).read_text("utf-8"))["tool"]["uv"]["sources"]
        for name, src in sources.items():
            if "git" in src:
                assert src["git"] == REPO and "branch" not in src, name
                found[name] = src["tag"]
    assert found == dict.fromkeys(
        ("mock-enterprise", "servicing-agent", "toolgate-idp"), version
    )


def test_uv_lock_uses_the_pinned_tag():
    version = read_version(ROOT / "stack.version")
    names = ("mock-enterprise", "servicing-agent", "toolgate-idp")
    lock = tomllib.loads((ROOT / "uv.lock").read_text("utf-8"))
    tags = {
        p["name"]: parse_qs(urlsplit(p["source"]["git"]).query).get("tag")
        for p in lock["package"]
        if p["name"] in names
    }
    assert tags == {name: [version] for name in names}, "run: uv lock"


def _check_stack(root: Path) -> None:
    stack = root / ".stack"
    assert stack.is_dir(), "run: uv run python scripts/fetch_stack.py"
    verify(read_version(root / "stack.version"), stack)


def test_stack_is_fetched():
    _check_stack(ROOT)


def test_stale_stack_is_refused(tmp_path, monkeypatch):
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    stack = tmp_path / ".stack"
    (stack / "infra").mkdir(parents=True)
    (stack / "infra/docker-compose.yml").write_text("services: {}\n")
    identity = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    for args in (
        ("init", "-b", "main"),
        ("add", "."),
        (*identity, "commit", "-m", "one"),
        ("tag", "v0.1.0"),
    ):
        subprocess.run(
            ["git", "-C", str(stack), *args], check=True, capture_output=True
        )
    (tmp_path / "stack.version").write_text("v0.2.0\n")
    with pytest.raises(StackError, match="v0.2.0"):
        _check_stack(tmp_path)


def test_moved_code_is_gone():
    for p in ("services", "packages/servicing-agent", "packages/toolgate-idp"):
        assert not list((ROOT / p).rglob("*.py")), p
