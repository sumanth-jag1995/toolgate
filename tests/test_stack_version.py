"""Toolgate consumes insurer-stack at one pinned tag."""

import tomllib
from pathlib import Path

from scripts.fetch_stack import REPO, read_version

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


def test_stack_is_fetched():
    assert (ROOT / ".stack/infra/docker-compose.yml").is_file(), (
        "run: uv run python scripts/fetch_stack.py"
    )


def test_moved_code_is_gone():
    for p in ("services", "packages/servicing-agent", "packages/toolgate-idp"):
        assert not list((ROOT / p).rglob("*.py")), p
