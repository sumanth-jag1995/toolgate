import os
import subprocess
from pathlib import Path

import pytest

from scripts import fetch_stack
from scripts.fetch_stack import REPO, StackError, fetch, read_version


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch):
    """Keep the machine's Git config and any hook-provided repo out of these tests."""
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _git(path: Path, *args: str) -> bytes:
    command = ["git", "-C", str(path), *args]
    return subprocess.run(command, check=True, capture_output=True).stdout


def _init(path: Path) -> None:
    path.mkdir()
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.name", "test")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "core.autocrlf", "false")


def _commit(path: Path, marker: str) -> None:
    (path / "marker").write_text(marker + "\n")
    _git(path, "add", "marker")
    _git(path, "commit", "-m", marker)


@pytest.fixture
def repo(tmp_path) -> str:
    """A source repo with an annotated tag v0.1.0 and a lightweight tag v0.2.0."""
    src = tmp_path / "src"
    _init(src)
    _commit(src, "one")
    _git(src, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
    _commit(src, "two")
    _git(src, "tag", "v0.2.0")
    # A file:// URL, so that --depth is honoured as it is for the real remote.
    return src.as_uri()


def test_read_version_strips_windows_line_endings(tmp_path):
    p = tmp_path / "stack.version"
    p.write_bytes(b"v0.1.0-rc1\r\n")
    assert read_version(p) == "v0.1.0-rc1"


@pytest.mark.parametrize("bad", ["main", "", "v1", "v0.1.0 v0.2.0"])
def test_read_version_rejects_non_tags(tmp_path, bad):
    p = tmp_path / "stack.version"
    p.write_text(bad)
    with pytest.raises(ValueError):
        read_version(p)


def test_fetch_clones_the_tag_and_is_repeatable(repo, tmp_path):
    dest = tmp_path / ".stack"
    fetch(repo, "v0.1.0", dest)
    fetch(repo, "v0.1.0", dest)
    assert (dest / "marker").read_text().strip() == "one"


def test_fetch_refuses_another_tag(repo, tmp_path):
    dest = tmp_path / ".stack"
    fetch(repo, "v0.1.0", dest)
    with pytest.raises(StackError, match="v0.2.0"):
        fetch(repo, "v0.2.0", dest)
    assert (dest / "marker").read_text().strip() == "one"


def test_fetch_refuses_a_commit_made_inside_dest(repo, tmp_path):
    # The tree stays clean, so only comparing HEAD with the tag catches this.
    dest = tmp_path / ".stack"
    fetch(repo, "v0.1.0", dest)
    (dest / "marker").write_text("mine\n")
    identity = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    _git(dest, *identity, "commit", "-am", "mine")
    head = _git(dest, "rev-parse", "HEAD")
    with pytest.raises(StackError, match="is not at v0.1.0"):
        fetch(repo, "v0.1.0", dest)
    assert _git(dest, "rev-parse", "HEAD") == head
    assert (dest / "marker").read_text() == "mine\n"


def test_fetch_refuses_local_edits(repo, tmp_path):
    dest = tmp_path / ".stack"
    fetch(repo, "v0.1.0", dest)
    (dest / "marker").write_text("edited")
    with pytest.raises(StackError, match="local changes"):
        fetch(repo, "v0.1.0", dest)
    assert (dest / "marker").read_text() == "edited"


def test_fetch_refuses_untracked_files(repo, tmp_path):
    dest = tmp_path / ".stack"
    fetch(repo, "v0.1.0", dest)
    (dest / "extra").write_text("new")
    with pytest.raises(StackError, match="local changes"):
        fetch(repo, "v0.1.0", dest)
    assert (dest / "extra").read_text() == "new"


@pytest.mark.parametrize("content", [[], ["marker"], [".git/"]])
def test_fetch_refuses_a_folder_that_is_not_its_own_repo(repo, tmp_path, content):
    # The parent is a clean repo at the tag: Git run inside dest must not reach it.
    parent = tmp_path / "parent"
    _init(parent)
    (parent / ".gitignore").write_text(".stack/\n")
    _git(parent, "add", ".gitignore")
    _commit(parent, "parent")
    _git(parent, "tag", "v0.1.0")
    dest = parent / ".stack"
    dest.mkdir()
    for name in content:
        if name.endswith("/"):
            (dest / name).mkdir()
        else:
            (dest / name).write_text("mine")
    before = sorted(dest.rglob("*"))
    with pytest.raises(StackError, match="not a Git repository"):
        fetch(repo, "v0.1.0", dest)
    assert sorted(dest.rglob("*")) == before


def test_fetch_refuses_a_file(repo, tmp_path):
    dest = tmp_path / ".stack"
    dest.write_text("mine")
    with pytest.raises(StackError, match=r"Remove \.stack/"):
        fetch(repo, "v0.1.0", dest)
    assert dest.read_text() == "mine"


def test_fetch_unknown_tag_leaves_nothing_behind(repo, tmp_path):
    dest = tmp_path / ".stack"
    with pytest.raises(StackError, match="v9.9.9"):
        fetch(repo, "v9.9.9", dest)
    assert not dest.exists()
    fetch(repo, "v0.1.0", dest)


def test_fetch_rejects_a_branch_named_like_a_tag(repo, tmp_path):
    _git(tmp_path / "src", "branch", "v0.3.0")
    dest = tmp_path / ".stack"
    with pytest.raises(StackError, match="v0.3.0"):
        fetch(repo, "v0.3.0", dest)
    assert not dest.exists()


def test_main_exits_1_with_the_message(monkeypatch, capsys):
    def boom(repo, version, dest):
        assert repo == REPO
        assert dest.name == ".stack"
        raise StackError("broken stack")

    monkeypatch.setattr(fetch_stack, "fetch", boom)
    assert fetch_stack.main() == 1
    assert "broken stack" in capsys.readouterr().err


def test_stack_version_file_is_a_tag():
    assert read_version(Path(__file__).resolve().parent.parent / "stack.version")


def test_missing_git_is_reported_without_removal_advice(tmp_path, monkeypatch):
    dest = tmp_path / ".stack"
    dest.mkdir()

    def no_git(*args, **kwargs):
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(fetch_stack.subprocess, "run", no_git)
    with pytest.raises(StackError, match="could not run git") as caught:
        fetch(REPO, "v0.1.0", dest)
    assert "Remove" not in str(caught.value)
    assert caught.value.__cause__ is not None


def test_dubious_ownership_is_reported_without_removal_advice(tmp_path, monkeypatch):
    dest = tmp_path / ".stack"
    dest.mkdir()
    message = "fatal: detected dubious ownership in repository at 'x'"

    def refused(command, **kwargs):
        return subprocess.CompletedProcess(command, 128, "", message)

    monkeypatch.setattr(fetch_stack.subprocess, "run", refused)
    with pytest.raises(StackError, match="dubious ownership") as caught:
        fetch(REPO, "v0.1.0", dest)
    assert "Remove" not in str(caught.value)
    assert "not a Git repository" not in str(caught.value)
    assert caught.value.__cause__ is not None


def test_not_a_repository_keeps_the_message_of_git(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    dest = tmp_path / ".stack"
    dest.mkdir()
    with pytest.raises(StackError, match="fatal: not a git repository") as caught:
        fetch(REPO, "v0.1.0", dest)
    assert "Remove .stack/" in str(caught.value)
    assert caught.value.__cause__ is not None
