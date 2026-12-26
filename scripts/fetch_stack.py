"""Clone the pinned insurer-stack tag into .stack/.

Standard library only: CI runs this before the dependencies are installed.
"""

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO = "https://github.com/sumanth-jag1995/insurer-stack.git"
ROOT = Path(__file__).resolve().parent.parent

_TAG = re.compile(r"v\d+\.\d+\.\d+(-rc\d+)?", re.ASCII)
_HINT = "Remove .stack/ and re-run scripts/fetch_stack.py."


class StackError(RuntimeError):
    """The pinned stack could not be fetched, or .stack/ does not match the pin."""


def read_version(path: Path) -> str:
    version = path.read_text(encoding="utf-8").strip()
    if not _TAG.fullmatch(version):
        raise ValueError(
            f"{path.name}: {version!r} is not a release tag such as v0.1.0"
        )
    return version


def _git(*args: str) -> str:
    # A Git hook exports these, and they would point every command at this repo.
    hidden = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
    env = {k: v for k, v in os.environ.items() if k not in hidden}
    env["GIT_TERMINAL_PROMPT"] = "0"  # fail rather than wait for a password
    env["LC_ALL"] = "C"  # verify() reads Git's messages
    try:
        done = subprocess.run(
            ["git", *args],
            check=False,
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise StackError(f"could not run git: {exc}") from exc
    if done.returncode != 0:
        message = done.stderr.strip() or f"git exited with {done.returncode}"
        raise StackError(message)
    return done.stdout.strip()


def _commit_of(dest: Path, ref: str) -> str:
    return _git("-C", str(dest), "rev-parse", "--verify", f"{ref}^{{commit}}")


def verify(version: str, dest: Path) -> None:
    """Check that dest is its own clean repo, checked out at the tag."""
    # Without this check, Git run in a plain folder would answer for the parent repo.
    not_a_repo = f"{dest} is not a Git repository. {_HINT}"
    if not dest.is_dir():
        raise StackError(not_a_repo)
    try:
        top = _git("-C", str(dest), "rev-parse", "--show-toplevel")
    except StackError as exc:
        # Removing the folder cures nothing else, such as a missing or refusing Git.
        if "not a git repository" in str(exc):
            raise StackError(f"{not_a_repo} ({exc})") from exc
        raise StackError(f"could not check {dest}: {exc}") from exc
    if not os.path.samefile(top, dest):
        raise StackError(not_a_repo)

    try:
        head = _commit_of(dest, "HEAD")
        wanted = _commit_of(dest, f"refs/tags/{version}")
    except StackError as exc:
        raise StackError(f"{dest} has no tag {version}. {_HINT} ({exc})") from exc
    if head != wanted:
        raise StackError(f"{dest} is not at {version}. {_HINT}")

    if _git("-C", str(dest), "status", "--porcelain", "--untracked-files=normal"):
        raise StackError(f"{dest} has local changes. {_HINT}")


def _remove_tree(path: Path) -> None:
    def make_writable(func, name, _exc):
        # Git marks its object files read-only, which stops deletion on Windows.
        os.chmod(name, stat.S_IWRITE)
        func(name)

    if path.exists():
        shutil.rmtree(path, onexc=make_writable)


def fetch(repo: str, version: str, dest: Path) -> None:
    """Clone the tag into dest, or check that an existing dest still matches it.

    An existing dest is never changed or deleted.
    """
    if dest.exists() or dest.is_symlink():
        verify(version, dest)
        return
    try:
        _git("clone", "--depth", "1", "--branch", version, "--", repo, str(dest))
        verify(version, dest)
    except BaseException as exc:
        _remove_tree(dest)  # created by this call, and would block the next run
        if isinstance(exc, StackError):
            raise StackError(f"could not fetch {version} from {repo}: {exc}") from exc
        raise


def main() -> int:
    try:
        fetch(REPO, read_version(ROOT / "stack.version"), ROOT / ".stack")
    except (StackError, OSError, ValueError) as exc:
        print(f"fetch_stack: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
