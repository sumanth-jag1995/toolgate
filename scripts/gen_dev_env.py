"""Generate local-only dev secrets (.env) and the rendered Keycloak realm.

    uv run python scripts/gen_dev_env.py                # first run: writes .env
    uv run python scripts/gen_dev_env.py --add-missing  # later: append new keys only

Runs insurer-stack's generator from .stack/ with Toolgate's own env keys and
Keycloak clients. The realm is written inside .stack/, where compose mounts it.
"""

import argparse
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--add-missing",
        action="store_true",
        help="keep an existing .env and append only keys new in the example files",
    )
    args = parser.parse_args(argv)
    generator = _ROOT / ".stack" / "scripts" / "gen_dev_env.py"
    if not generator.is_file():
        print(
            "gen_dev_env: .stack/ is missing; run scripts/fetch_stack.py first",
            file=sys.stderr,
        )
        return 1
    command = [
        sys.executable,
        str(generator),
        "--extra-env-example",
        str(_ROOT / ".env.example"),
        "--extra-clients",
        str(_ROOT / "infra" / "keycloak" / "clients.json"),
        "--env-out",
        str(_ROOT / ".env"),
    ]
    if args.add_missing:
        command.append("--add-missing")
    return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
