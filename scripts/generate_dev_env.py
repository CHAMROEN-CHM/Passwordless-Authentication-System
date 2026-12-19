"""Create or extend the local .env file with strong random secrets.

Usage (from the project root):
    python scripts/generate_dev_env.py                 # first time: create .env from .env.example
    python scripts/generate_dev_env.py --add-missing   # later: append variables added to the template

Every "__GENERATE__" value becomes a random 256-bit secret from Python's `secrets` module
(a cryptographically secure generator).

Safety rules:
  * NEVER overwrites or changes an existing value (you would lose working passwords that are
    already baked into your Docker volumes and Keycloak).
  * Writes atomically: the new content goes to a temporary file which then replaces .env in one
    step. If anything fails, .env is left exactly as it was.
  * NEVER prints secret values - only the names of the variables it filled in.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import tempfile
from pathlib import Path

PLACEHOLDER = "__GENERATE__"
ROOT = Path(__file__).resolve().parent.parent


class EnvFileError(Exception):
    pass


def _assignment(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in stripped:
        return None
    name, _, value = stripped.partition("=")
    return name.strip(), value.strip()


def _names(text: str) -> set[str]:
    seen: set[str] = set()
    for line in text.splitlines():
        parsed = _assignment(line)
        if parsed is None:
            continue
        if parsed[0] in seen:
            raise EnvFileError(f"{parsed[0]} is defined twice in .env; fix that by hand first")
        seen.add(parsed[0])
    return seen


def _render(line: str) -> tuple[str | None, str, bool]:
    """Return (variable name, line with any placeholder filled, whether a secret was generated)."""
    parsed = _assignment(line)
    if parsed is None:
        return None, line, False
    name, value = parsed
    if value == PLACEHOLDER:
        return name, f"{name}={secrets.token_urlsafe(32)}", True  # 32 random bytes = 256 bits
    return name, line, False


def _atomic_write(target: Path, content: str) -> None:
    fd, temp_name = tempfile.mkstemp(prefix=".env.tmp-", dir=target.parent)  # same folder = same disk
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())  # really on disk before we swap it in
        temp.chmod(0o600)  # owner-only on Linux/macOS
        os.replace(temp, target)  # atomic: readers see the old file or the new one, never half
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def create_env(template: Path, target: Path) -> list[str]:
    if target.exists():
        raise EnvFileError(f"Refusing to overwrite existing {target.name}. Use --add-missing instead.")
    lines, generated = [], []
    for line in template.read_text(encoding="utf-8").splitlines():
        name, rendered, was_generated = _render(line)
        lines.append(rendered)
        if was_generated:
            generated.append(name)
    _atomic_write(target, "\n".join(lines) + "\n")
    return generated


def add_missing(template: Path, target: Path) -> list[str]:
    if not target.exists():
        raise EnvFileError(f"{target.name} does not exist yet. Run without --add-missing first.")
    current = target.read_text(encoding="utf-8")
    existing = _names(current)
    additions, added = [], []
    for line in template.read_text(encoding="utf-8").splitlines():
        name, rendered, _ = _render(line)
        if name is not None and name not in existing:
            additions.append(rendered)
            added.append(name)
    if not additions:
        return []
    header = "# ---- added by scripts/generate_dev_env.py --add-missing"
    new_content = current + ("" if current.endswith("\n") else "\n") + "\n".join([header, *additions]) + "\n"
    _atomic_write(target, new_content)
    return added


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--add-missing", action="store_true", help="append variables missing from .env")
    args = parser.parse_args(argv)
    template, target = root / ".env.example", root / ".env"
    try:
        names = add_missing(template, target) if args.add_missing else create_env(template, target)
    except EnvFileError as exc:
        print(exc)
        return 1
    if args.add_missing and not names:
        print(f"{target.name} already has every variable from {template.name}; nothing changed.")
    else:
        verb = "Added" if args.add_missing else "Created .env with"
        print(f"{verb} {len(names)} variable(s): {', '.join(names) or '(none)'} (values not shown)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
