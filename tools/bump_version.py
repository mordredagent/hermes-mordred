#!/usr/bin/env python3
"""Bump the hermes-mordred version.

The version lives only in ``src/mordred_hermes/__about__.py`` — Hatch reads
``__version__`` from it (``[tool.hatch.version] path``), and nothing else
hardcodes it. This rewrites that assignment after checking the new value is
a valid PEP 440 version greater than the current one.
``tests/test_packaging_versions.py`` pins that pyproject keeps sourcing the
version dynamically. The name-reservation stub
(``packaging/hermes-mordred-reservation/pyproject.toml``) is intentionally NOT
touched — it stays permanently at ``0.0.0.dev0`` (M7).

Usage:
    python tools/bump_version.py 0.1.0a1
    python tools/bump_version.py 0.1.0 --dry-run
    python tools/bump_version.py 0.1.0a0 --allow-non-increasing
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from packaging.version import InvalidVersion, Version

_PKG_ROOT = Path(__file__).resolve().parent.parent
_ABOUT = _PKG_ROOT / "src" / "mordred_hermes" / "__about__.py"

_ABOUT_VALUE_RE = re.compile(r"""(?m)^__version__\s*=\s*["']([^"']+)["']\s*$""")
_ABOUT_LINE_RE = re.compile(r"""(?m)^__version__\s*=\s*["'][^"']+["'][^\n]*$""")


def _current_version() -> str:
    match = _ABOUT_VALUE_RE.search(_ABOUT.read_text(encoding="utf-8"))
    if match is None:
        sys.exit(f"error: no __version__ assignment found in {_ABOUT}")
    return match.group(1)


def _rewrite(new_line: str, *, dry_run: bool) -> bool:
    """Replace the ``__version__`` line in ``_ABOUT``; return True if it changed.

    The replacement goes through a lambda so backslashes in a version string
    can't be misread as regex group refs.
    """
    text = _ABOUT.read_text(encoding="utf-8")
    new_text, n = _ABOUT_LINE_RE.subn(lambda _m: new_line, text, count=1)
    if n == 0:
        sys.exit(f"error: no __version__ assignment found in {_ABOUT}")
    if new_text == text:
        return False
    if not dry_run:
        _ABOUT.write_text(new_text, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bump the hermes-mordred version.")
    parser.add_argument("version", help="new PEP 440 version, e.g. 0.1.0a1 / 0.1.0b0 / 0.1.0")
    parser.add_argument("--dry-run", action="store_true", help="show changes without writing")
    parser.add_argument(
        "--allow-non-increasing",
        action="store_true",
        help="permit a version <= the current one",
    )
    args = parser.parse_args(argv)

    try:
        new = Version(args.version)
    except InvalidVersion:
        sys.exit(f"error: {args.version!r} is not a valid PEP 440 version")

    current = Version(_current_version())
    if new <= current and not args.allow_non_increasing:
        sys.exit(
            f"error: new version {new} is not greater than current {current}. Pass --allow-non-increasing to override."
        )

    # Version() may canonicalize (e.g. 0.1.0-alpha0 -> 0.1.0a0); write that form.
    new_str = str(new)
    label = "would update" if args.dry_run else "updated"
    changed = _rewrite(f'__version__ = "{new_str}"', dry_run=args.dry_run)
    print(f"  {label if changed else 'unchanged'}: {_ABOUT.relative_to(_PKG_ROOT)}")
    print(f"\n{current} -> {new_str}")
    if not args.dry_run:
        print(
            "\nNext: add a Changes/Fixes entry to the PR description, then verify with\n"
            "  uv run pytest tests/test_packaging_versions.py\n"
            "  uv build   # confirm sdist + wheel still build"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
