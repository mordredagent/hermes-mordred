#!/usr/bin/env python3
"""Fail a release whose version is below the Windows installer's rename floor.

``scripts/install.ps1`` pins ``-Version X`` as ``==X,>=$minRenamedVersion`` so
it never installs a release that predates the ``hermes_mordred`` package. A
release below that floor would make every ``-Version`` pin for it
unsatisfiable, so release.yml runs this before building.

Usage:
    python tools/check_renamed_version_floor.py [PROJECT_DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from packaging.version import Version

_FLOOR_RE = re.compile(r"""(?m)^\$minRenamedVersion\s*=\s*'([^']+)'\s*$""")
_ABOUT_VALUE_RE = re.compile(r"""(?m)^__version__\s*=\s*["']([^"']+)["']\s*$""")


def renamed_version_floor(install_ps1: str) -> Version:
    """Return ``$minRenamedVersion`` from the text of ``scripts/install.ps1``."""
    matches = _FLOOR_RE.findall(install_ps1)
    if len(matches) != 1:
        raise ValueError("expected exactly one $minRenamedVersion assignment in install.ps1")
    return Version(matches[0])


def source_version(about: str) -> Version:
    """Return ``__version__`` from the text of ``__about__.py``."""
    matches = _ABOUT_VALUE_RE.findall(about)
    if len(matches) != 1:
        raise ValueError("expected exactly one __version__ assignment in __about__.py")
    return Version(matches[0])


def floor_error(version: Version, floor: Version) -> str | None:
    """Return an error message when ``version`` is below ``floor``, else None."""
    if version < floor:
        return (
            f"release version {version} is below $minRenamedVersion {floor} in "
            "scripts/install.ps1; every install.ps1 -Version pin for it would be unsatisfiable"
        )
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the release version against the install.ps1 rename floor.")
    parser.add_argument("project_dir", nargs="?", default=".", type=Path)
    args = parser.parse_args(argv)
    root: Path = args.project_dir
    version = source_version((root / "src/hermes_mordred/__about__.py").read_text(encoding="utf-8"))
    floor = renamed_version_floor((root / "scripts/install.ps1").read_text(encoding="utf-8"))
    error = floor_error(version, floor)
    if error is not None:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    print(f"Release version {version} satisfies the install.ps1 rename floor {floor}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
