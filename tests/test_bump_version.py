"""Tests for the release version bump helper (``tools/bump_version.py``).

The tool rewrites ``__version__`` in ``src/mordred_hermes/__about__.py``, the
package's only version source. These tests exercise it against a throwaway
tree (``tmp_path`` + monkeypatched module paths) so its own logic — the
rewrite, dry-run, the monotonic/validity guards, and PEP 440 canonicalization
— is verified without touching the real repository.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

_TOOL = Path(__file__).resolve().parent.parent / "tools" / "bump_version.py"


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bump_version_under_test", _TOOL)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def bump(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, Path]:
    """Load the tool and point its module-level paths at a throwaway tree."""
    mod = _load_tool()

    pkg = tmp_path / "hermes-mordred"
    about = pkg / "src" / "mordred_hermes" / "__about__.py"
    about.parent.mkdir(parents=True)
    about.write_text('__version__ = "0.1.0a0"\n', encoding="utf-8")

    monkeypatch.setattr(mod, "_PKG_ROOT", pkg)
    monkeypatch.setattr(mod, "_ABOUT", about)
    return mod, about


def test_bump_rewrites_the_version(bump: tuple[ModuleType, Path]) -> None:
    mod, about = bump
    assert mod.main(["0.1.0b0"]) == 0
    assert about.read_text(encoding="utf-8") == '__version__ = "0.1.0b0"\n'


def test_dry_run_writes_nothing(bump: tuple[ModuleType, Path]) -> None:
    mod, about = bump
    assert mod.main(["0.1.0b0", "--dry-run"]) == 0
    assert about.read_text(encoding="utf-8") == '__version__ = "0.1.0a0"\n'


def test_non_increasing_version_is_rejected(bump: tuple[ModuleType, Path]) -> None:
    mod, about = bump
    with pytest.raises(SystemExit):
        mod.main(["0.1.0a0"])  # equal to current
    # File left untouched.
    assert '__version__ = "0.1.0a0"' in about.read_text(encoding="utf-8")


def test_invalid_version_is_rejected(bump: tuple[ModuleType, Path]) -> None:
    mod, _about = bump
    with pytest.raises(SystemExit):
        mod.main(["not-a-pep440-version"])


def test_version_is_canonicalized(bump: tuple[ModuleType, Path]) -> None:
    mod, about = bump
    assert mod.main(["0.1.0-alpha2"]) == 0  # PEP 440 canonical form is 0.1.0a2
    assert '__version__ = "0.1.0a2"' in about.read_text(encoding="utf-8")


def test_allow_non_increasing_permits_a_lower_version(bump: tuple[ModuleType, Path]) -> None:
    mod, about = bump
    assert mod.main(["0.0.9", "--allow-non-increasing"]) == 0
    assert '__version__ = "0.0.9"' in about.read_text(encoding="utf-8")
