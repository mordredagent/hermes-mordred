"""Tests guarding the PyPI release version invariants.

Three invariants are pinned here:

1. **Name reservation (2026-08-12).** The ``hermes-mordred`` distribution
   name was claimed on TestPyPI/PyPI by an intentionally empty ``0.0.0.dev0``
   stub (``packaging/hermes-mordred-reservation/pyproject.toml``) before the
   real package first shipped. It shares its project name with the real root
   package and must sort below every real release.

2. **Release routing.** ``packaging/release-projects.toml`` maps each
   ``release.yml`` mode to the on-disk project it builds.

3. **Single-source version consistency.** The real package does not
   hardcode its version in pyproject. The version is sourced only from
   ``src/mordred_hermes/__about__.py`` (Hatch ``[tool.hatch.version] path``),
   which lives inside the importable package so sdist->wheel builds resolve
   it. ``tools/bump_version.py`` rewrites it. The top-level README is
   intentionally version-agnostic and relies on the PyPI badge.
"""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

from packaging.version import Version

#: Repository root — holds the real package pyproject.
_PKG_ROOT = Path(__file__).resolve().parent.parent

#: The historical empty stub that reserved the distribution name before the
#: root package first shipped (M7). It deliberately shares the canonical name
#: while remaining permanently below every real release.
_RENAME_STUB_PYPROJECT = _PKG_ROOT / "packaging" / "hermes-mordred-reservation" / "pyproject.toml"

#: Release mode routing consumed directly by release.yml.
_RELEASE_PROJECTS = _PKG_ROOT / "packaging" / "release-projects.toml"

#: The real Mordred plugin bundle.
_REAL_PYPROJECT = _PKG_ROOT / "pyproject.toml"

#: The importable package's single source of version truth (Hatch reads this).
_ABOUT = _PKG_ROOT / "src" / "mordred_hermes" / "__about__.py"


def _read(pyproject: Path) -> dict[str, object]:
    """Return the ``[project]`` table of ``pyproject``."""
    with pyproject.open("rb") as fh:
        return dict(tomllib.load(fh)["project"])


def _real_version() -> str:
    """Resolve the real package version from its dynamic source.

    The real pyproject declares ``dynamic = ["version"]`` and sources the value
    from ``__about__.py`` via Hatch's ``path`` version source, so there is no
    static ``[project].version`` to read. Parse the assignment with ``ast`` so
    we read exactly what Hatch reads — no import side effects.
    """
    tree = ast.parse(_ABOUT.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets
        ):
            value = ast.literal_eval(node.value)
            assert isinstance(value, str)
            return value
    raise AssertionError(f"__version__ assignment not found in {_ABOUT}")


def _plugin_manifests() -> list[Path]:
    """Every plugin manifest shipped in the package (expected: none)."""
    return sorted(_PKG_ROOT.glob("src/mordred_hermes/**/plugin.yaml"))


def test_distribution_names_follow_the_cutover_contract() -> None:
    """The reservation source stays attached to the project it claimed."""
    assert _read(_RENAME_STUB_PYPROJECT)["name"] == _read(_REAL_PYPROJECT)["name"] == "hermes-mordred"


def test_real_pyproject_sources_version_dynamically() -> None:
    """The real package must source its version from ``__about__.py``, not inline.

    Guards against someone re-introducing a hardcoded ``version`` (which would
    silently diverge from the single source and defeat ``bump_version.py``).
    """
    project = _read(_REAL_PYPROJECT)
    assert "version" not in project, "real version must be dynamic, not hardcoded in [project]"
    assert "version" in project.get("dynamic", []), "real pyproject must declare dynamic version"


def test_rename_stub_version_is_a_dev_release_below_the_real_version() -> None:
    """The reservation must never sort as a real release."""
    stub = Version(str(_read(_RENAME_STUB_PYPROJECT)["version"]))
    assert stub.is_devrelease
    assert stub < Version(_real_version())


def test_release_project_contract_matches_package_metadata() -> None:
    """Every publish mode must resolve to the intended on-disk project."""
    with _RELEASE_PROJECTS.open("rb") as stream:
        modes = tomllib.load(stream)["mode"]

    assert modes == {
        "reserve-rename": {
            "directory": "packaging/hermes-mordred-reservation",
            "name": "hermes-mordred",
            "reservation": True,
        },
        "release": {
            "directory": ".",
            "name": "hermes-mordred",
            "reservation": False,
        },
    }
    for project in modes.values():
        pyproject = _PKG_ROOT / project["directory"] / "pyproject.toml"
        assert _read(pyproject)["name"] == project["name"]


def test_no_plugin_yaml_manifests_ship() -> None:
    """Mordred is one entry-point plugin; Hermes never reads plugin.yaml for it.

    Per-component manifests used to carry a hand-synced ``version:`` that
    nothing consumed. A new one would drift silently, so none may return.
    """
    assert _plugin_manifests() == []
