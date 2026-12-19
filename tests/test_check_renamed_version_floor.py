"""Release guard tying the release version to install.ps1's rename floor."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
import yaml
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
_TOOL = ROOT / "tools" / "check_renamed_version_floor.py"


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_renamed_version_floor_under_test", _TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_floor_parser_reads_the_current_install_ps1_value(tool: ModuleType) -> None:
    text = (ROOT / "scripts/install.ps1").read_text(encoding="utf-8")
    floor = tool.renamed_version_floor(text)
    assert isinstance(floor, Version)
    assert f"$minRenamedVersion = '{floor}'" in text.splitlines()


def test_floor_parser_rejects_missing_or_duplicate_assignments(tool: ModuleType) -> None:
    with pytest.raises(ValueError):
        tool.renamed_version_floor("$other = '1.0'\n")
    with pytest.raises(ValueError):
        tool.renamed_version_floor("$minRenamedVersion = '1.0'\n$minRenamedVersion = '2.0'\n")


def test_source_version_reads_the_current_about(tool: ModuleType) -> None:
    about = (ROOT / "src/hermes_mordred/__about__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{tool.source_version(about)}"' in about


@pytest.mark.parametrize(
    ("version", "rejected"),
    [("0.3.0a10", True), ("0.4.0a0", True), ("0.4.0a1", False), ("0.4.0", False), ("1.0.0", False)],
)
def test_floor_comparison_rejects_only_lower_versions(tool: ModuleType, version: str, rejected: bool) -> None:
    error = tool.floor_error(Version(version), Version("0.4.0a1"))
    assert (error is not None) is rejected
    if rejected:
        assert "0.4.0a1" in error and version in error


def _project(tmp_path: Path, version: str, floor: str) -> Path:
    (tmp_path / "src/hermes_mordred").mkdir(parents=True)
    (tmp_path / "src/hermes_mordred/__about__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/install.ps1").write_text(f"$minRenamedVersion = '{floor}'\n", encoding="utf-8")
    return tmp_path


def test_main_fails_a_release_below_the_floor(tool: ModuleType, tmp_path: Path, capsys) -> None:
    assert tool.main([str(_project(tmp_path, "0.3.0a10", "0.4.0a1"))]) == 1
    assert "::error::" in capsys.readouterr().err


def test_main_accepts_a_release_at_the_floor(tool: ModuleType, tmp_path: Path) -> None:
    assert tool.main([str(_project(tmp_path, "0.4.0a1", "0.4.0a1"))]) == 0


def test_release_workflow_runs_the_floor_check_for_real_releases() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build"]["steps"]
    names = [step.get("name", "") for step in steps]
    check = steps[names.index("Validate version against the install.ps1 rename floor")]
    assert "tools/check_renamed_version_floor.py" in check["run"]
    assert check["if"] == "steps.resolve.outputs.reservation == 'false'"
    assert names.index("Validate version against the install.ps1 rename floor") < names.index("Build sdist + wheel")
