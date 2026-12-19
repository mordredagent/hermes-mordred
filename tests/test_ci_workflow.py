"""Workflow guards: pinned third-party actions and a release gate that matches CI."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def _steps(path: Path):
    for job in yaml.safe_load(path.read_text())["jobs"].values():
        yield from job.get("steps", [])


def test_every_action_is_pinned_to_a_full_commit_sha() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for step in _steps(path):
            if "uses" in step:
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), (path.name, step["uses"])


def _push_branches(path: Path) -> list[str]:
    data = yaml.safe_load(path.read_text())
    triggers = data.get("on", data.get(True)) or {}  # YAML 1.1 reads a bare `on` key as True
    return (triggers.get("push") or {}).get("branches", [])


def test_release_gate_checks_every_ci_workflow_that_runs_on_main() -> None:
    gate = next(s for s in _steps(WORKFLOWS / "release.yml") if s.get("name", "").startswith("Require successful"))
    on_main = {path.name for path in WORKFLOWS.glob("*.yml") if "main" in _push_branches(path)}
    assert on_main == {"ci.yml", "windows.yml"}
    for name in on_main:
        assert name in gate["run"]
