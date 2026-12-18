"""The 3.14 worker must install exactly the Hermes Agent commit the installer ships."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ci_pinned_hermes", ROOT / "tools/ci_pinned_hermes.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

COMMIT = "0123456789abcdef0123456789abcdef01234567"
PIN = f'readonly HERMES_AGENT_REPO="owner/name"\nreadonly HERMES_AGENT_COMMIT="{COMMIT}"\n'


def test_reads_the_pin_from_the_installer_itself() -> None:
    text = (ROOT / "scripts/install-standalone.sh").read_text(encoding="utf-8")
    repository, commit = tool.pinned_source(text)
    assert repository == "NousResearch/hermes-agent"
    assert len(commit) == 40 and f'readonly HERMES_AGENT_COMMIT="{commit}"' in text
    assert tool.INSTALLER == ROOT / "scripts/install-standalone.sh"
    assert tool.pinned_source(PIN) == ("owner/name", COMMIT)


@pytest.mark.parametrize(
    "text",
    [
        "",
        PIN.replace(COMMIT, COMMIT[:8]),  # an abbreviated SHA is not a pin
        PIN.replace(COMMIT, "main"),
        PIN.replace(COMMIT, COMMIT.upper()),
        PIN + f'readonly HERMES_AGENT_COMMIT="{COMMIT[::-1]}"\n',
        PIN.replace("owner/name", "https://example.com/owner/name"),
        PIN.replace("readonly HERMES_AGENT_COMMIT", "HERMES_AGENT_COMMIT"),
    ],
)
def test_rejects_anything_but_one_full_commit(text: str) -> None:
    with pytest.raises(ValueError):
        tool.pinned_source(text)


def test_fetch_requires_the_exact_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def run(*command: str) -> str:
        calls.append(command)
        return "f" * 40 if "rev-parse" in command else ""

    monkeypatch.setattr(tool, "_run", run)
    checkout = tmp_path / "hermes-agent"
    (checkout / ".git").mkdir(parents=True)
    with pytest.raises(RuntimeError):
        tool.fetch(checkout, "owner/name", COMMIT)
    fetch = next(command for command in calls if "fetch" in command)
    assert fetch[-2:] == ("https://github.com/owner/name.git", COMMIT)
    calls.clear()
    tool.fetch(checkout, "owner/name", "f" * 40)
    assert not any("fetch" in command for command in calls)


def test_install_never_resolves_hermes_agent_from_an_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[list[str]] = []
    constraints: list[str] = []

    def run(*command: str) -> str:
        if "freeze" in command:
            return "fastapi==0.1.0\n-e /somewhere/hermes-agent\nother @ file:///x\n"
        return "cryptography>=45\npytest>=8\n"

    def call(command: list[str], *, check: bool) -> None:
        assert check
        commands.append(command)
        if "--constraint" in command:
            constraints.append(Path(command[command.index("--constraint") + 1]).read_text(encoding="utf-8"))

    monkeypatch.setattr(tool, "_run", run)
    monkeypatch.setattr(tool.subprocess, "run", call)
    tool.install(tmp_path, "dev,keyvault", ["uv"])
    pip = [sys.executable, "-m", "pip", "install"]
    assert commands[0] == [*pip, "--config-settings", "editable_mode=compat", "--editable", str(tmp_path)]
    assert commands[1] == [*pip, "--no-deps", "--editable", str(ROOT)]
    assert commands[2][:4] == pip and commands[2][4] == "--constraint"
    assert commands[2][6:] == ["cryptography>=45", "pytest>=8", "uv"]
    assert constraints == ["fastapi==0.1.0\n"]
    assert not any("hermes-agent" in argument for argument in commands[2][6:])


def test_every_known_failure_names_a_real_test_with_a_reason() -> None:
    root = tool.ROOT
    for node, reason in tool.KNOWN_FAILURES.items():
        path, _, name = node.partition("::")
        source = (root / path).read_text(encoding="utf-8")
        assert f"def {name.rsplit('::', 1)[-1]}(" in source, node
        assert "[" not in node, "deselect the whole test, not one parameter id"
        assert reason.strip(), node


def test_print_deselect_emits_pairs_in_a_stable_order(capsys: pytest.CaptureFixture[str]) -> None:
    assert tool.main(["--print-deselect"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0::2] == ["--deselect"] * len(tool.KNOWN_FAILURES)
    assert lines[1::2] == sorted(tool.KNOWN_FAILURES)


def test_install_needs_checkout_and_extras() -> None:
    with pytest.raises(SystemExit):
        tool.main(["--extras", "dev"])
