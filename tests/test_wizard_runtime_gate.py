"""Unit tests for the shared fail-closed runtime gate (``wizard._runtime_gate``).

End-to-end gate behavior of the env / config seals is covered by
``test_wizard_env_decrypt_cli.py`` / ``test_wizard_config_decrypt_cli.py``.
Gateway discovery is injected (or both production discoverers replaced), so no
test reads this host's real process table.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.keyvault import _runtime_probe
from hermes_mordred.keyvault._runtime_probe import GatewayRuntime
from hermes_mordred.wizard._runtime_gate import GatewayDiscovery, RuntimeProbe, runtime_gate

_MECHANISM = "  mechanism line one\n  mechanism line two\n"
_TAIL = "  tail line one\n  tail line two."
_EXTRA = "macos" if sys.platform == "darwin" else "keyvault,telegram"


def _boom_probe(*, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
    raise AssertionError("probe must not be consulted")


def _boom_discovery(*, home: Path) -> list[GatewayRuntime]:
    raise AssertionError("gateway discovery must not be consulted")


def _no_gateways(*, home: Path) -> list[GatewayRuntime]:
    return []


class _RecordingProbe:
    """Records every pinned interpreter (``None`` = primary); unlisted ones pass."""

    def __init__(self, results: dict[Path | None, tuple[bool, str]] | None = None) -> None:
        self.results = results or {}
        self.calls: list[Path | None] = []

    def __call__(self, *, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
        self.calls.append(runtime_python)
        return self.results.get(runtime_python, (True, "ok"))


def _gate(
    home: Path,
    *,
    platform: str = "darwin",
    runtime_probe: RuntimeProbe | None = None,
    force_runtime_unverified: bool = False,
    default_probe: RuntimeProbe | None = None,
    gateway_discovery: GatewayDiscovery | None = _no_gateways,
    **extra: Any,
) -> int:
    if default_probe is None:
        default_probe = lambda *, home, runtime_python=None: (True, "ok")  # noqa: E731
    return runtime_gate(
        home=home,
        platform=platform,
        runtime_probe=runtime_probe,
        force_runtime_unverified=force_runtime_unverified,
        default_probe=default_probe,
        target="thing.yaml",
        mechanism=_MECHANISM,
        rerun_tail=_TAIL,
        gateway_discovery=gateway_discovery,
        **extra,
    )


@pytest.mark.parametrize(
    ("platform", "force"), [("linux", False), ("darwin", True)], ids=["off-macos", "force-runtime-unverified"]
)
def test_short_circuit_never_consults_a_probe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], platform: str, force: bool
) -> None:
    rc = _gate(
        tmp_path,
        platform=platform,
        force_runtime_unverified=force,
        runtime_probe=_boom_probe,
        default_probe=_boom_probe,
        gateway_discovery=_boom_discovery,
    )
    assert rc == 0
    assert capsys.readouterr() == ("", "")


def test_injected_probe_wins_over_default(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        _gate(tmp_path, runtime_probe=lambda *, home, runtime_python=None: (True, "ok"), default_probe=_boom_probe) == 0
    )
    assert capsys.readouterr().err == ""


def test_default_probe_used_when_none_injected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = _gate(
        tmp_path,
        default_probe=lambda *, home, runtime_python=None: (False, "shim absent"),
        gateway_discovery=_boom_discovery,  # a failed primary probe never reaches discovery
    )
    assert rc == 1
    assert "shim absent" in capsys.readouterr().err


class TestRefusalMessage:
    def test_message_assembles_target_detail_mechanism_and_tail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A deterministic interpreter makes the uv line assertable regardless of $PATH.
        monkeypatch.setenv("HERMES_MORDRED_RUNTIME_PYTHON", sys.executable)
        assert _gate(tmp_path, runtime_probe=lambda *, home, runtime_python=None: (False, "no shim")) == 1
        err = capsys.readouterr().err
        assert "refusing to vault-seal thing.yaml — no shim.\n" in err
        assert _MECHANISM in err
        assert "  Install the matching Mordred build into that interpreter:\n" in err
        assert f"    uv pip install --python {sys.executable} 'hermes-mordred[{_EXTRA}]'\n" in err
        assert _TAIL in err

    def test_message_names_the_legacy_runtime_python_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("HERMES_MORDRED_RUNTIME_PYTHON", raising=False)
        monkeypatch.setenv("MORDRED_HERMES_RUNTIME_PYTHON", sys.executable)
        assert _gate(tmp_path, runtime_probe=lambda *, home, runtime_python=None: (False, "no shim")) == 1
        assert f"    uv pip install --python {sys.executable} 'hermes-mordred[{_EXTRA}]'\n" in capsys.readouterr().err

    def test_runtime_python_falls_back_under_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # No override, no managed venv under home, no `hermes` on $PATH: the
        # guidance still names a concrete interpreter path.
        monkeypatch.delenv("HERMES_MORDRED_RUNTIME_PYTHON", raising=False)
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        assert _gate(tmp_path, runtime_probe=lambda *, home, runtime_python=None: (False, "no shim")) == 1
        assert str(tmp_path / "hermes-agent" / "venv" / "bin" / "python3") in capsys.readouterr().err


# -----------------------------------------------------------------------------
# The second check: probe the interpreters that are running a gateway NOW. The
# 2026-06-25 incident passed the primary probe (the managed venv had mordred)
# while the live gateway ran from a repo ``.venv`` that did not, so the seal
# deleted a plaintext the running process could never unseal.
# -----------------------------------------------------------------------------
def _python(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("")
    return path


@pytest.fixture
def primary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Pin the primary runtime to a concrete interpreter under ``tmp_path``."""
    python = _python(tmp_path / "managed" / "bin" / "python3")
    monkeypatch.setenv("HERMES_MORDRED_RUNTIME_PYTHON", str(python))
    return python


@pytest.fixture
def foreign(tmp_path: Path) -> Path:
    return _python(tmp_path / "repo" / ".venv" / "bin" / "python")


def _discover(*pythons: Path) -> GatewayDiscovery:
    return lambda *, home: [GatewayRuntime(pid=pid, python=python) for pid, python in enumerate(pythons, 1)]


# Each case: (primary, foreign) -> (discovery, interpreters whose probe fails, expected probe calls, rc).
_GATEWAY_CASES = {
    # Discovery finds nothing: a single (primary) probe.
    "no-gateway": lambda p, f: (_no_gateways, [], [None], 0),
    # An inconclusive scan (no `ps`, no permission) must behave like no gateway, or the seal is un-passable.
    "discovery-raises": lambda p, f: (_boom_discovery, [], [None], 0),
    # The very interpreter the primary check just cleared is not re-probed.
    "identical-interpreter": lambda p, f: (_discover(p), [], [None], 0),
    # Same bin/, different name: the skip key includes the name so the next case can never be skipped.
    "sibling-name": lambda p, f: (_discover(_python(p.with_name("python"))), [], [None, p.with_name("python")], 0),
    # python3.11 and python3.13 share a bin/ but NOT a site-packages.
    "same-bin-other-version": lambda p, f: (
        _discover(_python(p.with_name("python3.13"))),
        [p.with_name("python3.13")],
        [None, p.with_name("python3.13")],
        1,
    ),
    "passing-foreign": lambda p, f: (_discover(f), [], [None, f], 0),
    # Fail closed on the first miss and stop probing.
    "first-failure-wins": lambda p, f: (
        _discover(f, _python(f.parents[3] / "other" / "bin" / "python3")),
        [f],
        [None, f],
        1,
    ),
}


@pytest.mark.parametrize("case", list(_GATEWAY_CASES), ids=list(_GATEWAY_CASES))
def test_running_gateway_probe_dispatch(
    primary: Path, foreign: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], case: str
) -> None:
    discovery, failing, expected_calls, rc = _GATEWAY_CASES[case](primary, foreign)
    probe = _RecordingProbe({python: (False, "no mordred here") for python in failing})
    assert _gate(tmp_path, runtime_probe=probe, gateway_discovery=discovery) == rc
    assert probe.calls == expected_calls
    err = capsys.readouterr().err
    assert ("no mordred here" in err) if rc else (err == "")


def test_unresolvable_primary_still_probes_every_gateway(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, foreign: Path
) -> None:
    # With no primary interpreter to compare against, every gateway is "different".
    monkeypatch.delenv("HERMES_MORDRED_RUNTIME_PYTHON", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    probe = _RecordingProbe({foreign: (False, "no mordred")})
    assert _gate(tmp_path, runtime_probe=probe, gateway_discovery=_discover(foreign)) == 1
    assert probe.calls == [None, foreign]


@pytest.mark.usefixtures("primary")
def test_probe_that_raises_is_treated_as_a_failure(
    tmp_path: Path, foreign: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Fail closed: an exploding probe (non-UTF-8 stderr, a broken injection)
    # proves nothing, so it must refuse -- not raise out of the CLI.
    def _probe(*, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
        if runtime_python is None:
            return True, "ok"
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    assert _gate(tmp_path, runtime_probe=_probe, gateway_discovery=_discover(foreign)) == 1
    err = capsys.readouterr().err
    assert "refusing to vault-seal thing.yaml" in err
    assert "raised" in err and str(foreign) in err


@pytest.mark.usefixtures("primary")
@pytest.mark.parametrize("pid", [4242, None], ids=["with-pid", "without-pid"])
def test_failing_gateway_refusal_names_the_interpreter(
    tmp_path: Path, foreign: Path, capsys: pytest.CaptureFixture[str], pid: int | None
) -> None:
    probe = _RecordingProbe({foreign: (False, "no mordred in that venv")})
    rc = _gate(
        tmp_path, runtime_probe=probe, gateway_discovery=lambda *, home: [GatewayRuntime(pid=pid, python=foreign)]
    )
    assert rc == 1
    err = capsys.readouterr().err
    assert "refusing to vault-seal thing.yaml" in err
    assert "a hermes gateway is RUNNING from a different" in err
    if pid is None:
        assert f"{foreign}.\n" in err
        assert "(pid " not in err  # no empty parenthetical
    else:
        assert f"{foreign} (pid 4242)" in err
    assert "no mordred in that venv" in err
    assert f"    uv pip install --python {foreign} 'hermes-mordred[{_EXTRA}]'\n" in err
    assert _MECHANISM in err
    assert _TAIL in err  # the force/re-run guidance still closes the message


# ``standalone_installer``: the macOS package installer's setup checks only its own
# home's gateway (issue #364). Discovery is not injected here: both production
# discovery functions are replaced, so the test sees which one the gate chooses.
@pytest.fixture
def standalone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, primary: Path) -> tuple[Path, Path]:
    scanned = tmp_path / "desktop" / "venv" / "bin" / "python"
    recorded = tmp_path / "own" / "venv" / "bin" / "python"
    monkeypatch.setattr(
        _runtime_probe,
        "discover_running_gateway_runtimes",
        lambda home=None: [GatewayRuntime(pid=4242, python=scanned)],
    )
    monkeypatch.setattr(
        _runtime_probe,
        "discover_state_file_gateway_runtimes",
        lambda home: [GatewayRuntime(pid=777, python=recorded)] if (home / "gateway_state.json").exists() else [],
    )
    return scanned, recorded


def _standalone_gate(home: Path, probe: _RecordingProbe, *, platform: str, standalone_installer: bool) -> int:
    return _gate(
        home,
        platform=platform,
        runtime_probe=probe,
        default_probe=_boom_probe,
        gateway_discovery=None,
        supported_platforms=("darwin", "linux"),
        standalone_installer=standalone_installer,
    )


@pytest.mark.parametrize(
    ("platform", "standalone_installer", "rc"),
    [
        ("darwin", True, 0),  # another Hermes (e.g. Desktop) never reads this home
        ("darwin", False, 1),  # without the option every running gateway is checked
        ("linux", True, 1),  # the option is honored on macOS only
    ],
)
def test_standalone_installer_scanned_foreign_gateway(
    tmp_path: Path, standalone: tuple[Path, Path], platform: str, standalone_installer: bool, rc: int
) -> None:
    scanned, _ = standalone
    probe = _RecordingProbe({scanned: (False, "no mordred")})
    assert _standalone_gate(tmp_path, probe, platform=platform, standalone_installer=standalone_installer) == rc
    assert (scanned in probe.calls) is (rc == 1)


def test_standalone_installer_recorded_gateway_refuses_with_stop_and_reopen_advice(
    tmp_path: Path, standalone: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    _, recorded = standalone
    (tmp_path / "gateway_state.json").write_text("{}")
    probe = _RecordingProbe({recorded: (False, "no mordred")})
    assert _standalone_gate(tmp_path, probe, platform="darwin", standalone_installer=True) == 1
    assert probe.calls == [None, recorded]
    err = capsys.readouterr().err
    assert "pid 777" in err
    assert "Stop this gateway, then open the Mordred installer again." in err
    assert "uv pip install" not in err
    assert "into that interpreter" not in err
