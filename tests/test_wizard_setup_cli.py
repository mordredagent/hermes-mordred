"""Tests for ``hermes-mordred setup`` -- the one-command orchestrator.

Direct calls with ``home=tmp_path``, a scripted :class:`PromptIO` double for
interactive flows, ``_RefusingPromptIO`` for never-prompt assertions, and the
``setup_cli._probe_*`` / ``_run_*`` / ``_resolve_step_*`` seams monkeypatched so
each step's decision logic is tested in isolation. The end-to-end passphrase /
unlock behaviour of a real run lives in ``test_wizard_flow_session.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml.error import YAMLError

from hermes_mordred.keyvault import _identity, _native_key_id, _storage
from hermes_mordred.keyvault._memory_hook import memory_marker_path, memory_optout_marker_path
from hermes_mordred.wizard import cli, configure, encryption_cli, network_cli, setup_cli
from hermes_mordred.wizard._prompt_io import NonInteractiveAbort, _RefusingPromptIO
from hermes_mordred.wizard.encryption_cli import WorkspacePaths
from hermes_mordred.wizard.policy_writer import PolicyWriter
from tests._checked_fixture_helpers import file_symlink as file_symlink
from tests._checked_fixture_helpers import seed_private_file, seed_private_text
from tests._checked_fixture_helpers import tmp_path as tmp_path
from tests._helpers import _writer as _policy_writer
from tests._platform_test_helpers import posix_modes as posix_modes
from tests._platform_test_helpers import require_legacy_secret_store

_ALL_STEPS = (
    "hermes",
    "configure",
    "network",
    "hardware-helper",
    "keyvault",
    "env-encryption",
    "memory-encryption",
)
_EARLY_STEPS = _ALL_STEPS[:4]
_HERMES_CONFIG = "model:\n  provider: openai\nplugins: {}\n"


# --- Test doubles + helpers ---
@dataclass
class _PromptIO:
    """Presses Enter on every prompt, except ``ask_bool``: answered (or raised) as
    configured -- ``None`` takes the default -- and recorded as ``(label, default)``."""

    answer: bool | BaseException | None = None
    asked: list[tuple[str, bool]] = field(default_factory=list)

    def ask_choice(self, label: str, choices: Sequence[str], default: str, **kwargs: Any) -> str:
        return default

    def ask_text(self, label: str, default: str = "", **kwargs: Any) -> str:
        return default

    def ask_bool(self, label: str, default: bool, *, description: str | None = None) -> bool:
        self.asked.append((label, default))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return default if self.answer is None else self.answer

    def ask_multi(self, label: str, choices: Sequence[str], default: Sequence[str] = ()) -> tuple[str, ...]:
        return tuple(default)

    def ask_password(self, label: str, default: str = "", **kwargs: Any) -> str:
        return default


def _tty_abort() -> NonInteractiveAbort:
    """What PromptToolkitIO raises on a non-TTY stdin even without --non-interactive."""
    return NonInteractiveAbort("stdin is not a terminal")


@dataclass
class _FakeSetupRunner:
    """Records every ``run(non_interactive=...)`` call; returns a fixed ``rc``."""

    rc: int = 0
    calls: list[bool] = field(default_factory=list)

    def run(self, *, non_interactive: bool) -> int:
        self.calls.append(non_interactive)
        return self.rc


class _RaisingSetupRunner:
    def run(self, *, non_interactive: bool) -> int:
        raise AssertionError("setup_runner.run() must not be called")


def _raiser(message: str) -> Callable[..., Any]:
    """A keyword-only callable that fails the test if invoked -- for asserting a seam is never called."""

    def _fn(**kwargs: object) -> Any:
        raise AssertionError(message)

    return _fn


def _workspace(tmp_path: Path) -> WorkspacePaths:
    return WorkspacePaths(
        image=tmp_path / "ws" / "img.sparsebundle",
        blob=tmp_path / "ws" / "passphrase.wrapped",
        mount=tmp_path / "ws-mnt",
    )


def _vault_root(home: Path) -> Path:
    """The encryption *vault* root production resolves under ``home``.

    Deliberately distinct from ``_storage.resolve_keyvault_dir(home)``, the
    separate SE/TPM hardware-keyvault directory: sharing it would point the
    env-encryption vault and the hardware keyvault at one on-disk directory.
    """
    return home.joinpath(*_identity._VAULT_SUBDIR)


def _run_setup(
    tmp_path: Path,
    *,
    platform: str = "darwin",
    prompt_io: Any = None,
    options: setup_cli.SetupOptions | None = None,
    setup_runner: Any = None,
) -> int:
    return setup_cli.run_setup(
        home=tmp_path,
        root=_vault_root(tmp_path),
        platform=platform,
        workspace=_workspace(tmp_path),
        prompt_io=prompt_io if prompt_io is not None else _RefusingPromptIO(),
        policy_writer=_policy_writer(tmp_path),
        setup_runner=setup_runner if setup_runner is not None else _RaisingSetupRunner(),
        options=options if options is not None else setup_cli.SetupOptions(),
    )


def _resolve_encryption(
    target: str, home: Path, *, prompt_io: Any = None, options: Any = None, platform: str = "darwin"
) -> setup_cli.StepResult:
    resolve = getattr(setup_cli, f"_resolve_step_{target}_encryption")
    return resolve(
        home=home,
        root=_vault_root(home),
        platform=platform,
        prompt_io=prompt_io if prompt_io is not None else _PromptIO(),
        options=options if options is not None else setup_cli.SetupOptions(),
    )


def _record_step(monkeypatch: pytest.MonkeyPatch, name: str, action: str = "done") -> list[bool]:
    """Replace one step with a recorder; returns the list it appends to when reached."""
    calls: list[bool] = []

    def _step(**kwargs: object) -> setup_cli.StepResult:
        calls.append(True)
        return setup_cli.StepResult(name, action, "mock")

    monkeypatch.setattr(setup_cli, f"_resolve_step_{name.replace('-', '_')}", _step)
    return calls


def _force_steps_done(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    """Make the given steps report ``"done"`` immediately (their logic is tested on its own)."""
    for name in names:
        _record_step(monkeypatch, name)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _snapshot(root: Path) -> dict[Path, bytes]:
    return {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}


def _layout(home: Path) -> Path:
    root = _storage.resolve_keyvault_dir(home)
    require_legacy_secret_store()
    _storage.ensure_layout(root)
    return root


def _build_keyvault(home: Path, keys: dict[str, bytes]) -> Path:
    """Materialize a keyvault under ``home`` with the given ``{key_id: digest}``."""
    root = _layout(home)
    meta = _storage.load_meta(root)
    for key_id, digest in keys.items():
        h = hashlib.sha256(key_id.encode("utf-8")).hexdigest()[:16]
        meta["keys"][h] = {"key_id": key_id, "created_at": "2026-06-11T00:00:00Z"}
        _storage.atomic_write(root / "digests" / f"{h}.commit", digest)
    _storage.save_meta(root, meta)
    return root


def _corrupt_meta(home: Path) -> Path:
    # ensure_layout() first (0o700 dir) so the corrupt *body* trips, not the
    # directory-mode gate a bare mkdir() would hit.
    meta_path = _layout(home) / "meta.json"
    meta_path.write_text("{not json", encoding="utf-8")
    meta_path.chmod(0o600)
    return meta_path


def _pending_native_key(home: Path) -> Path:
    root = _build_keyvault(home, {"default": b"\x01" * 32})
    meta = _storage.load_meta(root)
    meta[_native_key_id.PENDING_NATIVE_KEY_FIELD] = {
        "key_id": "interrupted",
        _native_key_id.NATIVE_KEY_ID_FIELD: _native_key_id.scoped_native_key_id(root, "interrupted"),
    }
    _storage.save_meta(root, meta)
    return root / "meta.json"


def _residual_field(field_name: str) -> Callable[[Path], None]:
    def _seed(home: Path) -> None:
        root = _layout(home)
        meta = _storage.load_meta(root)
        meta[field_name] = {"residual": True}
        _storage.save_meta(root, meta)

    return _seed


def _pending_reset(home: Path) -> None:
    root = _build_keyvault(home, {"default": b"\x01" * 32})
    with _storage.keyvault_lifecycle_lock(root):
        _storage.write_reset_journal(root, b"pending reset")


# --- Orchestration -- run_setup() ---
class TestRunSetupOrchestration:
    def test_everything_complete_reports_every_step_in_order_and_runs_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for probe in ("hermes", "configure", "network", "env_encryption", "memory_encryption"):
            monkeypatch.setattr(setup_cli, f"_probe_{probe}", lambda **kw: (True, "ready"))
        monkeypatch.setattr(setup_cli, "_probe_se_helper", lambda: True)
        monkeypatch.setattr(setup_cli, "_probe_keyvault", lambda **kw: ("initialised", "1 key"))
        for seam in (
            "_run_configure",
            "_run_network",
            "_run_se_helper",
            "_run_tpm_helper",
            "_run_keyvault_init",
            "_run_env_encryption",
            "_run_memory_encryption",
        ):
            monkeypatch.setattr(setup_cli, seam, _raiser(f"{seam} must not be called"))

        assert _run_setup(tmp_path) == 0

        out = capsys.readouterr().out
        summary = out[out.index("Setup summary:") :].splitlines()[1 : 1 + len(_ALL_STEPS)]
        assert [line.split(" : ")[0].strip() for line in summary] == list(_ALL_STEPS)
        assert "already done" in out
        assert "Mordred status:" in out  # the run wasn't stopped early

    @pytest.mark.parametrize(
        ("seed", "non_interactive", "remedy"),
        [
            # Corrupt meta.json is repaired by hand; "keyvault reset" is the
            # pending/residual-journal remedy, not this one.
            pytest.param(_corrupt_meta, False, "repair or remove it", id="blocked-corrupt-meta"),
            pytest.param(_pending_native_key, False, "keyvault reset", id="blocked-pending-native-key"),
            # _RefusingPromptIO raises on any prompt: an attempted prompt would escape as an error.
            pytest.param(None, True, "hermes-mordred keyvault init", id="non-interactive-absent"),
        ],
    )
    def test_keyvault_that_cannot_proceed_stops_run_without_touching_disk(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        seed: Callable[[Path], Path] | None,
        non_interactive: bool,
        remedy: str,
    ) -> None:
        if seed is not None:
            seed(tmp_path)
        before = _snapshot(tmp_path)
        _force_steps_done(monkeypatch, *_EARLY_STEPS)
        monkeypatch.setattr(setup_cli, "_run_keyvault_init", _raiser("_run_keyvault_init must not be called"))

        assert _run_setup(tmp_path, options=setup_cli.SetupOptions(non_interactive=non_interactive)) == 1

        assert _snapshot(tmp_path) == before
        out = capsys.readouterr().out
        assert remedy in out
        assert ("BLOCKED" in out) is (seed is not None)
        assert "env-encryption" not in out  # stopped before the next step

    def test_resume_keyvault_failure_then_success_continues_to_env_step(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _force_steps_done(monkeypatch, *_EARLY_STEPS)
        # The real preflight fails closed under pytest (stdout is not a tty).
        monkeypatch.setattr(setup_cli, "_keyvault_preflight", lambda **kw: None)
        monkeypatch.setattr(setup_cli, "_run_keyvault_init", lambda **kw: 1)
        env_calls = _record_step(monkeypatch, "env-encryption", "ran")
        monkeypatch.setattr(setup_cli, "_probe_memory_encryption", lambda **kw: (True, "memory ready"))

        assert _run_setup(tmp_path, options=setup_cli.SetupOptions(unattended_keys=False)) == 1
        assert env_calls == []  # stopped at the failed keyvault step

        monkeypatch.setattr(setup_cli, "_probe_keyvault", lambda **kw: ("initialised", "1 key"))
        assert _run_setup(tmp_path) == 0
        assert env_calls == [True]  # probe-driven resume continued past keyvault

    def test_unknown_platform_is_unsupported_and_stops_before_keyvault(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _force_steps_done(monkeypatch, "hermes", "configure", "network")
        monkeypatch.setattr(setup_cli, "_resolve_step_keyvault", _raiser("keyvault step must not run"))

        assert _run_setup(tmp_path, platform="freebsd") == 1

        out = capsys.readouterr().out
        assert "not supported" in out.lower()
        assert "\n  keyvault " not in out

    @pytest.mark.parametrize(
        ("manual_step", "next_step", "non_interactive"),
        [
            # The real network step: no section + refusing prompt -> "manual".
            ("network", "hardware-helper", True),
            # F4: a helper build failure resolves to "manual", not the stopping "failed".
            ("hardware-helper", "keyvault", False),
        ],
    )
    def test_manual_step_does_not_stop_the_run(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, manual_step: str, next_step: str, non_interactive: bool
    ) -> None:
        _force_steps_done(monkeypatch, *_ALL_STEPS[: _ALL_STEPS.index(manual_step)])
        monkeypatch.setattr(setup_cli, "_probe_se_helper", lambda: False)
        monkeypatch.setattr(setup_cli, "_run_se_helper", lambda **kw: 1)
        monkeypatch.setattr(setup_cli, "_probe_keyvault", lambda **kw: ("initialised", "1 key"))
        monkeypatch.setattr(setup_cli, "_probe_env_encryption", lambda **kw: (True, "env ready"))
        next_calls = _record_step(monkeypatch, next_step)

        rc = _run_setup(tmp_path, options=setup_cli.SetupOptions(non_interactive=non_interactive))

        assert next_calls == [True]
        assert rc == 1  # a "manual" step still makes the overall run non-clean

    def test_non_tty_prompt_abort_still_prints_report(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """F8: the report always prints, even when a prompt fails closed on a non-TTY stdin."""
        monkeypatch.setattr(setup_cli, "_probe_hermes", lambda **kw: (False, "not set up"))
        _force_steps_done(monkeypatch, *_ALL_STEPS[1:6])

        assert _run_setup(tmp_path, prompt_io=_PromptIO(answer=_tty_abort())) == 1

        out = capsys.readouterr().out
        assert "Setup summary:" in out
        assert "hermes" in out
        assert "TTY" in out


# --- Step 1 -- hermes ---
def _hermes_on_path(monkeypatch: pytest.MonkeyPatch, on_path: bool) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "/usr/local/bin/hermes" if on_path and name == "hermes" else None)


class TestHermesStep:
    @pytest.mark.parametrize(
        ("on_path", "config", "complete", "needle"),
        [
            pytest.param(False, None, False, "PATH", id="not-on-path"),
            # A non-`plugins` top-level key is the upstream-authored evidence (F3).
            pytest.param(True, _HERMES_CONFIG, True, "upstream", id="upstream-config"),
            # F3 regression: Mordred's own `configure` writes a plugins-only config.
            pytest.param(True, "plugins: {}\n", False, "plugins", id="plugins-only-config"),
        ],
    )
    def test_probe(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        on_path: bool,
        config: str | None,
        complete: bool,
        needle: str,
    ) -> None:
        _hermes_on_path(monkeypatch, on_path)
        if config is not None:
            seed_private_text(tmp_path / "config.yaml", config, encoding="utf-8")
        result, detail = setup_cli._probe_hermes(home=tmp_path)
        assert result is complete
        assert needle.lower() in detail.lower()

    @pytest.mark.parametrize(
        ("options", "answer", "ready", "rc", "action", "runs", "needle"),
        [
            pytest.param(dict(skip_hermes_setup=True), False, False, 0, "skipped", [], "", id="skip-flag"),
            pytest.param(dict(non_interactive=True), False, False, 0, "ran", [True], "", id="non-interactive"),
            # F2: a failing `hermes setup` is never counted as success.
            pytest.param(dict(non_interactive=True), False, False, 7, "manual", [True], "7", id="non-zero-exit"),
            pytest.param({}, False, False, 0, "skipped", [], "", id="declined"),
            # F8: a non-TTY abort is reported, never propagated past the report.
            pytest.param({}, _tty_abort(), False, 0, "manual", [], "TTY", id="non-tty-abort"),
            # --with-hermes-setup is the go-ahead itself: runs even when done, never asks.
            pytest.param(dict(with_hermes_setup=True), False, True, 0, "ran", [False], "", id="forced"),
        ],
    )
    def test_resolve(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        options: dict[str, bool],
        answer: bool | BaseException,
        ready: bool,
        rc: int,
        action: str,
        runs: list[bool],
        needle: str,
    ) -> None:
        _hermes_on_path(monkeypatch, ready)
        if ready:
            seed_private_text(tmp_path / "config.yaml", _HERMES_CONFIG, encoding="utf-8")
        runner = _FakeSetupRunner(rc=rc)
        prompt_io = _PromptIO(answer=answer)
        result = setup_cli._resolve_step_hermes(
            home=tmp_path, prompt_io=prompt_io, setup_runner=runner, options=setup_cli.SetupOptions(**options)
        )
        assert result.action == action
        if action == "manual":
            assert action not in setup_cli._SUCCESS_ACTIONS  # the overall run exits 1
        assert needle in result.detail
        assert runner.calls == runs
        assert len(prompt_io.asked) == (0 if options else 1)  # only an organic interactive run asks


# --- Step 2 -- configure ---
class TestConfigureStep:
    @pytest.mark.parametrize(
        ("config", "policy_json", "needle"),
        [
            ("plugins: {}\n", False, "policy.json"),
            (
                "plugins:\n  mordred_privacy_check:\n    policy: lenient\n  enabled: [mordred_privacy_check]\n",
                True,
                "llm_guard",
            ),
        ],
        ids=["no-policy-json", "missing-llm-guard-section"],
    )
    def test_partial_state_is_incomplete(self, tmp_path: Path, config: str, policy_json: bool, needle: str) -> None:
        pw = _policy_writer(tmp_path)
        seed_private_text(pw.config_path, config)
        if policy_json:
            seed_private_file(pw.policy_json_path, b"{}")
        complete, detail = setup_cli._probe_configure(policy_writer=pw)
        assert complete is False
        assert needle in detail

    def test_probe_is_satisfied_by_a_real_configure_run(self, tmp_path: Path) -> None:
        """Probe/writer alignment: a default-answer `configure` run must satisfy the
        probe, or `setup` would re-run `configure` forever."""
        pw = _policy_writer(tmp_path)
        assert setup_cli._probe_configure(policy_writer=pw)[0] is False

        configure.run(
            setup_runner=_RaisingSetupRunner(),
            prompt_io=_PromptIO(),
            policy_writer=pw,
            non_interactive=False,
            with_hermes_setup=False,
        )

        complete, detail = setup_cli._probe_configure(policy_writer=pw)
        assert complete is True, detail

    def test_non_interactive_incomplete_is_manual_and_does_not_write(self, tmp_path: Path) -> None:
        pw = _policy_writer(tmp_path)
        result = setup_cli._resolve_step_configure(
            prompt_io=_RefusingPromptIO(),
            policy_writer=pw,
            setup_runner=_RaisingSetupRunner(),
            options=setup_cli.SetupOptions(non_interactive=True),
        )
        assert result.action == "manual"
        assert "configure" in result.detail
        assert not pw.config_path.exists()
        assert not pw.policy_json_path.exists()

    @pytest.mark.parametrize("error", [OSError("disk full"), YAMLError("bad yaml")], ids=["write", "yaml"])
    def test_write_or_yaml_failure_is_failed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: Exception
    ) -> None:
        def _boom(**kwargs: object) -> None:
            raise error

        monkeypatch.setattr(setup_cli, "_run_configure", _boom)
        result = setup_cli._resolve_step_configure(
            prompt_io=_PromptIO(),
            policy_writer=_policy_writer(tmp_path),
            setup_runner=_RaisingSetupRunner(),
            options=setup_cli.SetupOptions(),
        )
        assert result.action == "failed"
        assert str(error) in result.detail


# --- Step 3 -- network ---
class TestNetworkStep:
    @pytest.mark.parametrize(
        ("config", "complete"),
        [(None, False), ("default_path: tor", True), ("default_path: not-a-real-path", False)],
        ids=["no-section", "valid", "invalid-value"],
    )
    def test_probe(self, tmp_path: Path, config: str | None, complete: bool) -> None:
        if config is not None:
            seed_private_text(
                tmp_path / "config.yaml", f"plugins:\n  mordred_network:\n    {config}\n", encoding="utf-8"
            )
        result, detail = setup_cli._probe_network(config_path=tmp_path / "config.yaml")
        assert result is complete
        assert not complete or "tor" in detail

    @pytest.mark.parametrize(
        "data",
        [
            b"plugins: [\n  TOP-SECRET-SENTINEL: {",
            b"- TOP-SECRET-SENTINEL\n",
            b"plugins: [TOP-SECRET-SENTINEL]\n",
            b"plugins:\n  mordred_network: TOP-SECRET-SENTINEL\n",
            b"a: !!bool TOP-SECRET-SENTINEL\n",
        ],
        ids=["malformed-yaml", "non-mapping-root", "non-mapping-plugins", "non-mapping-section", "keyerror"],
    )
    def test_unreadable_config_blocks_before_prompting(self, tmp_path: Path, data: bytes) -> None:
        class NoPrompts:
            def __getattr__(self, name: str) -> Any:
                pytest.fail(f"an unreadable config must block before prompting ({name})")

        pw = _policy_writer(tmp_path)
        seed_private_file(pw.config_path, data)

        result = setup_cli._resolve_step_network(home=tmp_path, prompt_io=NoPrompts(), policy_writer=pw)

        assert result.action == "blocked"
        assert "could not be safely read" in result.detail
        assert "TOP-SECRET-SENTINEL" not in result.detail
        assert "not configured" not in result.detail
        assert pw.config_path.read_bytes() == data

    @pytest.mark.parametrize(
        "data",
        [None, b"plugins:\n", b"plugins:\n  mordred_network:\n"],
        ids=["absent", "blank-plugins", "blank-section"],
    )
    def test_unconfigured_non_interactive_is_manual_not_blocked(self, tmp_path: Path, data: bytes | None) -> None:
        pw = _policy_writer(tmp_path)
        if data is not None:
            seed_private_file(pw.config_path, data)
        result = setup_cli._resolve_step_network(home=tmp_path, prompt_io=_RefusingPromptIO(), policy_writer=pw)
        assert result.action == "manual"
        assert "network init" in result.detail

    def test_run_failure_is_failed(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(setup_cli, "_run_network", lambda **kw: 1)
        pw = _policy_writer(tmp_path)
        result = setup_cli._resolve_step_network(home=tmp_path, prompt_io=_PromptIO(), policy_writer=pw)
        assert result.action == "failed"

    def test_run_network_passes_home_derived_env_and_credentials_paths(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """F7: never let network_cli.run_init default to the real HERMES_BASE paths."""
        captured: dict[str, object] = {}
        monkeypatch.setattr(network_cli, "run_init", lambda **kw: (captured.update(kw), 0)[-1])

        rc = setup_cli._run_network(home=tmp_path, prompt_io=_PromptIO(), policy_writer=_policy_writer(tmp_path))

        assert rc == 0
        assert captured["env_path"] == tmp_path / ".env"
        assert captured["credentials_path"] == tmp_path / "mordred" / "credentials" / "network.json"


# --- Step 4 -- hardware helper ---
class TestHardwareHelperStep:
    def test_darwin_probe_true_reports_done_without_running(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(setup_cli, "_probe_se_helper", lambda: True)
        monkeypatch.setattr(setup_cli, "_run_se_helper", _raiser("must not run enable-se"))
        assert setup_cli._resolve_step_hardware_helper(home=tmp_path, platform="darwin").action == "done"

    def test_unknown_platform_is_unsupported(self, tmp_path: Path) -> None:
        assert setup_cli._resolve_step_hardware_helper(home=tmp_path, platform="freebsd").action == "unsupported"

    @pytest.mark.parametrize(
        ("platform", "helper", "rc", "action", "fallback"),
        [
            ("darwin", "se", 0, "ran", None),
            ("linux", "tpm", 0, "ran", None),
            # A helper build failure permits continuation, but Linux has no software fallback.
            ("darwin", "se", 1, "manual", "software fallback"),
            ("linux", "tpm", 1, "manual", "no software fallback"),
        ],
    )
    def test_missing_helper_runs_the_platform_installer(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        platform: str,
        helper: str,
        rc: int,
        action: str,
        fallback: str | None,
    ) -> None:
        monkeypatch.setattr(setup_cli, f"_probe_{helper}_helper", lambda: False)
        calls: list[dict[str, object]] = []
        monkeypatch.setattr(setup_cli, f"_run_{helper}_helper", lambda **kw: (calls.append(kw), rc)[-1])
        result = setup_cli._resolve_step_hardware_helper(home=tmp_path, platform=platform)
        assert result.action == action
        assert calls == [{"home": tmp_path}]
        if fallback is not None:
            assert f"enable-{helper}" in result.detail
            assert fallback in result.detail.lower()

    @pytest.mark.parametrize("helper,finder", [("se", "_find_helper"), ("tpm", "find_tpmkey_helper")])
    def test_helper_probe_raising_is_false(self, monkeypatch: pytest.MonkeyPatch, helper: str, finder: str) -> None:
        """F12: Path.home() can raise RuntimeError in a container with no passwd entry."""
        from hermes_mordred.keyvault import _seckey_helper

        def _boom() -> str | None:
            raise RuntimeError("no passwd entry")

        monkeypatch.setattr(_seckey_helper, finder, _boom)
        assert getattr(setup_cli, f"_probe_{helper}_helper")() is False


# --- Step 5 -- keyvault ---
class TestKeyvaultProbe:
    @pytest.mark.parametrize("layout", [False, True], ids=["fresh-dir", "empty-layout"])
    def test_no_keys_is_absent(self, tmp_path: Path, layout: bool) -> None:
        if layout:
            _layout(tmp_path)
        assert setup_cli._probe_keyvault(home=tmp_path)[0] == "absent"

    def test_keys_present_is_initialised(self, tmp_path: Path) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32, "payments": b"\x02" * 32})
        state, detail = setup_cli._probe_keyvault(home=tmp_path)
        assert state == "initialised"
        assert "2 key" in detail

    @pytest.mark.usefixtures("posix_modes")
    def test_unreadable_dir_mode_is_blocked(self, tmp_path: Path) -> None:
        _storage.resolve_keyvault_dir(tmp_path).mkdir(parents=True)  # umask default, not 0o700
        state, detail = setup_cli._probe_keyvault(home=tmp_path)
        assert state == "blocked"
        assert "unreadable" in detail.lower()

    @pytest.mark.parametrize(
        ("seed", "needle"),
        [
            pytest.param(_residual_field(_native_key_id.AUDIT_KEY_FIELD), "residual", id="residual-audit-key"),
            pytest.param(_residual_field(_native_key_id.PENDING_AUDIT_KEY_FIELD), "residual", id="residual-pending"),
            pytest.param(_pending_reset, "reset", id="pending-reset-journal"),
            pytest.param(_corrupt_meta, "corrupt", id="corrupt-meta"),
            pytest.param(_pending_native_key, "keyvault reset", id="pending-native-key"),
        ],
    )
    def test_unfinished_state_is_blocked(self, tmp_path: Path, seed: Callable[[Path], object], needle: str) -> None:
        seed(tmp_path)
        state, detail = setup_cli._probe_keyvault(home=tmp_path)
        assert state == "blocked"
        assert needle in detail.lower()


@pytest.mark.parametrize(
    ("options", "env", "answer", "expected", "asked_default"),
    [
        pytest.param(dict(unattended_keys=True), None, False, True, None, id="flag-unattended"),
        pytest.param(dict(unattended_keys=False), "1", True, False, None, id="flag-attended-beats-env"),
        pytest.param({}, "1", False, True, None, id="env"),
        pytest.param({}, None, True, True, False, id="interactive-asks-default-false"),
        pytest.param(dict(non_interactive=True), None, True, False, None, id="non-interactive-never-asks"),
    ],
)
def test_resolve_unattended_keys(
    monkeypatch: pytest.MonkeyPatch,
    options: dict[str, bool],
    env: str | None,
    answer: bool,
    expected: bool,
    asked_default: bool | None,
) -> None:
    if env is None:
        monkeypatch.delenv("MORDRED_SEKEY_UNATTENDED", raising=False)
    else:
        monkeypatch.setenv("MORDRED_SEKEY_UNATTENDED", env)
    prompt_io = _PromptIO(answer=answer)
    assert (
        setup_cli._resolve_unattended_keys(options=setup_cli.SetupOptions(**options), prompt_io=prompt_io) is expected
    )
    assert [default for _, default in prompt_io.asked] == ([] if asked_default is None else [asked_default])


class TestKeyvaultStep:
    @pytest.fixture(autouse=True)
    def posix_keyvault_step_model(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Delegation wiring; native Windows exclusion is tested separately."""
        from tests._helpers import PlatformSys

        monkeypatch.setattr(setup_cli, "sys", PlatformSys("linux"))

    def _resolve(self, tmp_path: Path, prompt_io: Any = None, **options: Any) -> setup_cli.StepResult:
        return setup_cli._resolve_step_keyvault(
            home=tmp_path,
            prompt_io=prompt_io if prompt_io is not None else _RefusingPromptIO(),
            options=setup_cli.SetupOptions(**options),
        )

    def test_initialised_is_done_without_running(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        monkeypatch.setattr(setup_cli, "_run_keyvault_init", _raiser("must not run init_keyvault"))
        assert self._resolve(tmp_path).action == "done"

    @pytest.mark.parametrize(("rc", "action"), [(0, "ran"), (1, "failed")])
    def test_absent_runs_init_with_resolved_options(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, rc: int, action: str
    ) -> None:
        # The real preflight touches network / stdout-tty state.
        monkeypatch.setattr(setup_cli, "_keyvault_preflight", lambda **kw: None)
        calls: list[dict[str, object]] = []
        monkeypatch.setattr(setup_cli, "_run_keyvault_init", lambda **kw: (calls.append(kw), rc)[-1])
        result = self._resolve(tmp_path, unattended_keys=True, store_seed_for_hd=False)
        assert result.action == action
        assert [{k: v for k, v in call.items() if k != "prompt_io"} for call in calls] == [
            {
                "home": tmp_path,
                "store_seed_for_hd": False,
                "unattended": True,
                "flow_session": None,
                "backup_file": None,
                "embed_passphrase": False,
            }
        ]

    @pytest.mark.parametrize(
        ("preflight", "answer", "needle"),
        [
            # F5: a preflight refusal is reported BEFORE the unattended question is asked.
            pytest.param(1, True, "preflight", id="preflight-refusal"),
            # F8: the unattended question failing closed on a non-TTY stdin.
            pytest.param(None, _tty_abort(), "TTY", id="non-tty-abort"),
        ],
    )
    def test_refusal_before_init_is_manual(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        preflight: int | None,
        answer: bool | BaseException,
        needle: str,
    ) -> None:
        monkeypatch.setattr(setup_cli, "_keyvault_preflight", lambda **kw: preflight)
        monkeypatch.setattr(setup_cli, "_run_keyvault_init", _raiser("must not run init_keyvault"))
        prompt_io = _PromptIO(answer=answer)
        result = self._resolve(tmp_path, prompt_io)
        assert result.action == "manual"
        assert needle.lower() in result.detail.lower()
        if preflight is not None:
            assert prompt_io.asked == []


# --- Steps 6 + 7 -- env / agent-memory encryption ---
def _env_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(encryption_cli, "_enrolled_names", lambda _root: {".env"})


@pytest.mark.parametrize("target", ["env", "memory"])
@pytest.mark.parametrize("failure,action", [("exit", "failed"), ("oserror", "failed"), ("prompt-abort", "manual")])
def test_encryption_runner_failure_is_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str, failure: str, action: str
) -> None:
    if target == "env":
        (tmp_path / ".env").write_text("FOO=bar\n", encoding="utf-8")
        monkeypatch.setattr(setup_cli, "_probe_env_encryption", lambda **kw: (False, "not enrolled"))
    else:
        _env_ready(monkeypatch)

    def _run(**kwargs: object) -> int:
        if failure == "oserror":
            raise OSError("disk full")
        if failure == "prompt-abort":
            raise NonInteractiveAbort("simulated: a prompt would have been required")
        return 1

    monkeypatch.setattr(setup_cli, f"_run_{target}_encryption", _run)
    # Stay interactive to reach the runner's exception handler, not the separate non-interactive gate.
    prompt_io = _RefusingPromptIO() if target == "env" and failure == "prompt-abort" else None
    result = _resolve_encryption(target, tmp_path, prompt_io=prompt_io)
    assert result.action == action
    if failure == "oserror":
        assert "disk full" in result.detail
    elif failure == "prompt-abort":
        assert f"encryption enable {target}" in result.detail


@pytest.mark.parametrize(
    ("target", "state", "platform", "non_interactive", "action", "needle"),
    [
        # F0/F11: an explicit `encryption disable env` opt-out reads as satisfied, never reversed.
        pytest.param("env", "env-paused", "darwin", False, "done", "paused", id="env-opted-out"),
        # F9: --non-interactive never reaches enable()'s Touch ID / passcode unlock.
        pytest.param("env", "env-work", "darwin", True, "manual", "encryption enable env", id="env-non-interactive"),
        pytest.param("memory", "armed", "darwin", False, "done", "enabled", id="memory-already-enabled"),
        pytest.param("memory", "paused", "darwin", False, "done", "paused by operator", id="memory-opted-out"),
        pytest.param("memory", "", "freebsd", False, "skipped", "unsupported", id="memory-unsupported-platform"),
        # The memory key rides on the .env shim, so env must be sealed first.
        pytest.param("memory", "", "darwin", False, "manual", "encryption enable env", id="memory-env-not-ready"),
        pytest.param(
            "memory", "env-ready", "darwin", True, "manual", "encryption enable memory", id="memory-non-interactive"
        ),
    ],
)
def test_encryption_step_without_work_it_may_do_never_runs_enable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    target: str,
    state: str,
    platform: str,
    non_interactive: bool,
    action: str,
    needle: str,
) -> None:
    if state == "armed":
        _write(memory_marker_path(tmp_path), "armed\n")
    elif state == "paused":
        _write(memory_optout_marker_path(tmp_path), "opt-out\n")
    elif state == "env-paused":
        _env_ready(monkeypatch)
        _write(encryption_cli._env_optout_marker_path(tmp_path), "opt-out\n")
        _write(tmp_path / ".env", "FOO=bar\n")  # disable() restores the plaintext
    elif state == "env-work":
        _write(tmp_path / ".env", "FOO=bar\n")
        monkeypatch.setattr(setup_cli, "_probe_env_encryption", lambda **kw: (False, "not enrolled"))
    elif state == "env-ready":
        _env_ready(monkeypatch)
    monkeypatch.setattr(setup_cli, f"_run_{target}_encryption", _raiser("enable() must not be called"))
    before = _snapshot(tmp_path)

    result = _resolve_encryption(
        target,
        tmp_path,
        platform=platform,
        prompt_io=_RefusingPromptIO() if non_interactive or target == "env" else None,
        options=setup_cli.SetupOptions(non_interactive=non_interactive),
    )

    assert result.action == action
    assert needle in result.detail.lower()
    assert _snapshot(tmp_path) == before  # markers and plaintext left exactly as they were


@pytest.mark.parametrize("target", ["env", "memory"])
def test_encryption_step_runs_enable_when_ready(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str) -> None:
    """For env this is F1 drift: a stray plaintext .env while nominally "active" must reseal."""
    _env_ready(monkeypatch)
    if target == "env":
        _write(tmp_path / ".env", "FOO=bar\n")
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(setup_cli, f"_run_{target}_encryption", lambda **kw: (calls.append(kw), 0)[-1])

    assert _resolve_encryption(target, tmp_path).action == "ran"
    assert [call["platform"] for call in calls] == ["darwin"]


@pytest.mark.parametrize("non_interactive", [False, True], ids=["interactive", "non-interactive"])
def test_no_plaintext_env_is_benign_not_failed(tmp_path: Path, non_interactive: bool) -> None:
    """The non-interactive gate only applies when there IS work to do."""
    result = _resolve_encryption(
        "env", tmp_path, prompt_io=_RefusingPromptIO(), options=setup_cli.SetupOptions(non_interactive=non_interactive)
    )
    assert result.action == "ran"
    assert "nothing to encrypt" in result.detail.lower() or ".env" in result.detail
    assert not (tmp_path / ".env").exists()


def test_recall_settings_are_saved_although_env_is_already_sealed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from hermes_mordred.wizard import env_decrypt_cli

    saved: list[object] = []
    monkeypatch.setattr(setup_cli, "_probe_env_encryption", lambda **kw: (True, "env ready"))
    monkeypatch.setattr(env_decrypt_cli, "save_settings", lambda **kw: (saved.append(kw["settings"]), 0)[-1])

    result = _resolve_encryption(
        "env",
        tmp_path,
        prompt_io=_RefusingPromptIO(),
        options=setup_cli.SetupOptions(recall_settings={"MORDRED_RECALL_AGENT_MODEL": "m"}),
    )

    assert saved == [{"MORDRED_RECALL_AGENT_MODEL": "m"}]
    assert result.action == "ran"


@pytest.mark.parametrize(("plaintext", "detail"), [(False, "not enabled"), (True, "plaintext")])
def test_memory_probe_incomplete(tmp_path: Path, plaintext: bool, detail: str) -> None:
    if plaintext:
        _write(memory_marker_path(tmp_path), "armed\n")
        _write(tmp_path / "memories" / "MEMORY.md", "# still plaintext\n")
    complete, text = setup_cli._probe_memory_encryption(home=tmp_path, platform="darwin")
    assert complete is False
    assert detail in text


# --- argparse wiring + cli_setup() adapter ---
@pytest.fixture
def setup_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hermes-mordred")
    cli._setup_subparser(parser)
    return parser


@pytest.fixture
def captured_run_setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """Point cli_setup's production defaults at ``tmp_path`` and capture its run_setup call."""
    captured: dict[str, Any] = {}
    monkeypatch.setattr(setup_cli, "_hermes_home", lambda: tmp_path)
    monkeypatch.setattr(setup_cli, "resolve_root", lambda override: tmp_path / "mordred" / "keyvault")
    monkeypatch.setattr(setup_cli, "_default_workspace_paths", lambda: _workspace(tmp_path))
    monkeypatch.setattr(setup_cli, "run_setup", lambda **kwargs: (captured.update(kwargs), 0)[-1])
    return captured


class TestCliWiring:
    @pytest.mark.parametrize(
        ("flags", "unattended"), [([], None), (["--unattended-keys"], True), (["--attended-keys"], False)]
    )
    def test_defaults_and_unattended_flags(
        self, setup_parser: argparse.ArgumentParser, flags: list[str], unattended: bool | None
    ) -> None:
        ns = setup_parser.parse_args(["setup", *flags])
        assert ns.unattended_keys is unattended
        assert not (ns.non_interactive or ns.with_hermes_setup or ns.skip_hermes_setup)
        assert ns.store_seed_for_hd is True
        assert callable(ns.func)

    @pytest.mark.parametrize(
        "argv",
        [
            ["--with-hermes-setup", "--skip-hermes-setup"],
            ["--unattended-keys", "--attended-keys"],
            ["--store-seed-for-hd", "--paper-only"],
            ["--recall-setting", "MORDRED_RECALL_LLM_MODEL"],
            ["--recall-setting", "HERMES_MEMORY_KEY=x"],
            ["--recall-setting", "MORDRED_RECALL_=x"],
            ["--recall-setting", "MORDRED_RECALL_A\nB=x"],
        ],
        ids=lambda argv: " ".join(argv).replace("\n", "\\n"),
    )
    def test_rejected_argv(self, setup_parser: argparse.ArgumentParser, argv: list[str]) -> None:
        with pytest.raises(SystemExit):
            setup_parser.parse_args(["setup", *argv])

    def test_recall_settings_keep_everything_after_the_first_equals_sign(
        self, setup_parser: argparse.ArgumentParser
    ) -> None:
        option = "MORDRED_RECALL_LLM_COMMAND=/py -m server --model a=b"
        ns = setup_parser.parse_args(
            ["setup", "--recall-setting", option, "--recall-setting", "MORDRED_RECALL_LLM_MODEL=m"]
        )
        assert ns.recall_settings == [
            ("MORDRED_RECALL_LLM_COMMAND", "/py -m server --model a=b"),
            ("MORDRED_RECALL_LLM_MODEL", "m"),
        ]

    def test_cli_setup_builds_options_and_refusing_prompts_from_flags(
        self, setup_parser: argparse.ArgumentParser, captured_run_setup: dict[str, Any], tmp_path: Path
    ) -> None:
        args = setup_parser.parse_args(
            ["setup", "--non-interactive", "--skip-hermes-setup", "--unattended-keys", "--paper-only"]
        )
        assert setup_cli.cli_setup(args) == 0
        assert captured_run_setup["home"] == tmp_path
        assert isinstance(captured_run_setup["prompt_io"], _RefusingPromptIO)
        assert isinstance(captured_run_setup["policy_writer"], PolicyWriter)
        options = captured_run_setup["options"]
        assert (options.non_interactive, options.skip_hermes_setup, options.unattended_keys) == (True, True, True)
        assert options.store_seed_for_hd is False

    @pytest.mark.parametrize(("argv", "expected"), [(["--standalone-installer"], True), ([], False)])
    def test_standalone_installer_flag_reaches_the_env_and_memory_seals(
        self,
        setup_parser: argparse.ArgumentParser,
        captured_run_setup: dict[str, Any],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        argv: list[str],
        expected: bool,
    ) -> None:
        from hermes_mordred.wizard import env_decrypt_cli, memory_cli

        assert setup_cli.cli_setup(setup_parser.parse_args(["setup", *argv])) == 0

        _env_ready(monkeypatch)
        (tmp_path / ".env").write_text("FOO=bar\n", encoding="utf-8")  # plaintext at rest: the env step runs
        seals: dict[str, object] = {}
        monkeypatch.setattr(
            env_decrypt_cli, "enable", lambda **kw: (seals.update(env=kw["standalone_installer"]), 0)[-1]
        )
        monkeypatch.setattr(memory_cli, "enable", lambda **kw: (seals.update(memory=kw["standalone_installer"]), 0)[-1])
        for target in ("env", "memory"):
            _resolve_encryption(target, tmp_path, options=captured_run_setup["options"])
        assert seals == {"env": expected, "memory": expected}


# --- First Touch ID window ---
def test_a_missed_first_touch_id_stops_setup_before_any_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from hermes_mordred.keyvault import _presence
    from hermes_mordred.keyvault._seckey_errors import _OpsError

    if sys.platform != "darwin":
        pytest.skip("macOS Touch ID window")

    def missed() -> None:
        raise _OpsError(-25293, "OSStatus", "authentication denied or cancelled")

    monkeypatch.setattr(_presence, "confirm_window", missed)
    options = setup_cli.SetupOptions(no_prompts=True, backup_file=tmp_path / "backup.mrkv")
    with setup_cli._setup_window(home=tmp_path, options=options) as confirmed:
        assert confirmed is False
    assert "Touch ID was not confirmed, so nothing was set up" in capsys.readouterr().err
    assert _presence._window is None  # the window closed with the run
    assert setup_cli.PRESENCE_NOT_CONFIRMED == 75  # the installer's retry status


def test_unattended_keys_skip_the_first_touch_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hermes_mordred.keyvault import _presence

    monkeypatch.setattr(_presence, "confirm_window", lambda: pytest.fail("no Touch ID for unattended keys"))
    options = setup_cli.SetupOptions(no_prompts=True, unattended_keys=True, backup_file=tmp_path / "b.mrkv")
    with setup_cli._setup_window(home=tmp_path, options=options) as confirmed:
        assert confirmed is True
