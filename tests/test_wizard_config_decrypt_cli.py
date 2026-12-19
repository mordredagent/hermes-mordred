"""Tests for ``hermes mordred vault {enable,disable}-config-decrypt``.

The operator on-ramp for config.yaml at-rest: ``enable`` enrolls
``<home>/config.yaml`` into the vault and writes the opt-in marker the startup
hook keys on; ``disable`` removes the marker and guarantees a readable plaintext
config.yaml is back on disk (recovery), leaving the vault copy intact.

The macOS runtime gate on ``enable`` is shared with ``.env``; its end-to-end
refusal tests run over both targets in ``test_wizard_env_decrypt_cli.py``.

Built on the shared software fakes so the real init → enroll → hot-path-open path
runs on any platform.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from hermes_mordred.keyvault import _identity, vault
from hermes_mordred.keyvault._config_bootstrap import _marker_path
from hermes_mordred.wizard import _runtime_gate, config_decrypt_cli

from ._helpers import _init_empty_vault
from ._keyvault_fakes import FakeAnchorStore, FakeBackend, FixedPassphrasePromptIO

_PASSPHRASE = "correct horse battery staple"
_CONFIG = b"model: gpt-x\napi_key: should-stay-encrypted\n"


@pytest.fixture(autouse=True)
def _no_running_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may read this host's real process table."""
    monkeypatch.setattr(_runtime_gate, "_default_gateway_discovery", lambda *, home: [])


def _home(tmp_path: Path, *, config: bool = False, marker: bool = False) -> tuple[Path, Path]:
    root, home = tmp_path / "v", tmp_path / "home"
    home.mkdir()
    if config:
        (home / "config.yaml").write_bytes(_CONFIG)
    if marker:
        _marker_path(home).parent.mkdir(parents=True, exist_ok=True)
        _marker_path(home).write_text("vault-managed\n", encoding="utf-8")
    return root, home


def _enabled(tmp_path: Path) -> tuple[Path, Path, FakeBackend, FakeAnchorStore]:
    """A vault with config.yaml enrolled and the opt-in marker written."""
    root, home = _home(tmp_path, config=True)
    backend, store = FakeBackend(), FakeAnchorStore()
    _init_empty_vault(root, backend, store)
    assert config_decrypt_cli.enable(home=home, root=root, platform="linux", backend=backend, store=store) == 0
    return root, home, backend, store


def _read_vault_config(root: Path, backend: FakeBackend, store: FakeAnchorStore) -> bytes | None:
    key_id = anchor_label = _identity.vault_identity(root)
    with vault.open_vault(root, key_id=key_id, backend=backend, store=store, anchor_label=anchor_label) as opened:
        return opened.read_file("config.yaml") if "config.yaml" in opened.list_files() else None


class TestEnable:
    @pytest.mark.parametrize(
        "hook_installed,present,absent",
        [
            (
                True,
                (
                    "decrypt hook is installed",
                    "Next: run `hermes-mordred encryption status` once.",
                    "plaintext config.yaml will be resealed and removed",
                    "`encryption enable config` for this first seal",
                ),
                ("NOT installed",),
            ),
            (False, ("NOT installed", "(re)installing the hermes-mordred"), ("hermes-mordred encryption status",)),
        ],
        ids=["hook-installed", "hook-absent"],
    )
    def test_enrolls_and_reports_this_runtimes_hook(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        hook_installed: bool,
        present: tuple[str, ...],
        absent: tuple[str, ...],
    ) -> None:
        # enable runs via the same interpreter whose startup would seal config.yaml,
        # so it reports whether THIS runtime's decrypt hook is present (UX 2026-06-17).
        monkeypatch.setattr(config_decrypt_cli, "config_hook_installed", lambda: hook_installed)
        root, home, backend, store = _enabled(tmp_path)

        out = capsys.readouterr().out
        assert _marker_path(home).exists()
        assert _read_vault_config(root, backend, store) == _CONFIG
        for text in present:
            assert text in out
        for text in absent:
            assert text not in out

    def test_missing_config_is_error_and_no_marker(self, tmp_path: Path) -> None:
        root, home = _home(tmp_path)
        backend, store = FakeBackend(), FakeAnchorStore()
        _init_empty_vault(root, backend, store)

        rc = config_decrypt_cli.enable(home=home, root=root, platform="linux", backend=backend, store=store)
        assert rc == 1
        assert not _marker_path(home).exists()

    @pytest.mark.parametrize("passphrase,expected_rc", [(_PASSPHRASE, 0), ("", 1)], ids=["created", "refused"])
    def test_missing_vault_is_auto_created_or_fails_closed(
        self, tmp_path: Path, passphrase: str, expected_rc: int
    ) -> None:
        """A first enable creates the vault inline (one passphrase prompt), then
        enrolls. An empty passphrase refuses the create: nothing is enrolled and
        config.yaml is never marked vault-managed (fail-closed)."""
        root, home = _home(tmp_path, config=True)
        backend, store = FakeBackend(), FakeAnchorStore()

        rc = config_decrypt_cli.enable(
            home=home,
            root=root,
            platform="linux",
            backend=backend,
            store=store,
            prompt_io=FixedPassphrasePromptIO(passphrase),
        )
        assert rc == expected_rc
        assert _marker_path(home).exists() is (expected_rc == 0)
        if expected_rc == 0:
            assert _read_vault_config(root, backend, store) == _CONFIG


class TestDisableAndPurge:
    @pytest.mark.parametrize("sealed_away", [False, True], ids=["plaintext-present", "plaintext-sealed-away"])
    def test_disable_removes_marker_and_guarantees_plaintext(self, tmp_path: Path, sealed_away: bool) -> None:
        root, home, backend, store = _enabled(tmp_path)
        if sealed_away:  # simulate the reseal-on-exit state
            (home / "config.yaml").unlink()

        rc = config_decrypt_cli.disable(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert not _marker_path(home).exists()
        assert (home / "config.yaml").read_bytes() == _CONFIG  # kept or recovered from the vault

    @pytest.mark.parametrize("sealed_away", [False, True], ids=["plaintext-present", "plaintext-sealed-away"])
    def test_purge_unenrolls_after_restoring_plaintext(self, tmp_path: Path, sealed_away: bool) -> None:
        """Safe order: a sealed-away plaintext is recovered BEFORE the vault copy is dropped."""
        root, home, backend, store = _enabled(tmp_path)
        if sealed_away:
            (home / "config.yaml").unlink()

        rc = config_decrypt_cli.purge(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert not _marker_path(home).exists()
        assert (home / "config.yaml").read_bytes() == _CONFIG  # recovered, not lost
        assert _read_vault_config(root, backend, store) is None

    @pytest.mark.parametrize(
        "verb,config",
        [("disable", True), ("disable", False), ("purge", False)],
        ids=["disable-plain-config", "disable-empty-home", "purge-empty-home"],
    )
    def test_unmanaged_home_is_a_clean_noop(self, tmp_path: Path, verb: str, config: bool) -> None:
        """No marker: nothing to un-manage. Must NOT try to open a non-existent
        vault and report a misleading 'run vault init'."""
        root, home = _home(tmp_path, config=config)
        rc = getattr(config_decrypt_cli, verb)(home=home, root=root, backend=FakeBackend(), store=FakeAnchorStore())
        assert rc == 0
        if config:
            assert (home / "config.yaml").read_bytes() == _CONFIG

    @pytest.mark.parametrize("verb", ["disable", "purge"])
    def test_managed_but_unrecoverable_fails_closed(self, tmp_path: Path, verb: str) -> None:
        """Marker present, plaintext sealed away, vault gone → rc 1; never silently
        drop into 'defaults', and keep the marker."""
        root, home = _home(tmp_path, marker=True)
        rc = getattr(config_decrypt_cli, verb)(home=home, root=root, backend=FakeBackend(), store=FakeAnchorStore())
        assert rc == 1
        assert _marker_path(home).exists()


@pytest.mark.parametrize(
    "verb,root_arg,expected_root",
    [("enable", None, "home/mordred/vault"), ("disable", "custom", "custom")],
    ids=["default-root", "explicit-root"],
)
def test_cli_adapter_resolves_home_and_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verb: str, root_arg: str | None, expected_root: str
) -> None:
    seen: dict[str, object] = {}

    def _engine(*, home: Path, root: Path, **_: object) -> int:
        seen["home"], seen["root"] = home, root
        return 0

    monkeypatch.setattr(config_decrypt_cli, "_hermes_home", lambda: tmp_path / "home")
    monkeypatch.setattr(config_decrypt_cli, verb, _engine)
    args = argparse.Namespace(root=None if root_arg is None else str(tmp_path / root_arg))
    assert getattr(config_decrypt_cli, f"cli_{verb}")(args) == 0
    assert seen == {"home": tmp_path / "home", "root": tmp_path / expected_root}
