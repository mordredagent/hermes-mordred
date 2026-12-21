"""Tests for ``hermes mordred encryption {enable,disable,purge} env``.

The ``.env`` target completes the toggle model config.yaml already has, but with
``.env``'s **memory-only** runtime injection (the plaintext is removed on enable;
the startup shim injects from the vault into ``os.environ``, never re-writing
plaintext). Three states:

- **enable**  → enroll ``<home>/.env`` into the vault; on macOS remove the
  plaintext (no secret at rest) and clear the opt-out marker so the runtime
  injects.
- **disable** → restore a readable plaintext ``<home>/.env`` (conflict-safe) and
  write the opt-out marker so the runtime stops injecting — *reversible*, the
  vault copy is kept.
- **purge**   → restore the plaintext, then ``unenroll_file('.env')`` from the
  vault and clear the marker — *destructive*, back to plain unencrypted.

The macOS runtime gate (:mod:`hermes_mordred.wizard._runtime_gate`) is shared
with ``config_decrypt_cli``, so its end-to-end refusal tests at the bottom run
over both targets.

Built on the software fakes so the real init → enroll → hot-path-open path runs
on any platform.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

import pytest

from hermes_mordred.keyvault import _identity, _runtime_env, vault
from hermes_mordred.keyvault._config_bootstrap import _marker_path
from hermes_mordred.keyvault._runtime_env import _env_optout_marker_path
from hermes_mordred.keyvault._runtime_probe import GatewayRuntime
from hermes_mordred.wizard import _runtime_gate, config_decrypt_cli, env_decrypt_cli

from ._helpers import _init_empty_vault
from ._keyvault_fakes import FakeAnchorStore, FakeBackend, FixedPassphrasePromptIO

_PASSPHRASE = "correct horse battery staple"
_ENV_A = b"ANTHROPIC_API_KEY=sk-secret\n"
_ENV_B = b"ANTHROPIC_API_KEY=sk-other\n"
_ENV_MULTI = b"A=1\nB=2\n"


def _setup(
    tmp_path: Path, filename: str = ".env", content: bytes = _ENV_A
) -> tuple[Path, Path, FakeBackend, FakeAnchorStore]:
    root, home = tmp_path / "v", tmp_path / "home"
    home.mkdir()
    backend, store = FakeBackend(), FakeAnchorStore()
    _init_empty_vault(root, backend, store)
    (home / filename).write_bytes(content)
    return root, home, backend, store


def _seal(tmp_path: Path, content: bytes) -> tuple[Path, Path, FakeBackend, FakeAnchorStore]:
    """Enroll ``content`` and reach the sealed macOS state (plaintext removed)."""
    root, home, backend, store = _setup(tmp_path, content=content)
    assert env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store) == 0
    assert not (home / ".env").exists()
    return root, home, backend, store


def _vault_file(root: Path, backend: FakeBackend, store: FakeAnchorStore, name: str = ".env") -> bytes | None:
    key_id = anchor_label = _identity.vault_identity(root)
    with vault.open_vault(root, key_id=key_id, backend=backend, store=store, anchor_label=anchor_label) as opened:
        return opened.read_file(name) if name in opened.list_files() else None


def _unlocks(backend: FakeBackend) -> int:
    return sum(1 for call in backend.calls if call[0] == "ecdh")


@pytest.fixture(autouse=True)
def _runtime_injection_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default the macOS runtime probe to *available* and running-gateway
    discovery to "none found": most tests exercise enroll/delete logic, the gate
    tests inject their own ``runtime_probe=``, and no test may read this host's
    real process table."""
    monkeypatch.setattr(env_decrypt_cli, "_default_runtime_probe", lambda *, home, runtime_python=None: (True, "ok"))
    monkeypatch.setattr(_runtime_gate, "_default_gateway_discovery", lambda *, home: [])


# -----------------------------------------------------------------------------
# enable
# -----------------------------------------------------------------------------
class TestEnable:
    def test_enrolls_removes_plaintext_and_clears_optout_on_macos(self, tmp_path: Path) -> None:
        root, home, backend, store = _setup(tmp_path)
        marker = _env_optout_marker_path(home)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("opt-out\n", encoding="utf-8")

        before = _unlocks(backend)
        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 0
        assert _unlocks(backend) - before == 1  # Enroll and pre-delete verification share one unlock.
        assert _vault_file(root, backend, store) == _ENV_A
        assert not (home / ".env").exists()  # no plaintext at rest on macOS
        assert not marker.exists()  # injection ON

    def test_already_sealed_reenable_is_noop_success(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        # Enrolled, injection ON, no plaintext: must succeed, not error "nothing to protect".
        root, home, backend, store = _seal(tmp_path, _ENV_A)

        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 0
        assert _vault_file(root, backend, store) == _ENV_A
        out = capsys.readouterr()
        assert "already vault-managed" in (out.out + out.err)
        assert "nothing to protect" not in (out.out + out.err)

    def test_missing_env_is_error(self, tmp_path: Path) -> None:
        root, home, backend, store = _setup(tmp_path)
        (home / ".env").unlink()
        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 1
        assert _vault_file(root, backend, store) is None

    def test_auto_creates_vault_then_removes_plaintext_on_macos(self, tmp_path: Path) -> None:
        """A first enable with no vault creates it inline (one passphrase prompt),
        enrolls, then removes the plaintext — no manual ``vault init`` needed."""
        root, home = tmp_path / "v", tmp_path / "home"
        home.mkdir()
        backend, store = FakeBackend(), FakeAnchorStore()
        (home / ".env").write_bytes(_ENV_A)

        rc = env_decrypt_cli.enable(
            home=home,
            root=root,
            platform="darwin",
            backend=backend,
            store=store,
            prompt_io=FixedPassphrasePromptIO(_PASSPHRASE),
        )
        assert rc == 0
        assert _vault_file(root, backend, store) == _ENV_A
        assert not (home / ".env").exists()

    def test_keeps_plaintext_if_disk_unreadable_at_verify(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """If the on-disk .env cannot be re-read at verify time, enable must not
        proceed to unlink — it warns and fails safe (return 0)."""
        from hermes_mordred.wizard import vault_cli

        root, home, backend, store = _setup(tmp_path)

        def _enroll_then_remove_plaintext(**_k: object) -> tuple[int, bytes]:
            (home / ".env").unlink()
            return 0, _ENV_A

        monkeypatch.setattr(vault_cli, "add_and_verify", _enroll_then_remove_plaintext)

        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 0
        assert "leaving the plaintext" in capsys.readouterr().err.lower()

    def test_mismatch_check_runs_before_unlink_is_ever_attempted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Multi-fault: the on-disk plaintext mismatches the enrolled bytes AND
        would blow up if unlinked. The mismatch check in
        ``_delete_enrolled_plaintext`` must return first (mutation-sensitive:
        swapping the two blocks trips the injected AssertionError)."""
        from hermes_mordred.wizard import vault_cli

        root, home, backend, store = _setup(tmp_path)
        monkeypatch.setattr(vault_cli, "add_and_verify", lambda **_k: (0, _ENV_B))
        real_unlink = Path.unlink
        env_path = home / ".env"

        def _boom_if_unlinking_env(self: Path, *a: object, **k: object) -> None:
            if self == env_path:
                raise AssertionError("unlink must not run before the mismatch check has returned")
            real_unlink(self, *a, **k)

        monkeypatch.setattr(Path, "unlink", _boom_if_unlinking_env)

        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)

        assert rc == 0
        assert env_path.read_bytes() == _ENV_A
        assert "leaving the plaintext" in capsys.readouterr().err.lower()

    def test_merges_on_drift_instead_of_clobbering(self, tmp_path: Path) -> None:
        """Running ``enable`` while drifted must reconcile via merge, not re-enroll the
        partial plaintext wholesale (the old footgun that dropped secrets)."""
        root, home, backend, store = _seal(tmp_path, _ENV_MULTI)
        (home / ".env").write_bytes(b"C=3\n")  # partial plaintext slipped past the seal

        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 0
        assert not (home / ".env").exists()
        assert _vault_file(root, backend, store) == b"A=1\nB=2\nC=3\n"

    def test_sweeps_stale_reseal_temp(self, tmp_path: Path) -> None:
        """A reseal temp stranded by a prior crash (a plaintext at rest) is swept."""
        root, home, backend, store = _setup(tmp_path)
        (home / ".env.reseal.tmp").write_bytes(b"stale\n")

        rc = env_decrypt_cli.enable(home=home, root=root, platform="darwin", backend=backend, store=store)
        assert rc == 0
        assert not (home / ".env.reseal.tmp").exists()


# -----------------------------------------------------------------------------
# disable (reversible) / purge (destructive)
# -----------------------------------------------------------------------------
class TestDisable:
    def test_restores_plaintext_and_writes_marker(self, tmp_path: Path) -> None:
        root, home, backend, store = _seal(tmp_path, _ENV_A)

        rc = env_decrypt_cli.disable(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert (home / ".env").read_bytes() == _ENV_A  # recovered from the vault
        assert _env_optout_marker_path(home).exists()  # injection OFF
        assert _vault_file(root, backend, store) == _ENV_A  # vault copy kept (reversible)

    def test_writes_a_private_marker_regardless_of_umask(self, tmp_path: Path) -> None:
        root, home, backend, store = _seal(tmp_path, _ENV_A)

        previous = os.umask(0o022)  # a permissive umask must not leak into the marker mode
        try:
            assert env_decrypt_cli.disable(home=home, root=root, backend=backend, store=store) == 0
        finally:
            os.umask(previous)
        marker = _env_optout_marker_path(home)
        assert marker.read_text(encoding="utf-8") == "opt-out\n"
        assert stat.S_IMODE(marker.stat().st_mode) == 0o600

    def test_tightens_a_permissive_existing_marker(self, tmp_path: Path) -> None:
        root, home, backend, store = _seal(tmp_path, _ENV_A)
        marker = _env_optout_marker_path(home)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("opt-out\n", encoding="utf-8")
        marker.chmod(0o644)  # left behind by the earlier non-atomic writer

        assert env_decrypt_cli.disable(home=home, root=root, backend=backend, store=store) == 0
        assert stat.S_IMODE(marker.stat().st_mode) == 0o600

    def test_keeps_diverging_plaintext_and_warns(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        root, home, backend, store = _seal(tmp_path, _ENV_A)
        (home / ".env").write_bytes(_ENV_B)  # operator put a DIFFERENT plaintext back by hand

        rc = env_decrypt_cli.disable(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert (home / ".env").read_bytes() == _ENV_B  # never silently overwritten
        assert "drift" in capsys.readouterr().err.lower()

    def test_idempotent_unmanaged(self, tmp_path: Path) -> None:
        root, home = tmp_path / "v", tmp_path / "home"
        home.mkdir()
        rc = env_decrypt_cli.disable(home=home, root=root, backend=FakeBackend(), store=FakeAnchorStore())
        assert rc == 0


class TestPurge:
    def test_unenrolls_and_restores_plaintext(self, tmp_path: Path) -> None:
        root, home, backend, store = _seal(tmp_path, _ENV_A)

        rc = env_decrypt_cli.purge(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert (home / ".env").read_bytes() == _ENV_A  # secret not lost
        assert _vault_file(root, backend, store) is None
        assert not _env_optout_marker_path(home).exists()

    def test_backs_up_diverging_vault_copy_before_purge(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The vault copy must never be destroyed silently when it differs from disk."""
        root, home, backend, store = _seal(tmp_path, _ENV_A)
        (home / ".env").write_bytes(_ENV_B)

        rc = env_decrypt_cli.purge(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert (home / ".env").read_bytes() == _ENV_B  # on-disk kept
        assert (home / ".env.vault-purged").read_bytes() == _ENV_A  # vault copy preserved, not lost
        assert _vault_file(root, backend, store) is None
        assert "vault-purged" in capsys.readouterr().err


@pytest.mark.parametrize("opted_out,expected", [(True, 0), (False, 3)], ids=["opted-out", "injects"])
def test_runtime_shim_honors_the_optout_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, opted_out: bool, expected: int
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    if opted_out:
        marker = _env_optout_marker_path(home)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("opt-out\n", encoding="utf-8")
    injected: list[object] = []

    monkeypatch.setattr(_runtime_env.sys, "platform", "darwin")
    monkeypatch.setattr(_runtime_env, "_hermes_home", lambda: home)
    monkeypatch.setattr(_runtime_env, "default_vault_root", lambda: tmp_path / "v")
    monkeypatch.setattr(_runtime_env, "inject_vault_env", lambda **kw: injected.append(kw) or 3)

    assert _runtime_env.install_vault_env_decrypt(environ={}) == expected
    assert bool(injected) is not opted_out  # opt-out → never opens the vault


# -----------------------------------------------------------------------------
# reseal — reconcile a plaintext that reappeared while the vault still seals .env
# -----------------------------------------------------------------------------
class TestReseal:
    def test_merges_partial_write_without_losing_secrets(self, tmp_path: Path) -> None:
        """The core fix: a host write past the seal is a *partial* file; reseal must
        MERGE it onto the vault copy, never adopt it wholesale (which would drop the
        other enrolled secrets)."""
        root, home, backend, store = _seal(tmp_path, _ENV_MULTI)
        (home / ".env").write_bytes(b"C=3\n")  # host started from an empty file

        before = _unlocks(backend)
        rc = env_decrypt_cli.reseal(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert _unlocks(backend) - before == 1  # Read, merge, enroll, and verify share one unlock.
        assert not (home / ".env").exists()
        assert _vault_file(root, backend, store) == b"A=1\nB=2\nC=3\n"  # A and B survived

    @pytest.mark.parametrize(
        "sealed,host_write,expected",
        [
            (_ENV_MULTI, b"A=9\n", b"A=9\nB=2\n"),  # existing key updated in place, B kept
            (b"A=1\n", b"A=1\n", b"A=1\n"),  # identical to the vault copy: just removed
            (b"A=1\n", None, b"A=1\n"),  # no plaintext: no-op, not recreated
        ],
        ids=["overrides-existing-key", "redundant-plaintext", "no-plaintext"],
    )
    def test_reconciles_and_leaves_no_plaintext(
        self, tmp_path: Path, sealed: bytes, host_write: bytes | None, expected: bytes
    ) -> None:
        root, home, backend, store = _seal(tmp_path, sealed)
        if host_write is not None:
            (home / ".env").write_bytes(host_write)

        assert env_decrypt_cli.reseal(home=home, root=root, backend=backend, store=store) == 0
        assert not (home / ".env").exists()
        assert _vault_file(root, backend, store) == expected

    def test_keeps_plaintext_when_opted_out(self, tmp_path: Path) -> None:
        """In the reversible *disabled* state the on-disk plaintext is the intentional
        live copy — reseal must not merge it away."""
        root, home, backend, store = _seal(tmp_path, b"A=1\n")
        env_decrypt_cli.disable(home=home, root=root, backend=backend, store=store)
        (home / ".env").write_bytes(b"B=2\n")

        rc = env_decrypt_cli.reseal(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert (home / ".env").read_bytes() == b"B=2\n"
        assert _vault_file(root, backend, store) == b"A=1\n"

    def test_noop_when_not_enrolled(self, tmp_path: Path) -> None:
        root, home = tmp_path / "v", tmp_path / "home"
        home.mkdir()
        (home / ".env").write_bytes(b"A=1\n")  # plaintext but no vault / not enrolled

        rc = env_decrypt_cli.reseal(home=home, root=root, backend=FakeBackend(), store=FakeAnchorStore())
        assert rc == 0
        assert (home / ".env").read_bytes() == b"A=1\n"

    def test_merge_preserves_values_with_special_chars(self, tmp_path: Path) -> None:
        """A value with a space + '#' (or an escaped newline) must survive the merge
        intact — bare re-emission would truncate it and silently corrupt the secret."""
        from io import StringIO

        from dotenv import dotenv_values

        root, home, backend, store = _seal(tmp_path, b"A=1\n")
        (home / ".env").write_bytes(b'B="hello # world"\nC="line1\\nline2"\n')

        rc = env_decrypt_cli.reseal(home=home, root=root, backend=backend, store=store)
        assert rc == 0
        assert not (home / ".env").exists()
        enrolled = _vault_file(root, backend, store).decode("utf-8")
        vals = dotenv_values(stream=StringIO(enrolled), interpolate=False)
        assert vals == {"A": "1", "B": "hello # world", "C": "line1\nline2"}


def test_settings_do_not_remove_a_plaintext_the_runtime_could_not_replace(tmp_path: Path) -> None:
    root, home, backend, store = _seal(tmp_path, _ENV_MULTI)
    (home / ".env").write_bytes(b"C=3\n")

    rc = env_decrypt_cli.save_settings(
        home=home,
        root=root,
        platform="darwin",
        settings={"B": "new"},
        backend=backend,
        store=store,
        runtime_probe=lambda **_kw: (False, "mordred is not installed there"),
    )

    assert rc == 1
    assert (home / ".env").read_bytes() == b"C=3\n"
    assert _vault_file(root, backend, store) == _ENV_MULTI


# -----------------------------------------------------------------------------
# runtime gate — shared by `.env` and config.yaml. Sealing removes (or arms the
# removal of) the plaintext, so on macOS enable must first prove the interpreter
# that runs ``hermes`` — and any gateway already running from a *different*
# interpreter (the 2026-06-25 incident) — can decrypt at startup. When it
# cannot, enable refuses and leaves every byte of state untouched.
# -----------------------------------------------------------------------------
@dataclass(frozen=True)
class _Target:
    module: ModuleType
    filename: str
    content: bytes
    marker: Callable[[Path], Path]
    marker_when_enabled: bool  # env: opt-out marker absent; config: opt-in marker present
    removes_plaintext_on_darwin: bool


_TARGETS = pytest.mark.parametrize(
    "target",
    [
        _Target(env_decrypt_cli, ".env", _ENV_A, _env_optout_marker_path, False, True),
        _Target(config_decrypt_cli, "config.yaml", b"model: gpt-x\napi_key: s3cret\n", _marker_path, True, False),
    ],
    ids=["env", "config"],
)


def _ok_probe(*, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
    return True, "ok"


def _boom_probe(*, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
    raise AssertionError("runtime probe must not be consulted on this path")


def _never_discover(*, home: Path) -> list[GatewayRuntime]:
    raise AssertionError("--force-runtime-unverified must skip discovery entirely")


def _gateway_python(tmp_path: Path) -> Path:
    bindir = tmp_path / "repo" / ".venv" / "bin"
    bindir.mkdir(parents=True)
    python = bindir / "python"
    python.write_text("")
    return python


class TestRuntimeGate:
    @_TARGETS
    @pytest.mark.parametrize("via_gateway", [False, True], ids=["expected-runtime", "running-gateway"])
    def test_refuses_and_keeps_state_when_runtime_cannot_decrypt(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        target: _Target,
        via_gateway: bool,
    ) -> None:
        root, home, backend, store = _setup(tmp_path, target.filename, target.content)
        gateway = _gateway_python(tmp_path)
        if via_gateway:
            monkeypatch.setattr(
                _runtime_gate, "_default_gateway_discovery", lambda *, home: [GatewayRuntime(pid=4242, python=gateway)]
            )

        def probe(*, home: Path, runtime_python: Path | None = None) -> tuple[bool, str]:
            # running-gateway: the expected runtime is fine, the one serving the gateway is not
            return (True, "ok") if via_gateway and runtime_python is None else (False, "hook not installed")

        rc = target.module.enable(
            home=home, root=root, platform="darwin", backend=backend, store=store, runtime_probe=probe
        )
        assert rc == 1
        assert (home / target.filename).read_bytes() == target.content  # plaintext untouched
        assert _vault_file(root, backend, store, target.filename) is None  # nothing enrolled
        assert not target.marker(home).exists()  # marker untouched
        err = capsys.readouterr().err
        assert f"refusing to vault-seal {target.filename}" in err
        if via_gateway:
            assert f"{gateway} (pid 4242)" in err

    @_TARGETS
    @pytest.mark.parametrize(
        "platform,probe,gateway_pid,force",
        [
            ("darwin", _ok_probe, None, False),
            ("darwin", _ok_probe, 9, False),
            ("darwin", _boom_probe, None, True),  # force skips the probe AND gateway discovery
            ("linux", _boom_probe, None, False),  # off macOS the gate never runs
        ],
        ids=["runtime-ok", "running-gateway-ok", "force", "off-macos"],
    )
    def test_proceeds(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        target: _Target,
        platform: str,
        probe: Callable[..., tuple[bool, str]],
        gateway_pid: int | None,
        force: bool,
    ) -> None:
        root, home, backend, store = _setup(tmp_path, target.filename, target.content)
        if gateway_pid is not None:
            gateway = GatewayRuntime(pid=gateway_pid, python=_gateway_python(tmp_path))
            monkeypatch.setattr(_runtime_gate, "_default_gateway_discovery", lambda *, home: [gateway])
        if force:
            monkeypatch.setattr(_runtime_gate, "_default_gateway_discovery", _never_discover)

        rc = target.module.enable(
            home=home,
            root=root,
            platform=platform,
            backend=backend,
            store=store,
            runtime_probe=probe,
            force_runtime_unverified=force,
        )
        assert rc == 0
        assert _vault_file(root, backend, store, target.filename) == target.content
        assert target.marker(home).exists() is target.marker_when_enabled
        removed = target.removes_plaintext_on_darwin and platform == "darwin"
        assert (home / target.filename).exists() is not removed

    def test_env_drift_reseal_path_is_also_gated(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        # A stray plaintext while sealed routes enable() to the drift/reseal
        # branch, which also deletes the plaintext; the gate sits before it.
        root, home, backend, store = _seal(tmp_path, _ENV_A)
        (home / ".env").write_bytes(_ENV_B)

        rc = env_decrypt_cli.enable(
            home=home,
            root=root,
            platform="darwin",
            backend=backend,
            store=store,
            runtime_probe=lambda *, home, runtime_python=None: (False, "mordred dropped from the runtime"),
        )
        assert rc == 1
        assert (home / ".env").read_bytes() == _ENV_B  # drift plaintext kept, not deleted by reseal
        assert "refusing to vault-seal .env" in capsys.readouterr().err
