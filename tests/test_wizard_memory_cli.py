"""Tests for ``hermes mordred encryption {enable,disable,purge} memory`` (macOS vault custody).

- **enable**  — gate (runtime seam, platform, env target, runtime probe), ensure the
  key, write the marker, then eagerly seal every plaintext memory file.
- **disable** — decrypt every sealed file back to plaintext, drop the marker and
  write the opt-out marker; the key stays in the vault. Refuses rather than
  proceed when the sealed files cannot be decrypted.
- **purge**   — ``disable`` first, then strip the key and remove both markers.

Built on the software fakes; the cross-interpreter probes are monkeypatched (they
shell out). The Linux TPM route lives in ``test_wizard_linux_memory.py``.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from mordred_hermes.keyvault import _identity, _runtime_probe, vault
from mordred_hermes.keyvault._memory_hook import memory_marker_path, memory_optout_marker_path
from mordred_hermes.keyvault._runtime_env import _env_optout_marker_path
from mordred_hermes.keyvault._runtime_probe import GatewayRuntime
from mordred_hermes.keyvault.memory_crypto import MAGIC, decode_key, is_sealed, seal, unseal
from mordred_hermes.wizard import encryption_cli, memory_cli
from mordred_hermes.wizard.vault_memory_key import _MEMORY_KEY_ENV, _effective_memory_key, _is_valid_memory_key
from tests._checked_fixture_helpers import file_symlink as file_symlink
from tests._platform_test_helpers import legacy_secret_store as legacy_secret_store
from tests._platform_test_helpers import posix_modes as posix_modes
from tests._platform_test_helpers import require_legacy_file_vault

from ._helpers import PlatformSys, _init_empty_vault
from ._keyvault_fakes import FakeAnchorStore, FakeBackend, FixedPassphrasePromptIO

_PASSPHRASE = "correct horse battery staple"
_FOREIGN_KEY = b"\x11" * 32
_LEGACY_FLAG_ON = "memory:\n  encryption:\n    enabled: true\n"


@pytest.fixture(autouse=True)
def _capable_macos_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default every test to a capable runtime, an enrolled .env target and no running gateway.

    The seams that shell out to another interpreter are stubbed so each test
    drives the gate it is about and never the host's real process table; the
    macOS env/vault custody route is exercised on every CI OS.
    """
    monkeypatch.setattr(encryption_cli, "memory_runtime_available", lambda: (True, "seam A"))
    monkeypatch.setattr(_runtime_probe, "runtime_memory_encryption_available", lambda **_kw: (True, "seam A"))
    monkeypatch.setattr(_runtime_probe, "discover_running_gateway_runtimes", lambda **_kw: [])
    monkeypatch.setattr(_runtime_probe, "discover_runtime_python", lambda **_kw: None)
    monkeypatch.setattr(encryption_cli, "_enrolled_names", lambda _root: {".env"})
    monkeypatch.setattr(memory_cli, "sys", PlatformSys("darwin"))


def _vault_env_text(root: Path, backend: FakeBackend, store: FakeAnchorStore) -> str:
    key_id = anchor_label = _identity.vault_identity(root)
    with vault.open_vault(root, key_id=key_id, backend=backend, store=store, anchor_label=anchor_label) as opened:
        return opened.read_file(".env").decode("utf-8") if ".env" in opened.list_files() else ""


def _enroll_env_text(root: Path, backend: FakeBackend, store: FakeAnchorStore, text: str) -> None:
    from mordred_hermes.wizard._vault_entries import _source_change_lease

    key_id = anchor_label = _identity.vault_identity(root)
    with vault.open_vault(root, key_id=key_id, backend=backend, store=store, anchor_label=anchor_label) as opened:
        plaintext = text.encode("utf-8")
        with _source_change_lease(root, opened, ".env", plaintext) as lease:
            opened.enroll_file(".env", plaintext, database_lease=lease)


def _raw_flag(home: Path) -> object:
    """The actual ``memory.encryption.enabled`` value (True / False / None)."""
    from ruamel.yaml import YAML

    if not (home / "config.yaml").exists():
        return None
    data = YAML(typ="safe").load((home / "config.yaml").read_text(encoding="utf-8"))
    memory = data.get("memory") if isinstance(data, dict) else None
    encryption = memory.get("encryption") if isinstance(memory, dict) else None
    return encryption.get("enabled") if isinstance(encryption, dict) else None


def _memories(home: Path) -> Path:
    path = home / "memories"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_marker(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _paths(tmp_path: Path) -> tuple[Path, Path]:
    root, home = tmp_path / "home" / "mordred" / "vault", tmp_path / "home"
    home.mkdir()
    return root, home


def _setup_home_and_vault(tmp_path: Path) -> tuple[Path, Path, FakeBackend, FakeAnchorStore]:
    root, home = _paths(tmp_path)
    backend, store = FakeBackend(), FakeAnchorStore()
    require_legacy_file_vault()
    _init_empty_vault(root, backend, store)
    return root, home, backend, store


def _enable(home: Path, root: Path, backend: FakeBackend, store: FakeAnchorStore, **kwargs: object) -> int:
    return memory_cli.enable(home=home, root=root, backend=backend, store=store, platform="darwin", **kwargs)  # type: ignore[arg-type]


def _symlink_out(tmp_path: Path, memories: Path, content: bytes) -> tuple[Path, Path]:
    outside = tmp_path / "outside.md"
    outside.write_bytes(content)
    link = memories / "linked.md"
    link.symlink_to(outside)
    return link, outside


# enable — the gates, in order. None of them may write anything.
def _gate_no_seam(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    mp.setattr(encryption_cli, "memory_runtime_available", lambda: (False, "tools.memory_tool is missing"))


def _gate_env_not_enrolled(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    mp.setattr(encryption_cli, "_enrolled_names", lambda _root: set())


def _gate_env_opted_out(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    # The key rides on the .env shim: enrolled but injection off is no good.
    _write_marker(_env_optout_marker_path(home), "opt-out\n")


def _gate_runtime_cannot_seal(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    mp.setattr(_runtime_probe, "runtime_memory_encryption_available", lambda **_kw: (False, "not installed there"))


def _gate_gateway_cannot_seal(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    # The gateway's interpreter is the one that must open sealed files.
    gateway = GatewayRuntime(pid=4242, python=tmp_path / "other" / ".venv" / "bin" / "python")
    mp.setattr(_runtime_probe, "discover_running_gateway_runtimes", lambda **_kw: [gateway])
    mp.setattr(
        _runtime_probe,
        "runtime_memory_encryption_available",
        lambda **kw: (kw.get("runtime_python") is None, "no memory hook there"),
    )


def _gate_unsupported_platform(mp: pytest.MonkeyPatch, home: Path, tmp_path: Path) -> None:
    from mordred_hermes.keyvault import _seckey_helper

    mp.setattr(_seckey_helper, "find_winkey_helper", lambda: None)


@pytest.mark.parametrize(
    ("arrange", "platform", "expected"),
    [
        (_gate_no_seam, "darwin", ("tools.memory_tool is missing", "set-memory-key")),
        (
            _gate_unsupported_platform,
            "win32",
            ("capabilities step (helper-missing)" if os.name == "nt" else "unsupported",),
        ),
        (_gate_env_not_enrolled, "darwin", ("encryption enable env",)),
        (_gate_env_opted_out, "darwin", ("encryption enable env",)),
        (_gate_runtime_cannot_seal, "darwin", ("not installed there",)),
        (_gate_gateway_cannot_seal, "darwin", ("pid 4242", "no memory hook there")),
    ],
    ids=[
        "no-seam",
        "unsupported-platform",
        "env-not-enrolled",
        "env-opted-out",
        "runtime-cannot-seal",
        "gateway-cannot-seal",
    ],
)
def test_enable_gate_refuses_before_writing_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], arrange, platform, expected
) -> None:
    root, home = _paths(tmp_path)
    arrange(monkeypatch, home, tmp_path)
    before = sorted(home.rglob("*"))
    backend = FakeBackend()

    assert memory_cli.enable(home=home, root=root, backend=backend, store=FakeAnchorStore(), platform=platform) == 1

    assert sorted(home.rglob("*")) == before  # no marker, no vault, no mordred dir
    assert backend.calls == []
    err = capsys.readouterr().err.lower()
    for text in expected:
        assert text in err


def test_enable_force_runtime_unverified_skips_both_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _never(**_kw: object) -> tuple[bool, str]:
        raise AssertionError("--force-runtime-unverified must not probe")

    monkeypatch.setattr(_runtime_probe, "runtime_memory_encryption_available", _never)
    root, home, backend, store = _setup_home_and_vault(tmp_path)

    assert _enable(home, root, backend, store, force_runtime_unverified=True) == 0
    assert memory_marker_path(home).exists()


# enable — key, marker, eager migration
class TestEnable:
    def test_writes_a_private_marker_and_seals_existing_plaintext_files(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        memories = _memories(home)
        expected_files = {"MEMORY.md": "the cat is on the mat\n", "USER.md.bak.20260819": "a stale snapshot\n"}
        for name, text in expected_files.items():
            (memories / name).write_text(text, encoding="utf-8")
        already_sealed = seal(b"already sealed\n", key=_FOREIGN_KEY, name="OLD.md")
        (memories / "OLD.md").write_bytes(already_sealed)

        assert _enable(home, root, backend, store) == 0

        marker = memory_marker_path(home)
        assert stat.S_IMODE(marker.stat().st_mode) == 0o600
        assert stat.S_IMODE(marker.parent.stat().st_mode) == 0o700
        value = _effective_memory_key(_vault_env_text(root, backend, store))
        assert value is not None
        for name, expected in expected_files.items():
            data = (memories / name).read_bytes()
            assert data.startswith(MAGIC)
            assert expected.encode("utf-8") not in data
            assert unseal(data, key=decode_key(value), name=name).decode("utf-8") == expected
        # Byte-identical: a sealed file is never re-sealed under the new key.
        assert (memories / "OLD.md").read_bytes() == already_sealed
        captured = capsys.readouterr()
        assert "Agent-memory encryption enabled (2 file(s) sealed; hook armed at next Hermes start)." in captured.out
        assert value not in captured.out
        assert value not in captured.err
        assert not (home / "config.yaml").exists()

    def test_clears_the_optout_marker_leaves_a_legacy_flag_and_warns_about_pending_approvals(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        optout = memory_optout_marker_path(home)
        _write_marker(optout, "opt-out\n")
        (home / "config.yaml").write_text(_LEGACY_FLAG_ON + "  write_approval: true\n", encoding="utf-8")

        assert _enable(home, root, backend, store) == 0
        assert not optout.exists()
        assert _raw_flag(home) is True
        assert "write_approval" in capsys.readouterr().err  # pending approvals stay plaintext

    def test_warns_that_a_running_gateway_must_restart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        gateway = GatewayRuntime(pid=777, python=tmp_path / "bin" / "python")
        monkeypatch.setattr(_runtime_probe, "discover_running_gateway_runtimes", lambda **_kw: [gateway])
        root, home, backend, store = _setup_home_and_vault(tmp_path)

        assert _enable(home, root, backend, store) == 0
        err = capsys.readouterr().err
        assert "restart it (pid 777)" in err
        # A still-running gateway fails closed (write refusal / an apparently
        # empty memory), never writes plaintext -- see `_memory_hook`'s docstring.
        assert "fail closed" in err
        assert "do NOT write plaintext" in err
        assert "plaintext memories" not in err

    def test_migration_failure_keeps_the_marker_and_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def _boom(_path: Path, _data: bytes) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(memory_cli, "_write_private", _boom)
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        (_memories(home) / "MEMORY.md").write_text("still plaintext\n", encoding="utf-8")

        assert _enable(home, root, backend, store) == 1

        assert memory_marker_path(home).exists()  # armed anyway: the hook seals on the next write
        err = capsys.readouterr().err
        assert "disk full" in err
        assert "next write" in err
        assert (home / "memories" / "MEMORY.md").read_text(encoding="utf-8") == "still plaintext\n"

    @pytest.mark.parametrize(("passphrase", "rc"), [(_PASSPHRASE, 0), ("", 1)], ids=["created", "refused"])
    def test_missing_vault_is_auto_created_or_writes_no_marker(self, tmp_path: Path, passphrase: str, rc: int) -> None:
        if rc == 0:
            require_legacy_file_vault()
        root, home = _paths(tmp_path)
        backend, store = FakeBackend(), FakeAnchorStore()

        assert _enable(home, root, backend, store, prompt_io=FixedPassphrasePromptIO(passphrase)) == rc

        assert memory_marker_path(home).exists() is (rc == 0)
        if rc == 0:
            assert _is_valid_memory_key(_effective_memory_key(_vault_env_text(root, backend, store)))

    @pytest.mark.usefixtures("file_symlink")
    def test_symlinked_memory_file_is_not_followed(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """W2: `_memory_file_paths` excludes symlinks, so `enable` never even sees one."""
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        memories = _memories(home)
        link, outside = _symlink_out(tmp_path, memories, b"plaintext outside the memories dir\n")
        (memories / "MEMORY.md").write_text("real plaintext\n", encoding="utf-8")

        assert _enable(home, root, backend, store) == 0

        assert link.is_symlink()
        assert outside.read_bytes() == b"plaintext outside the memories dir\n"
        assert "(1 file(s) sealed" in capsys.readouterr().out


# The sealer's / unsealer's own symlink guard (W2, defence in depth behind
# `_memory_file_paths`) and their scan-to-write TOCTOU narrowing (W3).
@pytest.mark.usefixtures("file_symlink")
def test_sealer_counts_a_symlink_as_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    link, outside = _symlink_out(tmp_path, _memories(home), b"plaintext outside\n")
    monkeypatch.setattr(encryption_cli, "_memory_file_paths", lambda _home: [link])

    sealed, failures = memory_cli._seal_plaintext_files(home, key=b"\x01" * 32)

    assert sealed == 0
    assert failures == ["linked.md: is a symlink — refusing to follow it"]
    assert outside.read_bytes() == b"plaintext outside\n"
    assert link.is_symlink()


def test_sealer_skips_a_file_sealed_between_the_read_and_the_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W3: a concurrently-armed hook (a still-running gateway) may seal the file
    between our read and our write; the concurrent seal must win, never be
    clobbered with our now-stale plaintext."""
    from mordred_hermes.keyvault import memory_crypto

    home = tmp_path / "home"
    path = _memories(home) / "MEMORY.md"
    path.write_text("original plaintext\n", encoding="utf-8")
    concurrent_seal = seal(b"sealed by someone else in the meantime\n", key=_FOREIGN_KEY, name="MEMORY.md")
    real_seal = memory_crypto.seal

    def _seal_and_race(data: bytes, *, key: bytes, name: str) -> bytes:
        path.write_bytes(concurrent_seal)
        return real_seal(data, key=key, name=name)

    monkeypatch.setattr(memory_crypto, "seal", _seal_and_race)

    assert memory_cli._seal_plaintext_files(home, key=b"\x01" * 32) == (0, [])
    assert path.read_bytes() == concurrent_seal


def test_unsealer_reports_a_file_no_longer_sealed_at_write_time(tmp_path: Path) -> None:
    """W3: a file the scan classified as sealed but which is plaintext by now must
    be a failure, not a silent skip -- else `disable` would claim success."""
    path = _memories(tmp_path / "home") / "MEMORY.md"
    path.write_text("plaintext by the time we get here\n", encoding="utf-8")

    decrypted, failure = memory_cli._unseal_files([path], key=_FOREIGN_KEY)

    assert decrypted == 0
    assert failure is not None and "no longer sealed" in failure
    assert path.read_text(encoding="utf-8") == "plaintext by the time we get here\n"


# disable — decrypt back (reversible), or refuse
class TestDisable:
    @pytest.mark.parametrize(
        ("config", "flag"), [(None, None), (_LEGACY_FLAG_ON, False)], ids=["no-config", "legacy-flag"]
    )
    def test_nothing_sealed_writes_the_optout_marker(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], config: str | None, flag: object
    ) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        if config is not None:
            (home / "config.yaml").write_text(config, encoding="utf-8")

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 0

        assert memory_optout_marker_path(home).exists()
        assert not memory_marker_path(home).exists()
        assert "0 file(s) decrypted" in capsys.readouterr().out
        assert _raw_flag(home) is flag  # never creates config.yaml; clears an existing legacy flag

    def test_decrypts_sealed_files_back_and_keeps_the_key(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        memories = _memories(home)
        (memories / "MEMORY.md").write_text("the cat is on the mat\n", encoding="utf-8")
        (memories / "USER.md.bak.1").write_text("a stale snapshot\n", encoding="utf-8")
        assert _enable(home, root, backend, store) == 0
        capsys.readouterr()

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 0

        assert (memories / "MEMORY.md").read_text(encoding="utf-8") == "the cat is on the mat\n"
        assert (memories / "USER.md.bak.1").read_text(encoding="utf-8") == "a stale snapshot\n"
        assert not memory_marker_path(home).exists()
        assert memory_optout_marker_path(home).exists()
        assert _is_valid_memory_key(_effective_memory_key(_vault_env_text(root, backend, store)))
        out = capsys.readouterr().out
        assert "Agent-memory encryption disabled (2 file(s) decrypted back to plaintext; key kept" in out

    def test_refuses_when_the_key_is_gone(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        (_memories(home) / "MEMORY.md").write_bytes(seal(b"secret\n", key=_FOREIGN_KEY, name="MEMORY.md"))
        marker = memory_marker_path(home)
        _write_marker(marker, "armed\n")
        _enroll_env_text(root, backend, store, "OTHER=1\n")

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 1

        assert marker.exists()  # still armed — the operator can restore the key
        assert not memory_optout_marker_path(home).exists()
        assert is_sealed((home / "memories" / "MEMORY.md").read_bytes())
        assert "set-memory-key is NOT it" in capsys.readouterr().err

    def test_warns_that_a_running_gateway_keeps_the_hook_armed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        assert _enable(home, root, backend, store) == 0
        gateway = GatewayRuntime(pid=99, python=tmp_path / "bin" / "python")
        monkeypatch.setattr(_runtime_probe, "discover_running_gateway_runtimes", lambda **_kw: [gateway])
        capsys.readouterr()

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 0
        err = capsys.readouterr().err
        assert "pid 99" in err
        assert "armed" in err

    @pytest.mark.usefixtures("file_symlink")
    def test_refuses_when_a_symlink_reaches_the_unseal_step(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Defence in depth (W2): a symlink that reached the sealed-files list
        (a race after the scan, or a caller bug) is refused, never followed."""
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        link, outside = _symlink_out(tmp_path, _memories(home), seal(b"secret\n", key=_FOREIGN_KEY, name="linked.md"))
        before = outside.read_bytes()
        monkeypatch.setattr(memory_cli, "_sealed_memory_files", lambda _home: [link])
        monkeypatch.setattr(memory_cli, "_memory_key_from_vault", lambda **_kw: _FOREIGN_KEY)

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 1

        assert link.is_symlink()
        assert outside.read_bytes() == before
        assert "linked.md: is a symlink — refusing to follow it" in capsys.readouterr().err

    def test_refuses_when_a_file_is_resealed_during_the_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """W3: a still-armed gateway can re-seal a file after the scan; `disable`
        re-scans after the loop and refuses the marker removal."""
        root, home, backend, store = _setup_home_and_vault(tmp_path)
        (_memories(home) / "MEMORY.md").write_text("plain\n", encoding="utf-8")
        assert _enable(home, root, backend, store) == 0
        capsys.readouterr()
        real_sealed_memory_files = memory_cli._sealed_memory_files
        calls = {"n": 0}

        def _flaky(home_arg: Path) -> list[Path]:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_sealed_memory_files(home_arg)
            return [home_arg / "memories" / "MEMORY.md"]  # re-sealed concurrently

        monkeypatch.setattr(memory_cli, "_sealed_memory_files", _flaky)

        assert memory_cli.disable(home=home, root=root, backend=backend, store=store) == 1

        assert calls["n"] == 2  # scanned before the loop and re-scanned after
        assert memory_marker_path(home).exists()
        assert not memory_optout_marker_path(home).exists()
        err = capsys.readouterr().err
        assert "MEMORY.md" in err
        assert "re-run" in err
        assert "gateway" in err.lower()


def _reseal_foreign(path: Path) -> None:
    # Sealed under a key that is not the vault's (e.g. a pre-rotation backup).
    path.write_bytes(seal(b"secret\n", key=_FOREIGN_KEY, name="MEMORY.md"))


def _break_seal(path: Path) -> None:
    # W4: still starts with the magic line but fails the full `is_sealed` check
    # (truncated / appended / corrupted) -- must still count as sealed.
    blob = path.read_bytes()
    prefix_len = len(MAGIC) + 1
    broken = blob[:prefix_len] + b"!" + blob[prefix_len + 1 :]
    assert not is_sealed(broken)
    path.write_bytes(broken)


@pytest.mark.parametrize("operation", ["disable", "purge"])
@pytest.mark.parametrize("damage", [_reseal_foreign, _break_seal], ids=["foreign-key", "broken-seal"])
def test_undecryptable_file_refuses_and_keeps_key_and_marker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], operation: str, damage
) -> None:
    """Stripping the key under a sealed file destroys it: `disable` must not skip
    it, and `purge` (which disables first) must never strip the key."""
    root, home, backend, store = _setup_home_and_vault(tmp_path)
    path = _memories(home) / "MEMORY.md"
    path.write_text("original notes\n", encoding="utf-8")
    assert _enable(home, root, backend, store) == 0
    damage(path)
    damaged = path.read_bytes()
    capsys.readouterr()

    assert getattr(memory_cli, operation)(home=home, root=root, backend=backend, store=store) == 1

    assert path.read_bytes() == damaged
    assert memory_marker_path(home).exists()
    assert not memory_optout_marker_path(home).exists()
    assert _MEMORY_KEY_ENV in _vault_env_text(root, backend, store)
    err = capsys.readouterr().err
    assert "MEMORY.md" in err
    if operation == "purge":
        assert "refusing to strip the key" in err


def test_purge_removes_the_key_and_both_markers(tmp_path: Path) -> None:
    root, home, backend, store = _setup_home_and_vault(tmp_path)
    (_memories(home) / "MEMORY.md").write_text("plain\n", encoding="utf-8")
    assert _enable(home, root, backend, store) == 0

    assert memory_cli.purge(home=home, root=root, backend=backend, store=store) == 0

    assert _MEMORY_KEY_ENV not in _vault_env_text(root, backend, store)
    assert not memory_marker_path(home).exists()
    assert not memory_optout_marker_path(home).exists()
    assert (home / "memories" / "MEMORY.md").read_text(encoding="utf-8") == "plain\n"


# config.yaml formatting: `_set_encryption_flag` must round-trip through
# PolicyWriter's shared ruamel instance. A bare YAML() collapsed PolicyWriter's
# offset-2 dash indent, churning untouched lists like `plugins.enabled`.
@pytest.mark.usefixtures("posix_modes")
def test_set_encryption_flag_preserves_plugins_enabled_formatting(tmp_path: Path) -> None:
    from mordred_hermes.wizard.policy_writer import PolicySnapshot, PolicyWriter

    home = tmp_path / "home"
    home.mkdir()
    writer = PolicyWriter(
        config_path=home / "config.yaml",
        policy_json_path=home / "mordred" / "policy.json",
        mordred_dir=home / "mordred",
    )
    writer.write(PolicySnapshot(policy="lenient"))
    before = (home / "config.yaml").read_text(encoding="utf-8")
    enabled_block = "  enabled:\n    - mordred\n"
    assert enabled_block in before, "test setup must reproduce PolicyWriter's offset-2 dash indent"

    assert memory_cli._set_encryption_flag(home, enabled=True) == 0

    after = (home / "config.yaml").read_text(encoding="utf-8")
    assert enabled_block in after
    assert after.startswith(before.rstrip("\n"))


@pytest.mark.skipif(os.name != "nt", reason="actual checked Windows canonical writer formatting counterpart")
def test_windows_checked_writer_preserves_plugins_enabled_formatting(tmp_path):
    from mordred_hermes.wizard.policy_writer import PolicySnapshot, PolicyWriter
    from tests._checked_fixture_helpers import assert_private, seed_private_directory

    home = tmp_path / "checked-home"
    seed_private_directory(home)
    writer = PolicyWriter(home / "config.yaml", home / "mordred" / "policy.json", home / "mordred")
    writer.write(PolicySnapshot(policy="lenient"))
    block = "  enabled:\n    - mordred\n"
    before = (home / "config.yaml").read_text(encoding="utf-8")
    assert block in before
    writer.merge_mordred_sections({"mordred_wizard": {"done": True}})
    assert block in (home / "config.yaml").read_text(encoding="utf-8")
    assert_private(home / "config.yaml")
