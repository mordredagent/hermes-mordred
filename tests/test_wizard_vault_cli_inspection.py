"""Vault CLI status, cat, and root-resolution tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermes_mordred.keyvault import kek, manifest
from hermes_mordred.wizard import _vault_entries, vault_cli
from hermes_mordred.wizard._prompt_io import _RefusingPromptIO

from ._keyvault_fakes import FakeAnchorStore, FakeBackend
from ._wizard_vault_cli_helpers import _PASSPHRASE, _build_vault, _flip_manifest_tag, _PromptIO


class TestStatus:
    def test_empty_vault_reports_zero_without_prompt_io(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The default call shape (no ``prompt_io``, exactly how ``cli_status`` invokes it)."""
        _build_vault(tmp_path)
        assert vault_cli.status(root=tmp_path) == 0
        out = capsys.readouterr().out
        assert "generation: 0" in out
        assert "files: 0" in out

    def test_never_prompts_and_never_prints_contents(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """A ``prompt_io`` that raises on its first call (the ``--non-interactive``
        guard) still lets ``status`` succeed, proving it never prompts."""
        secret = b"ANTHROPIC_API_KEY=sk-do-not-print"
        _build_vault(tmp_path, files={".env": secret, "config.yaml": b"a: 1\n"})
        assert vault_cli.status(root=tmp_path, prompt_io=_RefusingPromptIO()) == 0
        captured = capsys.readouterr()
        assert "generation: 2" in captured.out
        assert ".env" in captured.out
        assert "config.yaml" in captured.out
        assert "read-only" in captured.out.lower()
        assert secret.decode() not in captured.out + captured.err

    def test_json_succeeds_with_a_refusing_prompt_io(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """``--json`` is for automation: a non-interactive run used to abort on the
        passphrase prompt every time (UX review 2026-06-11). It never prompts now."""
        _build_vault(tmp_path, files={".env": b"K=v\n", "config.yaml": b"a: 1\n"})
        assert vault_cli.status(root=tmp_path, prompt_io=_RefusingPromptIO(), as_json=True) == 0
        body = json.loads(capsys.readouterr().out)
        assert body["generation"] == 2
        assert sorted(body["files"]) == [".env", "config.yaml"]
        assert body["read_only"] is True
        assert body["authenticated"] is False

    def test_escapes_control_chars_in_names(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """L-1: a crafted enrolled name must not emit raw terminal control codes."""
        _build_vault(tmp_path, files={".env\x1b[31mX": b"v"})
        assert vault_cli.status(root=tmp_path, prompt_io=_RefusingPromptIO()) == 0
        assert "\x1b" not in capsys.readouterr().out

    @pytest.mark.parametrize(
        ("body", "message"),
        [
            # Code review 2026-07-13: the manifest is parsed unauthenticated, and
            # json.loads raises RecursionError (not ManifestError) on deep nesting.
            (b"[" * 100_000 + b"]" * 100_000 + b"\ndGFn", "cannot read vault manifest"),
            # A multi-GB decoy must be refused by the size cap, not slurped into memory.
            (b"x" * (_vault_entries._MAX_MANIFEST_BYTES + 2), "implausibly large"),
        ],
        ids=["deeply-nested", "oversized"],
    )
    def test_hostile_manifest_reports_error_not_crash(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], body: bytes, message: str
    ) -> None:
        (tmp_path / "manifest.0.mvmf").write_bytes(body)
        assert vault_cli.status(root=tmp_path, prompt_io=_RefusingPromptIO()) == 1
        assert message in capsys.readouterr().err

    def test_tampered_manifest_tag_is_not_detected(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """``status`` reads the manifest body UNAUTHENTICATED (no master key is
        unwrapped), so a tampered MAC tag is invisible to it. Only a command that
        opens the vault catches this; JSON ``"authenticated": false`` flags the trade."""
        _build_vault(tmp_path, files={".env": b"value"})
        _flip_manifest_tag(tmp_path / "manifest.1.mvmf")
        assert vault_cli.status(root=tmp_path) == 0
        out = capsys.readouterr().out
        assert "generation: 1" in out
        assert ".env" in out

    def test_wmk_substitution_is_not_detected(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """``status`` never reads the recovery sidecar (whose SHA-256(wmk) digest
        would reject a swapped ``wmk``), so a structurally valid forged manifest
        is reported as-is."""
        backend = FakeBackend()
        _build_vault(tmp_path, files={".env": b"value"}, backend=backend, store=FakeAnchorStore())
        ident = vault_cli._vault_identity(tmp_path)
        wmk_evil = kek.seal_master_key(ident, backend=backend)
        master_evil = kek.open_master_key(wmk_evil, ident, backend=backend)
        forged = manifest.VaultManifest(key_id=ident, wmk=wmk_evil, files={}, generation=1)
        (tmp_path / "manifest.1.mvmf").write_bytes(manifest.encode(forged, master_evil))

        assert vault_cli.status(root=tmp_path) == 0
        out = capsys.readouterr().out
        assert "generation: 1" in out
        assert "files: 0" in out


class TestCat:
    def test_binary_content_is_byte_exact(self, tmp_path: Path, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
        blob = bytes(range(256))
        _build_vault(tmp_path, files={"key.bin": blob})
        assert vault_cli.cat(root=tmp_path, name="key.bin", prompt_io=_PromptIO(password=_PASSPHRASE)) == 0
        assert capsysbinary.readouterr().out == blob

    @pytest.mark.parametrize(
        ("name", "password", "message"),
        [("nope.txt", _PASSPHRASE, "nope.txt"), (".env", "wrong", "passphrase")],
        ids=["unknown-name", "wrong-passphrase"],
    )
    def test_refusal_returns_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, password: str, message: str
    ) -> None:
        _build_vault(tmp_path, files={".env": b"K=v\n"})
        assert vault_cli.cat(root=tmp_path, name=name, prompt_io=_PromptIO(password=password)) == 1
        captured = capsys.readouterr()
        assert message in captured.err.lower()
        assert "K=v" not in captured.out


class TestResolveRoot:
    def test_explicit_root_used_verbatim(self) -> None:
        assert vault_cli._resolve_root("/some/where/vault") == Path("/some/where/vault")

    def test_default_root_under_hermes_home(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(vault_cli._identity, "_hermes_home", lambda: tmp_path)
        assert vault_cli._resolve_root(None) == tmp_path / "mordred" / "vault"

    def test_relative_and_non_normalized_roots_resolve_to_one_absolute_path(self, tmp_path: Path) -> None:
        """H-2: ``init`` and a later ``add`` must derive the SAME vault identity
        however --root is spelled, else a second init clobbers the vault."""
        assert vault_cli._resolve_root("relative/vault").is_absolute()
        direct = vault_cli._resolve_root(str(tmp_path / "vault"))
        assert vault_cli._resolve_root(str(tmp_path / "sub" / ".." / "vault")) == direct
