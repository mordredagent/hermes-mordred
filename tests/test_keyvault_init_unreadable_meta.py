"""``keyvault init`` refuses an unreadable meta.json cleanly, before any prompt.

A meta.json with the wrong mode raises ``KeyvaultPermissionError`` (an
``OSError``). ``list`` and ``verify-digest`` already turn that into exit 1;
``init`` used to let it escape as a traceback from its re-init guard.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.keyvault import _storage
from hermes_mordred.wizard import keyvault_cli
from tests._keyvault_fakes import FakeBackend

pytestmark = pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "getuid"), reason="POSIX file modes")


class _NoPrompts:
    """A PromptIO that fails the test if anything is asked."""

    def __getattr__(self, name: str) -> Any:
        def _asked(*_args: object, **_kwargs: object) -> str:
            raise AssertionError(f"init prompted ({name}) despite unreadable meta.json")

        return _asked


def _unreadable_meta(home: Path) -> bytes:
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    meta = root / "meta.json"
    meta.write_text("{}", encoding="utf-8")
    meta.chmod(0o644)  # keyvault files must be 0o600
    return meta.read_bytes()


@pytest.mark.parametrize("backup", [False, True], ids=["paper", "backup-file"])
def test_init_refuses_unreadable_meta_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, backup: bool
) -> None:
    monkeypatch.setattr(
        "hermes_mordred.keyvault.network_fallback.resolve_blackout_assert",
        lambda: lambda **_kw: None,
    )
    before = _unreadable_meta(tmp_path)
    backend = FakeBackend()

    rc = keyvault_cli.init_keyvault(
        home=tmp_path,
        backend=backend,
        prompt_io=_NoPrompts(),
        surface=None,
        backup_file=tmp_path / "backup.mordred" if backup else None,
    )

    assert rc == 1
    err = capsys.readouterr().err
    assert "meta.json" in err
    assert "Traceback" not in err
    meta = _storage.resolve_keyvault_dir(tmp_path) / "meta.json"
    assert meta.read_bytes() == before
    assert meta.stat().st_mode & 0o777 == 0o644  # init does not "fix" the mode itself
    assert not (tmp_path / "backup.mordred").exists()
    assert not backend.calls
