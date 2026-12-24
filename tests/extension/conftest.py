"""Make the ``hermes_mordred`` package importable when the suite runs without an
editable install. In CI the package is installed (``pip install -e .``); locally
this adds the plugin's ``src`` root to the path so ``hermes_mordred.extension.*``
resolves either way."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# tests/extension/conftest.py -> repo root is two levels up; the package lives
# under ``src`` in this plugin-only layout.
_SRC = Path(__file__).resolve().parents[2] / "src"
if _SRC.exists() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("MORDRED_EXT_TEST_ROOT", raising=False)
    # No background recall rebuilds while a test server runs.
    monkeypatch.setenv("MORDRED_RECALL_TOPICS", "0")


@pytest.fixture(autouse=True)
def _memory_encryption_on(request, monkeypatch):
    """Telegram requires sealed agent memory; tests opt out with @pytest.mark.memory_plain."""
    if request.node.get_closest_marker("memory_plain"):
        return
    try:
        from hermes_mordred.extension.telegram import memory_guard
    except ImportError:
        return
    monkeypatch.setattr(memory_guard, "memory_encryption_active", lambda home=None: True)
    monkeypatch.setattr(memory_guard, "require_memory_encryption", lambda home=None: None)


@pytest.fixture
def desktop(monkeypatch, tmp_path):
    """The Desktop API on a TestClient, as macOS, with the mail and store seams faked (``_desktop_support``)."""
    pytest.importorskip("fastapi")
    from ._desktop_support import desktop_client

    yield from desktop_client(monkeypatch, tmp_path)


@pytest.fixture(autouse=True)
def _fresh_trust_store():
    """No test inherits another's trust store."""
    from hermes_mordred.extension import trust

    trust.set_store(None)
    yield
    trust.set_store(None)


@pytest.fixture(autouse=True)
def _reader_record_in_the_test_home(tmp_path, monkeypatch):
    """Deletes and imports of chat sessions touch the durable reader record: keep it in the test's home."""
    from hermes_mordred.privacy_check import hooks

    monkeypatch.setattr(hooks, "_reader_home", lambda state: tmp_path)


@pytest.fixture(autouse=True)
def _fresh_sessions():
    """Each test opens the chat sessions' state.db under its own home."""
    from hermes_mordred.extension import sessions

    sessions.close()
    yield
    sessions.close()


@pytest.fixture(autouse=True)
def _no_real_launchctl(tmp_path, monkeypatch):
    """The native host's server control never reaches this Mac's launchd from a test."""
    from hermes_mordred.extension import server_control

    monkeypatch.setattr(server_control, "LAUNCHCTL", str(tmp_path / "no-launchctl-in-tests"))


@pytest.fixture(autouse=True)
def _no_real_open(tmp_path, monkeypatch):
    """No test opens a Terminal window: the default runner refuses, and there is no Terminal.app to offer."""
    from hermes_mordred.extension import uninstall_terminal

    def refuse(argv):
        raise AssertionError(f"a test reached the real open: {argv}")

    monkeypatch.setattr(uninstall_terminal, "_run_open", refuse)
    monkeypatch.setattr(uninstall_terminal, "TERMINAL", tmp_path / "no-terminal-in-tests.app")
