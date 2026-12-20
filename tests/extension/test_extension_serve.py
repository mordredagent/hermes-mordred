"""Tests for the ``python -m hermes_mordred.extension`` / ``hermes-mordred
extension serve`` launcher (:mod:`hermes_mordred.extension.__main__`).

Kept deliberately light: the WebSocket protocol itself is already covered
end-to-end by ``test_extension_api_server.py``. This file exercises the
launcher's own contract — argparse wiring (both entry forms), the failure
paths (port in use / out of range, missing extra), and one subprocess-based
lifecycle test (start → SIGTERM → clean exit 0) with hard timeouts so it
cannot hang.
"""

from __future__ import annotations

import argparse
import importlib
import os
import signal
import socket
import subprocess
import sys
import time

import pytest

from hermes_mordred.extension import __main__ as extension_main
from hermes_mordred.extension.__main__ import serve
from hermes_mordred.wizard.cli import _setup_subparser

_NO_AIOHTTP_IMPORT_PROBE = """\
import sys

sys.modules["aiohttp"] = None

import hermes_mordred.extension
from hermes_mordred.extension import pairing
from hermes_mordred.extension.__main__ import main

try:
    main(["--help"])
except SystemExit as exc:
    assert exc.code == 0
else:
    raise AssertionError("--help did not exit")

print(f"PAIRING={pairing.__name__}")
"""

_BROKEN_API_IMPORT_PROBE = """\
import contextlib
import importlib.util
import io
import sys


class BrokenApiFinder:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "hermes_mordred.extension.api":
            return importlib.util.spec_from_loader(fullname, self)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        raise ModuleNotFoundError(
            "No module named 'extension_internal_dependency'",
            name="extension_internal_dependency",
        )


sys.meta_path.insert(0, BrokenApiFinder())

from hermes_mordred.extension.__main__ import serve

stderr = io.StringIO()
try:
    with contextlib.redirect_stderr(stderr):
        serve()
except ModuleNotFoundError as exc:
    assert exc.name == "extension_internal_dependency"
else:
    raise AssertionError("API import failure was swallowed")

assert "extension` extra" not in stderr.getvalue()
"""


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _build_wizard_parser() -> argparse.ArgumentParser:
    """Build an isolated ``hermes mordred`` parser (mirrors
    ``tests/test_wizard_cli.py::_build_parser``)."""
    root = argparse.ArgumentParser(prog="hermes")
    sub = root.add_subparsers(dest="command")
    plugin_parser = sub.add_parser("mordred")
    _setup_subparser(plugin_parser)
    return root


def test_package_pairing_and_help_import_without_aiohttp() -> None:
    completed = subprocess.run(
        [sys.executable, "-c", _NO_AIOHTTP_IMPORT_PROBE],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert "ws://127.0.0.1:47711/ext" in completed.stdout
    assert "PAIRING=hermes_mordred.extension.pairing" in completed.stdout


def test_wizard_extension_serve_missing_extra(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from hermes_mordred.wizard._cli_parsers import _handle_extension_serve

    real_import_module = importlib.import_module

    def import_without_aiohttp(name: str, package: str | None = None):
        if name == "aiohttp":
            raise ModuleNotFoundError("No module named 'aiohttp'", name="aiohttp")
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", import_without_aiohttp)
    rc = _handle_extension_serve(argparse.Namespace(host="127.0.0.1", port=7788))
    assert rc == 2
    err = capsys.readouterr().err
    assert "extension` extra" in err
    assert "import failed:" not in err


def test_wizard_extension_serve_does_not_misclassify_launcher_import_bug(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from hermes_mordred.wizard._cli_parsers import _handle_extension_serve

    monkeypatch.setitem(sys.modules, "hermes_mordred.extension.__main__", None)
    with pytest.raises(ModuleNotFoundError):
        _handle_extension_serve(argparse.Namespace(host="127.0.0.1", port=7788))
    assert "extension` extra" not in capsys.readouterr().err


def test_serve_does_not_misclassify_api_internal_import_bug() -> None:
    completed = subprocess.run(
        [sys.executable, "-c", _BROKEN_API_IMPORT_PROBE],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr


def test_serve_opens_the_vault_through_the_gate_it_gives_the_server(tmp_path, monkeypatch) -> None:
    from hermes_mordred.extension import api as extension_api
    from hermes_mordred.keyvault import _runtime_env

    vault_root = tmp_path / "mordred" / "vault"
    vault_root.mkdir(parents=True)
    (vault_root / "manifest.1.mvmf").write_bytes(b"vault-present")
    monkeypatch.delenv("DISCORD_BOT_TOKEN", raising=False)
    calls: list[str] = []

    def inject(*, on_open: object = None) -> int:
        # The same unlock also preloads the browser trust state.
        assert on_open is extension_main._prime_trust
        calls.append("inject")
        monkeypatch.setenv("DISCORD_BOT_TOKEN", "from-vault")
        return 1

    class FakeServer:
        page_url = "http://127.0.0.1/private"

        def __init__(self, **kwargs: object) -> None:
            calls.append("server")
            self.vault_gate = kwargs["vault_gate"]

    def run_forever(server: FakeServer, _host: str, _port: int, _color: bool, gate: object) -> int:
        # The port is bound before the vault opens; the gate is the server's own.
        assert gate is server.vault_gate and not server.vault_gate.is_open()  # type: ignore[attr-defined]
        assert server.vault_gate.open_at_start() == "open"  # type: ignore[attr-defined]
        return 0

    monkeypatch.setattr(_runtime_env, "install_vault_env_decrypt", inject)
    monkeypatch.setattr(extension_api, "ExtensionAPIServer", FakeServer)
    monkeypatch.setattr(extension_main, "_resolve_chat_handler", lambda *_: None)
    monkeypatch.setattr(extension_main, "_run_forever", run_forever)

    assert serve(port=_free_port()) == 0
    assert calls == ["server", "inject"]
    assert os.environ["DISCORD_BOT_TOKEN"] == "from-vault"


def test_no_vault_launcher_evicts_ambient_memory_key(monkeypatch) -> None:
    from hermes_mordred.keyvault import _memory_key_holder, _runtime_env

    def must_not_run() -> int:
        raise AssertionError("no vault exists, so the runtime shim must not run")

    monkeypatch.setattr(_runtime_env, "install_vault_env_decrypt", must_not_run)
    monkeypatch.setenv(_memory_key_holder.MEMORY_KEY_ENV, "ambient-value")
    assert extension_main._load_vault_managed_environment() == 0
    assert _memory_key_holder.MEMORY_KEY_ENV not in os.environ
    assert _memory_key_holder.get_value() == "ambient-value"


def test_serve_stops_when_the_vault_cannot_be_trusted(tmp_path, monkeypatch, capsys) -> None:
    from hermes_mordred.keyvault import _runtime_env

    vault_root = tmp_path / "mordred" / "vault"
    vault_root.mkdir(parents=True)
    (vault_root / "manifest.1.mvmf").write_bytes(b"vault-present")

    def fail(**_kwargs: object) -> int:
        raise RuntimeError("sensitive backend detail")

    monkeypatch.setattr(_runtime_env, "install_vault_env_decrypt", fail)
    monkeypatch.setattr(extension_main, "_resolve_chat_handler", lambda *_: None)
    assert serve(port=_free_port()) == 1
    err = capsys.readouterr().err
    assert "could not load the vault-managed environment" in err
    assert "encryption status" in err
    assert "sensitive backend detail" not in err


def test_serve_keeps_serving_when_the_prompt_is_not_answered(tmp_path) -> None:
    """An unanswered Touch ID prompt (the helper's timeout) leaves a running, locked server."""
    port = _free_port()
    probe = (
        "import sys\n"
        "from hermes_mordred.extension import __main__ as m\n"
        "from hermes_mordred.keyvault._exceptions import WrapAuthCancelled\n"
        "def refused():\n"
        "    raise WrapAuthCancelled('prompt timed out')\n"
        "m._load_vault_managed_environment = refused\n"
        f"sys.exit(m.main(['--port', '{port}']))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", probe],
        env={**os.environ, "HERMES_HOME": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start listening within 10s")
        time.sleep(0.5)
        assert proc.poll() is None
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, out
    assert "vault locked" in out


def test_serve_rejects_non_loopback_host(capsys: pytest.CaptureFixture[str]) -> None:
    rc = serve(host="0.0.0.0", port=_free_port())
    assert rc == 2
    err = capsys.readouterr().err
    assert "refusing non-loopback" in err


def test_serve_port_in_use_returns_one(capsys: pytest.CaptureFixture[str]) -> None:
    port = _free_port()
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", port))
    blocker.listen(1)
    try:
        rc = serve(port=port)
    finally:
        blocker.close()

    assert rc == 1
    err = capsys.readouterr().err
    assert "already in use" in err
    assert "gateway" in err
    # Cause-neutral: names both plausible listeners rather than assuming a
    # gateway, and gives concrete next steps instead of just diagnosing.
    assert "extension serve" in err
    assert f"lsof -i :{port}" in err
    assert "--port" in err


@pytest.mark.parametrize("bad_port", [0, -1, 99999])
def test_serve_rejects_out_of_range_port(bad_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    # Without this guard, socket.bind() raises OverflowError — a raw
    # traceback instead of the documented one-line error.
    rc = serve(port=bad_port)
    assert rc == 2
    assert "1-65535" in capsys.readouterr().err


def test_serve_sigterm_clean_shutdown(tmp_path) -> None:
    """SIGTERM (systemd / `docker stop`) must exit 0 via server.stop(), like Ctrl+C.

    Also covers the startup banner and shutdown confirmation: this is the
    one lifecycle test that actually runs `serve()` start-to-finish (the
    other tests only exercise failure paths), so it is the only place that
    can observe the banner's ws:// / http:// lines and the final "Stopped."
    line printed after server.stop() completes.
    """
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "hermes_mordred.extension", "--port", str(port)],
        env={**os.environ, "HERMES_HOME": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start listening within 10s")
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, out
    assert f"ws://127.0.0.1:{port}/ext" in out
    assert f"http://127.0.0.1:{port}/" in out
    assert "Press Ctrl+C to stop." in out
    assert "Stopped." in out


def test_resolve_chat_handler_uses_gateway_runtime_when_present() -> None:
    # hermes-agent is a base dependency, so the repo venv always has the
    # gateway/run_agent modules — serve must wire the REAL agent handler,
    # not the stub (the stub silently drops E2E chat on the floor).
    from hermes_mordred.extension.__main__ import _resolve_chat_handler

    assert _resolve_chat_handler() is not None


def test_resolve_chat_handler_falls_back_to_stub_without_runtime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.util

    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, *args: object) -> object:
        if name in ("gateway", "run_agent"):
            return None
        return real_find_spec(name, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)
    from hermes_mordred.extension.__main__ import _resolve_chat_handler

    assert _resolve_chat_handler() is None


def test_wizard_extension_serve_parses_host_and_port() -> None:
    parser = _build_wizard_parser()
    ns = parser.parse_args(["mordred", "extension", "serve", "--port", "1234"])
    assert ns.port == 1234
    assert ns.host == "127.0.0.1"
    assert callable(ns.func)


def test_wizard_extension_serve_defaults() -> None:
    parser = _build_wizard_parser()
    ns = parser.parse_args(["mordred", "extension", "serve"])
    assert ns.port == 47711
    assert ns.host == "127.0.0.1"
