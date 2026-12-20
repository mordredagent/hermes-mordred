"""``python -m hermes_mordred.extension`` — run the browser-extension
WebSocket server (:mod:`hermes_mordred.extension.api`) in the foreground.

Serves ``ws://127.0.0.1:47711/ext`` (SPEC.ja.md §6). This is the one-command
launcher for operators who want the extension bridge running without a full
Hermes gateway process; ``hermes-mordred extension serve``
(``wizard/_cli_parsers.py``) wires the same :func:`serve` into the wizard CLI.

aiohttp is the server's only extra dependency (the ``extension`` optional-
dependencies group in ``pyproject.toml``). The extension package and this
launcher are both lazy, so help and argument parsing work without aiohttp.
:func:`serve` checks that dependency immediately before importing :mod:`.api`
and prints the install hint when it is absent.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import importlib
import logging
import signal
import sys
import threading
from collections.abc import Callable
from types import FrameType
from typing import TYPE_CHECKING, Any

from .._core import _term
from ..config import launchers

if TYPE_CHECKING:
    from .api import ExtensionAPIServer
    from .vault_gate import VaultGate

# Mirrors hermes_mordred.extension.api.DEFAULT_HOST / DEFAULT_PORT (protocol
# constants, SPEC.ja.md §6). Hardcoded rather than imported at module scope so
# importing *this* module never pulls in aiohttp — see the module docstring.
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 47711
# Winsock codes (errno on Windows): WSAEADDRINUSE, WSAEACCES.
_WSAEADDRINUSE = 10048
_WSAEACCES = 10013
# How long a stop waits for in-flight connections (an open extension
# WebSocket never finishes on its own) before they are cancelled. The
# listener is closed first, so the port is released at the start of the stop.
_STOP_GRACE_SECONDS = 3.0


def _load_vault_managed_environment() -> int:
    """Install the same sealed ``.env`` shim used by plugin discovery.

    The standalone launcher does not run ``mordred_keyvault.register()``.  A
    manifest pre-check keeps an extension-only install free of macOS Keychain
    dependencies when no vault exists, while any on-disk vault state takes the
    normal fail-closed runtime path. An ambient memory key is evicted before that
    pre-check, so a no-vault server does not keep it until plugin discovery.
    """

    from ..keyvault._identity import default_vault_root
    from ..keyvault._memory_key_holder import evict_ambient_memory_key

    evict_ambient_memory_key()
    if not any(default_vault_root().glob("manifest.*.mvmf")):
        return 0
    from ..keyvault._runtime_env import install_vault_env_decrypt

    return install_vault_env_decrypt(on_open=_prime_trust)


def _prime_trust(opened: Any, key_id: str) -> None:
    """Keep the browser trust state from the start-up unlock (see ``TrustStore.prime``)."""
    from . import trust

    try:
        trust.store().prime(opened, key_id)
    except Exception as exc:
        # The first connection then reads it on its own.
        logging.getLogger(__name__).warning("browser trust state not preloaded (%s)", type(exc).__name__)


def _resolve_chat_handler(large_local_model: Callable[[], Any] = lambda: None) -> Any:
    """Return the real gateway-agent chat handler when the Hermes runtime is
    importable, else ``None`` (server falls back to its built-in stub).

    ``large_local_model`` gives the chat the large local model and its on-demand
    server, shared with translation (:meth:`..recall.service.RecallService.large_local_model`).

    The PyPI ``hermes-agent`` package ships ``gateway`` / ``run_agent`` as
    top-level modules, so any correctly-installed plugin environment gets the
    real handler — the stub remains only for exotic installs without the
    runtime. ``find_spec`` probes without importing; the heavy imports happen
    lazily inside the handler on the first chat turn.
    """
    import importlib.util

    try:
        if importlib.util.find_spec("gateway") is None or importlib.util.find_spec("run_agent") is None:
            return None
        from .chat import make_gateway_chat_handler

        return make_gateway_chat_handler(None, large_local_model=large_local_model)
    except Exception as exc:
        # A broken runtime should degrade to the stub, but never silently:
        # without this line a real bug in chat.py would masquerade as a
        # missing-runtime install.
        logging.getLogger(__name__).warning("gateway chat handler unavailable, falling back to stub: %s", exc)
        return None


def _resolve_activity_receiver() -> Any:
    """The activity receiver for this profile, or ``None`` (every batch is refused).

    Imported lazily. A receiver that cannot be built (unreadable home, import
    or configuration failure) is logged and every ``activity_batch`` then
    answers ``activity_refused: store_unavailable``; the extension keeps
    serving. The receiver re-evaluates config and the protection gate per
    batch, so nothing here decides whether recording is allowed.
    """
    try:
        from .._core._home import hermes_home
        from ..activity.ingest import build_receiver
    except ImportError as exc:
        logging.getLogger(__name__).debug("activity receiver unavailable (%s)", type(exc).__name__)
        return None
    try:
        return build_receiver(hermes_home())
    except Exception as exc:
        logging.getLogger(__name__).warning("activity receiver unavailable (%s)", type(exc).__name__)
        return None


def _resolve_activity_max_batch_bytes() -> int:
    from .._core._home import hermes_home
    from .activity_api import resolve_max_batch_bytes

    return resolve_max_batch_bytes(hermes_home())


def serve(host: str = _DEFAULT_HOST, port: int = _DEFAULT_PORT) -> int:
    """Start the extension WebSocket server and block until interrupted.

    Returns a process exit code (never raises for the documented failure
    modes): ``2`` if the ``extension`` extra (aiohttp) isn't installed or
    ``port`` is out of range, ``1`` if the vault turned out not to be
    trustworthy (an unanswered Touch ID prompt is not that: the server keeps
    serving with the vault locked, see :mod:`.vault_gate`) or if binding
    ``host``:``port`` failed —
    already bound (either a stale ``extension serve`` from an earlier
    session or a running Hermes gateway already hosting the extension API),
    unresolvable host, or insufficient privileges — else ``0`` after a clean
    shutdown on Ctrl+C, SIGTERM or (Windows) Ctrl+Break. Shutdown closes the
    listener first and gives open connections a short grace period, so a
    connected extension cannot hold the process (or the port) open.
    """
    try:
        importlib.import_module("aiohttp")
    except ModuleNotFoundError as exc:
        # Catch only the absent optional dependency itself. A missing aiohttp
        # subdependency, or an ImportError in this launcher's own API module,
        # is a genuine broken installation/code path and must remain visible.
        if exc.name != "aiohttp":
            raise
        print(
            "error: the extension server needs the `extension` extra (aiohttp). "
            'Install it with `pip install "hermes-mordred[extension]"` or, inside '
            "this repo, `uv sync --extra extension`.",
            file=sys.stderr,
        )
        return 2

    from .api import ExtensionAPIServer, _is_loopback_host

    # argparse's type=int does no range check; out-of-range values would
    # otherwise surface as an OverflowError traceback from socket.bind().
    if not 0 < port <= 65535:
        print(f"error: port must be 1-65535 (got {port}).", file=sys.stderr)
        return 2

    # The wire protocol is localhost-only and carries no TLS. Refuse a
    # routable/wildcard bind instead of relying on a warning that can be missed.
    if not _is_loopback_host(host):
        print(
            f"error: refusing non-loopback extension API host {host!r}; the protocol is localhost-only and has no TLS.",
            file=sys.stderr,
        )
        return 2

    from .vault_gate import VaultGate

    # The vault opens after the port is bound (one Touch ID prompt, which also
    # covers the databases' key), so an unanswered prompt leaves a server that
    # says "locked" instead of none.
    gate = VaultGate(_open_vault_and_databases)

    # INFO so ExtensionAPIServer.start()'s "Mordred extension API on ws://..."
    # line reaches the console; this is a foreground/CLI launcher, not a
    # library import, so configuring the root logger here is appropriate.
    logging.basicConfig(level=logging.INFO)

    from ..recall.service import RecallService

    # One service, so the chat and translation share one on-demand large-model server.
    recall_service = RecallService()
    chat_handler = _resolve_chat_handler(recall_service.large_local_model)
    logging.getLogger(__name__).info(
        "chat handler: %s",
        "gateway agent (Hermes runtime found)" if chat_handler else "stub (Hermes runtime not importable)",
    )
    server = ExtensionAPIServer(
        host=host,
        port=port,
        chat_handler=chat_handler,
        recall_service=recall_service,
        activity_receiver=_resolve_activity_receiver(),
        activity_max_batch_bytes=_resolve_activity_max_batch_bytes(),
        vault_gate=gate,
    )
    color = _term.should_color(sys.stdout)
    return _run_forever(server, host, port, color, gate)


def _bind_failure(exc: OSError, host: str, port: int, *, platform: str = sys.platform) -> str:
    """One classified line (plus hints) for a refused bind; another port is never tried silently.

    ``port-in-use``: something already listens there. ``port-forbidden``: the
    port is reserved (a Windows excluded port range) or exclusively held, or
    privileged. ``bind-failed``: anything else (bad host, unavailable address).
    """
    windows = platform == "win32"
    if exc.errno in (errno.EADDRINUSE, _WSAEADDRINUSE):
        holder = (
            f"Run `Get-NetTCPConnection -LocalPort {port} -State Listen` (PowerShell) to see what's listening"
            if windows
            else f"Run `lsof -i :{port}` to see what's listening"
        )
        return (
            f"error: port {port} is already in use (port-in-use) — something is already "
            "listening there. Common causes: an `extension serve` process "
            "already running from an earlier session, or a full Hermes "
            "gateway already hosting the extension API (nothing to start "
            "in that case).\n"
            f"  {holder}, or pass --port to use a different one. No other port is tried."
        )
    if exc.errno in (errno.EACCES, _WSAEACCES):
        reserved = (
            " Windows may reserve it in an excluded port range "
            "(`netsh interface ipv4 show excludedportrange protocol=tcp`) or another process may hold it exclusively."
            if windows
            else ""
        )
        return (
            f"error: port {port} cannot be bound on {host} (port-forbidden).{reserved}\n"
            "  Pass --port to choose another port. No other port is tried."
        )
    return (
        f"error: could not bind {host}:{port} (bind-failed) — {exc}. Pass --port to change it; no other port is tried."
    )


def _threadsafe_stop(loop: asyncio.AbstractEventLoop, stop: asyncio.Event) -> Callable[[int, FrameType | None], None]:
    """A ``signal.signal`` handler that asks the loop to stop from whatever thread/frame it runs in.

    A late console event after the loop closed is ignored rather than raised.
    """

    def handler(signum: int, frame: FrameType | None) -> None:
        del signum, frame
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(stop.set)

    return handler


def _stop_signals() -> tuple[int, ...]:
    """Console signals routed through ``signal.signal`` when the loop has no ``add_signal_handler``.

    Windows' proactor loop raises ``NotImplementedError`` there. ``CTRL_BREAK_EVENT``
    arrives as ``SIGBREAK``, whose default action ends the process without
    ``server.stop()``. Ctrl-C keeps the ``KeyboardInterrupt`` path.
    """
    sigbreak = getattr(signal, "SIGBREAK", None)
    return (int(sigbreak),) if sigbreak is not None else ()


def _install_stop_handlers(loop: asyncio.AbstractEventLoop, stop: asyncio.Event) -> Callable[[], None]:
    """Route SIGTERM (POSIX) or SIGBREAK (Windows) to ``stop``; return the undo callable."""
    try:
        loop.add_signal_handler(signal.SIGTERM, stop.set)
    except (NotImplementedError, RuntimeError, ValueError):
        pass
    else:

        def remove() -> None:
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(signal.SIGTERM)

        return remove
    handler = _threadsafe_stop(loop, stop)
    previous: dict[int, Any] = {}
    for signum in _stop_signals():
        with contextlib.suppress(ValueError, OSError):  # e.g. not the main thread
            previous[signum] = signal.signal(signum, handler)

    def restore() -> None:
        for signum, old in previous.items():
            with contextlib.suppress(ValueError, OSError, TypeError):
                signal.signal(signum, old)

    return restore


async def _bounded_stop(server: ExtensionAPIServer, grace: float) -> None:
    """``server.stop()`` (listener first, then connections), cut off after ``grace`` seconds.

    aiohttp waits up to 60 s for every open handler; a connected extension's
    WebSocket handler only ends when the client leaves, so an unbounded stop
    could hang a Ctrl-C/Ctrl-Break/SIGTERM for most of a minute.
    """
    try:
        await asyncio.wait_for(server.stop(), timeout=grace)
    except TimeoutError:
        logging.getLogger(__name__).info("closing connections still open after %.0f s", grace)


async def _settled(starting: asyncio.Task[None], grace: float) -> None:
    """Let an interrupted ``server.start()`` finish (or cancel it after ``grace``) before the stop.

    Ctrl+C can land while the bind is still in flight. Stopping first would let
    the start task open its listener after ``server.stop()`` had nothing to close.
    """
    if not starting.done():
        await asyncio.wait({starting}, timeout=grace)
    if not starting.done():
        starting.cancel()
        await asyncio.wait({starting})
    if not starting.cancelled():
        starting.exception()  # retrieved: a bind that failed after Ctrl+C is not logged as never retrieved


def _cancel_remaining(loop: asyncio.AbstractEventLoop) -> None:
    """Cancel the connection handlers a bounded stop left behind, as ``asyncio.run`` would."""
    pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))


_VAULT_FATAL_MESSAGE = (
    "error: could not load the vault-managed environment; stopping. Run "
    "`hermes-mordred encryption status` and repair the env vault before retrying."
)


def _startup_window() -> Callable[[], None]:
    """One Touch ID for start-up's key uses (the vault, then the databases).

    Only for a home whose setup enrolled attended keys. Returns the closer;
    :func:`_open_vault_and_databases` calls it a minute after the vault opened,
    or at once when opening failed.
    """
    from .._core._home import hermes_home
    from ..keyvault import _presence

    home = hermes_home()
    if sys.platform != "darwin" or not _presence.operation_presence_configured(home):
        return lambda: None
    try:
        return _presence.open_window(home, "startup")
    except Exception:  # a window only saves prompts; never stop the server over one
        logging.getLogger(__name__).warning("start-up presence window not opened")
        return lambda: None


def _open_database_key() -> None:
    """Unwrap the databases' key now, inside start-up's window.

    The key is otherwise unwrapped at its first use (an import, a recall
    search), which can come after the window closed and would ask for Touch ID
    again. A failure is only logged: that first use asks, as before.
    """
    from .. import dbcrypt

    provider = dbcrypt._runtime._PROVIDER
    if provider is None or not provider.runtime_native:
        return
    try:
        provider()
    except Exception as exc:
        logging.getLogger(__name__).warning("database key not opened at start (%s)", type(exc).__name__)


def _open_vault_and_databases() -> int:
    """Open the vault, then the databases' key, under one Touch ID (the start-up window).

    The :class:`~.vault_gate.VaultGate` opener, so the start-up attempt and the
    extension's unlock button take the same path. On success the window stays
    open for anything else start-up opens soon after, then ends; on any failure
    (a refused or unanswered prompt included) it ends at once, and the
    databases' key is not asked for: that would raise a second prompt right
    after the user dismissed the first.
    """
    from ..keyvault._presence import OPERATION_SECONDS

    close = _startup_window()
    try:
        count = _load_vault_managed_environment()
        _open_database_key()
    except BaseException:
        close()
        raise
    closer = threading.Timer(OPERATION_SECONDS["startup"], close)
    closer.daemon = True
    closer.start()
    return count


def _open_vault_in_background(gate: VaultGate) -> None:
    """The start-up unlock, off the event loop. A daemon thread: a stop while the
    Touch ID prompt is still open must not wait for the helper's timeout. A fatal
    vault has already stopped the server (``VaultGate.on_fatal``)."""
    from .vault_gate import VaultFatal

    def run() -> None:
        with contextlib.suppress(VaultFatal):
            gate.open_at_start()

    threading.Thread(target=run, name="vault-open", daemon=True).start()


def _run_forever(server: ExtensionAPIServer, host: str, port: int, color: bool, gate: VaultGate | None = None) -> int:
    """Own the event loop for the life of the server: bind, print the startup
    banner, block until interrupted, then shut down cleanly.

    Returns ``1`` if binding failed (EADDRINUSE or another OSError), else
    ``0`` after a clean shutdown on Ctrl+C, SIGTERM or (Windows) Ctrl+Break —
    the exit code :func:`serve` passes straight through to its caller."""
    # A manually managed loop (vs. asyncio.run) so the EADDRINUSE / Ctrl+C
    # paths below can each call `server.stop()` deterministically on the same
    # loop before it closes, instead of relying on asyncio.run()'s implicit
    # task-cancellation cleanup.
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        # systemd / `docker stop` / plain `kill` send SIGTERM; route it through
        # the same clean shutdown as Ctrl+C so supervisors see exit 0 rather
        # than an abrupt signal death. Windows has no add_signal_handler on the
        # proactor loop: Ctrl+Break (SIGBREAK) goes through signal.signal and
        # loop.call_soon_threadsafe instead. Installed BEFORE binding: a
        # supervisor (or the shutdown test) may signal as soon as the port
        # accepts, which happens inside server.start().
        stop = asyncio.Event()
        restore_signals = _install_stop_handlers(loop, stop)
        # A vault that cannot be trusted stops the server: secret-provisioning
        # errors can name vault paths or native details, so the line stays
        # content-free; ``encryption status`` supplies the actionable state.
        fatal = threading.Event()
        bind_error: OSError | None = None
        # Only a requested stop (the wait ended, or Ctrl+C) is reported as "Stopped.":
        # neither a bind failure nor an unexpected error from the start-up is.
        stopped_cleanly = False
        starting = loop.create_task(server.start())
        # ONE try from the bind to the stop wait. Ctrl+C is a KeyboardInterrupt
        # raised wherever the main thread happens to be, and the port accepts
        # from inside server.start(): the vault start-up and the banner below
        # are as interruptible as the wait itself, and must stop the same way.
        try:
            try:
                loop.run_until_complete(starting)
            except OSError as exc:
                # gaierror (bad --host) and PermissionError (privileged port) are
                # OSError subclasses — every bind failure gets the same one-line
                # error UX instead of a traceback.
                bind_error = exc
            else:
                if gate is not None:

                    def on_fatal() -> None:
                        fatal.set()
                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(stop.set)

                    gate.on_fatal(on_fatal)
                    _open_vault_in_background(gate)

                # Additive user-facing signal that the server is up. The INFO log
                # line from ExtensionAPIServer.start() ("Mordred extension API on
                # ws://...") is for log consumers; this print is for a human
                # watching the foreground terminal, so it stays even if logging is
                # configured away. should_color() already accounts for a non-tty
                # stdout (piped/redirected), so this degrades to plain text there.
                print()
                print(_term.heading("Mordred Extension server", enabled=color))
                print()
                print(f"WebSocket:  ws://{host}:{port}/ext")
                print(f"Web page:   {server.page_url}")
                print("            (private launch URL; do not share)")
                print()
                print("Press Ctrl+C to stop." if sys.platform != "win32" else "Press Ctrl+C (or Ctrl+Break) to stop.")

                loop.run_until_complete(stop.wait())
                stopped_cleanly = True
        except KeyboardInterrupt:
            stopped_cleanly = True
        finally:
            restore_signals()
            loop.run_until_complete(_settled(starting, _STOP_GRACE_SECONDS))
            loop.run_until_complete(_bounded_stop(server, _STOP_GRACE_SECONDS))
            _cancel_remaining(loop)
            if stopped_cleanly:
                print("Stopped.")
        if bind_error is not None:
            print(_bind_failure(bind_error, host, port), file=sys.stderr)
            return 1
        if fatal.is_set():
            print(_VAULT_FATAL_MESSAGE, file=sys.stderr)
            return 1
        return 0
    finally:
        loop.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m hermes_mordred.extension",
        description="Run the Mordred browser-extension WebSocket server (ws://127.0.0.1:47711/ext) in the foreground.",
    )
    parser.add_argument(
        "--host",
        default=_DEFAULT_HOST,
        help=f"Loopback bind host (default: {_DEFAULT_HOST}; non-loopback values are refused)",
    )
    parser.add_argument("--port", type=int, default=_DEFAULT_PORT, help=f"Bind port (default: {_DEFAULT_PORT})")
    args = parser.parse_args(argv)
    sys.path.extend(launchers.restore_agent_pythonpath())
    return serve(host=args.host, port=args.port)


if __name__ == "__main__":
    raise SystemExit(main())
