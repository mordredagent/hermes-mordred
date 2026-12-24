"""The browser's native-messaging host: how the Mordred extension finds and enrolls with this Mac.

The installer registers ``com.mordred.hermes_mordred`` with each Chromium
browser it finds (Brave, Chrome). Its manifest names the only extension IDs the
browser lets launch it, so only the Mordred extension can reach it. The host
answers four questions:

- ``discover``: the extension server's address (its port is chosen at install
  time, so the extension never asks the user for it), whether the server
  runs when this host can control it, and whether this host can open the
  uninstall;
- ``attest``: a ticket for one pending approval. The extension server accepts
  a new browser only with a ticket for that connection's check code, so another
  program (another extension, or a process on the Mac that forges an
  extension's ``Origin``) cannot raise the Touch ID approval by itself;
- ``control``: start, restart or stop the server and the small model, when they
  run as this home's login services (:mod:`.server_control`) and this home has
  a list of allowed extension IDs;
- ``open_uninstall``: open Terminal at ``hermes-mordred uninstall``, for a Mac
  package install with that list (:mod:`.uninstall_terminal`).

The ticket is an HMAC under a per-home secret (``mordred/native-host.key``,
mode 0600) over the calling extension's origin and the check code. The host
issues it only when its parent process is a browser signed by a known team and
the browser named an allowed extension. A program running as the same user can
still read that file: the ticket keeps other extensions and web pages out and
makes local programs work for it, it is not a boundary against malware that
already runs as the user.

Messages are the browser's native-messaging frames: a 4-byte native-endian
length, then UTF-8 JSON.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Final

from ..keyvault._storage import atomic_write

if TYPE_CHECKING:
    from . import launch_agent, uninstall_terminal

HOST_NAME: Final = "com.mordred.hermes_mordred"
#: The Chrome Web Store ID of the Mordred extension (from its manifest key).
STORE_EXTENSION_ID: Final = "hjdjaknfdfcmlndipbcoflplecpofdbl"
_IDS_FILE: Final = "extension-ids"
_SECRET_FILE: Final = "native-host.key"  # noqa: S105 - a file name, not a secret
_ENDPOINT_FILE: Final = "extension-endpoint.json"
_TICKET_CONTEXT: Final = b"mordred-native-attest-v1\n"
_MAX_MESSAGE: Final = 64 * 1024

#: Browsers whose native-messaging hosts this installs, by their per-user folder,
#: and the code-signing team each must be signed by (measured with codesign).
BROWSERS: Final[Mapping[str, tuple[str, str]]] = {
    "Brave": ("BraveSoftware/Brave-Browser", "KL8N8XSYF4"),
    "Chrome": ("Google/Chrome", "EQHXZ8M8AV"),
}


def _state(home: Path) -> Path:
    return home / "mordred"


# --- the allowed extensions ---------------------------------------------------------------


def _valid_id(extension_id: str) -> bool:
    return len(extension_id) == 32 and all("a" <= c <= "p" for c in extension_id)


def allowed_extension_ids(home: Path) -> frozenset[str] | None:
    """The extension IDs this home accepts; ``None`` when none were set (any extension, as before)."""
    try:
        text = (_state(home) / _IDS_FILE).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    return frozenset(line.strip() for line in text.splitlines() if _valid_id(line.strip()))


def allow_extension_ids(home: Path, extension_ids: Iterable[str]) -> frozenset[str]:
    """Add IDs to the allowed list (written 0600); returns the whole list."""
    wanted = set(allowed_extension_ids(home) or ())
    for extension_id in extension_ids:
        if not _valid_id(extension_id):
            raise ValueError(f"not an extension ID: {extension_id!r}")
        wanted.add(extension_id)
    _write_private(_state(home) / _IDS_FILE, "".join(f"{i}\n" for i in sorted(wanted)).encode())
    return frozenset(wanted)


def extension_id_of(origin: str | None) -> str | None:
    """``chrome-extension://<id>/`` (as a browser names it) → ``<id>``; ``None`` otherwise."""
    if not origin or not origin.startswith("chrome-extension://"):
        return None
    extension_id = origin[len("chrome-extension://") :].rstrip("/")
    return extension_id if _valid_id(extension_id) else None


# --- the secret and tickets ---------------------------------------------------------------


def _write_private(path: Path, data: bytes) -> None:
    """0600 atomic write, delegated to the keyvault's canonical helper.

    The ticket secret lives here, so these files get the same guarantees as
    the extension's own state (:func:`.pairing._write_private`): unpredictable
    tmp name, ``O_EXCL | O_NOFOLLOW`` (no symlink follow or pre-planted tmp),
    every byte written, fsync of the tmp file and the parent directory, tmp
    cleanup on failure. An existing file must be a regular 0600 file, never a
    symbolic link."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write(path, data)


def ensure_secret(home: Path) -> None:
    """Create this home's ticket secret once (32 random bytes, 0600)."""
    path = _state(home) / _SECRET_FILE
    if not path.exists():
        _write_private(path, secrets.token_bytes(32))


def read_secret(home: Path) -> bytes | None:
    """The ticket secret, or ``None`` when this home has no native host (tickets not required)."""
    path = _state(home) / _SECRET_FILE
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))  # Windows has no O_NOFOLLOW
    except FileNotFoundError:
        return None
    try:
        data = os.read(fd, 64)
    finally:
        os.close(fd)
    if len(data) != 32:
        raise ValueError("the native host secret is damaged")
    return data


def ticket(secret: bytes, extension_id: str, code: str) -> str:
    mac = hmac.new(secret, _TICKET_CONTEXT + f"{extension_id}\n{code}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def ticket_valid(secret: bytes, extension_id: str, code: str, presented: object) -> bool:
    return isinstance(presented, str) and hmac.compare_digest(ticket(secret, extension_id, code), presented)


# --- the endpoint ---------------------------------------------------------------------------


def write_endpoint(home: Path, host: str, port: int) -> None:
    """Record where ``extension serve`` listens (``extension agent install`` calls this)."""
    data = json.dumps({"url": f"ws://{host}:{port}/ext"}, sort_keys=True).encode()
    _write_private(_state(home) / _ENDPOINT_FILE, data)


def read_endpoint(home: Path) -> str | None:
    try:
        url = json.loads((_state(home) / _ENDPOINT_FILE).read_text(encoding="utf-8")).get("url")
    except (FileNotFoundError, ValueError, AttributeError):
        return None
    return url if isinstance(url, str) and url.startswith("ws://127.0.0.1:") else None


# --- registration ---------------------------------------------------------------------------


def manifest(executable: Path, extension_ids: Iterable[str]) -> dict[str, Any]:
    return {
        "name": HOST_NAME,
        "description": "Mordred: connects the Mordred extension to this Mac",
        "path": str(executable),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{i}/" for i in sorted(extension_ids)],
    }


def install(
    home: Path, launcher: Path, *, support: Path | None = None, uninstall_command: Path | None = None
) -> list[Path]:
    """Write the host's start script and register it with each installed browser.

    ``launcher`` is this home's ``hermes-mordred`` command. ``uninstall_command``
    is the command whose ``uninstall`` the extension may open in Terminal; without
    one, a script an earlier run wrote for it is removed. Returns the browser
    manifests written (none when no supported browser is installed yet).
    """
    ids = allowed_extension_ids(home) or allow_extension_ids(home, [STORE_EXTENSION_ID])
    ensure_secret(home)
    script = home / "bin" / "mordred-native-host"
    script.parent.mkdir(parents=True, exist_ok=True)
    # The browser starts the host with its own environment: name this home here.
    script.write_text(
        f'#!/bin/sh\nHERMES_HOME="{home}"\nexport HERMES_HOME\nexec "{launcher}" extension native-host "$@"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    root = support if support is not None else Path.home() / "Library" / "Application Support"
    written = []
    for folder, _team in BROWSERS.values():
        browser = root / folder
        if not browser.is_dir():
            continue
        target = browser / "NativeMessagingHosts" / f"{HOST_NAME}.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(manifest(script, ids), indent=2) + "\n", encoding="utf-8")
        written.append(target)
    _set_uninstall_script(home, uninstall_command)
    return written


def _set_uninstall_script(home: Path, command: Path | None) -> None:
    """Write or remove the uninstall script; a failure costs the extension that button, not the registration."""
    from . import uninstall_terminal

    try:
        if command is None:
            uninstall_terminal.remove_script(home)
            return
        uninstall_terminal.write_script(home, command)
        problem = uninstall_terminal.refusal(home)
    except OSError as exc:
        problem = f"{uninstall_terminal.script_path(home)}: {exc.strerror or exc}"
    if problem is not None:
        print(f"warning: the extension cannot offer the uninstall: {problem}", file=sys.stderr)


def _manifest_owner(path: Path) -> str | None:
    """The start script a browser manifest names, or ``None`` when it is not a Mordred host manifest."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # an untrusted file: deeply nested JSON raises RecursionError, not only ValueError
        return None
    if not isinstance(data, dict) or data.get("name") != HOST_NAME:
        return None
    owner = data.get("path")
    return owner if isinstance(owner, str) else None


def _same_script(owner: str, script: Path) -> bool:
    """Whether a manifest's ``path`` names ``script``, as written or through linked folders."""
    if owner == str(script):
        return True
    try:
        return Path(owner).is_absolute() and Path(owner).resolve() == script.resolve()
    except (OSError, RuntimeError):
        return False


def plan_uninstall(home: Path, *, support: Path | None = None) -> tuple[list[Path], list[tuple[Path, str]]]:
    """The browser manifests :func:`uninstall` removes for this home, and those it keeps (with the reason).

    Read-only. A browser has one ``com.mordred.hermes_mordred`` manifest, which
    another Mordred home may own: only a regular file that names this home's start
    script is this home's.
    """
    script = home / "bin" / "mordred-native-host"
    root = support if support is not None else Path.home() / "Library" / "Application Support"
    owned: list[Path] = []
    kept: list[tuple[Path, str]] = []
    for folder, _team in BROWSERS.values():
        target = root / folder / "NativeMessagingHosts" / f"{HOST_NAME}.json"
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink() or not target.is_file():
            kept.append((target, "not a regular file"))
            continue
        owner = _manifest_owner(target)
        if owner is None:
            kept.append((target, "not a Mordred native host manifest"))
        elif not _same_script(owner, script):
            kept.append((target, f"belongs to another Mordred home ({owner})"))
        else:
            owned.append(target)
    return owned, kept


def uninstall(home: Path, *, support: Path | None = None) -> tuple[list[Path], list[tuple[Path, str]]]:
    """Remove this home's registration from each browser, its start script and its uninstall script.

    Removes what :func:`plan_uninstall` finds owned. Returns the manifests
    removed and those kept, each with the reason.
    """
    from . import uninstall_terminal

    owned, kept = plan_uninstall(home, support=support)
    removed: list[Path] = []
    for target in owned:
        target.unlink()
        removed.append(target)
    script = home / "bin" / "mordred-native-host"
    if script.is_file() and not script.is_symlink():
        script.unlink()
    uninstall_terminal.remove_script(home)
    return removed, kept


# --- the host itself ------------------------------------------------------------------------


def _parent_is_browser(pid: int) -> bool:
    """Whether ``pid`` runs code signed by one of :data:`BROWSERS`' teams (checked live by codesign)."""
    for _folder, team in BROWSERS.values():
        requirement = f'=anchor apple generic and certificate leaf[subject.OU] = "{team}"'
        result = subprocess.run(  # noqa: S603 - fixed argv
            ["/usr/bin/codesign", "--verify", "-R", requirement, str(pid)],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if result.returncode == 0:
            return True
    return False


def _read_message(stream: IO[bytes]) -> dict[str, Any] | None:
    header = stream.read(4)
    if len(header) < 4:
        return None
    (size,) = struct.unpack("=I", header)
    if size > _MAX_MESSAGE:
        raise ValueError("message too large")
    message = json.loads(stream.read(size).decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("message is not an object")
    return message


def _write_message(stream: IO[bytes], message: Mapping[str, Any]) -> None:
    data = json.dumps(message).encode("utf-8")
    stream.write(struct.pack("=I", len(data)) + data)
    stream.flush()


def _discover(
    home: Path, *, controllable: bool, agents_dir: Path | None, run: launch_agent.Runner | None
) -> dict[str, Any]:
    """The server's address and, when ``controllable``, whether it runs and which uninstall can be opened."""
    url = read_endpoint(home)
    if not url:
        return {"ok": False, "error": "server_not_installed"}
    reply: dict[str, Any] = {"ok": True, "url": url}
    if controllable:
        from . import server_control, uninstall_terminal

        state = server_control.server_state(home, agents_dir=agents_dir, run=run)
        if state is not None:
            reply["control"] = {"server": state}
        kind = uninstall_terminal.offered(home)
        if kind is not None:
            reply["uninstall"] = {"kind": kind}
    return reply


def answer(
    message: Mapping[str, Any],
    *,
    home: Path,
    extension_id: str | None,
    parent_ok: bool,
    agents_dir: Path | None = None,
    run: launch_agent.Runner | None = None,
    open_run: uninstall_terminal.OpenRunner | None = None,
) -> dict[str, Any]:
    """The reply to one message from the extension named by ``extension_id``."""
    allowed = allowed_extension_ids(home)
    if extension_id is None or (allowed is not None and extension_id not in allowed):
        return {"ok": False, "error": "extension_not_allowed"}
    if not parent_ok:
        return {"ok": False, "error": "browser_not_verified"}
    kind = message.get("type")
    if kind == "discover":
        # Without the ID list ``control`` and ``open_uninstall`` are refused, so they are not offered either.
        return _discover(home, controllable=allowed is not None, agents_dir=agents_dir, run=run)
    if kind in ("control", "open_uninstall") and allowed is None:
        return {"ok": False, "error": "extension_not_allowed"}
    if kind == "control":
        from . import server_control

        return server_control.control(home, message.get("action"), agents_dir=agents_dir, run=run)
    if kind == "open_uninstall":
        from . import uninstall_terminal

        return uninstall_terminal.open_terminal(home, run=open_run)
    if kind == "attest":
        code = message.get("code")
        secret = read_secret(home)
        if not isinstance(code, str) or not code or len(code) > 16:
            return {"ok": False, "error": "invalid_request"}
        if secret is None:
            return {"ok": False, "error": "server_not_installed"}
        return {"ok": True, "ticket": ticket(secret, extension_id, code)}
    return {"ok": False, "error": "invalid_request"}


def main(argv: list[str]) -> int:
    """Serve one browser connection: the browser passes the calling extension's origin first."""
    from .._core._home import hermes_home

    # Only native-messaging frames may reach the browser: anything else printed
    # while running (warnings, logging) goes to stderr instead.
    out = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    home = Path(hermes_home())
    extension_id = extension_id_of(argv[0] if argv else None)
    parent_ok = sys.platform == "darwin" and _parent_is_browser(os.getppid())
    try:
        while (message := _read_message(sys.stdin.buffer)) is not None:
            _write_message(out, answer(message, home=home, extension_id=extension_id, parent_ok=parent_ok))
    except (ValueError, OSError) as exc:
        print(f"mordred native host: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0
