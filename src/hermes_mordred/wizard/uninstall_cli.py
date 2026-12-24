"""``hermes-mordred uninstall`` -- remove Mordred and hand Hermes its files back.

Removing the package alone can leave Hermes unable to start or unable to read
its own files: with at-rest encryption on, ``.env`` / ``config.yaml`` live only
in Mordred's vault and ``memories/*.md`` are sealed, and nothing but Mordred can
open them. This command undoes the install in a safe order, printing the whole
plan first and asking once (``--yes`` skips the question):

a. **Restore plaintext.** Every encryption target that is on is turned off with
   the synchronous database conversion and reversible ``encryption disable``
   engines (databases, config, memory, then env), sharing one :class:`._flow_session.FlowSession` so the vault is
   unlocked at most once. If the device key cannot open the vault the recovery
   passphrase is offered instead. If any target cannot be restored the command
   stops *before removing anything* and says why. Before step b, source/helper
   removal gets a fresh database inventory check. With ``--purge-data``, native
   sources and their vault are removed under exclusion/custody at this point,
   reusing the authenticated handle, so a refusal preserves the installation.
b. **Give Hermes its config back.** The Hermes Desktop page is removed, and
   Mordred's entries leave ``config.yaml`` (plugin names, ``plugins.mordred_*``,
   the legacy memory flag -- a timestamped backup is kept) and ``.env``
   (``HERMES_MEMORY_KEY``, ``MORDRED_*`` -- saved under ``<home>/mordred``).
   See :mod:`._uninstall_config`.
c. **Launchers.** The ``hermes-mordred`` launcher the installer wrote is removed
   (only with the installer's marker, or a symlink to the uninstalled console
   script). The native helpers in ``~/.local/bin`` are removed only with
   ``--remove-helper`` / ``--purge-data`` and only when Mordred built them.
e. **Data.** Kept by default and listed with its location. ``--purge-data``
   (after a typed confirmation that ``--yes`` does not skip) completes the
   guarded source-removal phase after restore, then removes neighboring
   ``<home>/mordred`` and ``<home>/extension`` data, retaining the database lock.
d. **The package.** ``uv pip uninstall`` in Hermes's environment, last, because
   this very command usually runs from that environment.

A Mordred.pkg folder (see :mod:`._uninstall_standalone`) is removed completely
instead: all data is deleted as with ``--erase-encrypted``, this folder's
services are stopped first, and after the guarded steps above the command,
login services, browser registrations, backup file and the folder itself go.

Every step is idempotent: a second run finds nothing left and changes nothing.
``--dry-run`` prints the plan and changes nothing at all.

On Windows the restore is the proof-bound memory disable only, ``--purge-data``
purges only the memory custody key -- right after the restore, before step b --
and reports everything else it keeps (no recursive removal), and
``--erase-encrypted`` refuses; see :mod:`._uninstall_windows`.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import functools
import os
import shutil
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from ..extension.server_control import LOCK_FILE as SERVER_CONTROL_LOCK
from ..extension.server_control import ControlError, one_at_a_time
from ..keyvault._anchor_keychain import DEFAULT_SERVICE, HELPER_SERVICE
from ..keyvault._uninstall_authority import UninstallAuthorization
from . import _term, _uninstall_databases, _uninstall_standalone, _uninstall_windows
from ._uninstall_config import (
    ConfigCleanup,
    EnvCleanup,
    apply_config_cleanup,
    apply_env_cleanup,
    plan_config_cleanup,
    plan_env_cleanup,
)
from ._uninstall_hermes_env import (
    HelperFinding,
    HermesEnv,
    LauncherFinding,
    Runner,
    Which,
    classify_helpers,
    classify_launchers,
    default_runner,
    detect_hermes_env,
)

if TYPE_CHECKING:
    from .._core._database_lifecycle import ExclusiveLease
    from ..keyvault._runtime_probe import GatewayRuntime
    from ..keyvault.anchor import AnchorStore
    from ..keyvault.wrap import NativeBackend
    from ._flow_session import FlowSession
    from .configure import PromptIO

__all__ = ["UninstallContext", "UninstallOptions", "UninstallPlan", "build_plan", "cli_uninstall", "run_uninstall"]

#: What the operator types to confirm ``--purge-data``.
PURGE_PHRASE = "delete my data"

#: Keychain services that may hold the vault's anchor item: the helper-owned
#: one and the legacy one. ``resolve_store(...).delete`` removes both.
_ANCHOR_SERVICES = (HELPER_SERVICE, DEFAULT_SERVICE)

#: Lock files in ``<home>/mordred``: coordination files, not user data. Each
#: pathname must keep its inode even after the uninstall releases the lock.
_LOCK_NAMES = ("db-encryption.lock", SERVER_CONTROL_LOCK)

#: Human descriptions of what lives under ``<home>/mordred``.
_DATA_DESCRIPTIONS: dict[str, str] = {
    "vault": "encrypted file vault (vault copies of .env / config.yaml)",
    "keyvault": "keyvault: hardware-wrapped keys and envelopes (wallet / API secrets)",
    "telegram": "Telegram archive and sealed credentials",
    "policy.json": "Mordred policy snapshot",
    "credentials": "network settings (non-secret references)",
    "tor-data": "Tor state",
    "uninstall": "lines this command moved out of .env",
    "windows-custody.json": "Windows CNG custody ownership manifest",
    "memory-key.wrapped": "hardware-wrapped memory key",
    "memory-vault.marker": "memory encryption opt-in marker",
    "memory-vault.optout": "memory encryption opt-out marker",
    "pinned-hermes": "marker: the Mac installer pinned this home's Hermes",
}


@dataclass(frozen=True)
class UninstallOptions:
    dry_run: bool = False
    yes: bool = False
    purge_data: bool = False
    remove_helper: bool = False
    #: Delete encrypted data as it is instead of decrypting it back (implies ``purge_data``).
    erase_encrypted: bool = False
    #: Mordred.pkg folder: keep the keyvault backup file instead of deleting it.
    keep_backup_file: bool = False


@dataclass
class UninstallContext:
    """Paths and injectable collaborators (tests replace every side effect)."""

    home: Path
    vault_root: Path
    user_home: Path
    platform: str = sys.platform
    backend: NativeBackend | None = None
    store: AnchorStore | None = None
    prompt_io: PromptIO | None = None
    which: Which = shutil.which
    runner: Runner = default_runner
    stamp: str = field(default_factory=lambda: datetime.now().strftime("%Y%m%d-%H%M%S"))
    interactive: bool = field(default_factory=lambda: sys.stdin.isatty())
    #: ``() -> rc``: revoke the Telegram session and forget its credentials.
    telegram_forget: Callable[[], int] | None = None
    #: ``(home) -> rc``: destroy the keyvault (native keys + directory).
    keyvault_reset: Callable[[Path], int] | None = None
    #: ``(home) -> [description]``: running Hermes gateways (diagnostic).
    gateways: Callable[[Path], list[str]] | None = None
    #: Remove a Mordred.pkg folder completely when ``home`` is one. Only the
    #: ``uninstall`` command sets it; other callers (the Hermes Desktop page) keep
    #: the ordinary uninstall.
    mac_package: bool = False
    #: ``(argv) -> rc``: run one command as administrator (``sudo`` at the terminal).
    elevate: Callable[[Sequence[str]], int] = _uninstall_standalone.default_elevate
    #: ``(path) -> rc``: delete a Mordred.pkg folder as a whole.
    remove_tree: Callable[[Path], int] = _uninstall_standalone.default_remove_tree
    #: ``(pid, signal)``: stop one of the folder's model servers.
    kill: Callable[[int, int], None] = os.kill
    sleep: Callable[[float], None] = time.sleep
    #: Where ``/Library`` is looked up (tests point it at a scratch folder).
    system_root: Path = Path("/")
    #: Set just before the Mordred.pkg folder, which holds this very interpreter, is
    #: deleted: the process must then exit at once, whether or not the deletion completed.
    home_removed: bool = False


@dataclass(frozen=True)
class Restore:
    target: str
    detail: str
    #: Whether restoring the target requires plaintext or a key held in the vault.
    needs_vault: bool
    erase_detail: str | None = None


@dataclass
class UninstallPlan:
    restores: list[Restore]
    config: ConfigCleanup
    env: EnvCleanup
    desktop_page: Path | None
    launchers: list[LauncherFinding]
    helpers: list[HelperFinding]
    hermes_env: HermesEnv
    data: list[tuple[Path, str]]
    device_keys: list[str]
    telegram_configured: bool
    #: Empty lock files Mordred's writers left next to Hermes's files.
    leftovers: list[Path] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: Windows: what --purge-data does there (memory custody only; the rest is kept).
    windows_purge: list[str] | None = None
    profiles: list[tuple[UninstallContext, UninstallPlan]] = field(default_factory=list)
    #: A Mordred.pkg folder: what is removed outside the guarded steps (step 6).
    standalone: _uninstall_standalone.StandalonePlan | None = None
    database_observation: object = None
    file_observation: object = None
    profile_observation: object = None
    erase_files: dict[Path, tuple[int, int, int, int, int, int]] = field(default_factory=dict)

    @property
    def nothing_to_do(self) -> bool:
        return not (
            any(plan.nothing_to_do is False for _, plan in self.profiles)
            or self.restores
            or self.config.changed
            or self.env.names
            or self.desktop_page
            or self.leftovers
            or any(item.remove for item in self.launchers)
            or self.hermes_env.installed
            or self.standalone is not None
        )


# -----------------------------------------------------------------------------
# Plan (read-only)
# -----------------------------------------------------------------------------
def _restores(ctx: UninstallContext, *, purge_data: bool = False) -> list[Restore]:
    if ctx.platform == "win32":
        return _uninstall_windows.restores(ctx.home, purge_data=purge_data)
    from ..keyvault._config_bootstrap import _marker_path
    from ..keyvault._memory_hook import memory_marker_path
    from ..keyvault._runtime_env import _env_optout_marker_path
    from . import encryption_cli, memory_cli

    home = ctx.home
    out: list[Restore] = []
    if _uninstall_databases.needed(home):
        out.append(
            Restore(
                "databases",
                _uninstall_databases.detail(home),
                _uninstall_databases.needs_vault(ctx),
                _uninstall_databases.detail(home, erase=True),
            )
        )
    if _marker_path(home).exists():
        sealed_away = not (home / "config.yaml").exists()
        detail = "vault-managed" + ("; the plaintext is sealed away and will be decrypted back" if sealed_away else "")
        out.append(Restore("config", detail, sealed_away))
    sealed = memory_cli._sealed_memory_files(home)
    if memory_marker_path(home).exists() or sealed:
        from ..keyvault._memory_key import memory_key_path

        tpm_memory = ctx.platform == "linux" or memory_key_path(home).exists()
        out.append(
            Restore(
                "memory", f"{len(sealed)} sealed memory file(s) will be decrypted back", bool(sealed) and not tpm_memory
            )
        )
    enrolled = ".env" in encryption_cli._enrolled_names(ctx.vault_root)
    plaintext = (home / ".env").exists()
    if enrolled and (not plaintext or not _env_optout_marker_path(home).exists()):
        detail = "vault-managed" + ("; the plaintext will be decrypted back from the vault" if not plaintext else "")
        out.append(Restore("env", detail, not plaintext))
    return out


def _data_inventory(ctx: UninstallContext) -> list[tuple[Path, str]]:
    data: list[tuple[Path, str]] = []
    mordred = ctx.home / "mordred"
    if mordred.is_dir():
        for child in sorted(mordred.iterdir()):
            name = child.name
            if name.startswith(".") or name in _LOCK_NAMES:
                continue  # coordination files are not retained user data
            description = "audit log" if name.startswith("audit.log") else _DATA_DESCRIPTIONS.get(name, "Mordred state")
            data.append((child, description))
    extension = ctx.home / "extension"
    if extension.is_dir():
        data.append((extension, "browser-extension pairing, history and wallet settings"))
    for name in (".env.vault-purged", ".env.reseal.tmp"):
        if (ctx.home / name).exists():
            data.append((ctx.home / name, "a plaintext .env copy an earlier Mordred command left"))
    for backup in sorted(ctx.home.glob("config.yaml.mordred-uninstall-*.bak")):
        data.append((backup, "config.yaml backup from an earlier uninstall run"))
    return data


def _leftover_locks(home: Path) -> list[Path]:
    """``<home>/.env.lock`` -- the empty lock file Mordred's ``.env`` writer creates.

    Hermes itself does not use it; only an empty regular file is touched.
    """
    lock = home / ".env.lock"
    try:
        if lock.is_file() and not lock.is_symlink() and lock.stat().st_size == 0:
            return [lock]
    except OSError:
        pass
    return []


def _device_keys(ctx: UninstallContext, telegram_configured: bool) -> list[str]:
    if ctx.platform == "win32":
        return _uninstall_windows.device_keys(ctx.home, ctx.vault_root)
    from ..keyvault._identity import vault_identity

    keys: list[str] = []
    if ctx.vault_root.exists():
        label = vault_identity(ctx.vault_root)
        keys.append(
            f"vault device key {label}: a Secure Enclave key, or -- for a vault created before the Secure Enclave "
            "helper was installed -- a software P-256 key in the login keychain (tag prefix hermes-mordred.wrsw.)"
        )
        keys.append(f"vault Keychain anchor {label} (services {_ANCHOR_SERVICES[0]} and legacy {_ANCHOR_SERVICES[1]})")
    if (ctx.home / "mordred" / "keyvault").exists():
        keys.append("keyvault wrapping keys (listed by `hermes-mordred keyvault list`)")
    if telegram_configured:
        keys.append("Telegram Secure Enclave key hermes-mordred.telegram.credentials.v1")
    return keys


def _workspace_note() -> str | None:
    from ._encryption_status import _default_workspace_paths

    try:
        workspace = _default_workspace_paths()
    except Exception:  # an overview line must never break the plan
        return None
    if workspace.image.exists():
        return (
            f"The encrypted Claude workspace at {workspace.image} belongs to the external `claude-private` tool; "
            "it is not part of Mordred's package and keeps working. It is left as is."
        )
    return None


def _describe_gateways(gateways: Sequence[GatewayRuntime]) -> list[str]:
    """The pid (when known) and interpreter of each gateway, for the plan's note and the refusal."""
    return [f"pid {g.pid} ({g.python})" if g.pid is not None else str(g.python) for g in gateways]


def _default_gateways(home: Path) -> list[str]:
    from .memory_cli import _running_gateways

    return _describe_gateways(_running_gateways(home))


def _list_recorded_gateways(home: Path) -> list[str]:
    """Only the gateway recorded in ``home``'s ``gateway_state.json``, for a home dedicated to the bundled Hermes."""
    from ..keyvault._runtime_probe import discover_state_file_gateway_runtimes

    return _describe_gateways(discover_state_file_gateway_runtimes(home))


def _plan_standalone(
    ctx: UninstallContext,
    opts: UninstallOptions,
    plan: UninstallPlan,
    standalone: _uninstall_standalone.StandaloneInstall,
) -> None:
    plan.launchers, plan.helpers = [], []
    plan.standalone = _uninstall_standalone.plan_standalone(ctx, standalone, keep_backup=opts.keep_backup_file)
    plan.notes += [f"Preflight blocker: {reason}." for reason in plan.standalone.blockers]


def _touch_id_note(ctx: UninstallContext, opts: UninstallOptions, plan: UninstallPlan) -> None:
    """How often a Mac asks for Touch ID to open the vaults (the root plan of a Mac only)."""
    from ._uninstall_coordinator import one_prompt

    homes = [ctx, *(child for child, _ in plan.profiles)]
    if ctx.platform != "darwin" or not any(home.vault_root.exists() for home in homes):
        return
    note = (
        "Touch ID is asked once, to open the vault before anything is removed."
        if one_prompt(ctx, homes)
        else "If this Mac's keys ask for Touch ID, it is asked each time the vault is opened (several times)."
    )
    sign_in = any(item.telegram_configured for item in (plan, *(item for _, item in plan.profiles))) or any(
        (home.home / "mordred/mail/credentials.sealed").exists() for home in homes
    )
    if opts.purge_data and sign_in:
        note += " The Telegram or mail sign-in key asks again, separately."
    plan.notes.append(note)


def build_plan(  # noqa: C901, PLR0912 - read-only platform/profile inventory
    ctx: UninstallContext,
    opts: UninstallOptions,
    *,
    profiles: bool = True,
    standalone: _uninstall_standalone.StandaloneInstall | None = None,
) -> UninstallPlan:
    """Everything ``uninstall`` would do, computed without changing anything.

    For a Mordred.pkg folder (``standalone``) the launchers, helpers and package
    go with the folder: the ``hermes-mordred`` launcher inside it is what the
    folder's command runs, and a helper in ``~/.local/bin`` belongs to another
    install.
    """
    from ..desktop.install import page_dir, plugin_dir

    restores = _restores(ctx, purge_data=opts.purge_data)
    config = plan_config_cleanup(ctx.home / "config.yaml")
    env = plan_env_cleanup(ctx.home / ".env")
    page = next(
        (d for d in (page_dir(ctx.home), plugin_dir(ctx.home)) if d.is_dir() and not d.is_symlink()),
        plugin_dir(ctx.home),
    )
    hermes_env = (
        HermesEnv(None, None, None, ())
        if standalone is not None
        else detect_hermes_env(ctx.home, which=ctx.which, runner=ctx.runner)
    )
    telegram_configured = any(
        path.exists() or path.is_symlink()
        for path in (ctx.home / "mordred/telegram/credentials.sealed", ctx.home / "mordred/telegram-forget.json")
    )
    plan = UninstallPlan(
        restores=restores,
        config=config,
        env=env,
        desktop_page=page if page.is_dir() and not page.is_symlink() else None,
        launchers=classify_launchers(hermes_env, user_home=ctx.user_home, hermes_home=ctx.home),
        helpers=classify_helpers(
            user_home=ctx.user_home, platform=ctx.platform, runner=ctx.runner, hermes_home=ctx.home
        ),
        hermes_env=hermes_env,
        data=_data_inventory(ctx),
        device_keys=_device_keys(ctx, telegram_configured),
        telegram_configured=telegram_configured,
        leftovers=_leftover_locks(ctx.home),
    )
    if standalone is not None:
        _plan_standalone(ctx, opts, plan, standalone)
    if ctx.platform == "win32":
        plan.notes.append(_uninstall_windows.PLAN_NOTE)
        plan.windows_purge = _uninstall_windows.purge_lines(ctx.home)
    if any(r.target == "config" and r.needs_vault for r in restores):
        plan.notes.append("config.yaml is sealed right now; its Mordred entries are removed after it is restored.")
    if any(r.target == "env" for r in restores):
        plan.notes.append("After .env is restored, HERMES_MEMORY_KEY and MORDRED_* lines are moved out of it.")
    gateways = (ctx.gateways or _default_gateways)(ctx.home)
    if gateways:
        plan.notes.append(
            "A Hermes gateway is running (" + ", ".join(gateways) + "). Stop it first, or it may write sealed "
            "files or its old config.yaml again."
        )
    if not plan.nothing_to_do:
        plan.notes.append("Quit Hermes Desktop and any running `hermes` session before you run this for real.")
    workspace = _workspace_note()
    if workspace:
        plan.notes.append(workspace)
    if hermes_env.problem:
        plan.notes.append(f"Package: {hermes_env.problem}.")
    if opts.remove_helper and not opts.purge_data and plan.device_keys:
        plan.notes.append(
            "Preflight blocker: --remove-helper would remove a helper required by retained recovery keys."
        )
    from ..keyvault._uninstall_authority import fingerprint, profile_fingerprint

    plan.profile_observation = profile_fingerprint(ctx.home)

    try:
        plan.database_observation = fingerprint(ctx.home)
    except (OSError, RuntimeError) as exc:
        plan.notes.append(f"Database preflight blocker: {exc}")
    from ._uninstall_coordinator import restoration_fingerprint

    plan.file_observation = restoration_fingerprint(ctx)
    if profiles:
        directory = ctx.home / "profiles"
        if directory.is_dir() and not directory.is_symlink():
            for child in sorted(directory.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    child_ctx = dataclasses.replace(ctx, home=child, vault_root=child / "mordred/vault")
                    plan.profiles.append((child_ctx, build_plan(child_ctx, opts, profiles=False)))
        _touch_id_note(ctx, opts, plan)
    if opts.erase_encrypted:
        from ._uninstall_erase import inventory

        plan.erase_files = inventory(ctx)
    from ..dbcrypt._uninstall import known_blockers

    plan.notes.extend(
        f"Preflight blocker: {reason}"
        for reason in known_blockers(
            ctx.home, purge=opts.purge_data or opts.remove_helper, erase=frozenset(plan.erase_files)
        )
    )
    return plan


# -----------------------------------------------------------------------------
# Rendering
# -----------------------------------------------------------------------------
def _section(title: str, lines: list[str]) -> list[str]:
    return [title, *(f"  - {line}" for line in lines)] if lines else []


def _hermes_lines(plan: UninstallPlan) -> list[str]:
    lines: list[str] = []
    if plan.desktop_page:
        lines.append(f"remove the Hermes Desktop page {plan.desktop_page}")
    if plan.config.error:
        lines.append(f"config.yaml: {plan.config.error}")
    lines += [f"config.yaml: remove {item}" for item in plan.config.removed]
    if plan.config.removed:
        lines.append("config.yaml: a timestamped backup is written next to it first")
    if plan.env.error:
        lines.append(f".env: {plan.env.error}")
    if plan.env.names:
        lines.append(f".env: move {', '.join(plan.env.names)} out (saved under <home>/mordred/uninstall)")
    lines += [f"remove {path} (empty lock file Mordred's .env writer created)" for path in plan.leftovers]
    return lines


def _launcher_lines(plan: UninstallPlan, opts: UninstallOptions) -> list[str]:
    lines = [f"{'remove' if f.remove else 'keep'} {f.path} ({f.reason})" for f in plan.launchers]
    for helper in plan.helpers:
        if not helper.mordred_built:
            lines.append(f"keep {helper.path} ({helper.reason})")
        elif opts.remove_helper or (opts.purge_data and plan.windows_purge is None):
            lines.append(f"remove {helper.path} ({helper.reason})")
        else:
            lines.append(f"keep {helper.path} ({helper.reason}; remove it with --remove-helper)")
    return lines


def _package_line(env: HermesEnv) -> str:
    if env.installed:
        return f"uv pip uninstall {' '.join(env.installed)} from {env.root} (last step)"
    where = f" ({env.root})" if env.root else ""
    return f"not installed in Hermes's environment{where}; nothing to remove"


def render_plan(plan: UninstallPlan, opts: UninstallOptions) -> str:
    out: list[str] = ["hermes-mordred uninstall plan", ""]
    if opts.erase_encrypted:
        out += _section("Reviewed erase targets:", [str(path) for path in plan.erase_files])
        erase = [_erase_line(r, plan) for r in plan.restores]
        out += _section("1. ERASE encrypted data WITHOUT decrypting it (cannot be undone):", erase) or [
            "1. Erase encrypted data: nothing is encrypted."
        ]
    else:
        restore = [f"{r.target}: {r.detail}" for r in plan.restores]
        out += _section("1. Restore plaintext for Hermes (encryption disable):", restore) or [
            "1. Restore plaintext: nothing is encrypted."
        ]
    out += _section("2. Hermes configuration:", _hermes_lines(plan)) or [
        "2. Hermes configuration: nothing of Mordred's left."
    ]
    out += _section("   Mordred cannot know the previous value of (check these yourself):", plan.config.unknowns)
    if plan.standalone is not None:
        out += [
            "3. Launchers and helpers: removed with the folder (step 6).",
            "4. Package: removed with the folder (step 6).",
        ]
    else:
        out += _section("3. Launchers and helpers:", _launcher_lines(plan, opts)) or ["3. Launchers and helpers: none."]
        out += _section("4. Package:", [_package_line(plan.hermes_env)])
    data = [f"{path}  -- {description}" for path, description in plan.data] + plan.device_keys
    if opts.purge_data and plan.windows_purge is not None:
        kept = _uninstall_windows.kept_after_purge(plan.windows_purge, data)
        title = "5. Data -- --purge-data on Windows (only what is listed first is deleted; the rest is kept):"
        data = plan.windows_purge + [f"keep {line}" for line in kept]
    elif opts.purge_data:
        title = "5. Data -- PERMANENTLY DELETED" + (":" if plan.standalone is not None else " (--purge-data):")
        if plan.telegram_configured:
            data.insert(0, "Telegram: revoke the session at Telegram, then forget the credentials")
    else:
        title = "5. Data -- kept (use --purge-data to delete):"
    out += _section(title, data) or ["5. Data: none."]
    if plan.standalone is not None:
        out += _uninstall_standalone.render(plan.standalone)
    if plan.notes:
        out += ["", *(f"Note: {note}" for note in plan.notes)]
    for child, child_plan in plan.profiles:
        out += [f"\nProfile: {child.home}", render_plan(child_plan, opts)]
    return "\n".join(out)


def _erase_line(restore: Restore, plan: UninstallPlan) -> str:
    del plan
    if restore.target == "databases":
        return f"databases: {restore.erase_detail}"
    if restore.target == "memory":
        return "memory: the sealed memory files are deleted; Hermes starts with empty memory"
    if restore.target == "env":
        if restore.needs_vault:
            return ".env: exists only in the vault and is deleted with it; Hermes loses those API keys"
        return ".env: the plaintext .env stays; only the vault copy is deleted"
    if restore.needs_vault:
        return "config: config.yaml exists only in the vault and is deleted; Hermes starts with a new config"
    return "config: config.yaml stays; only the vault copy is deleted"


def _erase_encrypted(
    ctx: UninstallContext, restores: list[Restore], *, reviewed: dict[Path, tuple[int, int, int, int, int, int]]
) -> int:
    from ._uninstall_erase import erase

    erase(ctx, reviewed)
    for restore in restores:
        if restore.target in {"config", "env"}:
            print(f"Erasing the encrypted {restore.target} with the vault (not decrypted).")
    return 0


def _render_kept(plan: UninstallPlan, *, purged: bool = False) -> str:
    lines = [f"  {path}  -- {description}" for path, description in plan.data]
    lines += [f"  {key}" for key in plan.device_keys]
    if purged:
        return "Mordred data deleted." + ("\nStill here (Hermes files):\n" + "\n".join(lines) if lines else "")
    if not lines:
        return "No Mordred data is left."
    return "\n".join(
        [
            "Kept (not deleted) -- Mordred data that remains on this machine:",
            *lines,
            "To open any of it again you need Mordred plus this device's keys, or the vault recovery",
            "passphrase / the keyvault Seed Phrase, Passphrase and backup blob. To delete it, run",
            "`hermes-mordred uninstall --purge-data` while Mordred is still installed, or remove the paths by hand.",
        ]
    )


# -----------------------------------------------------------------------------
# Execution
# -----------------------------------------------------------------------------
def _open_vault_for_flow(ctx: UninstallContext, flow: FlowSession, *, needed: bool) -> bool:
    """Unlock the vault once for every restore.

    When a restore depends on the vault and the device key cannot open it, the
    recovery passphrase (cold path, read-only -- enough to decrypt) is offered.
    """
    from . import _vault_open

    if not ctx.vault_root.exists():
        return False
    opened = _vault_open._open_hot_path_or_report(
        ctx.vault_root, backend=ctx.backend, store=ctx.store, flow_session=flow
    )
    if opened is not None:
        return True
    if not needed or (not ctx.interactive and ctx.prompt_io is None):
        return False
    print("This device's key could not open the vault. You can open it with the vault recovery passphrase instead.")
    cold = _vault_open._open_cold_path(ctx.vault_root, prompt_io=ctx.prompt_io)
    if cold is None:
        return False
    flow.keep_vault(ctx.vault_root, cold)
    return True


def _restore_all(
    ctx: UninstallContext,
    restores: list[Restore],
    flow_session: FlowSession | None = None,
    *,
    uninstall: UninstallAuthorization | None = None,
) -> int:
    """Step a. Returns 0, or 1 after explaining which target could not be restored."""
    from . import config_decrypt_cli, env_decrypt_cli, memory_cli
    from ._flow_session import FlowSession

    engines: dict[str, Callable[..., int]] = {
        "config": config_decrypt_cli.disable,
        "memory": memory_cli.disable,
        "env": env_decrypt_cli.disable,
    }
    # Database restoration owns native EX authentication before any borrowed
    # vault opening. A successful decrypt is not authorization to strip keys.
    remaining = []
    for restore in restores:
        if restore.target == "databases":
            print("Restoring databases ...")
            _uninstall_databases.restore(ctx, flow_session)
        else:
            remaining.append(restore)
    with contextlib.ExitStack() as stack:
        if uninstall is None and any(restore.target == "memory" for restore in remaining):
            from ..keyvault._database_mutation import database_key_mutation

            stack.enter_context(database_key_mutation(root=ctx.home, generation=None))
        flow = flow_session if flow_session is not None else stack.enter_context(FlowSession())
        needed = any(r.needs_vault for r in remaining)
        vault_open = _open_vault_for_flow(ctx, flow, needed=needed) if remaining else False
        if not vault_open and needed:
            targets = ", ".join(r.target for r in remaining if r.needs_vault)
            _term.emit_error(
                f"uninstall stopped: the vault could not be opened, and restoring {targets} requires it. "
                "Nothing was removed. Fix vault access (see the message above) and re-run."
            )
            return 1
        for restore in remaining:
            print(f"Restoring {restore.target} ...")
            rc = engines[restore.target](
                home=ctx.home,
                root=ctx.vault_root,
                backend=ctx.backend,
                store=ctx.store,
                flow_session=flow,
                **({"uninstall": uninstall} if restore.target == "memory" and uninstall is not None else {}),
            )
            if rc != 0:
                _term.emit_error(
                    f"uninstall stopped: {restore.target} could not be restored to plaintext (see above). "
                    "Mordred and its native sources remain installed. "
                    f"Fix the cause, then re-run `hermes-mordred uninstall` (or `encryption disable {restore.target}`)."
                )
                return 1
    return 0


def _clean_hermes_files(ctx: UninstallContext, plan: UninstallPlan) -> int:
    """Step b. Returns 1 only when config.yaml could not be edited."""
    from ..desktop.install import remove_page

    if remove_page(ctx.home):
        print(f"Removed the Hermes Desktop page {plan.desktop_page or ctx.home / 'plugins' / 'mordred'}.")
    config = apply_config_cleanup(ctx.home / "config.yaml", lock_dir=ctx.home / "mordred", stamp=ctx.stamp)
    plan.config = config
    if config.error:
        _term.emit_error(f"config.yaml was not changed: {config.error}")
        return 1
    if config.changed:
        print(f"config.yaml: removed {', '.join(config.removed)} (backup: {config.backup}).")
    env = apply_env_cleanup(ctx.home / ".env", save_dir=ctx.home / "mordred" / "uninstall", stamp=ctx.stamp)
    plan.env = env
    if env.error:
        _term.emit_error(f".env was not changed: {env.error}")
        return 1
    elif env.names:
        print(f".env: moved {', '.join(env.names)} to {env.saved_to}.")
    for path in plan.leftovers:
        path.unlink(missing_ok=True)
    return 0


def _remove_launchers(plan: UninstallPlan) -> None:
    """Step c (launchers). Helpers go in :func:`_remove_helpers`, after the purge."""
    for launcher in plan.launchers:
        if launcher.remove:
            if launcher.path.name == "hermes-mordred.ps1":
                from ._windows_install import remove_owned

                remove_owned(launcher.path)
            else:
                launcher.path.unlink(missing_ok=True)
            print(f"Removed {launcher.path}.")


def _remove_helpers(
    plan: UninstallPlan,
    opts: UninstallOptions,
    ctx: UninstallContext,
    lease: ExclusiveLease | None,
    *,
    uninstall: UninstallAuthorization | None = None,
) -> None:
    """Step c (helpers). Runs after the purge: revoking the Telegram session and
    deleting the device keys both need the Secure Enclave helper."""
    if opts.remove_helper or opts.purge_data:
        for helper in plan.helpers:
            if helper.mordred_built:
                from .._core._database_contracts import DatabaseRefused
                from ..keyvault._database_mutation import assert_database_helper_removal_safe

                if lease is None:
                    raise DatabaseRefused("helper removal requires preceding database exclusion")
                assert_database_helper_removal_safe(ctx.home, lease, uninstall=uninstall)
                if helper.path.name == "hermes-mordred-winkey.exe":
                    from ._windows_install import remove_owned

                    remove_owned(helper.path)
                else:
                    helper.path.unlink(missing_ok=True)
                print(f"Removed {helper.path}.")
            else:
                _term.emit_warn(f"kept {helper.path}: {helper.reason}.")


def _default_telegram_forget(home: Path) -> object:
    """Revoke and forget the Telegram session of ``home`` (the root or one profile).

    On POSIX the credential store is bound to ``home`` explicitly: the default
    store would always resolve to the root home, so a profile's session would
    never be revoked. The Windows route keeps its own ceremony unchanged.
    """
    from . import _windows_telegram
    from .telegram_cli import _telegram_logout_result, telegram_logout

    if _windows_telegram.routed():
        return telegram_logout(forget=True, force=True)
    return _telegram_logout_result(forget=True, force=True, store=_telegram_store(home))


def _telegram_store(home: Path) -> object:
    """The POSIX Telegram credential store bound to ``home`` (its hardware backend is profile-bound too)."""
    from ..extension.telegram.tee import TeeSecretStore

    return TeeSecretStore(home / "mordred/telegram")


def _delete_vault_keys(
    ctx: UninstallContext,
    flow: FlowSession,
    lease: ExclusiveLease,
    *,
    uninstall: UninstallAuthorization | None = None,
) -> None:
    """Retain exclusion/custody until guarded native and anchor deletion finish."""
    from .._core._database_contracts import DatabaseRefused
    from ..keyvault import vault
    from ..keyvault._identity import resolve_backend
    from ..keyvault._native_deletion import _owned_delete_scope
    from ._vault_open import _open_hot_path_or_report

    backend = resolve_backend(ctx.backend)
    opened = _open_hot_path_or_report(ctx.vault_root, backend=backend, store=ctx.store, flow_session=flow)
    if opened is None:
        raise DatabaseRefused("vault authentication is required before removing its source")
    store = opened._store
    if store is None:
        raise DatabaseRefused("a device-authenticated vault anchor is required before removing its source")
    with opened._custody_scope():
        owner = opened._native_delete_owner(backend)
        expected = None
        if uninstall is None:
            vault._guard_vault_source_change(opened._root, lease)
        else:
            from ..keyvault._database_authority import observe_database_source
            from ..keyvault._database_mutation import _assert_memory_database_mutation_safe

            _assert_memory_database_mutation_safe(home=ctx.home, database_lease=lease, uninstall=uninstall)
            if (ctx.home / "mordred/db-key-source.json").exists():
                expected = observe_database_source(root=ctx.home)
        with _owned_delete_scope(owner, backend=backend, database_lease=lease, uninstall=uninstall) as permit:
            from .memory_cli import _warn_external_backups

            _warn_external_backups()
            backend.delete_enclave_key(opened._key_id, deletion=permit)
        if expected is not None:
            from ..keyvault._database_authority import retire_database_source

            retire_database_source(root=ctx.home, expected=expected, lease=lease, uninstall=uninstall)
        store.delete(opened._label)
        shutil.rmtree(opened._root)


def _has_database_refusal(error: BaseException) -> bool:
    """A source refusal remains fatal through explicit and implicit wrappers."""
    from .._core._database_contracts import DatabaseRefused

    pending = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, DatabaseRefused):
            return True
        for chained in (current.__cause__, current.__context__):
            if chained is not None:
                pending.append(chained)
    return False


def _forget_telegram_for_uninstall(ctx: UninstallContext) -> None:
    from .._core._database_contracts import DatabaseRefused
    from .telegram_cli import _TelegramLogoutOutcome

    # Bind the default to this purge target: the root or one profile home.
    forget: Callable[[], object] = ctx.telegram_forget or functools.partial(_default_telegram_forget, ctx.home)
    try:
        outcome = forget()
    except Exception as exc:
        if _has_database_refusal(exc):
            raise  # Preserve direct and wrapped safety refusals and their traceback.
        raise DatabaseRefused("Telegram local cleanup failed; uninstall retained later sources") from exc
    if type(outcome) is _TelegramLogoutOutcome:
        if not outcome.local_complete:
            raise DatabaseRefused("Telegram local cleanup was not completed")
        return
    if type(outcome) is not int or outcome != 0:
        raise DatabaseRefused("Telegram collaborator did not confirm local cleanup")


def _purge_except_locks(path: Path) -> None:
    """Remove data while preserving the inodes that serialize database access and server control.

    A lock entry is kept by name, whatever it is: where the uninstall could not
    take the server-control lock, the browser cannot take it either.
    """
    for child in path.iterdir():
        if child.name in _LOCK_NAMES:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def _purge_data(ctx: UninstallContext, plan: UninstallPlan) -> int:
    """Remove neighboring data after guarded sources and config cleanup."""
    for path in (ctx.home / "mordred", ctx.home / "extension"):
        if path.is_dir() and not path.is_symlink():
            if path.name == "mordred" and any(os.path.lexists(path / name) for name in _LOCK_NAMES):
                # Unlinking a held lock allows another process to acquire a
                # different inode before this uninstall finishes. Keep the
                # pathnames permanently; only their neighboring data is purged.
                _purge_except_locks(path)
                print(f"Deleted Mordred data from {path}.")
            else:
                shutil.rmtree(path)
                print(f"Deleted {path}.")
    for name in (".env.vault-purged", ".env.reseal.tmp"):
        (ctx.home / name).unlink(missing_ok=True)
    return 0


def _purge_warning(ctx: UninstallContext, plan: UninstallPlan) -> str:
    if ctx.platform == "win32":
        return _uninstall_windows.purge_warning(plan.windows_purge)
    if plan.standalone is not None:
        install = plan.standalone.install
        including = f", including {install.home}" if install.whole_home else ""
        return (
            "\nWARNING: this permanently deletes the data listed in step 5, including the device keys, and\n"
            f"everything listed in step 6{including}. It cannot be undone."
        )
    return (
        "\nWARNING: --purge-data permanently deletes the data listed in step 5, including the device keys.\n"
        "Anything encrypted with them can be recovered only with the keyvault Seed Phrase / Passphrase /\n"
        "backup blob or the vault recovery passphrase -- and only if you kept a copy of the data elsewhere."
    )


def _confirm(ctx: UninstallContext, opts: UninstallOptions, plan: UninstallPlan) -> bool:
    from ._defaults import resolve_prompt_io

    if opts.yes and not opts.purge_data:
        return True
    if not ctx.interactive and ctx.prompt_io is None:
        _term.emit_error(
            "uninstall needs a confirmation: re-run at a terminal"
            + (" (--purge-data always asks you to type the confirmation)." if opts.purge_data else ", or pass --yes.")
        )
        return False
    prompt_io = resolve_prompt_io(ctx.prompt_io)
    if not opts.yes and not prompt_io.ask_bool("Uninstall Mordred as shown above?", False):
        return False
    if opts.purge_data:
        print(_purge_warning(ctx, plan), file=sys.stderr)
        answer = prompt_io.ask_text(f"Type '{PURGE_PHRASE}' to delete it")
        if answer.strip() != PURGE_PHRASE:
            print("Confirmation did not match; nothing was changed.")
            return False
    return True


def _effective_options(
    opts: UninstallOptions, standalone: _uninstall_standalone.StandaloneInstall | None
) -> UninstallOptions:
    if standalone is not None:
        # A Mordred.pkg folder is removed as a whole: nothing in it is restored for later use.
        return dataclasses.replace(opts, erase_encrypted=True, purge_data=True, remove_helper=False)
    if opts.erase_encrypted and not opts.purge_data:
        return dataclasses.replace(opts, purge_data=True)
    return opts


def run_uninstall(ctx: UninstallContext, opts: UninstallOptions) -> int:
    """Plan, confirm, and run the uninstall. Returns the process exit code."""
    from ..dbcrypt import root_home

    if root_home(ctx.home).resolve() != ctx.home.resolve():
        _term.emit_error(f"Uninstall removes a shared package; run with HERMES_HOME={root_home(ctx.home)}")
        return 1
    if opts.erase_encrypted and ctx.platform == "win32":
        return _uninstall_windows.erase_refusal()
    standalone = _uninstall_standalone.detect(ctx) if ctx.mac_package else None
    opts = _effective_options(opts, standalone)
    if standalone is not None and standalone.package_scope and ctx.gateways is None:
        # Set in place: profile contexts copy it, and the caller reads ``home_removed`` from this same object.
        ctx.gateways = _list_recorded_gateways
    try:
        plan = build_plan(ctx, opts, standalone=standalone)
    except (OSError, RuntimeError) as exc:
        _term.emit_error(f"Uninstall inventory refused: {exc}. Nothing was changed.")
        return 1
    print(render_plan(plan, opts))
    print()
    if opts.dry_run:
        print("Dry run: nothing was changed. Keys and restoration were not checked. Success is not guaranteed.")
        return 0
    if plan.standalone is not None and plan.standalone.blockers:
        _term.emit_error(f"uninstall cannot start: {'; '.join(plan.standalone.blockers)}. Nothing was changed.")
        return 1
    optional_work = (opts.purge_data and bool(plan.data or plan.device_keys)) or (
        (opts.remove_helper or opts.purge_data) and any(helper.mordred_built for helper in plan.helpers)
    )
    if plan.nothing_to_do and not optional_work:
        print("Mordred is not installed here; nothing to do.")
        print(_render_kept(plan))
        return 0
    if not _confirm(ctx, opts, plan):
        print("Uninstall cancelled; nothing was changed.")
        return 1
    return _run_confirmed(ctx, opts, plan, standalone)


def _run_confirmed(
    ctx: UninstallContext,
    opts: UninstallOptions,
    plan: UninstallPlan,
    standalone: _uninstall_standalone.StandaloneInstall | None,
) -> int:
    """Run the confirmed plan; on macOS the browser extension cannot start or stop the server meanwhile.

    A server that starts while ``config.yaml`` is restored can seal it again as
    it exits, into the vault a purge then deletes. Only a held lock refuses: a
    lock file that cannot be opened stops the browser's control as well.
    """
    with contextlib.ExitStack() as held:
        if ctx.platform == "darwin":
            try:
                held.enter_context(one_at_a_time(ctx.home))
            except ControlError as exc:
                if exc.code == "busy":
                    _term.emit_error(
                        "uninstall cannot start: the browser extension is starting or stopping the server, "
                        "or another uninstall is running. Try again in a minute. Nothing was changed."
                    )
                    return 1
        if standalone is not None:
            return _run_standalone(ctx, opts, plan, standalone)
        return _execute(ctx, plan, opts)


def _execute(ctx: UninstallContext, plan: UninstallPlan, opts: UninstallOptions) -> int:
    try:
        from ._uninstall_coordinator import execute

        return execute(ctx, plan, opts)
    except Exception as exc:
        _term.emit_error(
            f"uninstall stopped: {exc}. Completed restoration steps remain in place; "
            "later cleanup was stopped. Resolve the failure before retrying."
        )
        return 1


def _within_review(shown: UninstallPlan, fresh: UninstallPlan) -> bool:
    """Whether a plan made after the services stopped deletes nothing the operator was not shown."""
    if [child.home for child, _ in shown.profiles] != [child.home for child, _ in fresh.profiles]:
        return False
    pairs = [(shown, fresh), *((a, b) for (_, a), (_, b) in zip(shown.profiles, fresh.profiles, strict=True))]
    return all(
        set(new.erase_files) <= set(old.erase_files) and set(new.device_keys) <= set(old.device_keys)
        for old, new in pairs
    )


def _run_standalone(
    ctx: UninstallContext,
    opts: UninstallOptions,
    plan: UninstallPlan,
    standalone: _uninstall_standalone.StandaloneInstall,
) -> int:
    """Stop the folder's services, run the guarded steps on a fresh plan, then remove the rest."""
    if plan.standalone is None:
        raise RuntimeError("standalone plan missing")
    shown = plan.standalone
    refusal = _uninstall_standalone.stop_services(ctx, shown)
    if refusal is not None:
        _term.emit_error(
            f"uninstall stopped: {refusal}, then run `hermes-mordred uninstall` again. Nothing was removed."
        )
        return _restart_hint(shown)
    # The services wrote to their files until now: the guarded steps compare
    # against a plan made after they stopped, which must stay within the one shown.
    try:
        fresh = build_plan(ctx, opts, standalone=standalone)
    except (OSError, RuntimeError) as exc:
        _term.emit_error(f"Uninstall inventory refused: {exc}. Nothing was removed.")
        return _restart_hint(shown)
    if not _within_review(plan, fresh):
        _term.emit_error(
            "the plan changed while the services were stopping; nothing was removed. "
            "Run `hermes-mordred uninstall` again to review the plan."
        )
        return _restart_hint(shown)
    fresh.standalone = shown
    rc = _execute(ctx, fresh, opts)
    if rc != 0:
        print("The command, login services and folder of this install were not removed.", file=sys.stderr)
        _restart_hint(shown)
        return rc
    return _uninstall_standalone.finish(ctx, shown)


def _restart_hint(shown: _uninstall_standalone.StandalonePlan) -> int:
    """Print how to start the stopped login services again; returns the failure status 1."""
    for line in _uninstall_standalone.restart_lines(shown):
        print(line, file=sys.stderr)
    return 1


def _context_from_environment() -> UninstallContext:
    from .._core._home import hermes_home
    from ..keyvault._identity import resolve_root

    return UninstallContext(home=hermes_home(), vault_root=resolve_root(None), user_home=Path.home(), mac_package=True)


def cli_uninstall(args: argparse.Namespace) -> int:
    """argparse handler for ``uninstall [--dry-run] [--yes] [--purge-data] [--remove-helper] ...``.

    After a Mordred.pkg folder was deleted the process exits at once: its
    interpreter and libraries were in that folder.
    """
    opts = UninstallOptions(
        dry_run=bool(getattr(args, "dry_run", False)),
        yes=bool(getattr(args, "yes", False)),
        purge_data=bool(getattr(args, "purge_data", False)),
        erase_encrypted=bool(getattr(args, "erase_encrypted", False)),
        remove_helper=bool(getattr(args, "remove_helper", False)),
        keep_backup_file=bool(getattr(args, "keep_backup_file", False)),
    )
    ctx = _context_from_environment()
    rc = 1
    try:
        rc = run_uninstall(ctx, opts)
    except KeyboardInterrupt:
        rc = 130
        raise
    finally:
        if ctx.home_removed:
            with contextlib.suppress(Exception):
                sys.stdout.flush()
                sys.stderr.flush()
            os._exit(rc)
    return rc
