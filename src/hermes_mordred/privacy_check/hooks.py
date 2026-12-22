"""Hook handlers for ``mordred_privacy_check``.

Hermes invokes hooks via ``invoke_hook(name, **kwargs)``. Each handler
must accept arbitrary kwargs because Hermes adds new payload fields
without breaking the existing call-site contract — the handler should
ignore unknown kwargs.

Return shape contracts:

- ``on_session_start`` — return value ignored.
  :class:`MordredIntegrityRefused` propagates past Hermes's
  ``except Exception`` wrapper, letting strict mode actually abort the
  session without masquerading as an ordinary process exit. Defense in
  depth: also poisons the process so any
  subsequent ``pre_tool_call`` blocks unconditionally.
- ``pre_tool_call`` — return ``None`` to allow, or
  ``{"action": "block", "message": str}`` to block.
"""

from __future__ import annotations

import contextlib
import logging
import sys
from pathlib import Path
from typing import Any, NoReturn, cast

from .._core._audit_support import safe_audit_append
from .._core._plugin_identity import MIGRATE_COMMAND, PLUGIN_NAME
from .._core._policy_types import VALID_ACTIVE_PATHS, ActivePath
from . import _runtime
from ._exceptions import AuditWriterRefused, MordredIntegrityRefused
from .policy import evaluate_pre_tool_call

_LOG = logging.getLogger("mordred.privacy_check")

_POLICY_UNREADABLE = "Mordred cannot safely read its canonical privacy policy"


def _windows_unavailable_message(exc: BaseException) -> str:
    """Name the Windows audit refusal instead of blaming the policy read."""
    if isinstance(exc, AuditWriterRefused):
        return f"Mordred cannot use its Windows audit log ({exc.reason})"
    return _POLICY_UNREADABLE


def _audit_refusal(state: Any) -> str | None:
    """Sticky Windows audit-writer refusal (poison/uncertainty), else ``None``."""
    if _runtime._platform != "nt":
        return None
    from ._windows_audit import audit_writer_refusal

    return audit_writer_refusal(state.audit)


def _record(state: Any, entry: dict[str, Any]) -> bool:
    """Append one audit entry; ``False`` when Windows could not record it.

    POSIX keeps :func:`safe_audit_append`'s log-and-continue behavior. On
    Windows an unrecorded entry makes the hooked operation fail closed, so the
    ordinary failure is logged and reported to the caller instead.
    """
    if _runtime._platform != "nt":
        safe_audit_append(state.audit, entry, logger=_LOG)
        return True
    try:
        state.audit.append(entry)
    except Exception as e:
        _LOG.error("audit append failed for entry %r: %s", entry, e)
        return False
    return True


def _recoverable_refusal(exc: BaseException) -> bool:
    """A construction refusal that refuses only this operation (retried next)."""
    if not isinstance(exc, AuditWriterRefused):
        return False
    from ._windows_audit import refusal_is_recoverable

    return refusal_is_recoverable(exc.reason)


def _refuse_windows_session(message: str, *, sticky: bool) -> NoReturn:
    """Refuse the session; poison the process only for a sticky refusal.

    Sticky refusals (an unreadable policy as in C8, a poisoned/uncertain writer,
    retained ciphertext, broken or unsafe custody) poison like the C8 gate.
    Recoverable audit failures refuse only this session start, so the next one
    retries once the cause clears.
    """
    if sticky:
        _runtime.poison(message)
    _LOG.error(message)
    raise MordredIntegrityRefused(message) from None


def _refuse_unrecorded(state: Any, message: str) -> NoReturn:
    """Refuse a session whose Windows audit entry could not be recorded."""
    refusal = _audit_refusal(state)
    if refusal is None:
        _refuse_windows_session(message, sticky=False)
    _refuse_windows_session(f"{message} ({refusal})", sticky=True)


def _resolve_active_network_path() -> ActivePath | None:
    """Return a ready Mordred network path, failing closed to ``None``.

    The privacy plugin is loaded before the network plugin in the default
    plugin order, so this lookup must stay lazy. A missing runtime, a route
    still being brought up, or an invalid future status all map to ``None``;
    :func:`evaluate_pre_tool_call` deliberately treats that as clearnet under
    strict policy.
    """
    try:
        from ..network import api

        status = api.status()
    except Exception:
        return None
    if not status.ready or status.active_path not in VALID_ACTIVE_PATHS:
        return None
    return cast(ActivePath, status.active_path)


def check_plugin_integrity(**kwargs: Any) -> None:
    """Detect a disabled, unloaded, or partially registered Mordred plugin.

    Strict + disabled/incomplete → audit + poison + integrity refusal.
    Lenient/off + disabled/incomplete → audit (warn) + log warning, continue.

    The ``mordred`` plugin registers this callback first, before its
    components, and the ``.pth`` runtime bootstrap puts a mandatory copy at the
    front of ``on_session_start`` that runs even when the plugin is disabled or
    not enabled at all (``hermes_mordred._runtime_bootstrap``). With the
    manager in hand it also reports each failed component as
    ``mordred/<component>``.
    """
    _check_plugin_integrity_state(**kwargs)


def _check_plugin_integrity_state(**kwargs: Any) -> _runtime.PluginState:
    """Return the state that passed the gate without another canonical read."""
    try:
        state = _runtime.ensure_state()
    except Exception as exc:
        if _runtime._platform != "nt":
            raise
        message = f"{_windows_unavailable_message(exc)}; session refused."
        _refuse_windows_session(message, sticky=not _recoverable_refusal(exc))
    refusal = _audit_refusal(state)
    if refusal is not None:
        _refuse_windows_session(
            f"Mordred cannot write its Windows audit log ({refusal}); session refused.", sticky=True
        )
    disabled = (
        _runtime.disabled_from_checked(state.checked)
        if state.checked is not None
        else _runtime.find_disabled_siblings(config_path=state.config_path)
    )
    plugin_manager = kwargs.get("plugin_manager")
    if plugin_manager is not None:
        disabled.update(_runtime.find_unloaded_siblings(plugin_manager))

    if disabled:
        hint = _legacy_names_hint(state.config_path) if PLUGIN_NAME in disabled else ""
        decision = "block" if state.policy_mode == "strict" else "warn"
        # Never a bare append: Hermes wraps every hook callback
        # in ``except Exception`` and logs-and-continues. A plain Exception from
        # the audit write (disk full, permission flip, an over-long entry) would
        # therefore be swallowed BEFORE the refusal below ever fires, and the
        # session would proceed unprotected — a fail-open bypass of the very
        # gate this hook exists to enforce. The refusal must outrank the audit
        # write, so audit-side errors are logged and swallowed by ``_record``;
        # on Windows an unrecorded entry then refuses the session below.
        recorded = _record(
            state,
            {
                "event": "on_session_start",
                "decision": decision,
                "reason": "mordred.degraded.disable_unprotected",
                "disabled_siblings": sorted(disabled),
            },
        )
        if state.policy_mode == "strict":
            msg = (
                f"Mordred strict mode: Mordred plugin not loaded or incomplete: {sorted(disabled)}. "
                f"Enable the '{PLUGIN_NAME}' plugin and fix the failure, or switch to lenient/off mode.{hint}"
            )
            _runtime.poison(msg)
            _LOG.error(msg)
            # The refusal is a bare BaseException by design (_exceptions.py)
            # and typically surfaces in the host as an unhandled-exception
            # traceback. Print the policy line to stderr first so the
            # operator always sees the documented strict-policy abort, not
            # just a crash dump (review 2026-07-29: the pre-refactor
            # ``SystemExit(msg)`` printed exactly this one line). The print
            # itself must never outrank the refusal: with a closed or absent
            # stderr (daemonized gateway, pythonw) it raises an ordinary
            # Exception that Hermes's hook wrapper would swallow — a
            # fail-open — so any presenter error is suppressed.
            with contextlib.suppress(Exception):
                print(f"mordred: {msg}", file=sys.stderr)
            raise MordredIntegrityRefused(msg)
        if not recorded:
            _refuse_unrecorded(state, "Mordred could not record its Windows integrity audit entry; session refused.")
        _LOG.warning(
            "Mordred plugin not loaded or incomplete in %s mode: %s.%s", state.policy_mode, sorted(disabled), hint
        )
    return state


def _legacy_names_hint(config_path: Any) -> str:
    """Point an unmigrated config (old per-component plugin names) at the fix."""
    try:
        legacy = _runtime.find_legacy_plugin_names(config_path=config_path)
    except Exception:
        return ""
    if not legacy:
        return ""
    return (
        f" config.yaml still lists the old plugin names {sorted(legacy)}, which Hermes no longer loads; "
        f"run `{MIGRATE_COMMAND}` to switch to '{PLUGIN_NAME}'."
    )


def on_session_start(**kwargs: Any) -> None:
    """Run the shared integrity gate and emit one-shot degraded markers.

    Always emits ``mordred.degraded.no_origin_skill`` once per process
    (``origin_skill`` is absent from the ``pre_tool_call`` payload).
    """
    if _runtime._platform == "nt":
        # The marker belongs to the already checked startup decision. A second
        # read here could fail outside the hard-refusal gate and be swallowed
        # by Hermes's ordinary-exception hook wrapper.
        state = _check_plugin_integrity_state(**kwargs)
    else:
        check_plugin_integrity(**kwargs)
        state = _runtime.ensure_state()
    if _runtime.claim_no_origin_skill_emit():
        recorded = _record(
            state,
            {
                "event": "on_session_start",
                "decision": "warn",
                "reason": "mordred.degraded.no_origin_skill",
            },
        )
        if not recorded:
            if _audit_refusal(state) is None:
                # Recoverable: the next session start must retry the marker.
                _runtime.release_no_origin_skill_emit()
            _refuse_unrecorded(state, "Mordred could not record its Windows session audit entry; session refused.")


def _reader_home(state: Any) -> Path:
    """The Hermes home holding ``mordred/reader_sessions.json``.

    The directory holding ``config.yaml``, as for the keyvault (see
    :func:`._runtime._load_state`); the default home when the state has none.
    """
    config_path = getattr(state, "config_path", None)
    return Path(config_path).parent if config_path is not None else _runtime.DEFAULT_HERMES_CONFIG_PATH.parent


def _enter_reader_mode(
    state: Any, tool_name: str, session_id: str | None, home: Path | None, level: str
) -> dict[str, Any] | None:
    """Durably record reader mode before a reader tool runs; refuse when that fails.

    The durable record comes first: a session must never read imported history
    unless a restarted Hermes would still know it did. Only then is the session
    marked in this process (reader + taint, whatever ``taint`` says). The first
    entry per session and process is audited (no arguments).
    """
    from . import _reader_sessions, egress

    if session_id is None or home is None:
        return _reader_unrecorded(state, tool_name, level, "no_session" if session_id is None else "no_home")
    try:
        _reader_sessions.record(home, session_id)
    except Exception as exc:
        code = exc.code if isinstance(exc, _reader_sessions.ReaderRecordError) else "unexpected"
        return _reader_unrecorded(state, tool_name, level, code)
    if not egress.reader_mode_established(session_id):
        recorded = _record(
            state,
            {
                "event": "pre_tool_call",
                "decision": "allow",
                "reason": "policy.egress.reader_mode",
                "level": level,
                "tool_name": tool_name,
            },
        )
        if not recorded:
            # Windows: the durable record stands (the session stays guarded);
            # this read is refused and the next one retries the audit entry.
            return {"action": "block", "message": "Mordred could not record reader mode in its audit log."}
    egress.mark_reader(session_id)
    return None


def enter_reader_mode_for_context(session_id: str | None, source: str) -> bool:
    """Enter reader mode before Mordred adds imported history to a turn itself (no tool call).

    The same durable record and audit as a reader tool (:func:`_enter_reader_mode`),
    with ``source`` in place of the tool name. ``True`` when the session is now a
    reader session and may receive the text; any failure is ``False`` and nothing
    may be added.
    """
    from . import egress

    try:
        state = _runtime.ensure_state()
        home = _reader_home(state)
        checked = getattr(state, "checked", None)
        policy = checked.egress if checked is not None else egress.load_policy()
        return _enter_reader_mode(state, source, session_id, home, policy.level) is None
    except Exception:
        _LOG.exception("reader-mode entry failed; %s adds nothing", source)
        return False


def carry_reader_mode(old_id: str, new_id: str) -> None:
    """Record ``new_id`` as a reader session when ``old_id`` is one: its messages move there.

    Call before ``new_id`` holds anything. Any failure raises
    :class:`._reader_sessions.ReaderRecordError`, and the messages must not move.
    """
    from . import _reader_sessions, egress

    try:
        home = _reader_home(_runtime.ensure_state())
        if egress.is_reader_session(old_id, home=home):
            _reader_sessions.record(home, new_id)
    except _reader_sessions.ReaderRecordError:
        raise
    except Exception as exc:
        raise _reader_sessions.ReaderRecordError("unexpected") from exc


def forget_reader_session(session_id: str) -> None:
    """Free the durable reader record of a session that was deleted. Never raises.

    This process keeps guarding the id: a turn may still be running in it.
    """
    from . import _reader_sessions, egress

    try:
        home = _reader_home(_runtime.ensure_state())
        if _reader_sessions.contains(home, session_id):
            egress.mark_reader(session_id)
            _reader_sessions.forget(home, session_id)
    except Exception as exc:
        _LOG.warning("a deleted session's reader record was not released (%s)", type(exc).__name__)


def _reader_unrecorded(state: Any, tool_name: str, level: str, code: str) -> dict[str, Any]:
    """Refuse a reader tool whose session could not be recorded (``code`` is content-free)."""
    from . import egress

    _LOG.error("reader-session record failed (%s); blocking %s", code, tool_name)
    _record(
        state,
        {
            "event": "pre_tool_call",
            "decision": "block",
            "reason": "policy.egress.tool_blocked",
            "rule": "egress.reader_unrecorded",
            "level": level,
            "tool_name": tool_name,
            # Content-free ReaderRecordError code (e.g. "record_full").
            "detail": code,
        },
    )
    refusal = egress._block(
        level,
        "egress.reader_unrecorded",
        f"Mordred could not record that this session reads imported history ({code}), so {tool_name} may not run.",
    )
    return {"action": "block", "message": refusal.message}


def _check_tool_egress(state: Any, tool_name: str, kwargs: dict[str, Any]) -> dict[str, Any] | None:
    """Apply the tool-egress level (see :mod:`.egress`); fail closed on errors."""
    from . import egress

    session_id = str(kwargs.get("session_id") or "") or None
    home: Path | None = None
    try:
        home = _reader_home(state)
        checked = getattr(state, "checked", None)
        policy = checked.egress if checked is not None else egress.load_policy()
        decision = egress.decide(tool_name, kwargs.get("args"), session_id, policy, home=home)
    except Exception:
        _LOG.exception("tool-egress evaluation failed; blocking %s", tool_name)
        policy = egress.EgressPolicy(level="lockdown")
        decision = egress._block("lockdown", "egress.evaluation_failed", "the egress check itself failed.")
    if decision.reader and (decision.allow or decision.approve):
        # Hermes logs and ignores a hook exception and then runs the tool, so
        # nothing may escape between this point and the durable record.
        try:
            refused = _enter_reader_mode(state, tool_name, session_id, home, policy.level)
        except Exception:
            _LOG.exception("reader-mode entry failed; blocking %s", tool_name)
            refused = {"action": "block", "message": "Mordred could not enter reader mode for this session."}
        if refused is not None:
            return refused
    if decision.allow:
        if decision.taints and policy.taint:
            egress.mark_tainted(session_id)
        return None
    if decision.approve:
        # Hermes shows its approval prompt (once / session / always / deny) and
        # blocks the call on deny or when no human is present.
        recorded = _record(
            state,
            {
                "event": "pre_tool_call",
                "decision": "ask",
                "reason": "policy.egress.tool_blocked",
                "rule": decision.reason,
                "level": policy.level,
                "tool_name": tool_name,
            },
        )
        if not recorded:
            # Windows: an approval that cannot be audited is refused outright.
            return {"action": "block", "message": "Mordred could not record this approval in its audit log."}
        return {"action": "approve", "message": decision.message, "rule_key": decision.rule_key}
    _record(
        state,
        {
            "event": "pre_tool_call",
            "decision": "block",
            "reason": "policy.egress.tool_blocked",
            "rule": decision.reason,
            "level": policy.level,
            "tool_name": tool_name,
        },
    )
    return {"action": "block", "message": decision.message}


def pre_tool_call(**kwargs: Any) -> dict[str, Any] | None:
    """Evaluate the generic strict-mode tool-name allowlist.

    Per-skill enforcement is not possible at runtime — ``origin_skill``
    is absent from the payload. Strict-mode
    per-skill checks live in :mod:`install_wrapper`.
    """
    try:
        state = _runtime.ensure_state()
    except Exception as exc:
        if _runtime._platform != "nt":
            raise
        return {"action": "block", "message": f"{_windows_unavailable_message(exc)}."}
    tool_name = str(kwargs.get("tool_name") or "")

    if _runtime.is_poisoned():
        # Same fail-open reasoning as on_session_start: the block decision must
        # survive an audit-write failure, so the append can never raise past us.
        _record(
            state,
            {
                "event": "pre_tool_call",
                "decision": "block",
                "reason": "mordred.degraded.disable_unprotected",
                "tool_name": tool_name,
            },
        )
        return {
            "action": "block",
            "message": _runtime.get_poison_reason() or "Mordred strict mode: process poisoned",
        }

    refusal = _audit_refusal(state)
    if refusal is not None:
        # A poisoned/uncertain Windows audit writer refuses every tool until
        # audit custody is reconciled and Hermes restarts.
        return {"action": "block", "message": f"Mordred cannot write its Windows audit log ({refusal})."}

    egress_block = _check_tool_egress(state, tool_name, kwargs)
    if egress_block is not None:
        return egress_block

    outcome = evaluate_pre_tool_call(
        policy_mode=state.policy_mode,
        tool_name=tool_name,
        active_path=_resolve_active_network_path(),
    )
    if outcome.decision == "block":
        _record(
            state,
            {
                "event": "pre_tool_call",
                "decision": "block",
                "reason": outcome.reason,
                "tool_name": tool_name,
            },
        )
        return {
            "action": "block",
            "message": (
                f"Mordred strict policy blocks tool {tool_name!r} on the clearnet path. "
                "Switch the active network path or disable strict mode."
            ),
        }
    return None


NETWORK_PROMPT = """## Internet use (Mordred)
Do the work locally: files, local commands and code are fine. `web_search` is \
fine. Avoid any other internet access (opening URLs, browsing, curl/wget, \
installing packages, remote APIs, git push/pull): use it only when the task \
really needs it. Each such call shows the user an approval prompt with where \
it goes and what it sends, so say in one line why before you call it, and \
accept a refusal. Never send the user's private data (Telegram answers, file \
contents, notes) to the internet. Blocklisted sites and bare IP addresses are \
always refused."""


def network_prompt_section(_info: Any = None) -> str:
    """The prompt section for the ``ask`` level (empty when another level is set).

    Hermes calls a section callable with the session-info mapping.
    """
    from . import egress

    try:
        level = egress.load_policy().level
    except Exception:
        return ""
    return NETWORK_PROMPT if level == "ask" else ""
