"""Closed audit-log reason vocabulary.

``ReasonCode`` is deliberately a ``Literal`` so mypy catches drift between
emit sites and consumers. This module owns the meaning and live/reserved status
of every value. Existing strings are compatibility surfaces: add or retire
behavior without renaming an established code.

Two values are reserved and have no current emit site:

- ``policy.strict.local_stream_interrupted`` — no reliable plugin-side
  streaming-interruption seam exists.
- ``policy.strict.provider_override_at_session_start`` — current strict LLM
  behavior refuses; it does not replace the provider.

``policy.strict.unconditional_override`` is also a legacy name, but it remains
live for an unresolved-provider refusal. Its name must not be read as evidence
that an override occurred.

``EgressRule`` is the closed vocabulary of the ``rule`` field that tool-egress
audit entries carry next to their ``reason`` (``policy.egress.tool_blocked``
for a refusal or an approval prompt). The ``egress.reader_*`` rules belong to
reader mode: a session that has read imported private history may no longer
act on it (see :mod:`.egress`).
"""

from typing import Literal

ReasonCode = Literal[
    "policy.strict.clearnet",
    "policy.strict.unknown_metadata",
    "policy.strict.unconditional_override",
    "policy.strict.cloud_not_allowlisted",  # classification record, emitted just before policy.strict.session_refused
    "policy.strict.cloud_allowlisted",  # strict local or cloud provider passed its identity/endpoint checks
    "policy.strict.cloud_endpoint_mismatch",
    "policy.strict.cloud_prompted_allow",
    "policy.strict.cloud_prompted_deny",  # operator denied, or no interactive terminal was available
    "policy.lenient.unknown_metadata_warning",
    "mordred.degraded.disable_unprotected",  # a required Mordred sibling plugin is disabled
    "mordred.degraded.no_origin_skill",  # Hermes supplies no trusted skill origin to pre_tool_call
    "mordred.degraded.no_resolved_provider",
    "policy.strict.local_stream_interrupted",
    "policy.strict.session_refused",  # action record for a strict LLM/session refusal
    "policy.strict.provider_override_at_session_start",
    "network.use",
    "network.use_failed",
    "network.bringup_failed",  # strict raises; non-strict may record a clearnet fallback
    "network.path_dropped",
    "network.transport_incompatible",  # provider/transport evidence cannot honor the protected route
    "keyvault.recovery_digest_mismatch",
    "keyvault.seed_display_aborted_screenshot",  # the macOS screen-capture detector fired during seed display
    "keyvault.unwrap_authorized",
    "keyvault.unwrap_denied",
    "keyvault.init_started",
    "keyvault.init_completed",
    "keyvault.init_denied",
    "keyvault.backup_exported",  # keyvault.api.export_backup() returned a blob
    "policy.strict.keyvault_uninitialized",
    "policy.lenient.keyvault_uninitialized_warning",
    "mordred.degraded.audit_encryption_unavailable",  # expected-encrypted audit fell back to plaintext
    "policy.egress.tool_blocked",
    "mordred.db_encryption.violation",
    "activity.capture_refused",
    "policy.egress.reader_mode",
    "activity.history_unavailable",
    "activity.capture_suspended",
]

EgressRule = Literal[
    "egress.ask",
    "egress.blocked_tool",
    "egress.blocklisted_domain",
    "egress.delegate_tainted",
    "egress.evaluation_failed",
    "egress.lockdown",
    "egress.malformed_bridge",
    "egress.outbound_tool",
    "egress.schedule",
    "egress.tainted_persist",
    "egress.tainted_session",
    "egress.uninspectable_exec",
    "egress.url_fetch",
    "egress.reader_no_session",
    "egress.reader_unrecorded",
    "egress.reader_locked",
    "egress.reader_web",
]
