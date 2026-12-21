"""Best-effort audit entries for the import collectors: counts and codes only, never message content.

Kept outside :mod:`hermes_mordred.imports.mail`, which never imports :mod:`logging`; the
logger here only receives the audit writer's own failures.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any, Final

__all__ = ["append"]

_LOG: Final = logging.getLogger(__name__)


def append(entry: Mapping[str, Any]) -> None:
    """Append ``entry`` to ``<home>/mordred/audit.log`` through the shared encryption-aware writer."""
    from .._core._audit_support import append_profile_audit

    append_profile_audit(entry, logger=_LOG, level=None)
