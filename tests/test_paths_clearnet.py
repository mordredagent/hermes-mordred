"""Tests for ``hermes_mordred.network.paths.clearnet``.

Clearnet is the no-op path: no subprocess, no env mutation (proxy_env
handles env), no liveness probe needed. The module exists for symmetry
with ``tor`` / ``vpn`` so :mod:`hermes_mordred.network.runtime` (PR2) can
dispatch uniformly.
"""

from __future__ import annotations


def test_stop_is_noop() -> None:
    from hermes_mordred.network.paths import clearnet

    handle = clearnet.start()
    clearnet.stop(handle)  # must not raise


def test_health_always_true() -> None:
    """Clearnet has nothing to probe — always healthy."""
    from hermes_mordred.network.paths import clearnet

    handle = clearnet.start()
    assert clearnet.health(handle) is True
