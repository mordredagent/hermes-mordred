"""Truthful Windows capability predicates over checked custody state (C5e).

Portable: real checked files and MRKW crypto with an injected native P-256
boundary, principal and platform admission. Capability reads never construct a
native backend, unwrap, generate, delete or launch a subprocess.

The ``native`` tests run real NTFS confidential/private admission, binary SID
and physical home identity, injecting only the CNG backend, the gateway
inventory gate, C4 helper presence and C4 structural runtime admission. They
are host-skipped off Windows and selected by the scoped Windows CI job.
"""

import dataclasses
import os
import subprocess

import pytest

from mordred_hermes._core import _config_io as cio
from mordred_hermes._private_fs import PrivateFSError, open_private_directory
from mordred_hermes.keyvault._database_mutation import database_key_mutation
from tests._windows_custody_fakes import windows_test_backend
from tests.test_private_fs_confidential_windows import descriptor
from tests.test_private_fs_confidential_windows import shared_home as shared_home
from tests.test_windows_custody import copy_custody, enrolled, fs, opt_out  # noqa: F401

native = pytest.mark.skipif(os.name != "nt", reason="actual NTFS custody capability and reset")

SUPPORTED = ("memory_custody", "native_audit", "telegram_hardware")
EXCLUDED = ("file_vault", "env_config_workspace_seals", "recovery", "presence")
UNPORTED = ("secret_store",)


def capability_module():
    from mordred_hermes.keyvault import _windows_capability

    return _windows_capability


@pytest.fixture
def caps(fs, monkeypatch):  # noqa: F811
    c, storage, home, backend = fs
    from mordred_hermes.keyvault import _seckey_helper

    cap = capability_module()
    monkeypatch.setattr(cap, "_platform", lambda: "win32")
    helper = str(home.parent / "bin" / "hermes-mordred-winkey.exe")
    monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: helper)
    monkeypatch.setattr(storage, "windows_memory_runtime_admitted", lambda executable=None: True)
    return cap, c, storage, home, backend


def forbid_native(monkeypatch, custody):
    """Fail if a capability read reaches native custody, unwrap or a subprocess."""
    from mordred_hermes.keyvault import wrap

    def tripwire(*args, **kwargs):
        raise AssertionError("capability read reached a forbidden native or subprocess operation")

    monkeypatch.setattr(custody, "windows_backend", tripwire)
    monkeypatch.setattr(wrap, "unwrap_dek", tripwire)
    monkeypatch.setattr(wrap, "wrap_dek", tripwire)
    monkeypatch.setattr(subprocess, "run", tripwire)
    monkeypatch.setattr(subprocess, "Popen", tripwire)


def reasons(result):
    return {item.name: (item.supported, item.available, item.reason) for item in result}


def assert_excluded(result):
    for name in EXCLUDED:
        assert reasons(result)[name] == (False, False, "excluded-on-windows")


def test_capability_shape_is_frozen_without_aggregate_ready_flag(caps, monkeypatch):
    cap, c, _, home, _ = caps
    forbid_native(monkeypatch, c)
    result = cap.windows_capabilities(home)
    assert tuple(item.name for item in result) == SUPPORTED + EXCLUDED + UNPORTED
    assert [field.name for field in dataclasses.fields(cap.WindowsCapability)] == [
        "name",
        "supported",
        "available",
        "reason",
    ]
    with pytest.raises(dataclasses.FrozenInstanceError):
        result[0].available = True
    assert not any("ready" in name.casefold() for name in dir(cap))
    assert_excluded(result)


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_non_windows_platform_refuses_as_unsupported(caps, monkeypatch, platform):
    cap, c, _, home, _ = caps
    forbid_native(monkeypatch, c)
    monkeypatch.setattr(cap, "_platform", lambda: platform)
    for call in (
        lambda: cap.windows_capabilities(home),
        lambda: cap.windows_capability(home, "memory_custody"),
        lambda: cap.windows_capability(home, "file_vault"),
        lambda: cap.excluded_artifacts(home),
    ):
        with pytest.raises(PrivateFSError) as refused:
            call()
        assert refused.value.reason == "unsupported"
    assert not (home / "mordred").exists()


def test_absent_and_fresh_homes_are_supported_but_not_enrolled(caps, monkeypatch):
    cap, c, _, home, backend = caps
    forbid_native(monkeypatch, c)
    absent = home.parent / "absent"
    for target in (absent, home):
        result = reasons(cap.windows_capabilities(target))
        for name in SUPPORTED:
            assert result[name] == (True, False, "not-enrolled")
    assert not absent.exists()
    assert not (home / "mordred").exists()
    assert backend.calls == []


def test_managed_roles_are_available_from_checked_ownership_only(caps, monkeypatch):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory", "audit", "telegram")
    calls = list(backend.calls)
    forbid_native(monkeypatch, c)
    result = cap.windows_capabilities(home)
    for name in SUPPORTED:
        assert reasons(result)[name] == (True, True, "enrolled")
    assert_excluded(result)
    assert backend.calls == calls
    assert cap.windows_capability(home, "native_audit") == result[1]


def test_unmanaged_roles_stay_independent(caps, monkeypatch):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "audit")
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(home))
    assert result["native_audit"] == (True, True, "enrolled")
    assert result["memory_custody"] == (True, False, "not-enrolled")
    assert result["telegram_hardware"] == (True, False, "not-enrolled")


@pytest.mark.parametrize("failure", ["missing", "raises"])
def test_missing_or_uncertain_helper_is_never_available(caps, monkeypatch, failure):
    cap, c, _, home, backend = caps
    from mordred_hermes.keyvault import _seckey_helper

    enrolled(c, home, backend, "memory", "audit")

    def raises():
        raise OSError("PATH lookup failed")

    monkeypatch.setattr(_seckey_helper, "find_winkey_helper", (lambda: None) if failure == "missing" else raises)
    forbid_native(monkeypatch, c)
    expected = "helper-missing" if failure == "missing" else "helper-uncertain"
    result = reasons(cap.windows_capabilities(home))
    assert result["memory_custody"] == (True, False, expected)
    assert result["native_audit"] == (True, False, expected)
    assert result["telegram_hardware"] == (True, False, expected)


def test_memory_requires_structural_c4_runtime_admission(caps, monkeypatch):
    cap, c, storage, home, backend = caps
    enrolled(c, home, backend, "memory", "audit")
    monkeypatch.setattr(storage, "windows_memory_runtime_admitted", lambda executable=None: False)
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(home))
    assert result["memory_custody"] == (True, False, "runtime-not-admitted")
    assert result["native_audit"] == (True, True, "enrolled")


def test_lost_memory_wrapper_is_broken_without_hiding_other_roles(caps, monkeypatch):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory", "audit")
    (home / "mordred" / "memory-key.wrapped").unlink()
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(home))
    assert result["memory_custody"] == (True, False, "custody-broken")
    assert result["native_audit"] == (True, True, "enrolled")


def test_retained_marker_without_ownership_is_broken_not_fresh(caps, monkeypatch):
    cap, c, _, home, _ = caps
    with open_private_directory(home / "mordred", create=True) as d, d.transaction() as tx:
        tx.create_bytes("memory-vault.marker", b"1\n")
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(home))
    assert result["memory_custody"] == (True, False, "custody-broken")
    assert result["native_audit"] == (True, False, "not-enrolled")


def test_unresolved_journal_is_uncertain(caps, monkeypatch):
    cap, c, _, home, backend = caps

    def denied(*args, **kwargs):
        raise c.CustodyError("native unavailable")

    enrolled(c, home, backend, "memory")
    monkeypatch.setattr(backend, "generate_enclave_key", denied)
    with pytest.raises(c.CustodyError), c.windows_custody_session(home, backend=backend) as session:
        session.enroll_role("telegram")
    journal = home / "mordred" / "windows-telegram.pending.json"
    before = journal.read_bytes()
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(home))
    assert result["telegram_hardware"] == (True, False, "custody-uncertain")
    assert result["memory_custody"] == (True, True, "enrolled")
    assert journal.read_bytes() == before


def test_copied_home_is_broken_for_every_role(caps, monkeypatch):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory", "audit")
    copied = home.parent / "copied"
    copy_custody(home, copied)
    forbid_native(monkeypatch, c)
    result = reasons(cap.windows_capabilities(copied))
    for name in SUPPORTED:
        assert result[name] == (True, False, "custody-broken")
    assert_excluded(cap.windows_capabilities(copied))


@pytest.mark.parametrize(
    "error,expected",
    [
        (PrivateFSError("unsafe", "ancestor_identity"), "custody-unsafe"),
        (PrivateFSError("access_denied", "open"), "custody-unsafe"),
        (PrivateFSError("io", "read", commit_state="uncertain"), "custody-uncertain"),
        (PrivateFSError("busy", "canonical_lock"), "custody-uncertain"),
        (cio.PolicyPendingError("pending policy publication"), "custody-uncertain"),
    ],
)
def test_unsafe_or_uncertain_storage_is_classified_never_available(caps, monkeypatch, error, expected):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory")

    def refuse(path):
        raise error

    monkeypatch.setattr(cio, "open_optional_confidential_directory", refuse)
    forbid_native(monkeypatch, c)
    result = cap.windows_capabilities(home)
    for name in SUPPORTED:
        assert reasons(result)[name] == (True, False, expected)
    assert_excluded(result)


def test_unclassified_failure_propagates_instead_of_reporting(caps, monkeypatch):
    cap, c, _, home, _ = caps

    def broken(path):
        raise RuntimeError("programming error")

    monkeypatch.setattr(cio, "open_optional_confidential_directory", broken)
    forbid_native(monkeypatch, c)
    with pytest.raises(RuntimeError, match="programming error"):
        cap.windows_capabilities(home)


def test_excluded_capability_query_reads_no_custody(caps, monkeypatch):
    cap, c, _, home, _ = caps

    def tripwire(*args, **kwargs):
        raise AssertionError("excluded capability touched custody")

    monkeypatch.setattr(c, "windows_custody_session", tripwire)
    monkeypatch.setattr(cio, "open_optional_confidential_directory", tripwire)
    forbid_native(monkeypatch, c)
    for name in EXCLUDED:
        assert cap.windows_capability(home, name) == cap.WindowsCapability(name, False, False, "excluded-on-windows")
    with pytest.raises(ValueError):
        cap.windows_capability(home, "windows_ready")


def run_promptly(call, timeout=10.0):
    """Run ``call`` on a daemon thread; a blocking lock wait fails instead of hanging."""
    import threading

    outcome = {}

    def target():
        try:
            outcome["value"] = call()
        except BaseException as exc:  # reported to the test thread
            outcome["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout)
    assert not worker.is_alive(), "capability read blocked on a held lock"
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def hold_in_child(path):
    import sys

    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from mordred_hermes._private_fs import open_private_directory\n"
        "with open_private_directory(Path(sys.argv[1])) as d, d.transaction():\n"
        "    print('held', flush=True)\n"
        "    sys.stdin.read()\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", script, str(path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert child.stdout.readline().strip() == "held"
    return child


def release_child(child):
    child.stdin.close()
    child.wait(timeout=15)
    assert child.returncode == 0


def test_canonical_session_held_by_another_thread_is_uncertain_promptly(caps, monkeypatch):
    import threading

    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory")
    forbid_native(monkeypatch, c)
    held, release = threading.Event(), threading.Event()

    def holder():
        with cio.canonical_session(cio.CanonicalPaths(home), scope="policy"):
            held.set()
            release.wait(timeout=30)

    thread = threading.Thread(target=holder, daemon=True)
    thread.start()
    assert held.wait(timeout=10)
    try:
        result = reasons(run_promptly(lambda: cap.windows_capabilities(home)))
        with pytest.raises(PrivateFSError) as busy:
            run_promptly(lambda: cap.excluded_artifacts(home))
        assert busy.value.reason == "busy"
    finally:
        release.set()
        thread.join(timeout=10)
    for name in SUPPORTED:
        assert result[name] == (True, False, "custody-uncertain")
    assert reasons(cap.windows_capabilities(home))["memory_custody"] == (True, True, "enrolled")


@pytest.mark.parametrize("holder", ["home", "mordred"])
def test_directory_lock_held_by_another_process_is_uncertain_promptly(caps, monkeypatch, holder):
    cap, c, _, home, backend = caps
    enrolled(c, home, backend, "memory", "audit")
    child = hold_in_child(home if holder == "home" else home / "mordred")
    try:
        forbid_native(monkeypatch, c)
        result = reasons(run_promptly(lambda: cap.windows_capabilities(home)))
        with pytest.raises(PrivateFSError) as busy:
            run_promptly(lambda: cap.excluded_artifacts(home))
        assert busy.value.reason == "busy"
    finally:
        release_child(child)
    for name in SUPPORTED:
        assert result[name] == (True, False, "custody-uncertain")


def test_runtime_admission_failure_is_uncertain_not_available(caps, monkeypatch):
    cap, c, storage, home, backend = caps
    enrolled(c, home, backend, "memory")

    def unreadable(executable=None):
        raise PermissionError("interpreter metadata unreadable")

    monkeypatch.setattr(storage, "windows_memory_runtime_admitted", unreadable)
    forbid_native(monkeypatch, c)
    assert reasons(cap.windows_capabilities(home))["memory_custody"] == (True, False, "runtime-uncertain")


def test_unported_secret_store_is_reported_without_custody(caps, monkeypatch):
    cap, c, _, home, _ = caps
    forbid_native(monkeypatch, c)
    result = cap.windows_capabilities(home)
    assert result[-1] == cap.WindowsCapability("secret_store", False, False, "not-ported-on-windows")

    def tripwire(*args, **kwargs):
        raise AssertionError("secret_store capability touched custody")

    monkeypatch.setattr(c, "windows_custody_session", tripwire)
    monkeypatch.setattr(cio, "canonical_session", tripwire)
    assert cap.windows_capability(home, "secret_store") == result[-1]


@pytest.fixture
def native_custody(shared_home, monkeypatch):
    from mordred_hermes.keyvault import _memory_storage as storage
    from mordred_hermes.keyvault import _seckey_helper
    from mordred_hermes.keyvault import _windows_custody as custody

    home = shared_home
    backend = windows_test_backend()
    helper = str(home.parent / "bin" / "hermes-mordred-winkey.exe")
    monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: helper)
    monkeypatch.setattr(storage, "windows_memory_runtime_admitted", lambda executable=None: True)
    monkeypatch.setattr(custody, "require_stopped_windows_gateways", lambda path: None)
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        custody.windows_custody_session(home, create=True, backend=backend) as session,
    ):
        session.enroll_memory(database_lease=database_lease)
        session.enroll_role("audit")
    return custody, home, backend


def native_reasons(home):
    return {item.name: (item.available, item.reason) for item in capability_module().windows_capabilities(home)}


@native
def test_native_inherited_home_and_case_alias_report_same_checked_roles(native_custody, monkeypatch):
    custody, home, backend = native_custody
    parent = descriptor(home)
    calls = list(backend.calls)

    def forbidden():
        raise AssertionError("capability constructed a native backend")

    monkeypatch.setattr(custody, "windows_backend", forbidden)
    expected = {
        "memory_custody": (True, "enrolled"),
        "native_audit": (True, "enrolled"),
        "telegram_hardware": (False, "not-enrolled"),
    }
    alias = home.with_name(home.name.upper())
    for target in (home, alias):
        result = native_reasons(target)
        assert {name: result[name] for name in SUPPORTED} == expected
        assert result["file_vault"] == (False, "excluded-on-windows")
    assert backend.calls == calls
    assert descriptor(home) == parent


@native
def test_native_case_alias_memory_reset_preserves_audit_and_lock(native_custody):
    custody, home, backend = native_custody
    alias = home.with_name(home.name.upper())
    opt_out(home)
    with (
        database_key_mutation(root=alias, generation=None) as database_lease,
        custody.windows_custody_session(alias, backend=backend) as session,
    ):
        audit = session.lease("audit")
        memory = session.lease("memory")
        assert session.reset_role("memory", database_lease=database_lease).deleted == (memory.generation,)
        session.validate_lease(audit)
    assert memory.native_key_id not in backend._keys
    assert audit.native_key_id in backend._keys
    assert (home / "mordred").is_dir()
    assert (home / "mordred" / ".mordred-fs.lock").exists()


@native
def test_native_copied_home_refuses_capabilities_and_reset(native_custody):
    custody, home, backend = native_custody
    copied = home.parent / "copied home"
    # Even an explicit opt-out cannot authorize deleting foreign custody.
    copy_custody(home, copied, ("memory-vault.optout", b"1\n"))
    before = {name: (copied / "mordred" / name).read_bytes() for name in ("windows-custody.json", "memory-key.wrapped")}
    calls = list(backend.calls)
    result = native_reasons(copied)
    for name in SUPPORTED:
        assert result[name] == (False, "custody-broken")
    for role in ("memory", "audit"):
        # A missing lease is refused first; hold one so foreign custody itself refuses.
        with (
            database_key_mutation(root=copied, generation=None) as database_lease,
            pytest.raises(custody.CustodyError),
            custody.windows_custody_session(copied, backend=backend) as session,
        ):
            session.reset_role(role, erase_authorized=True, database_lease=database_lease)
    assert backend.calls == calls
    assert {name: (copied / "mordred" / name).read_bytes() for name in before} == before
