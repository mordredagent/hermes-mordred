"""Real checked filesystem/MRKW/MRAL with only native custody boundaries injected."""

import base64
import gzip
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import replace

import pytest

from hermes_mordred._core._audit_session import AuditSession, audit_session
from hermes_mordred._core._config_io import PublicationReceipt
from hermes_mordred._private_fs import PrivateFSError, open_private_directory
from hermes_mordred.keyvault import log_encryption as log
from hermes_mordred.keyvault._database_mutation import database_key_mutation
from hermes_mordred.keyvault._exceptions import WrapKeyNotFound, WrapNativeUnavailable
from tests import test_windows_custody
from tests._private_files import write_private
from tests._windows_audit_process_fakes import ProcessBackend
from tests.test_private_fs_processes import _line

custody_fixture = test_windows_custody.fs


@pytest.fixture(name="fs")
def audit_fs(custody_fixture):
    return custody_fixture


def assert_no_cached_dek(writer):
    absent = writer._dek is None
    assert absent, "cached audit DEK was not dropped"


def assert_wiped(buffer):
    wiped = buffer is not None and not any(buffer)
    assert wiped, "cached audit DEK was not wiped"


def adapter():
    from hermes_mordred.keyvault import windows_audit

    return windows_audit


@pytest.fixture(autouse=True)
def checked_audit_boundary(fs, monkeypatch):
    from hermes_mordred._core import _audit_session, _config_io

    a = adapter()
    monkeypatch.setattr(a, "open_optional_private_directory", _config_io.open_optional_private_directory)
    monkeypatch.setattr(
        _audit_session.fs, "open_optional_private_directory", _config_io.open_optional_private_directory
    )


def enrolled(fs):
    custody, _, home, backend = fs
    with custody.windows_custody_session(home, create=True, backend=backend) as session:
        lease = session.enroll_role("audit")
    return adapter(), custody, home, backend, lease


def provider(a, home, backend):
    return a.WindowsAuditProvider(home, backend=backend)


def started(fs, event="before"):
    """Enrolled profile plus a default-path writer that has appended one entry."""
    a, c, home, backend, lease = enrolled(fs)
    path = home / "mordred" / "audit.log"
    w = provider(a, home, backend).writer(path)
    w.append({"event": event})
    return a, c, home, backend, lease, path, w


def decrypt(a, path, home, backend, **kwargs):
    return a.decrypt_windows_log_file(path, home=home, backend=backend, audit_sink=lambda event: None, **kwargs)


def custom_directory(home, name="custom"):
    custom = home.parent / name
    with open_private_directory(custom, create=True):
        pass
    return custom


def test_audit_provider_is_load_only_without_filevault_or_memory(fs):
    a = adapter()
    c, _, home, backend = fs
    with pytest.raises(c.CustodyError):
        provider(a, home, backend).writer(home / "mordred" / "audit.log")
    assert not backend.calls
    assert not (home / "mordred").exists()


def test_exact_owned_native_lookup_current_retained_and_wrong_role(fs):
    c, _, home, backend = fs
    with c.windows_custody_session(home, create=True, backend=backend) as session:
        old = session.enroll_role("audit")
        current = session.enroll_role("audit", retain_current=True)
        assert session.lease_for_native("audit", old.native_key_id) == old
        assert session.lease_for_native("audit", current.native_key_id) == current
        with pytest.raises(c.CustodyError):
            session.lease_for_native("memory", old.native_key_id)
        with pytest.raises(c.CustodyError):
            session.lease_for_native("audit", "arbitrary.native.tag")


def test_writer_mral_roundtrip_independent_of_filevault(fs):
    a, _, home, backend, lease = enrolled(fs)
    path = home / "mordred" / "audit.log"
    w = provider(a, home, backend).writer(path)
    w.append({"event": "first", "ts": "fixed"})
    header = json.loads(path.read_bytes().splitlines()[0])
    assert header["key_id"] == log.AUDIT_LOG_KEY_ID
    assert header["native_key_id"] == lease.native_key_id
    assert len(base64.b64decode(header["wdek"])) == 127
    assert decrypt(a, path, home, backend) == [{"event": "first", "ts": "fixed"}]
    assert not (home / "mordred" / "keyvault").exists()
    assert not (home / "mordred" / "memory-key.wrapped").exists()
    w.close()
    assert_no_cached_dek(w)


def test_retained_audit_history_and_stale_writer_refusal(fs):
    a, c, home, backend, old, path, w = started(fs, "old")
    cached = w._dek
    with c.windows_custody_session(home, backend=backend) as session:
        session.enroll_role("audit", retain_current=True)
    before = path.read_bytes()
    with pytest.raises(c.CustodyError):
        w.append({"event": "stale"})
    assert_no_cached_dek(w)
    assert_wiped(cached)
    assert path.read_bytes() == before
    assert decrypt(a, path, home, backend)[0]["event"] == "old"
    fresh = provider(a, home, backend).writer(path)
    fresh.append({"event": "new"})
    historical = next(path.parent.glob("audit.log.*.gz"))
    assert decrypt(a, historical, home, backend)[0]["event"] == "old"
    assert old.native_key_id in backend._keys


def test_missing_native_lookup_never_regenerates(fs):
    a, _, home, backend, _lease = enrolled(fs)
    backend._keys.clear()
    with pytest.raises(WrapKeyNotFound):
        provider(a, home, backend).writer(home / "mordred" / "audit.log")
    assert [op for op, _ in backend.calls].count("generate") == 1


def test_header_swap_wipes_cached_dek_and_refuses_foreign_selector(fs):
    _a, c, _home, _backend, _, path, w = started(fs, "first")
    cached = w._dek
    lines = path.read_bytes().splitlines()
    header = json.loads(lines[0])
    header["native_key_id"] = "arbitrary.native.tag"
    path.write_bytes(json.dumps(header).encode() + b"\n" + b"\n".join(lines[1:]) + b"\n")
    before = path.read_bytes()
    with pytest.raises(c.CustodyError):
        w.append({"event": "refuse"})
    assert_wiped(cached)
    assert_no_cached_dek(w)
    assert path.read_bytes() == before
    assert not list(path.parent.glob("audit.log.*.gz"))


def test_two_writers_checked_rotation_preserves_all_events(fs):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    p = provider(a, home, backend)
    first, second = p.writer(path), p.writer(path)
    for n in range(6):
        (first if n % 2 == 0 else second).append({"n": n})
    values = []
    for candidate in [path, *path.parent.glob("audit.log.*.gz")]:
        values += decrypt(a, candidate, home, backend)
    assert sorted(event["n"] for event in values) == list(range(6))


def test_writer_interrupted_between_rotation_and_new_active_keeps_history_and_fails_closed(fs, monkeypatch):
    a, c, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    p = provider(a, home, backend)
    survivor, interrupted = p.writer(path), p.writer(path)
    survivor.append({"n": 0})
    create = a._RecordedAudit.create
    armed = [True]

    def interrupt_new_active(self, name, data):
        if armed[0] and name == path.name:
            raise KeyboardInterrupt  # stands in for a killed process
        return create(self, name, data)

    monkeypatch.setattr(a._RecordedAudit, "create", interrupt_new_active)
    # The canonical session reports the interrupt as an uncertain publication.
    with pytest.raises(PrivateFSError, match="audit_operation_interrupted"):
        interrupted.append({"n": 1})
    # monkeypatch.undo() would also remove the autouse audit boundary.
    armed[0] = False
    assert not path.exists()
    rotated = [entry.name for entry in path.parent.glob("audit.log.*")]
    assert len(rotated) == 1 and rotated[0].endswith(".gz")
    with pytest.raises(PrivateFSError, match="audit_active_missing"):
        survivor.append({"n": 2})
    with pytest.raises(c.CustodyError, match="poison"):
        survivor.append({"n": 3})
    assert not path.exists()
    p.writer(path).append({"n": 4})
    entries = []
    for candidate in [path, *path.parent.glob("audit.log.*")]:
        entries += decrypt(a, candidate, home, backend)
    assert sorted(event["n"] for event in entries) == [0, 4]


def test_decrypt_callback_explicit_custody_reuses_loan_after_audit_unlock(fs):
    a, c, home, backend, _, path, w = started(fs)
    with (
        c.windows_custody_session(home, backend=backend) as session,
        session.canonical.borrow_mordred_transaction() as loan,
    ):

        def sink(event):
            # Snapshot is immutable; explicit borrowing avoids another home.
            w.append_in_custody(event, custody=session, transaction=loan)

        result = a.decrypt_windows_log_file(path, home=home, backend=backend, audit_sink=sink, custody=session)
    assert [event["event"] for event in result] == ["before"]
    assert len(decrypt(a, path, home, backend)) == 2


INVALID_WRAPPER = "invalid-wrapper"


@pytest.mark.parametrize(
    "payload",
    [b"", b"not json\n", b'{"fmt":"MRAL","ver":1}\n', b"{}\n", b"\x1f\x8bmalformed", INVALID_WRAPPER],
    ids=["empty", "not-json", "malformed-mral", "empty-object", "malformed-gzip", "invalid-wrapper"],
)
def test_bounded_malformed_read_never_calls_native(fs, payload):
    a, _, home, backend, lease = enrolled(fs)
    path = home / "mordred" / "audit.log"
    if payload == INVALID_WRAPPER:
        payload = log._make_log_header(b"invalid wrapper", log.AUDIT_LOG_KEY_ID, lease.native_key_id) + b"\n"
    write_private(path, payload)
    before = len(backend.calls)
    with pytest.raises(log.AuditLogDecryptError):
        decrypt(a, path, home, backend)
    assert len(backend.calls) == before


def test_gzip_and_snapshot_limits(fs):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    write_private(path, gzip.compress(b"A" * 2048))
    with pytest.raises(PrivateFSError, match="audit_decode_limit"):
        decrypt(a, path, home, backend, max_output_bytes=1024)
    with pytest.raises(PrivateFSError, match="audit_read_limit"):
        decrypt(a, path, home, backend, max_file_bytes=1)


def test_wrong_home_and_copied_header_refuse(fs):
    a, c, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    provider(a, home, backend).writer(path).append({"event": "owned"})
    other = custom_directory(home, "other")
    with c.windows_custody_session(other, create=True, backend=backend) as session:
        session.enroll_role("audit")
        with pytest.raises(c.CustodyError):
            decrypt(a, path, home, backend, custody=session)
    with pytest.raises(c.CustodyError):
        decrypt(a, path, other, backend)


def test_default_loan_lifetime_and_wrong_transaction_refusal(fs):
    a, c, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    custom = custom_directory(home)
    w = provider(a, home, backend).writer(path)
    custom_writer = provider(a, home, backend).writer(custom / "audit.log")
    with c.windows_custody_session(home, backend=backend) as session:
        with session.canonical.borrow_mordred_transaction() as loan:
            w.append_in_custody({"event": "borrowed"}, custody=session, transaction=loan)
            before = path.read_bytes()
            # Another directory's transaction never authorizes the default log...
            with (
                open_private_directory(custom) as directory,
                directory.transaction() as foreign,
                pytest.raises(PrivateFSError, match="audit_borrow_identity"),
            ):
                w.append_in_custody({"event": "foreign"}, custody=session, transaction=foreign)
            # ...and the default loan never authorizes a custom directory.
            with pytest.raises(PrivateFSError, match="audit_borrow_identity"):
                custom_writer.append_in_custody({"event": "mismatched"}, custody=session, transaction=loan)
            assert path.read_bytes() == before
            assert not (custom / "audit.log").exists()
        with pytest.raises(RuntimeError):
            w.append_in_custody({"event": "expired"}, custody=session, transaction=loan)
    with pytest.raises(RuntimeError):
        w.append_in_custody({"event": "closed"}, custody=session)


def test_writer_lease_forgery_is_not_authority(fs):
    _a, c, home, backend, lease = enrolled(fs)
    with c.windows_custody_session(home, backend=backend) as session, pytest.raises(c.CustodyError):
        session.validate_lease(replace(lease, epoch=lease.epoch + 1))


def test_missing_active_identity_never_autorecreates(fs):
    _a, c, _home, _backend, _, path, w = started(fs)
    cached = w._dek
    path.unlink()
    with pytest.raises(PrivateFSError, match="audit_active_missing"):
        w.append({"event": "lost"})
    assert_wiped(cached)
    assert not path.exists()
    with pytest.raises(c.CustodyError, match="poison"):
        w.append({"event": "retry"})
    assert not path.exists()


def test_audit_retained_history_survives_memory_purge_and_reenroll(fs, monkeypatch):
    a, c, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    provider(a, home, backend).writer(path).append({"event": "retained"})
    monkeypatch.setattr(c, "require_stopped_windows_gateways", lambda home: None)
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        c.windows_custody_session(home, backend=backend) as session,
    ):
        session.enroll_memory(database_lease=database_lease)
        memory = session.lease("memory")
    with open_private_directory(home / "mordred") as directory, directory.transaction() as tx:
        tx.create_bytes("memory-vault.optout", b"1\n")
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        c.windows_custody_session(home, backend=backend) as session,
    ):
        session.delete_role(memory, database_lease=database_lease)
        session.enroll_memory(database_lease=database_lease)
    assert decrypt(a, path, home, backend)[0]["event"] == "retained"


def test_custom_snapshot_releases_directory_lock_before_unwrap_callback(fs):
    a, c, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    path = custom / "audit.log"
    w = provider(a, home, backend).writer(path)
    w.append({"event": "before"})
    with c.windows_custody_session(home, backend=backend) as session:

        def sink(event):
            # Different directory than the retained lifecycle loan: a live
            # C7a session would refuse implicit cross-directory reentrancy.
            with audit_session(home / "mordred" / "unused", transaction=loan):
                pass
            w.append_in_custody(event, custody=session)

        with session.canonical.borrow_mordred_transaction() as loan:
            entries = a.decrypt_windows_log_file(path, home=home, backend=backend, audit_sink=sink, custody=session)
    assert len(entries) == 1
    assert len(decrypt(a, path, home, backend)) == 2


@pytest.mark.parametrize("mutation", ["append", "create", "rename", "delete"])
def test_custom_each_uncertain_mutation_and_catch_is_monotonic(fs, monkeypatch, mutation):
    a, c, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    # rotate_bytes=1 makes the next append rotate (create/rename/delete).
    rotation = {} if mutation == "append" else {"rotate_bytes": 1}
    w = provider(a, home, backend).writer(custom / "audit.log", **rotation)
    if mutation != "create":
        w.append({"event": "old"})
    original = getattr(AuditSession, mutation)

    def interrupted(self, *args, **kwargs):
        original(self, *args, **kwargs)
        raise PrivateFSError("io", "injected_after_" + mutation, commit_state="uncertain")

    monkeypatch.setattr(AuditSession, mutation, interrupted)
    with (
        pytest.raises(PrivateFSError) as failure,
        c.windows_custody_session(home, backend=backend) as session,
        suppress(PrivateFSError),
    ):
        w.append_in_custody({"event": "new"}, custody=session)
    assert failure.value.commit_state == "uncertain"
    assert_no_cached_dek(w)
    with pytest.raises(c.CustodyError, match="poison"):
        w.append({"event": "retry"})


def test_corrupt_ciphertext_authentication_refuses(fs):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    provider(a, home, backend).writer(path).append({"event": "auth"})
    header, encoded = path.read_bytes().splitlines()
    blob = bytearray(base64.b64decode(encoded))
    blob[-1] ^= 1
    path.write_bytes(header + b"\n" + base64.b64encode(blob) + b"\n")
    with pytest.raises(log.AuditLogDecryptError, match="authentication"):
        decrypt(a, path, home, backend)


def test_custom_missing_directory_and_home_path_refuse_without_creation(fs):
    a, _, home, backend, _ = enrolled(fs)
    missing = home.parent / "absent" / "audit.log"
    with pytest.raises(PrivateFSError, match="audit_directory"):
        provider(a, home, backend).writer(missing).append({"event": "refuse"})
    assert not missing.parent.exists()
    with pytest.raises(PrivateFSError, match="audit_home_lock_order"):
        provider(a, home, backend).writer(home / "audit.log").append({"event": "refuse"})
    assert not (home / "audit.log").exists()


def test_custom_child_exit_failure_is_sticky_after_caught_error(fs, monkeypatch):
    from contextlib import contextmanager

    a, c, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    w = provider(a, home, backend).writer(custom / "audit.log")
    original = a.audit_session

    @contextmanager
    def failing_child(*args, **kwargs):
        with original(*args, **kwargs) as session:
            yield session
        raise PrivateFSError("io", "injected_child_exit", commit_state="uncertain")

    monkeypatch.setattr(a, "audit_session", failing_child)
    with (
        pytest.raises(PrivateFSError) as failure,
        c.windows_custody_session(home, backend=backend) as session,
        suppress(PrivateFSError),
    ):
        w.append_in_custody({"event": "published"}, custody=session)
    assert failure.value.operation == "injected_child_exit"
    assert failure.value.commit_state == "uncertain"
    assert_no_cached_dek(w)
    assert (custom / "audit.log").exists()


def test_checked_owned_identity_swap_rotates_and_wipes_old_buffer(fs):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    first = provider(a, home, backend).writer(path)
    second = provider(a, home, backend).writer(path)
    first.append({"event": "first"})
    cached = first._dek
    second.append({"event": "second"})
    first.append({"event": "third"})
    assert_wiped(cached)
    assert decrypt(a, path, home, backend)[0]["event"] == "third"


def test_stale_profile_manifest_absence_wipes_before_any_mutation(fs):
    _a, c, home, backend, _, path, w = started(fs, "old")
    before = path.read_bytes()
    (home / "mordred" / c.MANIFEST).unlink()
    with pytest.raises(c.CustodyError):
        w.append({"event": "refuse"})
    assert_no_cached_dek(w)
    assert path.read_bytes() == before
    assert [op for op, _ in backend.calls].count("generate") == 1


@pytest.mark.parametrize(
    ("owner", "name", "error"),
    [(AuditSession, "append", ValueError), (PublicationReceipt, "mark_published", RuntimeError)],
    ids=["session-append", "receipt"],
)
def test_generic_failure_after_custom_header_publication_poisoned_and_classified(fs, monkeypatch, owner, name, error):
    a, c, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    w = provider(a, home, backend).writer(custom / "audit.log")

    def generic_failure(self, *args, **kwargs):
        # Sealing precedes publication; fail the first primitive after the
        # checked header create with a generic (unclassified) exception.
        raise error("injected generic failure")

    with monkeypatch.context() as patch:
        patch.setattr(owner, name, generic_failure)
        with pytest.raises(PrivateFSError) as caught:
            w.append({"event": "published"})
    assert isinstance(caught.value.__cause__, error)
    assert caught.value.commit_state == "uncertain"
    assert (custom / "audit.log").exists()
    assert_no_cached_dek(w)
    with pytest.raises(c.CustodyError, match="poison"):
        w.append({"event": "retry"})


def _transient_native_failure(*args, **kwargs):
    __tracebackhide__ = True  # Never render injected native selector or DEK arguments.
    raise WrapNativeUnavailable("injected transient native failure")


@pytest.mark.parametrize("interruption", ["definite_failure", "close"])
def test_owned_active_identity_survives_definite_failure_and_close(fs, monkeypatch, interruption):
    _a, c, _home, backend, _, path, w = started(fs)
    cached = w._dek
    if interruption == "close":
        w.close()
    else:
        export = backend.get_enclave_public_key
        monkeypatch.setattr(backend, "get_enclave_public_key", _transient_native_failure)
        with pytest.raises(WrapNativeUnavailable):
            w.append({"event": "transient"})
        monkeypatch.setattr(backend, "get_enclave_public_key", export)
    assert_wiped(cached)
    assert_no_cached_dek(w)
    path.unlink()
    with pytest.raises(PrivateFSError, match="audit_active_missing"):
        w.append({"event": "lost"})
    assert not path.exists()
    with pytest.raises(c.CustodyError, match="poison"):
        w.append({"event": "retry"})
    assert not list(path.parent.glob("audit.log*"))


@pytest.mark.parametrize("custom", [False, True], ids=["default", "custom"])
def test_definite_wrap_failure_precedes_rotation_and_poisons_no_writer(fs, monkeypatch, custom):
    a, c, home, backend, _ = enrolled(fs)
    directory = custom_directory(home) if custom else home / "mordred"
    path = directory / "audit.log"
    p = provider(a, home, backend)
    gateway = p.writer(path)
    gateway.append({"event": "before"})
    before = path.read_bytes()
    cli = p.writer(path)  # Every CLI invocation constructs a fresh writer.
    wrap = a.wrap_dek
    monkeypatch.setattr(a, "wrap_dek", _transient_native_failure)
    with pytest.raises(WrapNativeUnavailable):
        cli.append({"event": "refused"})
    # A caught definite failure leaves the owning outer canonical exit clean.
    with c.windows_custody_session(home, backend=backend) as session, pytest.raises(WrapNativeUnavailable):
        cli.append_in_custody({"event": "refused"}, custody=session)
    monkeypatch.setattr(a, "wrap_dek", wrap)
    assert_no_cached_dek(cli)
    assert path.read_bytes() == before
    assert [candidate.name for candidate in directory.glob("audit.log*")] == ["audit.log"]
    gateway.append({"event": "gateway"})
    cli.append({"event": "cli"})
    gateway.append({"event": "gateway-again"})
    events = []
    for candidate in directory.glob("audit.log*"):
        events += decrypt(a, candidate, home, backend)
    assert sorted(event["event"] for event in events) == ["before", "cli", "gateway", "gateway-again"]


def _local_crypto_failure(*args, **kwargs):
    __tracebackhide__ = True  # Never render the injected DEK arguments.
    raise ValueError("injected crypto failure")


@pytest.mark.parametrize(
    ("custom", "name", "failure", "error"),
    [
        (False, "wrap_dek", _transient_native_failure, WrapNativeUnavailable),
        (True, "encrypt", _local_crypto_failure, ValueError),
    ],
    ids=["fresh-default-wrap", "custom-local-seal"],
)
def test_fresh_writer_definite_wrap_failure_creates_no_active_file(fs, monkeypatch, custom, name, failure, error):
    a, c, home, backend, _ = enrolled(fs)
    path = (custom_directory(home) if custom else home / "mordred") / "audit.log"
    w = provider(a, home, backend).writer(path)
    with monkeypatch.context() as patch:
        patch.setattr(a, name, failure)
        with c.windows_custody_session(home, backend=backend) as session, pytest.raises(error, match="injected"):
            w.append_in_custody({"event": "refused"}, custody=session)
    # Wrapping and sealing precede publication: nothing is created.
    assert not path.exists()
    assert_no_cached_dek(w)
    w.append({"event": "usable"})
    assert [event["event"] for event in decrypt(a, path, home, backend)] == ["usable"]


def test_custody_exit_failure_settles_before_another_thread_reuses_writer(fs, monkeypatch):
    a, c, _home, _backend, _, _path, w = started(fs)
    scope = a._custody_scope
    first = threading.current_thread()
    released, second_done = threading.Event(), threading.Event()
    outcome = {}

    @contextmanager
    def exit_uncertain(*args, **kwargs):
        with scope(*args, **kwargs) as session:
            yield session
        if threading.current_thread() is first:
            # Every custody lock is released; only the writer settles this outcome.
            released.set()
            second_done.wait(timeout=1)
            raise PrivateFSError("io", "injected_custody_exit", commit_state="uncertain")

    def second():
        try:
            released.wait(timeout=10)
            w.append({"event": "second"})
            outcome["second"] = "appended"
        except Exception as exc:
            outcome["second"] = exc
        finally:
            second_done.set()

    monkeypatch.setattr(a, "_custody_scope", exit_uncertain)
    thread = threading.Thread(target=second)
    thread.start()
    try:
        with pytest.raises(PrivateFSError, match="injected_custody_exit"):
            w.append({"event": "first"})
    finally:
        thread.join(timeout=10)
    assert isinstance(outcome["second"], c.CustodyError)
    assert "poison" in str(outcome["second"])


@pytest.mark.parametrize("mutation", ["create", "append"])
def test_interrupt_after_custom_publication_is_recorded_and_reraised_unchanged(fs, monkeypatch, mutation):
    a, c, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    w = provider(a, home, backend).writer(custom / "audit.log")
    original = getattr(AuditSession, mutation)

    def interrupted(self, *args, **kwargs):
        original(self, *args, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(AuditSession, mutation, interrupted)
    unchanged = []
    with pytest.raises(PrivateFSError) as outer, c.windows_custody_session(home, backend=backend) as session:
        try:
            w.append_in_custody({"event": "interrupted"}, custody=session)
        except KeyboardInterrupt:
            unchanged.append(True)
    monkeypatch.setattr(AuditSession, mutation, original)
    assert unchanged == [True]
    assert outer.value.commit_state == "uncertain"
    assert_no_cached_dek(w)
    with pytest.raises(c.CustodyError, match="poison"):
        w.append({"event": "retry"})


def test_recorded_audit_forwards_every_public_session_operation():
    recorded = adapter()._RecordedAudit
    public = {name for name in vars(AuditSession) if not name.startswith("_")}
    assert public <= set(vars(recorded))


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not json\n",
        b'{"fmt":"MRAL","ver":1}\n',
        log._make_log_header(bytes(127), log.AUDIT_LOG_KEY_ID, None) + b"\n",
    ],
    ids=["empty", "unknown", "malformed_mral", "unscoped_mral"],
)
def test_append_unrecognized_active_header_is_classified_write_refusal(fs, payload):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    write_private(path, payload)
    w = provider(a, home, backend).writer(path)
    for _attempt in range(2):  # Definite: refuses identically, never poisons.
        with pytest.raises(PrivateFSError) as error:
            w.append({"event": "refuse"})
        assert (error.value.reason, error.value.operation, error.value.commit_state) == (
            "unsafe",
            "audit_header_unrecognized",
            "not_committed",
        )
    assert path.read_bytes() == payload
    assert not list(path.parent.glob("audit.log.*"))


@pytest.mark.parametrize("field", ["profile_nonce", "generation", "epoch", "native_key_id", "public_sha256"])
def test_append_with_forged_lease_refuses_before_native_or_storage(fs, field):
    a, c, home, backend, lease = enrolled(fs)
    path = home / "mordred" / "audit.log"
    value = lease.epoch + 1 if field == "epoch" else "forged-" + field
    w = a.WindowsEncryptedWriter(path, home=home, lease=replace(lease, **{field: value}), backend=backend)
    calls = len(backend.calls)
    with pytest.raises(c.CustodyError):
        w.append({"event": "forged"})
    assert len(backend.calls) == calls
    assert not path.exists()


def test_missing_native_key_on_append_and_decrypt_never_regenerates(fs):
    a, _, home, backend, _, path, w = started(fs)
    before = path.read_bytes()
    backend._keys.clear()
    with pytest.raises(WrapKeyNotFound):
        w.append({"event": "refuse"})
    with pytest.raises(WrapKeyNotFound):
        decrypt(a, path, home, backend)
    assert path.read_bytes() == before
    assert [candidate.name for candidate in path.parent.glob("audit.log*")] == ["audit.log"]
    assert [op for op, _ in backend.calls].count("generate") == 1


def test_decrypt_refuses_history_of_removed_retained_record(fs):
    a, c, home, backend, old = enrolled(fs)
    path = home / "mordred" / "audit.log"
    provider(a, home, backend).writer(path).append({"event": "old"})
    with c.windows_custody_session(home, backend=backend) as session:
        session.enroll_role("audit", retain_current=True)
    provider(a, home, backend).writer(path).append({"event": "new"})
    historical = next(path.parent.glob("audit.log.*.gz"))
    surviving = backend._keys[old.native_key_id]
    with c.windows_custody_session(home, backend=backend) as session:
        session.delete_role(old, erase_authorized=True)
    # Even a surviving native key grants no lookup once its record is removed.
    backend._keys[old.native_key_id] = surviving
    calls = len(backend.calls)
    with pytest.raises(c.CustodyError):
        decrypt(a, historical, home, backend)
    assert len(backend.calls) == calls
    current = decrypt(a, path, home, backend)
    assert [event["event"] for event in current] == ["new"]


def append_without_blocking(writer, entry, *, timeout=5):
    """Run one append on another thread; a stuck latch is a failure, never a hang."""
    outcome = {}

    def run():
        try:
            writer.append(entry)
            outcome["result"] = "appended"
        except Exception as exc:
            outcome["result"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    blocked = thread.is_alive()
    if blocked:
        # Release the stale latch so the abandoned append cannot keep custody locks.
        with writer._lock:
            writer._in_flight = False
            writer._settled.notify_all()
        thread.join(timeout)
    assert not blocked, "append blocked on a stale in-flight latch"
    return outcome["result"]


@pytest.mark.parametrize("settlement", ["_fail", "_wipe_dek"])
def test_interrupted_late_settlement_never_leaves_in_flight_latch(fs, monkeypatch, settlement):
    a, c, _home, _backend, _, _path, w = started(fs)
    scope = a._custody_scope
    original = getattr(a.WindowsEncryptedWriter, settlement)

    @contextmanager
    def late_failure(*args, **kwargs):
        with scope(*args, **kwargs) as session:
            yield session
        raise PrivateFSError("io", "injected_custody_exit")

    def interrupted(self, *args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(a, "_custody_scope", late_failure)
    monkeypatch.setattr(a.WindowsEncryptedWriter, settlement, interrupted)
    with pytest.raises(KeyboardInterrupt):
        w.append({"event": "late"})
    monkeypatch.setattr(a.WindowsEncryptedWriter, settlement, original)
    monkeypatch.setattr(a, "_custody_scope", scope)
    # Interrupted settlement leaves the late outcome unknown: conservatively poisoned.
    result = append_without_blocking(w, {"event": "after"})
    assert isinstance(result, c.CustodyError)
    assert "poison" in str(result)
    assert_no_cached_dek(w)


def test_stale_in_flight_latch_times_out_as_classified_busy_refusal(fs, monkeypatch):
    a, _, home, backend, _, path, w = started(fs)
    before = path.read_bytes()
    monkeypatch.setattr(a, "_IN_FLIGHT_TIMEOUT", 0.05, raising=False)
    with w._lock:
        w._in_flight = True  # Another append's outcome never settles.
    result = append_without_blocking(w, {"event": "blocked"})
    assert isinstance(result, PrivateFSError)
    assert (result.reason, result.operation, result.commit_state) == ("busy", "audit_in_flight", "not_committed")
    assert path.read_bytes() == before
    with w._lock:
        w._in_flight = False
    w.append({"event": "after"})  # Definite refusal: the writer is not poisoned.
    events = []
    for candidate in path.parent.glob("audit.log*"):
        events += decrypt(a, candidate, home, backend)
    assert sorted(event["event"] for event in events) == ["after", "before"]


def test_custom_directory_swapped_after_check_refuses_before_any_mutation(fs, monkeypatch):
    a, _, home, backend, _ = enrolled(fs)
    custom = custom_directory(home)
    moved = home.parent / "custom-checked"
    w = provider(a, home, backend).writer(custom / "audit.log")
    original = a.audit_session

    @contextmanager
    def swapped(path, **kwargs):
        # Replace the checked directory between identity check and child lock.
        custom.rename(moved)
        with open_private_directory(custom, create=True):
            pass
        with original(path, **kwargs) as session:
            yield session

    monkeypatch.setattr(a, "audit_session", swapped)
    with pytest.raises(PrivateFSError) as error:
        w.append({"event": "refuse"})
    assert (error.value.reason, error.value.operation, error.value.commit_state) == (
        "unsafe",
        "audit_directory_identity",
        "not_committed",
    )
    assert not list(custom.glob("audit.log*"))
    assert not list(moved.glob("audit.log*"))


# --- native Windows ACL/hardlink/junction refusal ---------------------------------

native = pytest.mark.skipif(os.name != "nt", reason="actual Windows ACLs, hardlinks and junctions")


def icacls(path):
    return subprocess.run(["icacls.exe", str(path)], check=True, capture_output=True).stdout


@native
@pytest.mark.parametrize("hostile", ["broad_acl", "hardlink", "junction"])
def test_encrypted_adapter_hostile_active_file_refuses_without_repair(fs, hostile):
    a, _, home, backend, _ = enrolled(fs)
    path = home / "mordred" / "audit.log"
    writer = provider(a, home, backend).writer(path)
    writer.append({"event": "preserve"})
    before = path.read_bytes()
    if hostile == "broad_acl":
        subprocess.run(["icacls.exe", str(path), "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True)
    elif hostile == "hardlink":
        os.link(path, path.with_name("alias"))
    else:
        path.unlink()
        target = custom_directory(home, "junction-target")
        subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(path), str(target)], check=True, capture_output=True)
    acl = icacls(path)
    with pytest.raises(PrivateFSError) as append_error:
        writer.append({"event": "refuse"})
    with pytest.raises(PrivateFSError) as decrypt_error:
        decrypt(a, path, home, backend)
    assert append_error.value.reason == decrypt_error.value.reason == "unsafe"
    assert_no_cached_dek(writer)
    assert path.exists()
    assert icacls(path) == acl
    if hostile != "junction":
        assert path.read_bytes() == before
    assert not list(path.parent.glob("audit.log.*.gz"))
    if hostile == "junction":
        # The definite refusal kept the owned active identity: once the hostile
        # junction is gone, the writer poisons instead of starting a fresh log.
        os.rmdir(path)
        with pytest.raises(PrivateFSError, match="audit_active_missing"):
            writer.append({"event": "recreate"})
        assert not path.exists()


@native
def test_native_home_case_alias_uses_same_owned_role_and_default_loan(fs):
    a, _, home, backend, lease = enrolled(fs)
    alias = home.with_name(home.name.upper())
    path = alias / "MORDRED" / "audit.log"
    writer = provider(a, alias, backend).writer(path)
    assert writer.lease == lease
    writer.append({"event": "alias"})
    assert decrypt(a, path, home, backend)[0]["event"] == "alias"


# --- independent writer processes over real lifecycle locks -----------------------

# Three writers contend for real locks; healthy children take up to 79 s on slow
# Windows runners (2 vCPU, Defender), so the deadline only bounds a hang. Each
# child prints its stacks shortly before it, from a Python timer thread:
# faulthandler.dump_traceback_later reads the running main thread's frames
# without the GIL, and healthy Windows children died with 0xC0000005 as it fired.
CHILDREN_DEADLINE_SECONDS = 180.0
STACK_DUMP_SECONDS = 150

_CHILD = f"""
import os
import sys
import threading
import traceback


def dump_stacks():
    lines = []
    for ident, frame in sys._current_frames().items():
        lines += [f"--- thread {{ident}} after {STACK_DUMP_SECONDS} s\\n", *traceback.format_stack(frame)]
    # Unbuffered: a dump during interpreter exit never holds the sys.stderr lock.
    os.write(2, "".join(lines).encode("ascii", "backslashreplace"))


watchdog = threading.Timer({STACK_DUMP_SECONDS}, dump_stacks)
watchdog.daemon = True
watchdog.start()
from pathlib import Path
from tests._windows_audit_process_fakes import ProcessBackend, install_boundaries
from hermes_mordred.keyvault._windows_custody import windows_custody_session
from hermes_mordred.keyvault.windows_audit import WindowsAuditProvider
install_boundaries()
home=Path(sys.argv[1]); backend=ProcessBackend()
with windows_custody_session(home, backend=backend) as custody:
    lease=custody.lease('audit')
backend.bind(lease.native_key_id)
writer=WindowsAuditProvider(home, backend=backend).writer(home/'mordred'/'audit.log', rotate_bytes=800)
for n in range(8): writer.append({{'worker':sys.argv[2], 'n':n}})
writer.close()
print('committed', flush=True)
"""


def _finish_child(child, deadline):
    try:
        out, err = child.communicate(timeout=max(1.0, deadline - time.monotonic()))
        return child.returncode, False, out, err
    except subprocess.TimeoutExpired:
        child.kill()
        try:
            out, err = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = "", "no output: pipes still open 10 s after kill"
        return child.returncode, True, out, err


def _children_report(results, directory):
    lines = ["audit writer children failed"]
    for index, (code, stalled, out, err) in enumerate(results):
        status = "none" if code is None else f"{code} (0x{code & 0xFFFFFFFF:08X})"
        lines.append(f"child {index}: returncode={status} stalled={stalled} stdout={out!r}")
        lines.append(err)
    try:
        names = sorted(f"{entry.name}:{entry.stat().st_size}" for entry in directory.iterdir())
        lines.append("audit directory: " + ", ".join(names))
    except OSError as error:
        lines.append(f"audit directory unreadable: {error}")
    return "\n".join(lines)


def test_multiprocess_append_rotation_format_and_custody_serialization(fs):
    c, _, home, _ = fs
    a = adapter()
    backend = ProcessBackend()
    with c.windows_custody_session(home, create=True, backend=backend) as custody:
        custody.enroll_role("audit")
    children = [
        subprocess.Popen(
            [sys.executable, "-c", _CHILD, str(home), str(n)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for n in range(3)
    ]
    deadline = time.monotonic() + CHILDREN_DEADLINE_SECONDS
    try:
        # Every pipe is drained at once, so no child blocks on its own output.
        with ThreadPoolExecutor(len(children)) as pool:
            results = list(pool.map(lambda child: _finish_child(child, deadline), children))
        committed = all(code == 0 and not stalled and out.strip() == "committed" for code, stalled, out, _ in results)
        assert committed, _children_report(results, home / "mordred")
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)
    path = home / "mordred" / "audit.log"
    entries = []
    for candidate in [path, *path.parent.glob("audit.log.*")]:
        entries += decrypt(a, candidate, home, backend)
    assert sorted((event["worker"], event["n"]) for event in entries) == [
        (str(w), n) for w in range(3) for n in range(8)
    ]


_LOCK_HOLDER = """
import sys
from pathlib import Path
from hermes_mordred._private_fs import open_private_directory
with open_private_directory(Path(sys.argv[1])) as directory, directory.transaction() as tx:
    print('ready', flush=True)
    sys.stdin.readline()
"""


def test_custom_directory_lock_contention_is_nonblocking(fs):
    c, _, home, backend = fs
    with c.windows_custody_session(home, create=True, backend=backend):
        pass
    custom = custom_directory(home)
    child = subprocess.Popen(
        [sys.executable, "-c", _LOCK_HOLDER, str(custom)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert _line(child) == "ready"
        with c.windows_custody_session(home, create=True, backend=backend) as session:
            session.enroll_role("audit")
        with pytest.raises(PrivateFSError) as error:
            provider(adapter(), home, backend).writer(custom / "audit.log").append({"event": "refuse"})
        assert error.value.reason == "busy"
    finally:
        child.communicate(input="done\n", timeout=10)
    assert not (custom / "audit.log").exists()
