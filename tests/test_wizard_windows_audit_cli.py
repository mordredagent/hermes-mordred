"""Windows ``hermes-mordred audit {tail,grep,decrypt,purge}`` routing (C7b part 2).

Simulated cases: real checked custody, canonical coordination, C7a sessions,
MRKW and MRAL; only the native P-256 boundary, the token SID, the Windows
optional openers and the platform decision are injected (the C5d/C7b host
pattern). POSIX symlinks, hard links and broad modes stand in for NTFS
junctions, hard links and broad ACLs. The per-file stop/continue matrix injects
checked listing/decrypt results; its public CLI, exception classification,
messages and continuation remain real.

``TestNative`` exercises the real NTFS objects: real confidential/private
admission, token SID and ``win32`` decision, with only the CNG backend and C4
helper presence injected. It is host-skipped off Windows.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import textwrap
import threading
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from mordred_hermes._core import _config_io as cio
from mordred_hermes._core._audit_session import AuditSession
from mordred_hermes._private_fs import FileIdentity, PrivateFSError, open_private_directory
from mordred_hermes.keyvault import _seckey_helper, _storage, _windows_capability, _windows_custody
from mordred_hermes.keyvault import log_encryption as mral
from mordred_hermes.keyvault._exceptions import WrapAuthCancelled, WrapKeyNotFound, WrapNativeUnavailable
from mordred_hermes.keyvault._seckey_errors import OPS_AUTH_DENIED, _OpsError
from mordred_hermes.keyvault._windows_profile import CustodyError
from mordred_hermes.privacy_check import audit as privacy_audit
from mordred_hermes.wizard import _windows_gates, audit_cli, cli
from tests._keyvault_fakes import FakeBackend
from tests._private_files import write_private
from tests.test_private_fs_confidential_windows import shared_home as shared_home
from tests.test_windows_privacy_audit import custody_fixture as custody_fixture
from tests.test_windows_privacy_audit import windows_fs as windows_fs

DAY = "2026-05-10"
SECRET = "do-not-echo-7f3a"
HELPER = Path("winkey-helper.exe")
#: audit_cli's POSIX descriptor helpers; none may run on Windows.
POSIX_HELPERS = (
    "_read_audit_path",
    "_read_regular_audit_entry",
    "_open_real_audit_directory",
    "_audit_entry_names",
    "_purge_rotated_entry",
    "_read_decrypt_targets",
    "_exclusive_audit_lock",
)
MUTATIONS = ("create", "append", "rename", "delete")
#: Broad modes and unprivileged symlinks only stand in for ACLs/junctions on POSIX;
#: hard links are real on NTFS. The native module covers the Windows objects.
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX mode/symlink stand-in; see the native module")


def today() -> str:
    return datetime.now(UTC).date().isoformat()


def tripwire(what: str):
    def refuse(*args, **kwargs):
        raise AssertionError(f"Windows audit CLI reached {what}")

    return refuse


@pytest.fixture
def win(fs, monkeypatch):
    """Windows routing on any host: the C5e predicates and the wizard seam say win32."""
    custody, _, home, backend = fs
    monkeypatch.setattr(_windows_capability, "_platform", lambda: "win32")
    monkeypatch.setattr(_windows_gates, "host_platform", lambda: "win32")
    monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: HELPER)
    monkeypatch.setattr(custody, "windows_backend", lambda: backend)
    monkeypatch.setenv("HERMES_HOME", str(home))
    active = home / "mordred" / "audit.log"
    monkeypatch.setattr(audit_cli, "_resolve_active_audit_path", lambda: active)
    for name in POSIX_HELPERS:
        monkeypatch.setattr(audit_cli, name, tripwire(f"the POSIX helper {name}"))
    return SimpleNamespace(custody=custody, home=home, backend=backend, mordred=home / "mordred", active=active)


def windows_cli():
    from mordred_hermes.wizard import _windows_audit_cli

    return _windows_audit_cli


def private_dir(path: Path) -> Path:
    with open_private_directory(path, create=True):
        pass
    return path


def private_write(path: Path, data: bytes) -> None:
    write_private(path, data)


def audit_files(directory: Path) -> dict[str, bytes]:
    if not directory.exists():
        return {}
    return {p.name: p.read_bytes() for p in sorted(directory.glob("audit.log*")) if not p.is_symlink()}


def custody_files(home: Path) -> dict[str, bytes]:
    mordred = home / "mordred"
    return {p.name: p.read_bytes() for p in sorted(mordred.glob("windows-*"))} if mordred.exists() else {}


def native_calls(backend) -> list[str]:
    return [op for op, _ in backend.calls]


def plaintext(env, events: list[str]) -> None:
    """A C7b part-1 explicit degraded log through the privacy factory."""
    writer = privacy_audit.make_audit_writer(env.active, keyvault_home=env.home, backend=env.backend)
    assert writer.mode == "plaintext-degraded"
    for event in events:
        writer.append({"event": event})


def enroll(env, *, retain_current: bool = False):
    with env.custody.windows_custody_session(env.home, create=True, backend=env.backend) as session:
        return session.enroll_role("audit", retain_current=retain_current)


def live_writer(env, rotate_bytes: int = 1):
    """Real C5d MRAL writer; ``rotate_bytes=1`` rotates aside before every later append."""
    from mordred_hermes.keyvault import windows_audit

    return windows_audit.WindowsAuditProvider(env.home, backend=env.backend).writer(
        env.active, rotate_bytes=rotate_bytes
    )


def append_on(monkeypatch, writer, day: str, event: str) -> None:
    from mordred_hermes.keyvault import windows_audit

    with monkeypatch.context() as patch:
        patch.setattr(windows_audit, "today_utc_date", lambda: day)
        writer.append({"event": event})


def history(env, monkeypatch, plan: list[tuple[str, list[str]]], *, rotate_bytes: int = 1) -> None:
    writer = live_writer(env, rotate_bytes)
    try:
        for day, events in plan:
            for event in events:
                append_on(monkeypatch, writer, day, event)
    finally:
        writer.close()


def decrypted(out: str) -> list[str]:
    return [json.loads(line)["event"] for line in out.splitlines() if line.startswith("{")]


def opaque_history(env, *, rotations: int) -> None:
    """Checked opaque files for preflight tests that must never inspect ciphertext."""
    private_dir(env.mordred)
    for n in range(1, rotations + 1):
        private_write(env.mordred / f"audit.log.{DAY}.{n}.gz", b"x" * 128)
    private_write(env.active, b"x" * 128)


def forbid_decrypt(monkeypatch) -> list[tuple[str, dict[str, object]]]:
    from mordred_hermes.keyvault import windows_audit

    calls: list[tuple[str, dict[str, object]]] = []

    def refuse(path, **kwargs):
        calls.append((Path(path).name, dict(kwargs)))
        raise AssertionError("Windows audit preflight reached decryption")

    monkeypatch.setattr(windows_audit, "decrypt_windows_log_file", refuse)
    return calls


def headers(out: str) -> list[str]:
    return [line.split(" ")[1] for line in out.splitlines() if line.startswith("# ")]


def spy_decrypt(monkeypatch) -> list[tuple[str, dict[str, object]]]:
    from mordred_hermes.keyvault import windows_audit

    calls: list[tuple[str, dict[str, object]]] = []
    real = windows_audit.decrypt_windows_log_file

    def spy(path, **kwargs):
        calls.append((Path(path).name, dict(kwargs)))
        return real(path, **kwargs)

    monkeypatch.setattr(windows_audit, "decrypt_windows_log_file", spy)
    return calls


def forbid_posix_keyvault(monkeypatch) -> None:
    """The macOS/Linux decrypt route (Secure Enclave backend, ``_storage`` keyvault)."""
    monkeypatch.setattr(mral, "decrypt_log_file", tripwire("the POSIX keyvault decrypt"))
    monkeypatch.setattr(audit_cli, "resolve_backend", tripwire("the Secure Enclave backend resolver"))
    monkeypatch.setattr(_storage, "resolve_keyvault_dir", tripwire("the _storage keyvault"))
    monkeypatch.setattr(_storage, "keyvault_lifecycle_lock", tripwire("the _storage lifecycle lock"))


def forbid_mutations(monkeypatch) -> None:
    from mordred_hermes.keyvault import windows_audit

    for name in MUTATIONS:
        monkeypatch.setattr(AuditSession, name, tripwire(f"an audit-session {name}"))
    monkeypatch.setattr(windows_audit.WindowsEncryptedWriter, "append", tripwire("an encrypted append"))
    monkeypatch.setattr(windows_audit.WindowsEncryptedWriter, "append_in_custody", tripwire("an encrypted append"))


def refused(captured, reason: str) -> None:
    assert reason in captured.err
    assert "Traceback" not in captured.err
    assert SECRET not in captured.out + captured.err


# --- tail / grep ----------------------------------------------------------------------


def test_tail_and_grep_read_the_checked_plaintext_log_through_one_bounded_snapshot(win, monkeypatch, capsys):
    from mordred_hermes._core import _audit_session

    plaintext(win, ["alpha", "beta", "gamma"])
    reads: list[tuple[str, int]] = []
    real = _audit_session.read_audit_snapshot

    def spy(path, *, max_bytes):
        reads.append((Path(path).name, max_bytes))
        return real(path, max_bytes=max_bytes)

    monkeypatch.setattr(windows_cli(), "read_audit_snapshot", spy)
    assert audit_cli.tail(n=2) == 0
    out = capsys.readouterr().out
    assert [json.loads(line)["event"] for line in out.splitlines()] == ["beta", "gamma"]
    assert audit_cli.grep(pattern="alpha|gamma") == 0
    assert [json.loads(line)["event"] for line in capsys.readouterr().out.splitlines()] == ["alpha", "gamma"]
    assert audit_cli.grep(pattern="delta") == 1
    assert audit_cli.tail(n=0) == 0
    assert capsys.readouterr().out == ""
    # The existing C7a per-file bound; reading never needs custody or native I/O.
    assert reads == [("audit.log", 16 * 1024 * 1024)] * 4
    assert win.backend.calls == []


def test_tail_and_grep_report_a_missing_log(win, monkeypatch, capsys):
    assert audit_cli.tail(n=5) == 1
    assert f"No audit log at {win.active}" in capsys.readouterr().err
    private_dir(win.mordred)
    assert audit_cli.grep(pattern=".") == 1
    assert f"No audit log at {win.active}" in capsys.readouterr().err
    assert not win.active.exists()

    def missing_ancestor(path, *, max_bytes):
        raise PrivateFSError("missing", "open", native_code=3)

    monkeypatch.setattr(windows_cli(), "read_audit_snapshot", missing_ancestor)
    assert audit_cli.tail(n=1) == 1
    assert f"No audit log at {win.active}" in capsys.readouterr().err


def test_mral_log_prints_the_decrypt_hint_without_echoing_ciphertext(win, monkeypatch, capsys):
    enroll(win)
    history(win, monkeypatch, [(today(), ["sealed"])])
    lines = win.active.read_bytes().splitlines()
    calls = list(win.backend.calls)
    for call in (lambda: audit_cli.tail(n=5), lambda: audit_cli.grep(pattern=".")):
        assert call() == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "appears encrypted" in captured.err
        assert "hermes-mordred audit decrypt --date YYYY-MM-DD" in captured.err
        assert not any(line.decode() in captured.err for line in lines)
    assert win.backend.calls == calls  # no custody, lease lookup or unwrap for a read


def hostile(env, kind: str, tmp_path: Path, monkeypatch) -> Path:
    """Arrange ``kind`` and return a path whose bytes must stay unchanged."""
    victim = b'{"event":"' + SECRET.encode() + b'"}\n'
    if kind == "junction-directory":
        target = private_dir(tmp_path / "junction-target")
        private_write(target / "audit.log", victim)
        link = env.home / "custom-audit"
        link.symlink_to(target, target_is_directory=True)
        monkeypatch.setattr(audit_cli, "_resolve_active_audit_path", lambda: link / "audit.log")
        return target / "audit.log"
    private_dir(env.mordred)
    if kind == "broad-directory":
        private_write(env.active, victim)
        env.mordred.chmod(0o755)
        return env.active
    if kind == "junction-file":
        outside = private_dir(tmp_path / "outside")
        private_write(outside / "audit.log", victim)
        env.active.symlink_to(outside / "audit.log")
        return outside / "audit.log"
    private_write(env.active, victim)
    if kind == "broad-file":
        env.active.chmod(0o644)
    elif kind == "hardlink":
        os.link(env.active, env.mordred / "linked-copy")
    return env.active


UNSAFE = [
    pytest.param("broad-file", marks=POSIX_ONLY),
    pytest.param("broad-directory", marks=POSIX_ONLY),
    "hardlink",
    pytest.param("junction-file", marks=POSIX_ONLY),
    pytest.param("junction-directory", marks=POSIX_ONLY),
]


@pytest.mark.parametrize("kind", UNSAFE)
@pytest.mark.parametrize("verb", ["tail", "grep"])
def test_tail_and_grep_refuse_unsafe_state_without_echoing_bytes(win, monkeypatch, capsys, tmp_path, kind, verb):
    victim = hostile(win, kind, tmp_path, monkeypatch)
    before = victim.read_bytes()
    rc = audit_cli.tail(n=5) if verb == "tail" else audit_cli.grep(pattern=".")
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    refused(captured, "audit-unsafe")
    assert victim.read_bytes() == before
    assert win.backend.calls == []


def test_read_bound_refuses_instead_of_truncating(win, monkeypatch, capsys):
    plaintext(win, ["one", "two"])
    monkeypatch.setattr(windows_cli(), "ACTIVE_READ_LIMIT", 16)
    assert audit_cli.tail(n=1) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    refused(captured, "audit-unsafe")
    assert "audit_read_limit" in captured.err
    # The remedy names the bound and waits for rotation: nothing to fix by hand.
    assert "16-byte read bound" in captured.err and "rotates" in captured.err
    assert "fix it by hand" not in captured.err


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (PrivateFSError("io", "audit_snapshot", commit_state="uncertain"), "audit-uncertain"),
        (PrivateFSError("busy", "transaction"), "audit-unavailable"),
        (PrivateFSError("access_denied", "open"), "audit-unavailable"),
        (PrivateFSError("unsupported", "open"), "audit-unsafe"),
        (ValueError("invalid leaf"), "audit-invalid"),
    ],
)
def test_read_failures_are_classified_refusals(win, monkeypatch, capsys, error, reason):
    plaintext(win, ["kept"])

    def fail(path, *, max_bytes):
        raise error

    monkeypatch.setattr(windows_cli(), "read_audit_snapshot", fail)
    assert audit_cli.grep(pattern="kept") == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    refused(captured, reason)


def test_cli_tail_and_grep_route_on_windows(win, capsys):
    plaintext(win, ["via-cli"])
    assert cli.main(["audit", "tail", "-n", "1"]) == 0
    assert "via-cli" in capsys.readouterr().out
    assert cli.main(["audit", "grep", "via"]) == 0
    assert "via-cli" in capsys.readouterr().out


# --- decrypt --------------------------------------------------------------------------


def test_decrypt_prints_rotated_then_active_entries_oldest_first(win, monkeypatch, capsys):
    forbid_posix_keyvault(monkeypatch)
    enroll(win)
    events = [f"e{n:02d}" for n in range(12)]
    history(win, monkeypatch, [(DAY, events), (today(), ["t0", "t1"])])
    generated = native_calls(win.backend).count("generate")
    files = audit_files(win.mordred)
    calls = spy_decrypt(monkeypatch)

    assert audit_cli.decrypt(date=DAY, backend=win.backend) == 0
    out = capsys.readouterr().out
    # Numeric rotation order (.gz, .1.gz ... .11.gz), not alphabetical (.1, .10, .11, .2 ...).
    assert decrypted(out) == events
    expected = [f"audit.log.{DAY}.gz"] + [f"audit.log.{DAY}.{n}.gz" for n in range(1, 12)]
    assert headers(out) == expected
    assert [name for name, _ in calls] == expected
    for _, kwargs in calls:
        # Each file is snapshotted by C5d itself: no raw bytes are ever supplied.
        assert set(kwargs) == {"home", "audit_sink", "backend"}
        assert kwargs["home"] == win.home
        assert kwargs["backend"] is win.backend
        assert kwargs["audit_sink"] is audit_cli._stderr_unwrap_sink

    calls.clear()
    assert audit_cli.decrypt(date=today(), backend=win.backend) == 0
    out = capsys.readouterr().out
    assert decrypted(out) == ["t0", "t1"]
    assert headers(out) == [f"audit.log.{today()}.gz", "audit.log"]
    assert native_calls(win.backend).count("generate") == generated
    assert audit_files(win.mordred) == files


def test_decrypt_through_the_cli_uses_the_native_custody_backend(win, monkeypatch, capsys):
    forbid_posix_keyvault(monkeypatch)
    enroll(win)
    history(win, monkeypatch, [(DAY, ["first", "second"]), (today(), ["now"])])
    calls = spy_decrypt(monkeypatch)
    assert cli.main(["audit", "decrypt", "--date", DAY]) == 0
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["first", "second"]
    assert all(kwargs["backend"] is None for _, kwargs in calls)
    # The stderr sink surfaces each unwrap decision; it never appends to the log.
    assert "[audit] keyvault.unwrap_dek decision=allow" in captured.err


def copied_home(env, tmp_path: Path) -> Path:
    enroll(env)
    other = private_dir(tmp_path / "copied-home")
    private_dir(other / "mordred")
    private_write(other / "mordred" / "windows-custody.json", (env.mordred / "windows-custody.json").read_bytes())
    return other


@pytest.mark.parametrize(
    ("state", "reason", "remedy"),
    [
        ("not-enrolled", "not-enrolled", "keyvault native init --role audit"),
        ("helper-missing", "helper-missing", "keyvault enable-winkey"),
        ("copied", "custody-broken", "use the original profile directory"),
        pytest.param("unsafe", "custody-unsafe", "never repairs ACLs", marks=POSIX_ONLY),
        ("busy", "custody-uncertain", "let other Hermes/Mordred processes finish"),
    ],
)
def test_decrypt_refuses_before_any_native_call(win, monkeypatch, capsys, tmp_path, state, reason, remedy):
    forbid_posix_keyvault(monkeypatch)
    home = win.home
    private_dir(win.mordred)
    private_write(win.mordred / f"audit.log.{DAY}", b'{"fmt":"MRAL"}\nopaque\n')
    if state == "helper-missing":
        enroll(win)
        monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: None)
    elif state == "copied":
        home = copied_home(win, tmp_path)
        private_write(home / "mordred" / f"audit.log.{DAY}", b'{"fmt":"MRAL"}\nopaque\n')
    elif state == "unsafe":
        enroll(win)
        win.mordred.chmod(0o755)
    elif state == "busy":
        enroll(win)
    before_calls = list(win.backend.calls)
    before_files = audit_files(home / "mordred")
    before_custody = custody_files(home)
    monkeypatch.setattr(win.custody, "windows_backend", tripwire("the native backend"))
    calls = spy_decrypt(monkeypatch)

    holding, release = threading.Event(), threading.Event()

    def holder():
        with cio.canonical_session(cio.CanonicalPaths(home), scope="policy"):
            holding.set()
            release.wait(30)

    thread = threading.Thread(target=holder)
    if state == "busy":
        thread.start()
        assert holding.wait(30)
    try:
        rc = audit_cli.decrypt(date=DAY, audit_dir=home / "mordred")
    finally:
        release.set()
        if thread.is_alive():
            thread.join(30)
    if state == "unsafe":
        win.mordred.chmod(0o700)
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    refused(captured, reason)
    assert remedy in captured.err
    assert calls == []
    assert win.backend.calls == before_calls
    assert audit_files(home / "mordred") == before_files
    assert custody_files(home) == before_custody  # never enrolls or creates a manifest


def test_decrypt_never_writes_into_the_audit_log(win, monkeypatch, capsys):
    enroll(win)
    history(win, monkeypatch, [(DAY, ["a", "b", "c"]), (today(), ["d"])])
    files = audit_files(win.mordred)
    forbid_mutations(monkeypatch)
    assert audit_cli.decrypt(date=DAY) == 0
    assert audit_cli.decrypt(date=today()) == 0
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["a", "b", "c", "d"]
    assert captured.err.count("[audit] keyvault.unwrap_dek decision=allow") == 4
    assert audit_files(win.mordred) == files


@pytest.mark.parametrize(
    ("limit", "value", "operation", "bound"),
    [
        ("DECRYPT_TOTAL_LIMIT", 64, "audit_total_limit", "64-byte decrypt bound"),
        ("MAX_ENTRIES", 2, "list_limit", "more than 2 entries"),
    ],
)
def test_decrypt_enumeration_is_bounded_before_any_native_call(
    win, monkeypatch, capsys, limit, value, operation, bound
):
    enroll(win)
    opaque_history(win, rotations=3)
    files = audit_files(win.mordred)
    monkeypatch.setattr(windows_cli(), limit, value)
    before = list(win.backend.calls)
    calls = forbid_decrypt(monkeypatch)
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    refused(captured, "audit-unsafe")
    assert operation in captured.err
    # The refusal names the bound and the workaround (move files out by hand).
    assert bound in captured.err and "out of the audit directory by hand" in captured.err
    assert "fix it by hand" not in captured.err
    assert calls == []
    assert win.backend.calls == before
    assert audit_files(win.mordred) == files


def test_decrypt_refuses_an_unsafe_target_before_any_native_call(win, monkeypatch, capsys, tmp_path):
    enroll(win)
    opaque_history(win, rotations=2)
    os.link(win.mordred / f"audit.log.{DAY}.1.gz", tmp_path / "second-link")
    files = audit_files(win.mordred)
    linked = (tmp_path / "second-link").read_bytes()
    before = list(win.backend.calls)
    calls = forbid_decrypt(monkeypatch)
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    refused(captured, "audit-unsafe")
    assert calls == []
    assert win.backend.calls == before
    assert audit_files(win.mordred) == files
    assert (tmp_path / "second-link").read_bytes() == linked


def test_decrypt_reports_corrupt_and_foreign_files_then_continues(win, monkeypatch, capsys, tmp_path):
    enroll(win)
    history(win, monkeypatch, [(DAY, ["a", "b"]), (today(), ["c"])])
    # Plaintext history carries no MRAL header; a foreign selector is not owned here.
    private_write(win.mordred / f"audit.log.{DAY}.7", b'{"event":"' + SECRET.encode() + b'"}\n')
    header = json.loads((win.mordred / "audit.log").read_bytes().splitlines()[0])
    header["native_key_id"] = header["native_key_id"][:-4] + "beef"
    private_write(win.mordred / f"audit.log.{DAY}.8", json.dumps(header).encode() + b"\nAAAA\n")
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["a", "b"]
    assert f"audit.log.{DAY}.7:" in captured.err
    assert f"audit.log.{DAY}.8: custody-broken" in captured.err
    refused(captured, "custody-broken")


@pytest.mark.parametrize(("fault", "wording"), [("key-missing", "never regenerat"), ("auth-denied", "denied")])
def test_decrypt_native_key_failures_never_regenerate_and_use_windows_wording(win, monkeypatch, capsys, fault, wording):
    lease = enroll(win)
    history(win, monkeypatch, [(DAY, ["a"]), (today(), ["b"])])
    if fault == "key-missing":
        win.backend._keys.pop(lease.native_key_id)
    else:

        def denied(*_args, **_kwargs):
            raise _OpsError(-1, "cng", "denied", reason=OPS_AUTH_DENIED)

        monkeypatch.setattr(win.backend._ops, "key_exchange", denied)
    generated = native_calls(win.backend).count("generate")
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert wording in captured.err
    assert "Secure Enclave" not in captured.err
    assert "keyvault initialised" not in captured.err
    assert "Traceback" not in captured.err
    assert native_calls(win.backend).count("generate") == generated


def test_decrypt_retained_generation_history_without_creating_keys(win, monkeypatch, capsys):
    enroll(win)
    history(win, monkeypatch, [(DAY, ["old-1", "old-2"]), ("2026-05-11", ["old-3"])])
    enroll(win, retain_current=True)
    history(win, monkeypatch, [("2026-05-12", ["new-1"]), (today(), ["new-2"])])
    generated = native_calls(win.backend).count("generate")
    assert audit_cli.decrypt(date=DAY) == 0
    assert decrypted(capsys.readouterr().out) == ["old-1", "old-2"]
    # A fresh C5d writer rotates the previous active file aside under its own
    # date, so 2026-05-12 holds a retained-generation file and a current one.
    assert audit_cli.decrypt(date="2026-05-12") == 0
    assert decrypted(capsys.readouterr().out) == ["old-3", "new-1"]
    assert native_calls(win.backend).count("generate") == generated


def test_decrypt_date_and_absence_exit_codes(win, monkeypatch, capsys):
    calls = spy_decrypt(monkeypatch)
    assert audit_cli.decrypt(date="2026/05/10") == 2
    assert "YYYY-MM-DD" in capsys.readouterr().err
    enroll(win)
    assert audit_cli.decrypt(date=DAY) == 1
    assert f"No audit log file found for {DAY} under {win.mordred}" in capsys.readouterr().err
    assert calls == []


# --- purge ----------------------------------------------------------------------------


def seed_purge(env) -> None:
    private_dir(env.mordred)
    for name in (
        "audit.log",
        "audit.log.2026-05-01.gz",
        "audit.log.2026-05-02",
        "audit.log.2026-05-02.1.gz",
        "audit.log.2026-06-01.gz",
        "audit.log.backup",
        "audit.log.2026-05-01.gz.bak",
        "notes.txt",
    ):
        private_write(env.mordred / name, name.encode())


def spy_deletes(monkeypatch) -> list[str]:
    deleted: list[str] = []
    real = AuditSession.delete

    def spy(self, name, *, expected_identity):
        deleted.append(name)
        return real(self, name, expected_identity=expected_identity)

    monkeypatch.setattr(AuditSession, "delete", spy)
    return deleted


def test_purge_deletes_only_enumerated_dated_files_through_checked_delete(win, monkeypatch, capsys):
    lease = enroll(win)
    seed_purge(win)
    custody = custody_files(win.home)
    calls = list(win.backend.calls)
    monkeypatch.setattr(shutil, "rmtree", tripwire("a recursive removal"))
    deleted = spy_deletes(monkeypatch)
    assert audit_cli.purge(before="2026-06-01") == 0
    out = capsys.readouterr().out
    gone = ["audit.log.2026-05-01.gz", "audit.log.2026-05-02", "audit.log.2026-05-02.1.gz"]
    assert sorted(deleted) == gone
    assert [line.removeprefix("purged ") for line in out.splitlines() if line.startswith("purged ")] == deleted
    assert "3 rotated audit log file(s) purged." in out
    assert sorted(audit_files(win.mordred)) == [
        "audit.log",
        "audit.log.2026-05-01.gz.bak",
        "audit.log.2026-06-01.gz",
        "audit.log.backup",
    ]
    assert (win.mordred / "notes.txt").exists()
    # The audit key is a separate C5e reset ceremony: custody is untouched.
    assert custody_files(win.home) == custody
    assert win.backend.calls == calls
    with win.custody.windows_custody_session(win.home, backend=win.backend) as session:
        assert session.role_status("audit").current == lease


@POSIX_ONLY
@pytest.mark.parametrize("kind", ["junction-directory", "broad-directory"])
def test_purge_refuses_unsafe_directory_without_deleting(win, monkeypatch, capsys, tmp_path, kind):
    if kind == "junction-directory":
        target = private_dir(tmp_path / "junction-target")
        private_write(target / "audit.log.2026-05-01.gz", b"victim")
        link = win.home / "custom-audit"
        link.symlink_to(target, target_is_directory=True)
        monkeypatch.setattr(audit_cli, "_resolve_active_audit_path", lambda: link / "audit.log")
        watched = target
    else:
        seed_purge(win)
        win.mordred.chmod(0o755)
        watched = win.mordred
    before = audit_files(watched)
    assert audit_cli.purge(before="2026-06-01") == 1
    captured = capsys.readouterr()
    refused(captured, "audit-unsafe")
    assert "purged" not in captured.out
    assert audit_files(watched) == before


def test_purge_refuses_an_unsafe_entry_and_keeps_it(win, monkeypatch, capsys, tmp_path):
    seed_purge(win)
    os.link(win.mordred / "audit.log.2026-05-02", tmp_path / "outside-link")
    assert audit_cli.purge(before="2026-06-01") == 1
    captured = capsys.readouterr()
    refused(captured, "audit-unsafe")
    assert "audit.log.2026-05-02" in captured.err
    assert (win.mordred / "audit.log.2026-05-02").read_bytes() == b"audit.log.2026-05-02"
    assert (tmp_path / "outside-link").read_bytes() == b"audit.log.2026-05-02"
    assert not (win.mordred / "audit.log.2026-05-01.gz").exists()
    assert not (win.mordred / "audit.log.2026-05-02.1.gz").exists()


def test_purge_stops_at_an_uncertain_deletion(win, monkeypatch, capsys):
    seed_purge(win)
    real = AuditSession.delete
    attempts: list[str] = []

    def second_is_uncertain(self, name, *, expected_identity):
        attempts.append(name)
        if len(attempts) == 2:
            raise PrivateFSError("io", "delete_file", commit_state="uncertain")
        return real(self, name, expected_identity=expected_identity)

    monkeypatch.setattr(AuditSession, "delete", second_is_uncertain)
    assert audit_cli.purge(before="2026-06-01") == 1
    captured = capsys.readouterr()
    refused(captured, "audit-uncertain")
    # Nothing is attempted after the uncertain outcome; the third candidate stays.
    assert attempts == ["audit.log.2026-05-01.gz", "audit.log.2026-05-02"]
    assert sorted(audit_files(win.mordred))[:3] == ["audit.log", "audit.log.2026-05-01.gz.bak", "audit.log.2026-05-02"]
    assert (win.mordred / "audit.log.2026-05-02.1.gz").exists()
    assert "purged audit.log.2026-05-01.gz" in captured.out
    assert "1 file(s) had been purged when it stopped" in captured.err


def test_purge_cli_and_exit_codes(win, capsys):
    assert cli.main(["audit", "purge", "--before", "2026-06-01"]) == 2
    assert "--yes" in capsys.readouterr().err
    assert audit_cli.purge(before="06/01/2026") == 2
    assert "YYYY-MM-DD" in capsys.readouterr().err
    assert audit_cli.purge(before="2026-06-01") == 0
    assert "0 rotated audit log file(s) purged." in capsys.readouterr().out
    seed_purge(win)
    assert cli.main(["audit", "purge", "--before", "2026-05-02", "--yes"]) == 0
    assert "purged audit.log.2026-05-01.gz" in capsys.readouterr().out
    assert not (win.mordred / "audit.log.2026-05-01.gz").exists()


# --- platform boundary ----------------------------------------------------------------


@POSIX_ONLY
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_posix_hosts_never_reach_the_windows_module(tmp_path, monkeypatch, capsys, platform):
    module = windows_cli()
    monkeypatch.setattr(_windows_gates, "host_platform", lambda: platform)
    for name in ("read_active_log", "decrypt", "purge"):
        monkeypatch.setattr(module, name, tripwire(f"the Windows {name}"))
    log = tmp_path / "audit.log"
    log.write_text('{"event":"posix"}\n', encoding="utf-8")
    assert audit_cli.tail(n=1, log_path=log) == 0
    assert audit_cli.grep(pattern="posix", log_path=log) == 0
    assert audit_cli.purge(before="2026-06-01", audit_dir=tmp_path) == 0
    assert audit_cli.decrypt(date=DAY, audit_dir=tmp_path) == 1
    assert "posix" in capsys.readouterr().out


def test_windows_module_imports_without_the_crypto_stack():
    script = textwrap.dedent(
        """
        import sys

        class _Blocker:
            BLOCKED = ("cryptography", "blake3", "argon2")

            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] in self.BLOCKED:
                    raise ModuleNotFoundError(f"No module named {name!r} (blocked by test)")
                return None

        sys.meta_path.insert(0, _Blocker())
        import mordred_hermes.wizard._windows_audit_cli  # noqa: F401
        import mordred_hermes.wizard.audit_cli  # noqa: F401
        """
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr


# --- decrypt: stop / continue per failure ------------------------------------------------


def two_targets(env, monkeypatch) -> list[str]:
    """``DAY`` holds two files: ``.gz`` (``a``) then ``.1.gz`` (``b``)."""
    enroll(env)
    history(env, monkeypatch, [(DAY, ["a", "b"]), (today(), ["c"])])
    return [f"audit.log.{DAY}.gz", f"audit.log.{DAY}.1.gz"]


@pytest.fixture
def listed_targets(monkeypatch, tmp_path):
    """Only routing/error classification: real custody and rotation are tested elsewhere.

    Keep the public decrypt entry point and its history recheck real. The
    checked enumeration and decrypt boundaries return explicit synthetic data;
    no key or encrypted log is needed for each error-table row.
    """
    home = tmp_path / "home"
    directory = home / "mordred"
    names = [f"audit.log.{DAY}.gz", f"audit.log.{DAY}.1.gz"]
    selected = {names[0]: FileIdentity(1, b"first"), names[1]: FileIdentity(1, b"second")}

    def admitted(selected_home, selected_directory):
        assert (selected_home, selected_directory) == (home, directory)
        return None

    def targets(selected_directory, target):
        assert (selected_directory, target) == (directory, date(2026, 5, 10))
        return dict(selected)

    monkeypatch.setattr(_windows_gates, "host_platform", lambda: "win32")
    monkeypatch.setattr(windows_cli(), "native_audit_refusal", admitted)
    monkeypatch.setattr(windows_cli(), "decrypt_targets", targets)
    return home, directory, names


def fail_first(monkeypatch, error, expected_home, names) -> list[str]:
    from mordred_hermes.keyvault import windows_audit

    calls: list[str] = []

    def hook(path, *, home, backend, audit_sink):
        assert home == expected_home and path.parent == expected_home / "mordred"
        assert backend is None and callable(audit_sink)
        assert path.name == names[len(calls)]
        calls.append(Path(path).name)
        if len(calls) == 1:
            raise error(Path(path))
        return [{"event": "b"}]

    monkeypatch.setattr(windows_audit, "decrypt_windows_log_file", hook)
    return calls


MATRIX = [
    ("custody-broken", lambda p: CustodyError("native selector is not owned"), False, "custody-broken"),
    ("corrupt", lambda p: mral.AuditLogDecryptError(f"{p}: header does not match"), False, "header does not match"),
    ("vanished", lambda p: FileNotFoundError(p), False, "re-run"),
    ("auth-denied", lambda p: WrapAuthCancelled("auth_failed"), True, "denied the audit custody key"),
    ("key-missing", lambda p: WrapKeyNotFound("missing"), True, "never regenerates"),
    ("native-unavailable", lambda p: WrapNativeUnavailable("transient"), True, "native-unavailable"),
    ("policy-pending", lambda p: cio.PolicyPendingError("pending"), True, "custody-uncertain"),
    ("storage-unsafe", lambda p: PrivateFSError("unsafe", "audit_snapshot_identity"), True, "audit-unsafe"),
    ("storage-busy", lambda p: PrivateFSError("busy", "transaction"), True, "audit-unavailable"),
    ("storage-uncertain", lambda p: PrivateFSError("io", "read", commit_state="uncertain"), True, "audit-uncertain"),
    ("invalid", lambda p: ValueError("invalid leaf"), True, "audit-invalid"),
]


@pytest.mark.parametrize(("case", "error", "stops", "wording"), MATRIX, ids=[row[0] for row in MATRIX])
def test_first_file_failure_stops_or_continues_as_documented(
    listed_targets, monkeypatch, capsys, case, error, stops, wording
):
    home, directory, names = listed_targets
    calls = fail_first(monkeypatch, error, home, names)
    assert audit_cli.decrypt(date=DAY, audit_dir=directory, keyvault_home=home) == 1
    captured = capsys.readouterr()
    assert wording in captured.err
    assert f"{names[0]}:" in captured.err or names[0] in captured.err
    assert "Traceback" not in captured.err
    if stops:
        assert calls == names[:1]
        assert decrypted(captured.out) == []
    else:
        assert calls == names
        assert decrypted(captured.out) == ["b"]


def test_unexpected_failure_propagates(listed_targets, monkeypatch):
    home, directory, names = listed_targets
    fail_first(monkeypatch, lambda p: RuntimeError("bug"), home, names)
    with pytest.raises(RuntimeError, match="bug"):
        audit_cli.decrypt(date=DAY, audit_dir=directory, keyvault_home=home)


# --- decrypt: rotation between listing and decrypt ------------------------------------------


def before_first_decrypt(monkeypatch, action) -> None:
    from mordred_hermes.keyvault import windows_audit

    real = windows_audit.decrypt_windows_log_file
    done: list[bool] = []

    def hook(path, **kwargs):
        if not done:
            done.append(True)
            action()
        return real(path, **kwargs)

    monkeypatch.setattr(windows_audit, "decrypt_windows_log_file", hook)


def test_day_change_rotation_during_decrypt_is_reported_not_silently_omitted(win, monkeypatch, capsys):
    enroll(win)
    writer = live_writer(win)
    append_on(monkeypatch, writer, DAY, "a")
    append_on(monkeypatch, writer, DAY, "b")  # DAY.gz holds a; the active log holds b
    before_first_decrypt(monkeypatch, lambda: append_on(monkeypatch, writer, "2026-05-11", "c"))
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["a"]
    assert "changed during decrypt" in captured.err
    assert f"added audit.log.{DAY}.1.gz" in captured.err
    assert "re-run" in captured.err
    writer.close()
    assert audit_cli.decrypt(date=DAY) == 0
    assert decrypted(capsys.readouterr().out) == ["a", "b"]


def test_size_rotation_of_todays_active_log_is_reported(win, monkeypatch, capsys):
    enroll(win)
    writer = live_writer(win)
    now = today()
    append_on(monkeypatch, writer, now, "a")
    append_on(monkeypatch, writer, now, "b")  # TODAY.gz holds a; the active log holds b
    with contextlib.ExitStack() as stack:
        if os.name == "posix":
            # Keep the old inode allocated across rotation so its replacement
            # has a different identity. Windows must allow the file's deletion.
            stack.enter_context(win.active.open("rb"))
        before_first_decrypt(monkeypatch, lambda: append_on(monkeypatch, writer, now, "c"))
        assert audit_cli.decrypt(date=now) == 1
        captured = capsys.readouterr()
        assert "b" not in decrypted(captured.out)
        assert f"added audit.log.{now}.1.gz" in captured.err
        assert "replaced audit.log" in captured.err
        assert "re-run" in captured.err
    writer.close()
    assert audit_cli.decrypt(date=now) == 0
    assert decrypted(capsys.readouterr().out) == ["a", "b", "c"]


def test_appends_without_rotation_are_not_a_change(win, monkeypatch, capsys):
    enroll(win)
    writer = live_writer(win, rotate_bytes=10 * 1024 * 1024)
    now = today()
    append_on(monkeypatch, writer, now, "a")
    before_first_decrypt(monkeypatch, lambda: append_on(monkeypatch, writer, now, "b"))
    assert audit_cli.decrypt(date=now) == 0
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["a", "b"]
    assert "changed during decrypt" not in captured.err
    writer.close()


@pytest.mark.parametrize(
    ("error", "wording"),
    [
        (PrivateFSError("unsafe", "list_limit"), "could not be re-checked"),
        (PrivateFSError("missing", "open", native_code=3), f"removed audit.log.{DAY}.gz"),
    ],
)
def test_failed_or_empty_relisting_is_reported(win, monkeypatch, capsys, error, wording):
    two_targets(win, monkeypatch)
    module = windows_cli()
    real = module.decrypt_targets
    listings: list[int] = []

    def relist(directory, target):
        listings.append(1)
        if len(listings) == 2:
            raise error
        return real(directory, target)

    monkeypatch.setattr(module, "decrypt_targets", relist)
    assert audit_cli.decrypt(date=DAY) == 1
    captured = capsys.readouterr()
    assert decrypted(captured.out) == ["a", "b"]
    assert wording in captured.err and "re-run" in captured.err


def test_a_target_vanishing_between_listing_and_stat_is_skipped(win, monkeypatch, capsys):
    names = two_targets(win, monkeypatch)
    real = AuditSession.stat
    monkeypatch.setattr(AuditSession, "stat", lambda self, name: None if name == names[0] else real(self, name))
    assert audit_cli.decrypt(date=DAY) == 0
    assert decrypted(capsys.readouterr().out) == ["b"]


# --- decrypt: unenrolled guidance, gates and absence -----------------------------------------


@pytest.mark.parametrize("active", ["plaintext", "mral", "unreadable"])
def test_not_enrolled_guidance_depends_on_the_active_log(win, monkeypatch, capsys, active):
    if active == "mral":
        private_dir(win.mordred)
        private_write(win.active, b'{"fmt":"MRAL"}\nopaque\n')
    else:
        plaintext(win, ["plain"])
    if active == "unreadable":

        @contextlib.contextmanager
        def unsafe(path, **kwargs):
            raise PrivateFSError("unsafe", "validate_object")
            yield  # pragma: no cover

        monkeypatch.setattr(windows_cli(), "audit_session", unsafe)
    calls = spy_decrypt(monkeypatch)
    assert audit_cli.decrypt(date=today()) == 1
    err = capsys.readouterr().err
    if active == "plaintext":
        # A readable plaintext log points to tail/grep, not to an enrollment.
        assert "not-enrolled" in err and "plaintext" in err
        assert "hermes-mordred audit tail" in err and "hermes-mordred audit grep" in err
        assert "keyvault native init" not in err
    else:
        assert "keyvault native init --role audit" in err
        assert "audit tail" not in err
    assert calls == []
    assert win.backend.calls == []


@pytest.mark.parametrize(
    ("error", "wording"),
    [
        (ValueError("relative"), "not a valid absolute Windows path"),
        (PrivateFSError("unsafe", "home"), "audit custody could not be read (custody-unsafe)"),
        (CustodyError("copied"), "audit custody could not be read (custody-broken)"),
    ],
)
def test_capability_read_failures_refuse(win, monkeypatch, capsys, error, wording):
    def fail(home, name):
        raise error

    monkeypatch.setattr(_windows_capability, "windows_capability", fail)
    calls = spy_decrypt(monkeypatch)
    assert audit_cli.decrypt(date=DAY) == 1
    err = capsys.readouterr().err
    assert wording in err and "Traceback" not in err
    assert calls == []


@pytest.mark.parametrize(
    ("error", "wording"),
    [
        (PrivateFSError("missing", "open", native_code=3), f"No audit log file found for {DAY}"),
        (ValueError("invalid leaf"), "audit-invalid"),
    ],
)
def test_listing_absence_and_invalid_paths(win, monkeypatch, capsys, error, wording):
    enroll(win)

    def fail(directory, target):
        raise error

    monkeypatch.setattr(windows_cli(), "decrypt_targets", fail)
    assert audit_cli.decrypt(date=DAY) == 1
    assert wording in capsys.readouterr().err


# --- decrypt: UTF-8 output on Windows -------------------------------------------------------


def test_decrypted_entries_are_written_as_utf8_under_a_legacy_code_page(win, monkeypatch):
    from mordred_hermes.keyvault import windows_audit

    enroll(win)
    writer = windows_audit.WindowsAuditProvider(win.home, backend=win.backend).writer(win.active)
    append_on(monkeypatch, writer, today(), "監査 — ✓")
    writer.close()
    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp932", errors="strict", newline="\n")
    with pytest.raises(UnicodeEncodeError):
        legacy.write("—")
    monkeypatch.setattr(sys, "stdout", legacy)
    assert audit_cli.decrypt(date=today()) == 0
    legacy.flush()
    text = raw.getvalue().decode("utf-8")
    assert "# audit.log — 1 entry" in text
    assert "監査 — ✓" in text
    assert legacy.encoding == "cp932", "the stream encoding is restored after the command"


def test_utf8_scope_leaves_unknown_or_fixed_streams_alone(monkeypatch):
    module = windows_cli()
    assert module._is_utf8("no-such-codec") is False

    class Fixed:
        encoding = "cp932"

    monkeypatch.setattr(sys, "stdout", Fixed())
    with module._utf8_stdout():
        pass
    assert sys.stdout.encoding == "cp932"


# --- purge: races and session failures ------------------------------------------------------


def test_purge_skips_entries_that_vanish_after_listing(win, monkeypatch, capsys):
    seed_purge(win)
    real = AuditSession.stat

    def racing(self, name):
        if name == "audit.log.2026-05-01.gz":
            return None
        if name == "audit.log.2026-05-02":
            raise PrivateFSError("missing", "stat", native_code=2)
        return real(self, name)

    monkeypatch.setattr(AuditSession, "stat", racing)
    assert audit_cli.purge(before="2026-06-01") == 0
    out = capsys.readouterr().out
    assert "purged audit.log.2026-05-02.1.gz" in out
    assert "1 rotated audit log file(s) purged." in out


@pytest.mark.parametrize(
    ("error", "rc", "wording"),
    [
        (PrivateFSError("missing", "open_directory", native_code=3), 0, "0 rotated audit log file(s) purged."),
        (ValueError("invalid leaf"), 1, "audit-invalid"),
    ],
)
def test_purge_session_absence_and_invalid_paths(win, monkeypatch, capsys, error, rc, wording):
    @contextlib.contextmanager
    def fail(path, **kwargs):
        raise error
        yield  # pragma: no cover

    monkeypatch.setattr(windows_cli(), "audit_session", fail)
    assert audit_cli.purge(before="2026-06-01") == rc
    captured = capsys.readouterr()
    assert wording in captured.out + captured.err


# --- native NTFS ------------------------------------------------------------------------------

NATIVE_ONLY = pytest.mark.skipif(os.name != "nt", reason="actual NTFS ACLs, hard links and junctions")
VICTIM = b'{"event":"victim"}\n'


def acl(path: Path) -> bytes:
    return subprocess.run(["icacls.exe", str(path)], check=True, capture_output=True).stdout


def junction(link: Path, target: Path) -> None:
    subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


@pytest.fixture
def native(shared_home, monkeypatch):
    """Nothing patches ``_platform`` or the openers; only CNG and helper presence are injected."""
    from mordred_hermes.privacy_check import _windows_audit

    home = shared_home
    backend = FakeBackend()
    monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: str(home.parent / "bin" / "winkey.exe"))
    monkeypatch.setattr(_windows_custody, "windows_backend", lambda: backend)
    active = home / "mordred" / "audit.log"
    monkeypatch.setattr(audit_cli, "_resolve_active_audit_path", lambda: active)
    _windows_audit._forget_construction_refusals_for_tests()
    yield SimpleNamespace(custody=_windows_custody, home=home, backend=backend, mordred=home / "mordred", active=active)
    _windows_audit._forget_construction_refusals_for_tests()


@NATIVE_ONLY
class TestNative:
    def test_native_plaintext_tail_and_grep_without_acl_repair(self, native, capsys):
        plaintext(native, ["first", "second"])
        home_acl = acl(native.home)
        assert audit_cli.tail(n=1) == 0
        assert [json.loads(line)["event"] for line in capsys.readouterr().out.splitlines()] == ["second"]
        assert audit_cli.grep(pattern="first") == 0
        assert "first" in capsys.readouterr().out
        assert acl(native.home) == home_acl
        assert native.backend.calls == []

    @pytest.mark.parametrize("kind", ["broadened-acl", "hardlink"])
    def test_native_unsafe_active_file_refuses_without_repair(self, native, capsys, kind):
        active = native.active
        plaintext(native, ["kept"])
        if kind == "broadened-acl":
            subprocess.run(["icacls.exe", str(active), "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True)
        else:
            os.link(active, native.home / "audit-link")
        before, descriptor = active.read_bytes(), acl(active)
        assert audit_cli.tail(n=5) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "audit-unsafe" in captured.err and "Traceback" not in captured.err
        assert b"kept" not in captured.err.encode()
        assert active.read_bytes() == before
        assert acl(active) == descriptor

    @pytest.mark.parametrize("verb", ["tail", "purge"])
    def test_native_junctioned_custom_directory_refuses_without_traversal(
        self, native, monkeypatch, capsys, tmp_path, verb
    ):
        target = private_dir(tmp_path / "junction-target")
        (target / "audit.log").write_bytes(VICTIM)
        (target / "audit.log.2026-01-01.gz").write_bytes(VICTIM)
        link = native.home / "custom-audit"
        junction(link, target)
        monkeypatch.setattr(audit_cli, "_resolve_active_audit_path", lambda: link / "audit.log")
        rc = audit_cli.tail(n=5) if verb == "tail" else audit_cli.purge(before="2026-06-01")
        captured = capsys.readouterr()
        assert rc == 1
        assert "audit-unsafe" in captured.err and "victim" not in captured.out + captured.err
        assert (target / "audit.log").read_bytes() == VICTIM
        assert (target / "audit.log.2026-01-01.gz").read_bytes() == VICTIM
        assert native.backend.calls == []

    def test_native_decrypt_and_purge_through_checked_custody(self, native, monkeypatch, capsys):
        enroll(native)
        history(native, monkeypatch, [(DAY, ["a", "b"]), (today(), ["c"])])
        manifest = (native.mordred / "windows-custody.json").read_bytes()
        assert audit_cli.decrypt(date=DAY, audit_dir=native.mordred) == 0
        assert decrypted(capsys.readouterr().out) == ["a", "b"]
        assert audit_cli.purge(before="2026-06-01") == 0
        assert "2 rotated audit log file(s) purged." in capsys.readouterr().out
        assert sorted(p.name for p in native.mordred.glob("audit.log*")) == ["audit.log"]
        assert (native.mordred / "windows-custody.json").read_bytes() == manifest

    def test_native_decrypt_without_helper_refuses_before_native_calls(self, native, monkeypatch, capsys):
        enroll(native)
        calls = list(native.backend.calls)
        monkeypatch.setattr(_seckey_helper, "find_winkey_helper", lambda: None)
        assert audit_cli.decrypt(date=DAY, audit_dir=native.mordred) == 1
        captured = capsys.readouterr()
        assert "helper-missing" in captured.err and "keyvault enable-winkey" in captured.err
        assert native.backend.calls == calls
