"""Tests for ``hermes mordred encryption`` — the unified at-rest toggle surface.

A **side-effect-free** ``status`` reports the state of all four targets
(``env`` / ``config`` / ``memory`` / ``workspace``) without ever opening the
vault cold path (no passphrase prompt) or probing the device key store.
Enrollment is read from the plaintext manifest body
(:func:`mordred_hermes.keyvault.manifest.parse_unverified`); the config opt-in
is the marker file; memory is its own opt-in / opt-out marker pair plus the sealed
state of ``<home>/memories/*.md``; the workspace is on-disk artifact +
mountpoint detection.

``active`` is the *effective* state on this OS: the runtime decrypt shims are
macOS-only (see :mod:`mordred_hermes.keyvault._runtime_env`), so an enrolled
target is reported inactive off ``darwin`` rather than implying protection that
is not actually wired.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mordred_hermes.keyvault import _identity, memory_crypto, vault
from mordred_hermes.keyvault._config_bootstrap import _marker_path
from mordred_hermes.keyvault._memory_hook import memory_marker_path, memory_optout_marker_path
from mordred_hermes.keyvault.memory_crypto import seal
from mordred_hermes.wizard import encryption_cli
from tests._checked_fixture_helpers import file_symlink as file_symlink
from tests._platform_test_helpers import require_legacy_file_vault

from ._helpers import _init_empty_vault
from ._keyvault_fakes import FakeAnchorStore, FakeBackend

#: Any 32 bytes: these tests only care whether a file *looks* sealed.
_MEMORY_KEY = b"\x07" * 32


# -----------------------------------------------------------------------------
# _enrolled_names — side-effect-free enrollment read (no device key, no cold path)
# -----------------------------------------------------------------------------
class TestEnrolledNames:
    def test_reads_the_manifest_without_keys(self, tmp_path: Path) -> None:
        assert encryption_cli._enrolled_names(tmp_path / "nope") == set()
        root = tmp_path / "v"
        backend, store = FakeBackend(), FakeAnchorStore()
        require_legacy_file_vault()
        _init_empty_vault(root, backend, store)
        key_id = anchor_label = _identity.vault_identity(root)
        with vault.open_vault(root, key_id=key_id, backend=backend, store=store, anchor_label=anchor_label) as opened:
            opened.enroll_file(".env", b"A=1\n")

        # No backend / store / passphrase passed — purely reads the plaintext manifest body.
        assert ".env" in encryption_cli._enrolled_names(root)

    @pytest.mark.parametrize(
        "platform,command",
        [
            ("native", ["status"]),
            ("win32", ["status"]),
            ("win32", ["status", "--json"]),
            ("win32", ["encryption", "status"]),
            ("win32", ["encryption", "status", "--json"]),
        ],
        ids=["native", "windows-text", "windows-json", "windows-encryption-text", "windows-encryption-json"],
    )
    def test_degrades_without_crypto_stack_in_subprocess(
        self, tmp_path: Path, platform: str, command: list[str]
    ) -> None:
        """Minimal install (no ``[keyvault]`` extra): the lazy keyvault import
        raises ``ModuleNotFoundError`` for argon2 — ``_enrolled_names`` must
        degrade to the empty set (its never-raise contract) and the whole
        ``status`` overview must still exit 0, not abort with the install hint.

        Found in the 2026-07-09 CLI sweep: ``hermes-mordred status`` exited 1
        with the keyvault hint instead of printing policy / network state.

        Runs in a subprocess: blocking the crypto imports in-process would race
        the copies other tests have already imported (mirrors
        ``test_audit_cli.TestMinimalInstallImport``).
        """
        import subprocess
        import sys
        import textwrap

        script = textwrap.dedent(
            """
            import contextlib, io, json, os, subprocess, sys
            from pathlib import Path

            class _Blocker:
                BLOCKED = ("cryptography", "blake3", "argon2")
                def find_spec(self, name, path=None, target=None):
                    if name.split(".")[0] in self.BLOCKED:
                        raise ModuleNotFoundError(f"No module named {name!r} (blocked by test)", name=name)
                    return None

            sys.meta_path.insert(0, _Blocker())
            os.environ["HERMES_HOME"] = sys.argv[1]
            home = Path(sys.argv[1])
            home.mkdir(mode=0o700)
            retained = home / "config.yaml"
            retained.write_bytes(b"# retained config\\nprofile: default\\n")
            if os.name == "nt":
                from mordred_hermes._private_fs import open_confidential_directory
                with open_confidential_directory(home) as directory:
                    with directory.transaction():
                        pass
            expected_names = [".mordred-fs.lock", "config.yaml"] if os.name == "nt" else ["config.yaml"]
            assert sorted(p.name for p in home.iterdir()) == expected_names

            def inventory():
                return {
                    p.name: (p.read_bytes(), p.stat().st_dev, p.stat().st_ino)
                    for p in home.iterdir()
                }

            home_before = inventory()
            before = retained.read_bytes(), retained.stat().st_ino

            def no_process(*args, **kwargs):
                raise AssertionError("read-only status launched a subprocess")
            subprocess.Popen = no_process

            if sys.argv[2] == "win32":
                from mordred_hermes.keyvault import _windows_capability
                from mordred_hermes.wizard import _windows_gates
                _windows_capability._platform = lambda: "win32"
                _windows_gates.host_platform = lambda: "win32"

            from mordred_hermes.wizard import encryption_cli
            assert encryption_cli._enrolled_names(Path("/nonexistent/vault")) == set()

            from mordred_hermes.wizard import cli
            command = json.loads(sys.argv[3])
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                rc = cli.main(command)
            assert rc == 0, f"status must degrade cleanly, got rc={rc}"
            assert (retained.read_bytes(), retained.stat().st_ino) == before
            home_after = inventory()
            assert home_after == home_before, f"status changed home entries: {sorted(home_after)}"
            if sys.argv[2] == "win32":
                if "--json" in command:
                    payload = json.loads(output.getvalue())
                    targets = payload["encryption"] if command[0] == "status" else payload
                    memory = next(row for row in targets if row["target"] == "memory")
                    assert memory["active"] is False and memory["configured"] is False
                    assert memory["detail"].startswith("UNAVAILABLE (custody-uncertain)")
                    assert "cryptography" in memory["detail"]
                else:
                    assert "UNAVAILABLE (custody-uncertain)" in output.getvalue()
            print("OK")
            """
        )
        proc = subprocess.run(
            [sys.executable, "-c", script, str(tmp_path / "minimal-home"), platform, json.dumps(command)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"status crashed without crypto stack:\n{proc.stderr}"
        assert "OK" in proc.stdout


# -----------------------------------------------------------------------------
# _env_target_ready — shared by memory_cli._enable_gate_reason and setup_cli's
# memory step (W6): both used to duplicate ".env enrolled and no env opt-out".
# -----------------------------------------------------------------------------
def _opt_out_env(home: Path) -> None:
    marker = encryption_cli._env_optout_marker_path(home)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("opt-out\n", encoding="utf-8")


@pytest.mark.parametrize(
    "enrolled,opted_out,expected",
    [(False, False, False), (True, False, True), (True, True, False)],
    ids=["not-enrolled", "enrolled", "enrolled-opted-out"],
)
def test_env_target_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enrolled: bool, opted_out: bool, expected: bool
) -> None:
    home = tmp_path / "home"
    if enrolled:
        monkeypatch.setattr(encryption_cli, "_enrolled_names", lambda _root: {".env"})
    if opted_out:
        _opt_out_env(home)
    assert encryption_cli._env_target_ready(home=home, root=tmp_path / "v") is expected


# -----------------------------------------------------------------------------
# Per-target detectors. Every mark pins (configured, active, drift): `paused` is
# configured-but-inactive (opted out, off macOS, or no runtime to decrypt).
# -----------------------------------------------------------------------------
_MARK_STATE = {
    "off": (False, False, False),
    "on": (True, True, False),
    "paused": (True, False, False),
    "exposed": (True, True, True),
}


def _assert_status(st: encryption_cli.TargetStatus, target: str, mark: str, details: tuple[str, ...]) -> None:
    configured, active, drift = _MARK_STATE[mark]
    assert (st.target, st.configured, st.active, st.drift) == (target, configured, active, drift)
    assert st.to_dict().get("drift", False) is drift
    assert encryption_cli.status_mark(st) == mark
    for detail in details:
        assert detail in st.detail


@pytest.mark.parametrize(
    "enrolled,opted_out,files,platform,mark,details",
    [
        pytest.param(False, False, (), "darwin", "off", (), id="not-enrolled"),
        # enrolled but the runtime shim is a no-op off darwin
        pytest.param(True, False, (), "linux", "paused", (), id="enrolled-off-macos"),
        # still enrolled, but injection is suppressed by the opt-out marker
        pytest.param(True, True, (), "darwin", "paused", ("disabled",), id="opted-out"),
        pytest.param(True, False, (), "darwin", "on", (), id="sealed-clean"),
        # a host write slipped a partial plaintext past the seal: surface it loudly
        pytest.param(True, False, (".env",), "darwin", "exposed", ("plaintext",), id="drift"),
        # off macOS the plaintext is kept intentionally, so it is not drift
        pytest.param(True, False, (".env",), "linux", "paused", (), id="plaintext-off-macos"),
        # a crash-stranded reseal temp is a plaintext at rest the ".env" check would miss
        pytest.param(True, False, (".env.reseal.tmp",), "darwin", "exposed", (), id="reseal-temp"),
    ],
)
def test_env_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    enrolled: bool,
    opted_out: bool,
    files: tuple[str, ...],
    platform: str,
    mark: str,
    details: tuple[str, ...],
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    if enrolled:
        monkeypatch.setattr(encryption_cli, "_enrolled_names", lambda _root: {".env"})
    if opted_out:
        _opt_out_env(home)
    for name in files:
        (home / name).write_text("FOO=bar\n", encoding="utf-8")
    st = encryption_cli.env_status(root=tmp_path / "v", home=home, platform=platform)
    _assert_status(st, "env", mark, details)


@pytest.mark.parametrize(
    "marker,platform,hook_installed,configured,active,details",
    [
        pytest.param(False, "darwin", None, False, False, (), id="no-marker"),
        pytest.param(True, "darwin", True, True, True, ("hook installed",), id="hook-active-macos"),
        # without the decrypt .pth hook nothing reseals: configured but NOT active
        pytest.param(True, "darwin", False, True, False, ("NOT installed",), id="no-hook-macos"),
        pytest.param(True, "linux", None, True, False, (), id="off-macos"),
    ],
)
def test_config_status(
    tmp_path: Path,
    marker: bool,
    platform: str,
    hook_installed: bool | None,
    configured: bool,
    active: bool,
    details: tuple[str, ...],
) -> None:
    if marker:
        path = _marker_path(tmp_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("vault-managed\n", encoding="utf-8")
    kwargs = {} if hook_installed is None else {"hook_installed": hook_installed}
    st = encryption_cli.config_status(home=tmp_path, platform=platform, **kwargs)
    assert (st.target, st.configured, st.active) == ("config", configured, active)
    for detail in details:
        assert detail in st.detail


_SEALED = seal(b"sealed\n", key=_MEMORY_KEY, name="MEMORY.md")
_PLAIN = b"# plaintext notes\n"


@pytest.mark.parametrize(
    "marker,files,platform,runtime,mark,details",
    [
        pytest.param(None, {}, "darwin", True, "off", ("not enabled",), id="no-marker"),
        pytest.param("armed", {}, "darwin", True, "on", ("hook armed",), id="armed-macos"),
        pytest.param("armed", {}, "linux", True, "paused", ("TPM memory key",), id="linux-no-key"),
        pytest.param("optout", {}, "darwin", True, "paused", ("re-enable",), id="paused"),
        pytest.param("armed", {}, "darwin", False, "paused", ("no wrappable seam", "plaintext"), id="no-runtime"),
        pytest.param("armed", {"MEMORY.md": _PLAIN}, "darwin", True, "exposed", ("reseal",), id="drift"),
        # upstream writes `<file>.bak.<ts>` next to the live file on drift
        pytest.param(
            "armed",
            {"MEMORY.md": _SEALED, "MEMORY.md.bak.20260819": _PLAIN},
            "darwin",
            True,
            "exposed",
            (),
            id="plaintext-backup-drift",
        ),
        pytest.param("armed", {"MEMORY.md": _SEALED}, "darwin", True, "on", (), id="sealed-clean"),
        # after `disable memory` the plaintext is the intended state
        pytest.param("optout", {"MEMORY.md": _PLAIN}, "darwin", True, "paused", (), id="paused-plaintext"),
    ],
)
def test_memory_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    marker: str | None,
    files: dict[str, bytes],
    platform: str,
    runtime: bool,
    mark: str,
    details: tuple[str, ...],
) -> None:
    """Keyed on the Mordred markers, not the legacy ``memory.encryption.enabled`` flag."""
    reason = "seam A" if runtime else "no wrappable seam"
    monkeypatch.setattr(encryption_cli, "memory_runtime_available", lambda: (runtime, reason))
    if marker is not None:
        path = (memory_marker_path if marker == "armed" else memory_optout_marker_path)(tmp_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{marker}\n", encoding="utf-8")
    for name, data in files.items():
        (tmp_path / "memories").mkdir(exist_ok=True)
        (tmp_path / "memories" / name).write_bytes(data)
    st = encryption_cli.memory_status(home=tmp_path, platform=platform)
    _assert_status(st, "memory", mark, details)


def test_memory_status_legacy_flag_without_marker_is_not_protection(tmp_path: Path) -> None:
    (tmp_path / "config.yaml").write_text("memory:\n  encryption:\n    enabled: true\n", encoding="utf-8")
    st = encryption_cli.memory_status(home=tmp_path, platform="darwin")
    assert st.configured is False  # the flag never sealed anything
    assert "legacy" in st.detail
    assert "encryption enable memory" in st.detail


# -----------------------------------------------------------------------------
# _memory_file_paths — symlinks must never reach the shared glob (W2): following
# one would let a planted link under `memories/` have its target read, sealed,
# and the link itself destroyed by the atomic-replace writer.
# -----------------------------------------------------------------------------
@pytest.mark.usefixtures("file_symlink")
@pytest.mark.parametrize("link_name", ["linked.md", "MEMORY.md.bak.20260819"], ids=["live", "backup-snapshot"])
def test_memory_symlinks_are_excluded_from_the_scan(tmp_path: Path, link_name: str) -> None:
    home = tmp_path / "home"
    memories = home / "memories"
    memories.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("plaintext outside the memories dir\n", encoding="utf-8")
    link = memories / link_name
    link.symlink_to(outside)
    assert encryption_cli._unsealed_memory_files(home) == []  # drift scan ignores the target too
    real = memories / "MEMORY.md"
    real.write_text("real file\n", encoding="utf-8")

    assert encryption_cli._memory_file_paths(home) == [real]


# -----------------------------------------------------------------------------
# _unsealed_memory_files — classification must run on the WHOLE file, never a
# fixed-size head (W4). A truncated buffer's base64 alignment is a matter of
# luck across file lengths: a real sealed file could misclassify as plaintext,
# and `disable`/`purge` would then treat it as already-plain and strip the key
# while it stayed encrypted -- permanent data loss.
# -----------------------------------------------------------------------------
class TestUnsealedMemoryFilesFullFileClassification:
    def _memories(self, home: Path) -> Path:
        path = home / "memories"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def test_head_probe_classifies_both_sides_of_its_boundary(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        memories = self._memories(home)
        lengths = []
        # The frozen wire format produces 62-byte seals for sizes 0..2 and
        # 66-byte seals for 3..5: all three base64 residues on each side of
        # the 64-byte head probe, including an empty plaintext.
        for size in range(6):
            path = memories / f"MEMORY{size}.md"
            blob = seal(b"x" * size, key=_MEMORY_KEY, name=path.name)
            lengths.append(len(blob))
            path.write_bytes(blob)
        assert min(lengths) < encryption_cli._SEAL_PROBE_BYTES < max(lengths)

        assert encryption_cli._unsealed_memory_files(home) == []

    def test_classification_runs_on_the_full_file_not_the_truncated_head(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = tmp_path / "home"
        memories = self._memories(home)
        blob = seal(b"y" * 5000, key=_MEMORY_KEY, name="MEMORY.md")
        (memories / "MEMORY.md").write_bytes(blob)
        assert len(blob) > encryption_cli._SEAL_PROBE_BYTES

        seen_lengths: list[int] = []
        real_is_sealed = memory_crypto.is_sealed

        def _spy(data: bytes) -> bool:
            seen_lengths.append(len(data))
            return real_is_sealed(data)

        monkeypatch.setattr(memory_crypto, "is_sealed", _spy)

        assert encryption_cli._unsealed_memory_files(home) == []
        assert seen_lengths == [len(blob)]  # the FULL file, not a 64-byte head

    def test_plaintext_that_does_not_even_look_sealed_skips_the_full_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The head probe is a cheap, safe *reject*: no magic line, no full read."""
        home = tmp_path / "home"
        memories = self._memories(home)
        (memories / "MEMORY.md").write_text("just some notes, not sealed at all\n", encoding="utf-8")

        def _boom(_data: bytes) -> bool:
            raise AssertionError("is_sealed must not run on an obviously-unsealed file")

        monkeypatch.setattr(memory_crypto, "is_sealed", _boom)

        assert encryption_cli._unsealed_memory_files(home) == [memories / "MEMORY.md"]


def test_memory_runtime_available_reports_the_seam_and_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """The single seam every memory decision routes through (status + enable)."""
    from mordred_hermes.keyvault import _memory_hook

    monkeypatch.setattr(_memory_hook, "seam_check", lambda *_a, **_k: (True, "seam A"))
    assert encryption_cli.memory_runtime_available() == (True, "seam A")

    def _boom(*_a: object, **_k: object) -> tuple[bool, str]:
        raise RuntimeError("importing tools blew up")

    monkeypatch.setattr(_memory_hook, "seam_check", _boom)
    ok, reason = encryption_cli.memory_runtime_available()
    assert ok is False
    assert "importing tools blew up" in reason


@pytest.mark.parametrize(
    "artifacts,platform,configured,active,detail",
    [
        pytest.param(False, "darwin", False, False, "", id="no-artifacts"),
        pytest.param(True, "darwin", True, True, "", id="set-up-macos"),
        pytest.param(True, "linux", True, False, "macos", id="macos-only"),
    ],
)
def test_workspace_status(
    tmp_path: Path, artifacts: bool, platform: str, configured: bool, active: bool, detail: str
) -> None:
    image, blob = tmp_path / "img.sparsebundle", tmp_path / "passphrase.wrapped"
    if artifacts:
        image.mkdir()  # sparsebundle is a directory bundle
        blob.write_bytes(b"wrapped")
    st = encryption_cli.workspace_status(
        image=image, blob=blob, mount=tmp_path / "mnt", platform=platform, on_path=lambda _name: artifacts
    )
    assert (st.target, st.configured, st.active) == ("workspace", configured, active)
    assert detail in st.detail.lower()


# -----------------------------------------------------------------------------
# Aggregation + rendering
# -----------------------------------------------------------------------------
class TestRender:
    def test_render_text_marks_disabled_target_paused_with_legend(self) -> None:
        statuses = [
            encryption_cli.TargetStatus("env", configured=True, active=False, detail="disabled"),
            encryption_cli.TargetStatus("config", configured=False, active=False, detail="not vault-managed"),
        ]
        assert [encryption_cli.status_mark(status) for status in statuses] == ["paused", "off"]
        text = encryption_cli.render_text(statuses)
        assert "[paused]" in text
        assert "legend:" in text  # legend explains 'paused' whenever it appears

    def test_render_text_unchanged_when_nothing_paused(self) -> None:
        # No paused row -> marks stay width 3 (on/off) and no legend, so existing
        # docs that show `[on ]` / `[off]` keep rendering identically.
        statuses = [
            encryption_cli.TargetStatus("env", configured=True, active=True, detail="active"),
            encryption_cli.TargetStatus("config", configured=False, active=False, detail="not vault-managed"),
        ]
        assert [encryption_cli.status_mark(status) for status in statuses] == ["on", "off"]
        text = encryption_cli.render_text(statuses)
        assert "[on ]" in text
        assert "[off]" in text
        assert "legend:" not in text

    def test_render_text_shows_the_exposed_alert_for_any_target(self) -> None:
        statuses = [
            encryption_cli.TargetStatus("memory", configured=True, active=True, detail="plaintext file", drift=True),
        ]
        text = encryption_cli.render_text(statuses)
        assert "[exposed]" in text
        assert encryption_cli.EXPOSED_LEGEND_BODY in text
        assert "encryption enable <target>" in text
        assert "encryption enable env" not in text

    @pytest.mark.parametrize(
        "configured,active,mounted,mark",
        [(True, True, True, "open"), (False, False, None, "off"), (True, False, None, "off")],
        ids=["mounted", "not-set-up", "off-os"],
    )
    def test_workspace_mark(self, configured: bool, active: bool, mounted: bool | None, mark: str) -> None:
        st = encryption_cli.TargetStatus("workspace", configured=configured, active=active, detail="x", mounted=mounted)
        assert encryption_cli.status_mark(st) == mark

    def test_render_text_explains_workspace_marks_below(self) -> None:
        # The exact shape of `encryption disable all`: env paused, workspace
        # sealed. The sealed workspace must read `[sealed]`, not `on`.
        statuses = [
            encryption_cli.TargetStatus("env", configured=True, active=False, detail="disabled"),
            encryption_cli.TargetStatus(
                "workspace", configured=True, active=True, detail="sealed at rest", mounted=False
            ),
        ]
        text = encryption_cli.render_text(statuses)
        assert "[sealed]" in text
        assert "workspace:" in text
        assert encryption_cli.WORKSPACE_LEGEND_BODY in text

    def test_to_dict_serializes_mounted_only_for_workspace(self) -> None:
        # `mounted` is a workspace-only hint: present in JSON for an active
        # workspace (sealed vs open), absent for core targets and an off workspace.
        env = encryption_cli.TargetStatus("env", configured=True, active=True, detail="active")
        assert "mounted" not in env.to_dict()

        sealed = encryption_cli.TargetStatus(
            "workspace", configured=True, active=True, detail="sealed at rest", mounted=False
        )
        assert sealed.to_dict()["mounted"] is False

        off = encryption_cli.TargetStatus("workspace", configured=False, active=False, detail="not installed")
        assert "mounted" not in off.to_dict()


def _workspace_paths(tmp_path: Path) -> encryption_cli.WorkspacePaths:
    return encryption_cli.WorkspacePaths(
        image=tmp_path / "img.sparsebundle", blob=tmp_path / "pp.wrapped", mount=tmp_path / "mnt"
    )


@pytest.mark.parametrize("force_color", [False, True], ids=["not-a-tty", "forced"])
def test_status_wiring_colour(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], force_color: bool
) -> None:
    # capsys stdout is not a tty: plain text unless FORCE_COLOR drives the same wiring.
    monkeypatch.delenv("NO_COLOR", raising=False)
    if force_color:
        monkeypatch.setenv("FORCE_COLOR", "1")
    else:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
    rc = encryption_cli.status(
        home=tmp_path,
        root=tmp_path / "v",
        platform="linux",
        workspace=_workspace_paths(tmp_path),
        on_path=lambda _n: False,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert ("\033[" in out) is force_color
    for target in encryption_cli.TARGETS:
        assert target in out


def test_status_command_runs_end_to_end_as_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from mordred_hermes.wizard import cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(encryption_cli, "_hermes_home", lambda: home)
    monkeypatch.setattr(encryption_cli, "_default_workspace_paths", lambda: _workspace_paths(tmp_path))

    assert cli.main(["encryption", "status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload] == list(encryption_cli.TARGETS)
    for row in payload:
        assert set(row) >= {"target", "configured", "active", "detail"}


# -----------------------------------------------------------------------------
# CLI dispatch — enable / disable / purge route to the right per-target engine;
# `all` is a best-effort fan-out over every target, workspace gated.
# -----------------------------------------------------------------------------
def _spy_engines(
    monkeypatch: pytest.MonkeyPatch, home: Path, verb: str, *, rc_for: dict[str, int] | None = None
) -> dict[str, int]:
    """Point ``encryption`` at ``home`` and replace every engine ``verb`` with a silent counting spy.

    Returns target -> call count (absent = never invoked); ``rc_for`` overrides
    a target's exit code (default 0).
    """
    from mordred_hermes.wizard import config_decrypt_cli, env_decrypt_cli, memory_cli, workspace_cli

    monkeypatch.setattr(encryption_cli, "_hermes_home", lambda: home)
    monkeypatch.setattr(encryption_cli._windows_gates, "host_platform", lambda: "darwin")
    rc_for = rc_for or {}
    calls: dict[str, int] = {}

    def make(name: str) -> object:
        def _spy(*_a: object, **kwargs: object) -> int:
            if name != "workspace":
                assert kwargs["home"] == home
            calls[name] = calls.get(name, 0) + 1
            return rc_for.get(name, 0)

        return _spy

    monkeypatch.setattr(env_decrypt_cli, verb, make("env"))
    monkeypatch.setattr(config_decrypt_cli, verb, make("config"))
    monkeypatch.setattr(memory_cli, verb, make("memory"))
    # workspace dispatch goes through the cli_<verb> wrappers, not <verb>.
    monkeypatch.setattr(workspace_cli, f"cli_{verb}", make("workspace"))
    return calls


_CORE_CALLS = {"env": 1, "config": 1, "memory": 1}


@pytest.mark.parametrize(
    "argv,expected_calls",
    [
        (["enable", "env"], {"env": 1}),
        (["disable", "config"], {"config": 1}),
        (["purge", "memory", "--yes"], {"memory": 1}),
        (["purge", "memory"], {}),
        (["enable", "all"], _CORE_CALLS),
        (["purge", "all", "--yes"], _CORE_CALLS),
        (["purge", "all"], {}),
    ],
    ids=lambda v: "-".join(v) if isinstance(v, list) else "",
)
def test_cli_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_calls: dict[str, int],
) -> None:
    from mordred_hermes.wizard import cli

    calls = _spy_engines(monkeypatch, tmp_path / "home", argv[0])
    monkeypatch.setattr(encryption_cli, "memory_runtime_available", lambda: (True, ""))
    monkeypatch.setattr(encryption_cli, "_workspace_eligible", lambda *_a, **_k: (False, "test"))
    refused = argv[0] == "purge" and "--yes" not in argv

    rc = cli.main(["encryption", *argv])

    assert calls == expected_calls
    if refused:  # destructive purge without --yes never reaches an engine
        assert rc == 2
        assert "--yes" in capsys.readouterr().err
    else:
        assert rc == 0


def _never_seam() -> tuple[bool, str]:
    raise AssertionError("the platform gate must short-circuit before the seam check")


@pytest.mark.parametrize(
    "platform,seam,on_path,rc_for,expected_rc,expected_calls,line_checks",
    [
        pytest.param(
            "darwin", (True, ""), True, {}, 0, {**_CORE_CALLS, "workspace": 1}, (), id="macos-runs-everything"
        ),
        # Linux memory is independent of the macOS file vault; env/config/workspace are ineligible.
        pytest.param(
            "linux",
            (True, ""),
            True,
            {},
            0,
            {"memory": 1},
            (
                ("encryption enable all:",),
                ("workspace", "skipped", "macOS"),
                ("memory", "ok"),
                ("1 ok, 0 failed, 3 skipped",),
            ),
            id="linux-skips-workspace",
        ),
        # A memory tool this build cannot wrap is a skip, never a failure.
        pytest.param(
            "darwin",
            (False, "no wrappable seam"),
            False,
            {},
            0,
            {"env": 1, "config": 1},
            (
                ("memory", "skipped", "no wrappable seam"),
                ("workspace", "skipped", "tooling"),
                ("2 ok, 0 failed, 2 skipped",),
            ),
            id="macos-no-memory-seam",
        ),
        # Unsupported platforms never reach the seam check or the memory engine.
        pytest.param(
            "freebsd",
            None,
            True,
            {},
            0,
            {},
            (("memory", "skipped", "unsupported", "freebsd"),),
            id="unsupported-platform",
        ),
        # A failing target does not stop the rest of the batch, but fails the exit code.
        pytest.param("darwin", (True, ""), False, {"memory": 1}, 1, _CORE_CALLS, (), id="continues-past-failure"),
    ],
)
def test_enable_all_fan_out(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
    seam: tuple[bool, str] | None,
    on_path: bool,
    rc_for: dict[str, int],
    expected_rc: int,
    expected_calls: dict[str, int],
    line_checks: tuple[tuple[str, ...], ...],
) -> None:
    monkeypatch.setattr(encryption_cli, "memory_runtime_available", _never_seam if seam is None else lambda: seam)
    calls = _spy_engines(monkeypatch, tmp_path / "home", "enable", rc_for=rc_for)

    rc = encryption_cli._dispatch_all("enable", platform=platform, on_path=lambda _n: on_path)

    assert rc == expected_rc
    assert calls == expected_calls
    lines = capsys.readouterr().out.splitlines()
    for parts in line_checks:
        assert any(all(part in line for part in parts) for line in lines), parts


@pytest.mark.parametrize("set_up", [True, False], ids=["set-up", "not-set-up"])
def test_workspace_purge_eligibility_depends_only_on_artifacts(tmp_path: Path, set_up: bool) -> None:
    image, blob = tmp_path / "claude-private.sparsebundle", tmp_path / "passphrase.wrapped"
    if set_up:
        image.write_text("x")
        blob.write_text("y")
    ws = encryption_cli.WorkspacePaths(image=image, blob=blob, mount=tmp_path / "mnt")
    # on_path is irrelevant for purge — only on-disk artifacts decide eligibility.
    ok, reason = encryption_cli._workspace_eligible(
        "purge", platform="darwin", on_path=lambda _n: not set_up, workspace=ws
    )
    assert ok is set_up
    if not set_up:
        assert "not set up" in reason


class TestGatewayRuntimeLines:
    """``encryption status`` surfaces the interpreter serving a running gateway.

    That interpreter — not the one the seal *expects* — is what has to unseal
    ``.env`` / ``config.yaml`` at startup, and on 2026-06-25 it was a repo
    ``.venv`` without mordred.
    """

    def _patch_probe(self, monkeypatch: pytest.MonkeyPatch, *, gateways: object, shims: tuple[bool, ...]) -> None:
        from mordred_hermes.keyvault import _runtime_probe

        env_ok, config_ok, memory_ok = shims
        monkeypatch.setattr(_runtime_probe, "discover_running_gateway_runtimes", gateways)
        monkeypatch.setattr(_runtime_probe, "runtime_env_injection_available", lambda **_kw: (env_ok, "detail"))
        monkeypatch.setattr(_runtime_probe, "runtime_config_decrypt_available", lambda **_kw: (config_ok, "detail"))
        monkeypatch.setattr(_runtime_probe, "runtime_memory_encryption_available", lambda **_kw: (memory_ok, "detail"))

    @pytest.mark.parametrize(
        "pid,shims,suffix",
        [
            (4242, (False, True, False), " (pid 4242) — env shim: MISSING | config hook: ok | memory hook: MISSING"),
            (None, (True, True, True), " — env shim: ok | config hook: ok | memory hook: ok"),
        ],
        ids=["with-pid", "pid-unknown"],
    )
    def test_reports_each_gateway_with_every_shim_result(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pid: int | None, shims: tuple[bool, ...], suffix: str
    ) -> None:
        from mordred_hermes.keyvault._runtime_probe import GatewayRuntime

        python = tmp_path / "repo" / ".venv" / "bin" / "python"
        self._patch_probe(monkeypatch, gateways=lambda **_kw: [GatewayRuntime(pid=pid, python=python)], shims=shims)
        lines = encryption_cli.gateway_runtime_lines(home=tmp_path, platform="darwin")
        assert lines == [f"  gateway runtime: {python}{suffix}"]

    @staticmethod
    def _never(**_kw: object) -> list[object]:
        raise AssertionError("the shims are macOS-only; do not scan elsewhere")

    @staticmethod
    def _boom(**_kw: object) -> list[object]:
        raise RuntimeError("ps exploded")

    @pytest.mark.parametrize(
        "platform,gateways",
        [("linux", _never), ("darwin", lambda **_kw: []), ("darwin", _boom)],
        ids=["off-macos-no-discovery", "no-gateway", "discovery-failure-swallowed"],
    )
    def test_no_lines(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str, gateways: object) -> None:
        self._patch_probe(monkeypatch, gateways=gateways, shims=(True, True, True))
        assert encryption_cli.gateway_runtime_lines(home=tmp_path, platform=platform) == []

    @pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
    def test_status_prints_the_line_but_json_stays_a_pure_list(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], as_json: bool
    ) -> None:
        monkeypatch.setattr(encryption_cli, "gateway_runtime_lines", lambda **_kw: ["  gateway runtime: X"])
        rc = encryption_cli.status(
            home=tmp_path,
            root=tmp_path / "v",
            platform="darwin",
            workspace=_workspace_paths(tmp_path),
            as_json=as_json,
            on_path=lambda _n: False,
        )
        assert rc == 0
        out = capsys.readouterr().out
        if as_json:  # --json keeps the old shape and cost
            assert "gateway runtime" not in out
            assert isinstance(json.loads(out), list)
        else:
            assert "  gateway runtime: X" in out
