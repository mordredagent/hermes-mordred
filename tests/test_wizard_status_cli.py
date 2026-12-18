"""Tests for ``hermes-mordred status`` — the at-a-glance dashboard.

UX review 2026-06-11: Mordred state was scattered over five read commands
(``network status`` / ``encryption status`` / ``vault status`` /
``keyvault list`` / ``policy show``) with no way to see "how am I
protected right now?" in one screen. ``status`` aggregates policy mode,
network path, keyvault, and the four encryption targets.

Like ``encryption status`` (whose side-effect-free design this reuses),
``status`` must never prompt, never open the vault cold path, and never
touch the Secure Enclave — it reads on-disk artifacts only.
"""

from __future__ import annotations

import hashlib
import json
import warnings
from pathlib import Path

import pytest

from mordred_hermes.__about__ import __version__
from mordred_hermes.keyvault import _native_key_id, _storage
from mordred_hermes.network import api as network_api
from mordred_hermes.wizard import status_cli
from mordred_hermes.wizard.encryption_cli import WORKSPACE_LEGEND_BODY, TargetStatus, WorkspacePaths


@pytest.fixture(autouse=True)
def _no_live_network_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    """``status`` runs in a CLI process, where no network runtime is registered.

    The runtime is a process global: one published by an earlier test in the
    same xdist worker would make every report here read "live".
    """
    monkeypatch.setattr(network_api, "_RUNTIME", None)


def _key_id_hash(key_id: str) -> str:
    return hashlib.sha256(key_id.encode("utf-8")).hexdigest()[:16]


def _build_keyvault(home: Path, keys: dict[str, bytes]) -> Path:
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    meta = _storage.load_meta(root)
    for key_id, digest in keys.items():
        h = _key_id_hash(key_id)
        meta["keys"][h] = {"key_id": key_id, "created_at": "2026-06-11T00:00:00Z"}
        _storage.atomic_write(root / "digests" / f"{h}.commit", digest)
    _storage.save_meta(root, meta)
    return root


def _workspace(tmp_path: Path) -> WorkspacePaths:
    return WorkspacePaths(
        image=tmp_path / "ws" / "img.sparsebundle",
        blob=tmp_path / "ws" / "passphrase.wrapped",
        mount=tmp_path / "ws-mnt",
    )


def _collect(tmp_path: Path, **overrides: object) -> status_cli.StatusReport:
    kwargs: dict[str, object] = {
        "home": tmp_path,
        "root": _storage.resolve_keyvault_dir(tmp_path),
        "platform": "darwin",
        "workspace": _workspace(tmp_path),
        "on_path": lambda name: False,
        "helper_finder": lambda platform: None,
    }
    kwargs.update(overrides)
    return status_cli.collect(**kwargs)  # type: ignore[arg-type]


class TestPolicySection:
    def test_reads_mode_from_config_yaml(self, tmp_path: Path) -> None:
        (tmp_path / "config.yaml").write_text(
            "plugins:\n  mordred_privacy_check:\n    policy: strict\n",
            encoding="utf-8",
        )
        report = _collect(tmp_path)
        assert report.policy_mode == "strict"


class TestNetworkSection:
    def test_reads_configured_path(self, tmp_path: Path) -> None:
        (tmp_path / "config.yaml").write_text(
            "plugins:\n  mordred_network:\n    default_path: tor\n",
            encoding="utf-8",
        )
        report = _collect(tmp_path)
        assert report.network_configured_path == "tor"

    def test_missing_config_is_the_clearnet_default(self, tmp_path: Path) -> None:
        assert _collect(tmp_path).network_configured_path == "clearnet"

    def test_parser_warnings_do_not_expose_config(self, tmp_path: Path) -> None:
        (tmp_path / "config.yaml").write_text(
            "%YAML 1.1\n---\nvalue: 1234567e+04\nplugins:\n  mordred_network:\n    default_path: tor\n",
            encoding="utf-8",
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            configured = status_cli._network_state(tmp_path)[0]
            status_cli._policy_mode(tmp_path)
        assert configured == "tor"
        assert not [str(warning.message) for warning in caught]

    @pytest.mark.parametrize(
        "config",
        [
            "plugins: [\n  TOP-SECRET-SENTINEL: {",
            "plugins:\n  mordred_network:\n    default_path: TOP-SECRET-SENTINEL\n",
            "plugins:\n  mordred_network: TOP-SECRET-SENTINEL\n",
            "- TOP-SECRET-SENTINEL\n",
        ],
        ids=["malformed-yaml", "invalid-path", "non-mapping-section", "non-mapping-root"],
    )
    def test_damaged_config_is_unavailable_not_the_clearnet_default(
        self, tmp_path: Path, config: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        (tmp_path / "config.yaml").write_text(config, encoding="utf-8")
        report = _collect(tmp_path)
        assert report.network_configured_path == "unavailable"
        rendered = status_cli.render_text(report)
        assert "network     : unavailable (configuration could not be safely read)" in rendered
        assert json.loads(status_cli.render_json(report))["network"]["configured_path"] == "unavailable"
        assert "TOP-SECRET-SENTINEL" not in rendered + caplog.text
        assert "could not read network configuration" in caplog.text

    @pytest.mark.parametrize(
        "data",
        [
            b"a: !!bool TOP-SECRET-SENTINEL\n",
            b"a: !!float TOP-SECRET-SENTINEL\n",
            b"a: \xff\xfe\n",
            b"[" * 3000 + b"]" * 3000,
            b"a: TOP-SECRET-SENTINEL\na: 2\n",
        ],
        ids=["bool-keyerror", "float-valueerror", "undecodable", "too-deep", "duplicate-key"],
    )
    def test_any_parser_failure_is_reported_without_raising_or_exposing_config(
        self, tmp_path: Path, data: bytes, caplog: pytest.LogCaptureFixture
    ) -> None:
        (tmp_path / "config.yaml").write_bytes(data)
        report = _collect(tmp_path)
        assert report.network_configured_path == "unavailable"
        assert report.policy_mode == "strict"
        assert "SENTINEL" not in caplog.text.upper()


class TestKeyvaultSection:
    def test_initialised_keyvault_counts_keys(self, tmp_path: Path) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32, "payments": b"\x02" * 32})
        report = _collect(tmp_path, helper_finder=lambda platform: "/usr/local/bin/helper")
        assert report.keyvault_initialized is True
        assert report.keyvault_key_count == 2
        assert report.keyvault_helper_installed is True

    def test_corrupt_meta_reports_without_raising(self, tmp_path: Path) -> None:
        root = _storage.resolve_keyvault_dir(tmp_path)
        root.mkdir(parents=True)
        meta = root / "meta.json"
        meta.write_text("{not json", encoding="utf-8")
        meta.chmod(0o600)  # pass the permission gate so the corrupt-body path is hit
        report = _collect(tmp_path)
        assert report.keyvault_initialized is False
        assert "corrupt" in report.keyvault_detail

    def test_non_utf8_meta_reports_without_raising(self, tmp_path: Path) -> None:
        root = _storage.resolve_keyvault_dir(tmp_path)
        _storage.ensure_layout(root)
        (root / "meta.json").write_bytes(b"\xffnot-utf8")

        report = _collect(tmp_path)

        assert report.keyvault_initialized is False
        assert "corrupt" in report.keyvault_detail

    def test_unreadable_meta_reports_without_raising(self, tmp_path: Path) -> None:
        root = _storage.resolve_keyvault_dir(tmp_path)
        root.mkdir(parents=True)
        meta = root / "meta.json"
        meta.write_text("{}", encoding="utf-8")
        meta.chmod(0o644)  # KeyvaultPermissionError: keyvault files must be 0o600
        report = _collect(tmp_path)
        assert report.keyvault_initialized is False
        assert "unreadable" in report.keyvault_detail

    def test_pending_reset_journal_is_reported_unavailable(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        with _storage.keyvault_lifecycle_lock(root):
            _storage.write_reset_journal(root, b"pending reset")

        report = _collect(tmp_path)
        assert report.keyvault_initialized is False
        assert report.keyvault_key_count == 0
        assert "reset" in report.keyvault_detail

    def test_pending_native_key_is_unavailable_even_with_committed_rows(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        meta = _storage.load_meta(root)
        meta[_native_key_id.PENDING_NATIVE_KEY_FIELD] = {
            "key_id": "interrupted",
            _native_key_id.NATIVE_KEY_ID_FIELD: _native_key_id.scoped_native_key_id(root, "interrupted"),
        }
        _storage.save_meta(root, meta)

        report = _collect(tmp_path)

        assert report.keyvault_initialized is False
        assert report.keyvault_key_count == 0
        assert "provisioning" in report.keyvault_detail

    def _audit_record(self, root: Path) -> dict[str, str]:
        from mordred_hermes.keyvault.log_encryption import AUDIT_LOG_KEY_ID

        return {
            "key_id": AUDIT_LOG_KEY_ID,
            _native_key_id.NATIVE_KEY_ID_FIELD: _native_key_id.scoped_native_key_id(root, AUDIT_LOG_KEY_ID),
        }

    def test_stranded_pending_audit_key_is_reported_not_silently_plaintext(self, tmp_path: Path) -> None:
        """The worst case must not read as a healthy vault.

        Provisioning refuses to adopt a native audit key of unproven durability,
        so a pending-without-committed profile keeps a plaintext audit log on
        every retry. Reporting only "1 key" hid that permanently.
        """
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        meta = _storage.load_meta(root)
        meta[_native_key_id.PENDING_AUDIT_KEY_FIELD] = self._audit_record(root)
        _storage.save_meta(root, meta)

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        assert "INCOMPLETE" in report.keyvault_detail
        assert "plaintext" in report.keyvault_detail
        # Machine consumers need it too, not just the rendered dashboard.
        assert "INCOMPLETE" in json.dumps(report.to_dict())

    def test_committed_audit_key_reports_encrypted(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        meta = _storage.load_meta(root)
        meta[_native_key_id.AUDIT_KEY_FIELD] = self._audit_record(root)
        _storage.save_meta(root, meta)

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        assert "audit log encrypted" in report.keyvault_detail

    def _mral_header_bytes(self) -> bytes:
        """Build a real MRAL header line from the format's own constants.

        Mirrors ``EncryptedWriter._active``'s header shape rather than a
        copy-pasted literal, so this stays honest if the wire format changes.
        """
        from mordred_hermes.keyvault.log_encryption import FORMAT_VERSION, MAGIC

        header = {
            "fmt": MAGIC.decode("ascii"),
            "ver": FORMAT_VERSION,
            "key_id": "audit-log",
            "wdek": "aGVsbG8=",
        }
        return (json.dumps(header, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")

    def _audit_log_path(self, home: Path) -> Path:
        path = home / "mordred" / "audit.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def test_legacy_row_with_encrypted_log_reports_encrypted_legacy_key(self, tmp_path: Path) -> None:
        # A legacy row (no NATIVE_KEY_ID_FIELD) is exactly what
        # ``_build_keyvault`` produces — this is the a9-predating shape
        # ``privacy_check.audit._select_audit_native_key`` resolves to the
        # legacy global audit key for, silently, with no manifest trace.
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        self._audit_log_path(tmp_path).write_bytes(self._mral_header_bytes())

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        assert "; audit log encrypted (legacy key)" in report.keyvault_detail

    def test_legacy_row_with_plaintext_ndjson_log_reports_plaintext(self, tmp_path: Path) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        entry = json.dumps({"ts": "2026-06-11T00:00:00.000Z", "event": "test"}) + "\n"
        self._audit_log_path(tmp_path).write_text(entry, encoding="utf-8")

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        # endswith, not `in`: the scoped-profile verdict also starts with
        # "; audit log plaintext", so only the exact tail pins this branch.
        assert report.keyvault_detail.endswith("; audit log plaintext")

    def test_legacy_row_with_absent_log_reports_plaintext(self, tmp_path: Path) -> None:
        # No audit.log file at all — the common case for a fresh legacy
        # profile that hasn't written any entries yet.
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        # endswith, not `in`: the scoped-profile verdict also starts with
        # "; audit log plaintext", so only the exact tail pins this branch.
        assert report.keyvault_detail.endswith("; audit log plaintext")

    def test_legacy_row_with_garbage_log_does_not_raise_and_reports_plaintext(self, tmp_path: Path) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        self._audit_log_path(tmp_path).write_bytes(b"\xff\xfe\x00garbage-not-json-or-utf8\x01\x02")

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        # endswith, not `in`: the scoped-profile verdict also starts with
        # "; audit log plaintext", so only the exact tail pins this branch.
        assert report.keyvault_detail.endswith("; audit log plaintext")

    def test_scoped_row_without_audit_fields_still_reports_no_wrapping_key(self, tmp_path: Path) -> None:
        """Regression guard: a scoped (non-legacy) profile must NOT fall into
        the legacy file-probing branch just because it has no audit record."""
        root = _storage.resolve_keyvault_dir(tmp_path)
        _storage.ensure_layout(root)
        meta = _storage.load_meta(root)
        key_id = "default"
        h = _key_id_hash(key_id)
        meta["keys"][h] = {
            "key_id": key_id,
            "created_at": "2026-06-11T00:00:00Z",
            _native_key_id.NATIVE_KEY_ID_FIELD: _native_key_id.scoped_native_key_id(root, key_id),
        }
        _storage.atomic_write(root / "digests" / f"{h}.commit", b"\x01" * 32)
        _storage.save_meta(root, meta)
        # Even an MRAL-encrypted log on disk must not flip a scoped profile's
        # verdict — only the legacy branch reads the file at all.
        self._audit_log_path(tmp_path).write_bytes(self._mral_header_bytes())

        report = _collect(tmp_path)

        assert report.keyvault_initialized is True
        assert report.keyvault_detail.endswith("; audit log plaintext (no audit wrapping key)")


class TestRendering:
    def test_status_wiring_no_ansi_when_not_a_tty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # capsys' stdout is not a tty, so the live should_color gate must yield
        # plain text — guards the dashboard colour wiring.
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        monkeypatch.delenv("NO_COLOR", raising=False)
        rc = status_cli.status(
            home=tmp_path,
            root=_storage.resolve_keyvault_dir(tmp_path),
            platform="darwin",
            workspace=_workspace(tmp_path),
            on_path=lambda name: False,
            helper_finder=lambda platform: None,
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert "\033" not in out
        assert out.splitlines()[:2] == ["Mordred status:", f"  version     : {__version__}"]
        assert "policy" in out
        assert "network" in out
        assert "keyvault" in out
        for target in ("env", "config", "memory", "workspace"):
            assert target in out

    def test_status_wiring_colours_when_forced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # FORCE_COLOR drives colour through the same wiring even off a tty.
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        rc = status_cli.status(
            home=tmp_path,
            root=_storage.resolve_keyvault_dir(tmp_path),
            platform="darwin",
            workspace=_workspace(tmp_path),
            on_path=lambda name: False,
            helper_finder=lambda platform: None,
        )
        assert rc == 0
        assert "\033[" in capsys.readouterr().out

    def test_sealed_workspace_renders_sealed_with_explanation(self) -> None:
        # A sealed workspace must read `[sealed]` (not the others' `on`) and the
        # dashboard must print the workspace explanation line below the targets.
        report = status_cli.StatusReport(
            policy_mode="lenient",
            network_configured_path="clearnet",
            network_live=False,
            network_active_path=None,
            network_ready=None,
            keyvault_initialized=False,
            keyvault_key_count=0,
            keyvault_helper_installed=False,
            keyvault_detail="not initialised",
            encryption=[
                TargetStatus("env", configured=True, active=False, detail="disabled"),
                TargetStatus("workspace", configured=True, active=True, detail="sealed at rest", mounted=False),
            ],
        )
        text = status_cli.render_text(report)
        assert "[sealed]" in text
        assert WORKSPACE_LEGEND_BODY in text

    def _sample_report(self) -> status_cli.StatusReport:
        return status_cli.StatusReport(
            policy_mode="strict",
            network_configured_path="tor",
            network_live=True,
            network_active_path="tor",
            network_ready=True,
            keyvault_initialized=True,
            keyvault_key_count=2,
            keyvault_helper_installed=True,
            keyvault_detail="2 keys",
            encryption=[
                TargetStatus("env", configured=True, active=True, detail="active"),
                TargetStatus("config", configured=True, active=False, detail="disabled"),
            ],
        )

    def test_live_network_and_initialized_keyvault_are_rendered(self) -> None:
        text = status_cli.render_text(self._sample_report())
        assert "tor (live, ready)" in text
        assert "initialised (2 keys; hardware helper installed)" in text

    def test_json_is_machine_readable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from mordred_hermes.wizard import _windows_gates, cli

        monkeypatch.setenv("HERMES_HOME", str(tmp_path))
        monkeypatch.setattr(_windows_gates, "host_platform", lambda: "darwin")
        monkeypatch.setattr(status_cli, "_default_workspace_paths", lambda: _workspace(tmp_path))
        monkeypatch.setattr(status_cli, "_default_helper_finder", lambda platform: None)

        assert cli.main(["status", "--json"]) == 0
        body = json.loads(capsys.readouterr().out)
        assert body["version"] == __version__
        assert body["policy"]["mode"] == "lenient"
        assert body["network"]["configured_path"] == "clearnet"
        assert body["network"]["live"] is False
        assert body["keyvault"]["initialized"] is False
        assert body["keyvault"]["key_count"] == 0
        assert len(body["encryption"]) == 4


class TestNeverRaiseContract:
    """Code-review fix (2026-06-12): status must not raise even when the
    helper finder blows up (e.g. Path.home() RuntimeError in a container
    with no passwd entry for the uid)."""

    def test_raising_helper_finder_degrades_to_not_installed(self, tmp_path: Path) -> None:
        def _boom(platform: str) -> str | None:
            raise RuntimeError("no home directory")

        report = _collect(tmp_path, helper_finder=_boom)
        assert report.keyvault_helper_installed is False
