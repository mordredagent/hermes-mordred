"""Native-helper build, install, platform guards, and CLI behavior.

``enable-se`` (macOS Swift helper) and ``enable-tpm`` (Linux Rust helper) share
one orchestration: platform/toolchain guards -> locate source -> build -> verify.
Each step is a module-level seam, so these tests run with no toolchain and no
hardware.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.wizard import keyvault_native_cli


@dataclass(frozen=True)
class _Kind:
    helper: str  # "sekey" / "tpmkey"
    command: str  # keyvault_native_cli entry point
    system: str
    foreign_system: str
    platform_hint: str  # named in the unsupported-platform error
    swap_tools: frozenset[str]  # build tools reported missing in the toolchain test
    missing_tool_text: str
    build_extra: dict[str, Any]  # extra kwargs the command passes to the build seam
    success_text: str

    def enable(self, **kwargs: Any) -> int:
        result: int = getattr(keyvault_native_cli, self.command)(**kwargs)
        return result


SE = _Kind(
    "sekey",
    "enable_se",
    "Darwin",
    "Linux",
    "macOS",
    frozenset({"swift"}),
    "missing build tool(s): swift.",
    {"unattended": None},
    "later fresh key creation",
)
TPM = _Kind(
    "tpmkey",
    "enable_tpm",
    "Linux",
    "Darwin",
    "Linux",
    frozenset({"cargo"}),
    "missing build tool(s): cargo.",
    {},
    "hardware probe succeeded",
)
KINDS = pytest.mark.parametrize("kind", [SE, TPM], ids=["se", "tpm"])


def _patch_all_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: _Kind) -> dict[str, Any]:
    calls: dict[str, Any] = {"build": 0, "verify": 0}
    monkeypatch.setattr("platform.system", lambda: kind.system)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(keyvault_native_cli, f"_locate_{kind.helper}_source", lambda: tmp_path / kind.helper)

    def _build(src: Path, *, install_dir: Path | None, **extra: Any) -> tuple[int, str]:
        calls["build"] += 1
        calls["build_install_dir"] = install_dir
        calls["build_extra"] = extra
        return 0, f"Installed: ~/.local/bin/hermes-mordred-{kind.helper}"

    def _verify(*, install_dir: Path | None = None) -> bool:
        calls["verify"] += 1
        calls["verify_install_dir"] = install_dir
        return True

    monkeypatch.setattr(keyvault_native_cli, f"_run_{kind.helper}_build", _build)
    monkeypatch.setattr(keyvault_native_cli, f"_verify_{kind.helper}_helper", _verify)
    return calls


def _forbid_build(monkeypatch: pytest.MonkeyPatch, kind: _Kind) -> None:
    monkeypatch.setattr(
        keyvault_native_cli,
        f"_run_{kind.helper}_build",
        lambda *a, **k: pytest.fail("build must not run"),
    )


class TestEnableNativeHelper:
    @KINDS
    def test_happy_path_builds_verifies_returns_0(
        self, kind: _Kind, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        calls = _patch_all_ok(monkeypatch, tmp_path, kind)
        assert kind.enable(home=tmp_path) == 0
        assert calls["build"] == 1 and calls["verify"] == 1
        assert calls["build_extra"] == kind.build_extra
        # No --install-dir given -> verify must be probed with install_dir=None.
        assert calls["verify_install_dir"] is None
        out = capsys.readouterr().out
        for text in (f"hermes-mordred-{kind.helper}", "Building", "minutes", kind.success_text):
            assert text in out
        assert "now active for the keyvault" not in out

    @KINDS
    def test_install_dir_threaded_to_build_and_verify(
        self, kind: _Kind, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # codex MEDIUM-1: --install-dir must reach BOTH the build (env) and the
        # verify (where to look for the installed binary), so a custom
        # not-on-PATH install dir does not yield a false verify failure.
        calls = _patch_all_ok(monkeypatch, tmp_path, kind)
        install_dir = tmp_path / "bin"
        assert kind.enable(install_dir=install_dir, home=tmp_path) == 0
        assert calls["build_install_dir"] == install_dir
        assert calls["verify_install_dir"] == install_dir

    @KINDS
    @pytest.mark.parametrize("failure", ["platform", "toolchain", "source"])
    def test_guard_failure_returns_1_without_building(
        self,
        kind: _Kind,
        failure: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _patch_all_ok(monkeypatch, tmp_path, kind)
        _forbid_build(monkeypatch, kind)
        if failure == "platform":
            monkeypatch.setattr("platform.system", lambda: kind.foreign_system)
        elif failure == "toolchain":
            monkeypatch.setattr("shutil.which", lambda name: None if name in kind.swap_tools else "/usr/bin/" + name)
        else:
            monkeypatch.setattr(keyvault_native_cli, f"_locate_{kind.helper}_source", lambda: None)

        assert kind.enable(home=tmp_path) == 1
        captured = capsys.readouterr()
        assert "Building" not in captured.out
        if failure == "platform":
            assert kind.platform_hint in captured.err
        elif failure == "toolchain":
            assert kind.missing_tool_text in captured.err
            assert "codesign" not in captured.err
        else:
            assert f"could not locate the {kind.helper}-helper sources" in captured.err

    @KINDS
    def test_build_failure_returns_1_and_surfaces_output(
        self, kind: _Kind, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _patch_all_ok(monkeypatch, tmp_path, kind)
        monkeypatch.setattr(keyvault_native_cli, f"_run_{kind.helper}_build", lambda *a, **k: (1, "build error: boom"))
        assert kind.enable(home=tmp_path) == 1
        assert "boom" in capsys.readouterr().err

    @KINDS
    def test_verify_failure_returns_1(
        self, kind: _Kind, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _patch_all_ok(monkeypatch, tmp_path, kind)
        monkeypatch.setattr(keyvault_native_cli, f"_verify_{kind.helper}_helper", lambda **_k: False)
        assert kind.enable(home=tmp_path) == 1
        err = capsys.readouterr().err
        if kind is TPM:
            # codex HIGH + MEDIUM-2: Linux has no software fallback, so the
            # message must be honest; the Phase 2b TPM backend has landed (#114),
            # so it points at real TPM troubleshooting.
            assert "keep using the software fallback" not in err
            assert "fails closed" in err
            assert "Phase 2b" not in err
            assert "/dev/tpmrm0" in err
            assert "hermes-mordred keyvault enable-tpm" in err
        else:
            assert "Secure Enclave probe failed" in err


class TestEnableSE:
    def test_unattended_is_rejected_as_an_installer_noop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _patch_all_ok(monkeypatch, tmp_path, SE)
        _forbid_build(monkeypatch, SE)

        assert keyvault_native_cli.enable_se(home=tmp_path, unattended=True) == 1
        err = capsys.readouterr().err
        assert "cannot be applied while installing" in err
        assert "MORDRED_SEKEY_UNATTENDED=1" in err

    def test_existing_key_allows_install_without_claiming_hardware_promotion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from hermes_mordred.keyvault import _storage

        calls = _patch_all_ok(monkeypatch, tmp_path, SE)
        root = _storage.resolve_keyvault_dir(tmp_path)
        _storage.ensure_layout(root)
        meta = _storage.load_meta(root)
        meta["keys"]["0" * 32] = {"key_id": "default", "created_at": "2026-01-01T00:00:00Z"}
        _storage.save_meta(root, meta)

        assert keyvault_native_cli.enable_se(home=tmp_path) == 0

        captured = capsys.readouterr()
        assert calls["build"] == 1 and calls["verify"] == 1
        assert captured.err == ""
        assert "remain in their current backend namespace" in captured.out
        assert "now active for the keyvault" not in captured.out
        assert _storage.load_meta(root) == meta

    @pytest.mark.parametrize("residue_kind", ["commit", "ciphertext", "backend_store"])
    def test_existing_artifacts_do_not_block_helper_refresh_or_get_modified(
        self,
        residue_kind: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from hermes_mordred.keyvault import _storage

        calls = _patch_all_ok(monkeypatch, tmp_path, SE)
        root = _storage.resolve_keyvault_dir(tmp_path)
        _storage.ensure_layout(root)
        artifact, expected = {
            "commit": (root / "digests" / "orphan.commit", b"x" * 32),
            "ciphertext": (root / "ciphertexts" / ("a" * 32) / ("b" * 32) / "orphan.gcm", b"orphan"),
            "backend_store": (root / "sekey" / "orphan.bin", b"opaque-key-blob"),
        }[residue_kind]
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_bytes(expected)

        assert keyvault_native_cli.enable_se(home=tmp_path) == 0
        assert calls["build"] == 1 and calls["verify"] == 1
        assert artifact.read_bytes() == expected
        assert capsys.readouterr().err == ""

    def test_verify_sekey_helper_falls_back_when_install_dir_binary_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # install_dir given but the binary is not there yet (e.g. a silent build
        # failure) -> fall back to _find_helper, which here finds nothing.
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        monkeypatch.setattr("hermes_mordred.keyvault._seckey_helper._find_helper", lambda: None)
        assert keyvault_native_cli._verify_sekey_helper(install_dir=empty_dir) is False

    @pytest.mark.parametrize("force_color", [True, False], ids=["tty", "plain"])
    def test_error_routes_through_emit_error(
        self,
        force_color: bool,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # PR #159 / #164 / #165: red `error:` label on a tty; off it, plain output
        # with the shared prefix that replaced the old hand-written one.
        monkeypatch.delenv("NO_COLOR", raising=False)
        if force_color:
            monkeypatch.setenv("FORCE_COLOR", "1")
        else:
            monkeypatch.delenv("FORCE_COLOR", raising=False)
        monkeypatch.setattr(
            keyvault_native_cli, "_se_platform_reason", lambda: "Secure Enclave requires macOS on Apple Silicon"
        )
        assert keyvault_native_cli.enable_se(home=tmp_path) == 1
        err = capsys.readouterr().err
        if force_color:
            assert "\033[31m" in err
            assert "Secure Enclave requires macOS" in err
        else:
            assert err.startswith("error: Secure Enclave requires macOS")
            assert "\033" not in err


@pytest.mark.parametrize("helper,finder", [("sekey", "_find_helper"), ("tpmkey", "find_tpmkey_helper")])
class TestNativeHelperSeams:
    """Exercise each platform adapter at the stdlib edge without real hardware."""

    def test_locate_source_delegates(self, helper: str, finder: str) -> None:
        src = getattr(keyvault_native_cli, f"_locate_{helper}_source")()
        assert src is not None
        assert (src / "build.sh").is_file()
        if helper == "tpmkey":
            assert (src / "Cargo.toml").is_file()

    def test_build_forwards_env_and_returns_output(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, helper: str, finder: str
    ) -> None:
        seen: dict[str, Any] = {}
        monkeypatch.delenv("MORDRED_SEKEY_UNATTENDED", raising=False)

        class _CP:
            returncode = 0
            stdout = "ok-out"
            stderr = ""

        def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
            seen["cmd"] = cmd
            seen["env"] = kwargs["env"]
            return _CP()

        monkeypatch.setattr("subprocess.run", _fake_run)
        kwargs = {"unattended": True} if helper == "sekey" else {}
        rc, out = getattr(keyvault_native_cli, f"_run_{helper}_build")(tmp_path, install_dir=tmp_path / "bin", **kwargs)
        assert rc == 0 and "ok-out" in out
        assert seen["env"][f"MORDRED_{helper.upper()}_INSTALL_DIR"] == str(tmp_path / "bin")
        assert f"MORDRED_{helper.upper()}_UNATTENDED" not in seen["env"]
        assert seen["cmd"][0] == "bash"

    def test_build_oserror_returns_1(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, helper: str, finder: str
    ) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise OSError("no bash")

        monkeypatch.setattr("subprocess.run", _boom)
        kwargs = {"unattended": None} if helper == "sekey" else {}
        rc, out = getattr(keyvault_native_cli, f"_run_{helper}_build")(tmp_path, install_dir=None, **kwargs)
        assert rc == 1 and "no bash" in out

    def test_verify_false_when_no_binary(self, monkeypatch: pytest.MonkeyPatch, helper: str, finder: str) -> None:
        monkeypatch.setattr(f"hermes_mordred.keyvault._seckey_helper.{finder}", lambda: None)
        assert getattr(keyvault_native_cli, f"_verify_{helper}_helper")() is False

    @pytest.mark.parametrize("probe_ok", [True, False], ids=["probe-ok", "probe-error"])
    def test_verify_reflects_probe_result(
        self, monkeypatch: pytest.MonkeyPatch, helper: str, finder: str, probe_ok: bool
    ) -> None:
        monkeypatch.setattr(f"hermes_mordred.keyvault._seckey_helper.{finder}", lambda: "/fake/helper")

        class _Ops:
            def __init__(self, binary: str) -> None:
                pass

            def probe(self) -> None:
                if not probe_ok:
                    raise RuntimeError("boom")

        monkeypatch.setattr("hermes_mordred.keyvault._seckey_helper._HelperSecKeyOps", _Ops)
        assert getattr(keyvault_native_cli, f"_verify_{helper}_helper")() is probe_ok

    def test_verify_prefers_install_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, helper: str, finder: str
    ) -> None:
        binary = tmp_path / f"hermes-mordred-{helper}"
        binary.write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            f"hermes_mordred.keyvault._seckey_helper.{finder}",
            lambda: pytest.fail("must not fall back when install_dir has the binary"),
        )
        seen: dict[str, str] = {}

        class _Ops:
            def __init__(self, b: str) -> None:
                seen["binary"] = b

            def probe(self) -> None:
                return None

        monkeypatch.setattr("hermes_mordred.keyvault._seckey_helper._HelperSecKeyOps", _Ops)
        assert getattr(keyvault_native_cli, f"_verify_{helper}_helper")(install_dir=tmp_path) is True
        assert seen["binary"] == str(binary)
