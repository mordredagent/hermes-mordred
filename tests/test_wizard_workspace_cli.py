"""Tests for ``hermes mordred encryption {enable,disable,purge} workspace``.

The Claude workspace is the external Touch ID / Secure Enclave-gated encrypted
APFS sparsebundle driven by ``claude-private``. This wraps it from the unified
surface WITHOUT ever auto-mounting it (mounting needs a live Touch ID and cannot
be CI-tested, and auto-unlocking a volume to delete it is too risky):

- **enable**  — drive ``claude-private-setup`` when the volume is not set up;
  guide the operator when the external tool is not installed.
- **disable** — ``hdiutil detach`` the mount (seal it). Non-destructive,
  re-mountable. No-op when already sealed / not set up.
- **purge**   — destructive: refuse while mounted, warn that the contents go too,
  then remove the sparsebundle + key material. Does NOT auto-mount / auto-export.

All side effects go through injected ``run`` / ``is_mounted`` / ``tool_on_path``,
so the orchestration is verified on any platform. The shared path model
(``wizard._workspace_paths``) is covered at the end.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from mordred_hermes.wizard import workspace_cli
from mordred_hermes.wizard._workspace_paths import is_mountpoint, resolve_workspace_env


def _env(tmp_path: Path) -> workspace_cli.WorkspaceEnv:
    keydir = tmp_path / "keydir"
    return workspace_cli.WorkspaceEnv(
        image=tmp_path / "claude-private.sparsebundle",
        blob=keydir / "passphrase.wrapped",
        mount=tmp_path / "mnt",
        keydir=keydir,
    )


def _keys(env: workspace_cli.WorkspaceEnv) -> None:
    env.keydir.mkdir(parents=True)
    env.blob.write_bytes(b"wrapped")
    (env.keydir / "se.key").write_bytes(b"private")
    (env.keydir / "se.pub").write_bytes(b"public")


def _set_up(env: workspace_cli.WorkspaceEnv) -> None:
    """Materialise a 'set up' workspace: sparsebundle dir + wrapped passphrase."""
    env.image.mkdir(parents=True)
    (env.image / "Info.plist").write_bytes(b"plist")
    (env.image / "bands").mkdir()
    _keys(env)


class _Runner:
    def __init__(self, rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self._rc = rc

    def __call__(self, cmd: list[str]) -> int:
        self.calls.append(cmd)
        return self._rc


def _invoke(verb: str, env: workspace_cli.WorkspaceEnv, run: _Runner, *, platform: str, mounted: bool = False) -> int:
    if verb == "enable":
        return workspace_cli.enable(env=env, platform=platform, run=run, tool_on_path=lambda _n: True)
    if verb == "disable":
        return workspace_cli.disable(env=env, platform=platform, run=run, is_mounted=lambda _p: mounted)
    return workspace_cli.purge(env=env, platform=platform, is_mounted=lambda _p: mounted)


def _purge(env: workspace_cli.WorkspaceEnv, mounted: bool = False) -> int:
    return workspace_cli.purge(env=env, platform="darwin", is_mounted=lambda _p: mounted)


@pytest.mark.parametrize("verb", ["enable", "disable", "purge"])
def test_off_macos_errors_without_side_effects(tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: str) -> None:
    env = _env(tmp_path)
    _set_up(env)
    run = _Runner()
    assert _invoke(verb, env, run, platform="linux", mounted=verb == "disable") == 1
    assert run.calls == []
    assert env.image.exists()
    assert "macOS only" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("verb", "set_up"),
    [("enable", True), ("disable", True), ("disable", False), ("purge", False)],
    ids=["enable-already-set-up", "disable-already-sealed", "disable-not-set-up", "purge-not-set-up"],
)
def test_nothing_to_do_is_a_noop_success(tmp_path: Path, verb: str, set_up: bool) -> None:
    env = _env(tmp_path)
    if set_up:
        _set_up(env)
    run = _Runner()
    assert _invoke(verb, env, run, platform="darwin", mounted=False) == 0
    assert run.calls == []
    assert env.image.exists() is set_up


class TestEnable:
    def test_cli_runs_setup_when_not_configured(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from mordred_hermes.wizard import cli

        run = _Runner(rc=0)
        monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
        monkeypatch.setattr(workspace_cli.sys, "platform", "darwin")
        monkeypatch.setattr(workspace_cli, "_resolve_env", lambda: _env(tmp_path))
        monkeypatch.setattr(workspace_cli, "_run", run)
        monkeypatch.setattr(workspace_cli.shutil, "which", lambda _name: "/fake/claude-private-setup")
        assert cli.main(["encryption", "enable", "workspace"]) == 0
        assert run.calls == [["claude-private-setup"]]

    def test_guides_when_tool_absent(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        run = _Runner()
        rc = workspace_cli.enable(env=_env(tmp_path), platform="darwin", run=run, tool_on_path=lambda _n: False)
        assert rc == 1
        assert run.calls == []
        assert "claude-private" in capsys.readouterr().err


def test_disable_detaches_when_mounted(tmp_path: Path) -> None:
    env = _env(tmp_path)
    _set_up(env)
    run = _Runner(rc=0)
    assert workspace_cli.disable(env=env, platform="darwin", run=run, is_mounted=lambda _p: True) == 0
    assert run.calls == [["hdiutil", "detach", str(env.mount)]]
    assert env.image.exists()  # sealing is non-destructive


def _single_file_image(env: workspace_cli.WorkspaceEnv) -> None:
    env.image.write_bytes(b"dmg")  # file, not a directory bundle
    _keys(env)


def _partial_setup(env: workspace_cli.WorkspaceEnv) -> None:
    env.keydir.mkdir(parents=True)
    env.blob.write_bytes(b"wrapped")


class TestPurge:
    @pytest.mark.parametrize(
        "build", [_set_up, _single_file_image, _partial_setup], ids=["sparsebundle", "single-file-image", "partial"]
    )
    def test_removes_volume_and_key_material_with_a_warning(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], build: Callable[[workspace_cli.WorkspaceEnv], None]
    ) -> None:
        env = _env(tmp_path)
        build(env)
        assert _purge(env) == 0
        assert not env.image.exists()
        assert not env.keydir.exists()
        assert "does NOT export" in capsys.readouterr().err

    def test_refuses_when_mounted(self, tmp_path: Path) -> None:
        env = _env(tmp_path)
        _set_up(env)
        assert _purge(env, mounted=True) == 1
        assert env.image.exists()  # not removed while mounted (mid-session)

    def test_reports_failure_on_residue(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A destructive op must NOT claim success when removal actually failed."""
        env = _env(tmp_path)
        _set_up(env)

        def _boom(*_a: object, **_k: object) -> None:
            raise OSError("permission denied")

        monkeypatch.setattr(workspace_cli.shutil, "rmtree", _boom)
        assert _purge(env) == 1
        assert env.image.exists()
        assert "remove" in capsys.readouterr().err.lower()

    @pytest.mark.parametrize("target_name", ["image", "keydir"])
    def test_dangling_symlink_is_refused_not_treated_as_absent(self, tmp_path: Path, target_name: str) -> None:
        env = _env(tmp_path)
        target = getattr(env, target_name)
        target.symlink_to(tmp_path / "missing-target", target_is_directory=True)
        assert _purge(env) == 1
        assert target.is_symlink()

    def test_remove_path_never_reports_a_dangling_symlink_as_gone(self, tmp_path: Path) -> None:
        dangling = tmp_path / "dangling"
        dangling.symlink_to(tmp_path / "missing")
        assert workspace_cli._remove_path(dangling) is False
        assert dangling.is_symlink()

    @pytest.mark.parametrize(
        "keydir",
        [
            pytest.param(lambda env: Path("/"), id="root"),
            pytest.param(lambda env: Path.home(), id="home"),
            pytest.param(lambda env: Path.cwd(), id="cwd"),
            pytest.param(lambda env: env.image, id="overlapping-image"),
        ],
    )
    def test_refuses_broad_or_overlapping_key_directory(
        self, tmp_path: Path, keydir: Callable[[workspace_cli.WorkspaceEnv], Path]
    ) -> None:
        env = _env(tmp_path)
        _set_up(env)
        unsafe_keydir = keydir(env)
        unsafe = workspace_cli.WorkspaceEnv(
            image=env.image, blob=unsafe_keydir / "passphrase.wrapped", mount=env.mount, keydir=unsafe_keydir
        )
        assert _purge(unsafe) == 1
        assert env.image.exists()

    def test_refuses_key_directory_with_unexpected_files(self, tmp_path: Path) -> None:
        env = _env(tmp_path)
        _set_up(env)
        (env.keydir / "unrelated-document.txt").write_text("keep", encoding="utf-8")
        assert _purge(env) == 1
        assert (env.keydir / "unrelated-document.txt").exists()

    def test_refuses_parent_symlink_without_deleting_external_targets(self, tmp_path: Path) -> None:
        external_env = _env(tmp_path / "external")
        _set_up(external_env)
        linked_parent = tmp_path / "linked-parent"
        linked_parent.symlink_to(external_env.image.parent, target_is_directory=True)
        redirected = workspace_cli.WorkspaceEnv(
            image=linked_parent / external_env.image.name,
            blob=linked_parent / external_env.keydir.name / "passphrase.wrapped",
            mount=tmp_path / "mnt",
            keydir=linked_parent / external_env.keydir.name,
        )

        assert _purge(redirected) == 1
        assert external_env.image.exists()
        assert external_env.blob.exists()
        assert linked_parent.is_symlink()

    def test_rechecks_parent_symlinks_immediately_before_deletion(self, tmp_path: Path) -> None:
        safe_root = tmp_path / "safe"
        safe_env = _env(safe_root)
        _set_up(safe_env)
        external_env = _env(tmp_path / "external")
        _set_up(external_env)

        def swap_parent_before_delete(_mount: Path) -> bool:
            workspace_cli.shutil.rmtree(safe_root)
            safe_root.symlink_to(external_env.image.parent, target_is_directory=True)
            return False

        assert workspace_cli.purge(env=safe_env, platform="darwin", is_mounted=swap_parent_before_delete) == 1
        assert external_env.image.exists()
        assert external_env.blob.exists()

    def test_cli_purge_requires_yes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from mordred_hermes.wizard import cli, encryption_cli

        monkeypatch.setattr(encryption_cli, "_hermes_home", lambda: tmp_path / "home")
        calls: list[bool] = []
        monkeypatch.setattr(workspace_cli, "cli_purge", lambda: (calls.append(True), 0)[-1])
        assert cli.main(["encryption", "purge", "workspace"]) != 0  # refused without --yes
        assert calls == []
        assert cli.main(["encryption", "purge", "workspace", "--yes"]) == 0
        assert calls == [True]


# --- wizard._workspace_paths: `encryption status` and the verbs resolve the same artifacts,
# including every CLAUDE_PRIVATE_* override. ---
@pytest.mark.parametrize("overridden", [False, True], ids=["home-defaults", "env-overrides"])
def test_resolve_workspace_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overridden: bool) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    overrides = {
        "CLAUDE_PRIVATE_IMAGE": tmp_path / "img.sparsebundle",
        "CLAUDE_PRIVATE_KEYDIR": tmp_path / "keys",
        "CLAUDE_PRIVATE_MOUNT": tmp_path / "mnt",
    }
    for var, value in overrides.items():
        if overridden:
            monkeypatch.setenv(var, str(value))
        else:
            monkeypatch.delenv(var, raising=False)
    env = resolve_workspace_env()
    if overridden:
        assert (env.image, env.keydir, env.mount) == tuple(overrides.values())
    else:
        assert env.image == tmp_path / "Private" / "claude-private.sparsebundle"
        assert env.keydir == tmp_path / ".config" / "claude-private"
        assert env.mount == tmp_path / ".claude-private-mnt"
    assert env.blob == env.keydir / "passphrase.wrapped"


@pytest.mark.parametrize(("name", "expected"), [("plain", False), ("absent", False), ("/", True)])
def test_is_mountpoint(tmp_path: Path, name: str, expected: bool) -> None:
    path = {"plain": tmp_path, "absent": tmp_path / "absent", "/": Path("/")}[name]
    assert is_mountpoint(path) is expected
