"""Mordred as a Hermes package-manager member (desktop/member.py) and the shim fallback API."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tomllib
import venv
import zipfile
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import replace
from importlib import metadata
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

import pytest

from hermes_mordred.desktop import install, member
from tests._checked_fixture_helpers import file_symlink as file_symlink
from tests._helpers import PlatformSys
from tests._platform_test_helpers import directory_redirect as directory_redirect


@pytest.fixture
def posix_member_model(monkeypatch, tmp_path):
    """Model POSIX orchestration/locking and synthetic URI paths on the host filesystem."""
    from hermes_mordred._core import _file_lock

    monkeypatch.setattr(member, "_platform", lambda: "linux")
    monkeypatch.setattr(install, "_platform", lambda: "linux")
    install_source = member.install_source

    def fixture_install_source(dist=None):
        source = install_source(dist)
        if sys.platform != "win32" or dist is None or source.kind != "path":
            return source
        site = member._site_dir(dist)
        if site is None or not site.is_relative_to(tmp_path):
            return source
        # The POSIX parser remains real; only this test's native file-URI
        # representation needs adapting before real filesystem consumers run.
        direct = json.loads(dist.read_text("direct_url.json"))
        uri = urlparse(direct["url"])
        assert uri.scheme == "file" and not uri.netloc
        path = Path(url2pathname(uri.path))
        assert path.is_absolute()
        return replace(source, path=str(path))

    monkeypatch.setattr(member, "install_source", fixture_install_source)
    entered, exited = [], []

    @contextmanager
    def lock_boundary(path, *, nonblock, **_callbacks):
        assert path.name == ".pm-member.lock" and nonblock is False
        assert path.parent.name == "mordred"
        entered.append(path)
        path.touch(mode=0o600, exist_ok=True)
        try:
            yield
        finally:
            exited.append(path)

    monkeypatch.setattr(_file_lock, "private_flock", lock_boundary)
    yield
    assert entered == exited


DIST = metadata.distribution("hermes-mordred")
SHIM = Path(install.__file__).parent / "assets" / "dashboard" / "plugin_api.py"
PTH_SOURCE = Path(__file__).resolve().parents[2] / "packaging" / "pth"
BOOTSTRAPS = ("hermes_mordred_config_decrypt.pth", "hermes_mordred_runtime.pth")


def _dist(
    pkg: Path, *, editable: bool = False, source: Path | None = None, site: Path | None = None
) -> metadata.Distribution:
    """A distribution rooted in this fixture, never the runner's installation."""
    info = (site or pkg.parent) / "hermes_mordred.dist-info"
    info.mkdir(exist_ok=True)
    (info / "METADATA").write_text(DIST.read_text("METADATA") or "")
    (info / "entry_points.txt").write_text(DIST.read_text("entry_points.txt") or "")
    (info / "RECORD").write_text("".join(f"{name},,\n" for name in BOOTSTRAPS))
    if editable or source is not None:
        (info / "direct_url.json").write_text(
            json.dumps({"url": (source or pkg.parent.parent).as_uri(), "dir_info": {"editable": editable}})
        )
    return metadata.PathDistribution(info)


def _package(root: Path, body: str = "x = 1\n") -> Path:
    pkg = root / "src" / "hermes_mordred"
    (pkg / "sub").mkdir(parents=True)
    (pkg / "__init__.py").write_text(body)
    (pkg / "sub" / "data.json").write_text("{}")
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "junk.pyc").write_bytes(b"\0")
    for name in BOOTSTRAPS:
        (pkg.parent / name).write_bytes((PTH_SOURCE / name).read_bytes())
    return pkg


def test_requirements_drop_hermes_agent_and_expand_self_extras() -> None:
    reqs = member.member_requirements(DIST, ("macos",))
    names = {r.split("[")[0].split(">")[0].split("=")[0].split("<")[0].lower() for r in reqs}
    assert "hermes-agent" not in names and "hermes-mordred" not in names
    assert "ruamel.yaml" in names or "ruamel-yaml" in names  # base requirement
    if sys.platform == "darwin":
        # macos -> hermes-mordred[keyvault] -> argon2-cffi
        assert {"argon2-cffi", "pyobjc-framework-security"} <= names
    assert all(";" not in r for r in reqs)  # markers evaluated for this machine


def test_base_requirements_without_extras() -> None:
    reqs = member.member_requirements(DIST, ())
    assert not any(r.lower().startswith(("argon2", "telethon", "pytest")) for r in reqs)


@pytest.mark.usefixtures("posix_member_model")
def test_ensure_member_writes_a_buildable_member_once(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "home" / "plugins" / "mordred"
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    data = tomllib.loads((plugin_dir / "pyproject.toml").read_text())
    project = data["project"]
    assert project["name"] == "hermes-mordred" and project["version"] == DIST.version
    assert not any(d.startswith("hermes-agent") for d in project["dependencies"])
    assert project["entry-points"]["hermes_agent.plugins"]["mordred"] == "hermes_mordred.plugin"
    assert project["scripts"]["hermes-mordred"] == "hermes_mordred.wizard.cli:main"
    assert data["build-system"]["build-backend"] == "hatchling.build"
    assert data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["hermes_mordred"]
    assert (plugin_dir / "hermes_mordred" / "sub" / "data.json").is_file()
    assert not (plugin_dir / "hermes_mordred" / "__pycache__").exists()
    assert not (plugin_dir / "plugin.yaml").exists()  # never shadows the entry point
    # The lock lives outside the member folder (pm hashes every byte inside it).
    assert (tmp_path / "home" / "mordred" / ".pm-member.lock").is_file()
    assert not list(plugin_dir.glob(".*"))
    for name in BOOTSTRAPS:
        assert (plugin_dir / name).read_bytes() == (PTH_SOURCE / name).read_bytes()
    # Unchanged inputs: no rewrite (a rewrite would force a pm rebuild).
    before = {p: p.stat().st_mtime_ns for p in plugin_dir.rglob("*") if p.is_file()}
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is False
    assert {p: p.stat().st_mtime_ns for p in before} == before


@pytest.mark.usefixtures("posix_member_model")
def test_ensure_member_refreshes_changed_and_stale_files(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    (pkg / "__init__.py").write_text("x = 2\n")
    (pkg / "sub" / "data.json").unlink()
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    assert (plugin_dir / "hermes_mordred" / "__init__.py").read_text() == "x = 2\n"
    assert not (plugin_dir / "hermes_mordred" / "sub" / "data.json").exists()
    # A bootstrap-only change must refresh even when the package tree matches.
    updated = {name: (PTH_SOURCE / name).read_bytes() + b"# updated canonical bootstrap\n" for name in BOOTSTRAPS}
    for name, content in updated.items():
        (pkg.parent / name).write_bytes(content)
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    for name, content in updated.items():
        assert (plugin_dir / name).read_bytes() == content


@pytest.mark.parametrize("editable, name", [(False, BOOTSTRAPS[0]), (True, BOOTSTRAPS[1])])
@pytest.mark.usefixtures("posix_member_model")
def test_member_refuses_missing_bootstrap_before_updating_existing_member(
    tmp_path: Path, name: str, editable: bool
) -> None:
    pkg = _package(tmp_path)
    if editable:
        source_pth = pkg.parent.parent / "packaging" / "pth"
        source_pth.mkdir(parents=True)
        for filename in BOOTSTRAPS:
            shutil.copyfile(PTH_SOURCE / filename, source_pth / filename)
    else:
        source_pth = pkg.parent
    dist = _dist(pkg, editable=editable)
    if editable:
        assert member.install_source(dist).path == str(pkg.parent.parent)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=dist)
    for filename in BOOTSTRAPS:
        assert (plugin_dir / filename).read_bytes() == (PTH_SOURCE / filename).read_bytes()
    before = {p.relative_to(plugin_dir): p.read_bytes() for p in plugin_dir.rglob("*") if p.is_file()}
    (source_pth / name).unlink()
    (pkg / "__init__.py").write_text("x = 2\n")
    with pytest.raises(OSError, match=name):
        member.ensure_member(plugin_dir, package_root=pkg, dist=dist)
    assert {p.relative_to(plugin_dir): p.read_bytes() for p in plugin_dir.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize(
    "name, damage", [(BOOTSTRAPS[0], "missing"), (BOOTSTRAPS[1], "empty"), (BOOTSTRAPS[0], "unmapped")]
)
@pytest.mark.usefixtures("posix_member_model")
def test_member_health_rejects_incomplete_bootstraps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, damage: str
) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    if damage == "missing":
        (plugin_dir / name).unlink(missing_ok=True)
    elif damage == "empty":
        (plugin_dir / name).write_bytes(b"")
    else:
        project = plugin_dir / "pyproject.toml"
        project.write_text("\n".join(line for line in project.read_text().splitlines() if name not in line))
    assert member.member_status(plugin_dir)["valid"] is False
    client = _client(_load_shim(monkeypatch, plugin_dir))
    assert client.get("/api/plugins/mordred/status").json()["member"]["valid"] is False
    assert client.post("/api/plugins/mordred/repair", json={}).json()["error"] == "member_missing"


@pytest.mark.usefixtures("posix_member_model")
def test_built_member_wheel_preserves_and_executes_both_startup_bootstraps(tmp_path: Path) -> None:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv not available to build and install the member wheel")
    source = tmp_path / "source"
    pkg = source / "site-packages" / "hermes_mordred"
    shutil.copytree(member._package_root(), pkg, ignore=shutil.ignore_patterns("__pycache__"))
    pth_dir = pkg.parent
    pth_dir.mkdir(parents=True, exist_ok=True)
    for name in BOOTSTRAPS:
        shutil.copyfile(PTH_SOURCE / name, pth_dir / name)
    plugin_dir = tmp_path / "home" / "plugins" / "mordred"
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    # This is the artifact pm builds, not the top-level project wheel.
    env = {**os.environ, "HERMES_HOME": str(tmp_path / "home")}
    env.pop("MORDRED_CONFIG_DECRYPT", None)
    env.pop("PYTHONPATH", None)
    built = subprocess.run(
        [uv, "build", "--wheel", "--out-dir", str(tmp_path / "dist")],
        cwd=plugin_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert built.returncode == 0, built.stdout + built.stderr
    wheel = next((tmp_path / "dist").glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        for name in BOOTSTRAPS:
            assert name in archive.namelist(), f"member wheel dropped startup bootstrap {name}"
            assert archive.read(name) == (PTH_SOURCE / name).read_bytes()
    venv.EnvBuilder(with_pip=False).create(tmp_path / "venv")
    python = tmp_path / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    installed = subprocess.run(
        [uv, "pip", "install", "--offline", "--no-deps", "--python", str(python), str(wheel)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert installed.returncode == 0, installed.stdout + installed.stderr
    probe = tmp_path / "hermes"
    probe.write_text(
        "import os, sys\n"
        "assert 'hermes_mordred._runtime_bootstrap' in sys.modules\n"
        "assert 'hermes_mordred.keyvault._config_bootstrap' in sys.modules\n"
        "assert 'hermes_mordred.dbcrypt' in sys.modules\n"
        "assert any(type(f).__name__ == '_PostImportFinder' for f in sys.meta_path)\n"
        "import hermes_mordred\n"
        "assert os.path.commonpath([sys.prefix, hermes_mordred.__file__]) == sys.prefix\n"
        "print('member startup guards active')\n"
    )
    started = subprocess.run(
        [str(python), "-I", str(probe)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30
    )
    assert started.returncode == 0, started.stdout + started.stderr
    assert started.stdout.strip() == "member startup guards active"
    assert not started.stderr


@pytest.mark.usefixtures("posix_member_model")
def test_ensure_member_keeps_dashboard_files_and_skips_symlinks(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    (plugin_dir / "dashboard").mkdir(parents=True)
    (plugin_dir / "dashboard" / "plugin_api.py").write_text("shim")
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    assert (plugin_dir / "dashboard" / "plugin_api.py").read_text() == "shim"


@pytest.mark.usefixtures("posix_member_model", "file_symlink")
def test_ensure_member_refuses_literal_symlink(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    link = tmp_path / "plugins" / "linked"
    link.symlink_to(plugin_dir)
    assert member.ensure_member(link, package_root=pkg, dist=_dist(pkg)) is False


@pytest.mark.usefixtures("posix_member_model")
def test_member_status_and_remove(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    assert member.member_status(plugin_dir) == {"present": False}
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    status = member.member_status(plugin_dir)
    assert status["present"] and status["valid"] and status["version"] == DIST.version
    assert status["source"] in {"pypi", "path"}
    (plugin_dir / "dashboard").mkdir()
    assert member.remove_member(plugin_dir) is True
    assert not (plugin_dir / "pyproject.toml").exists() and (plugin_dir / "dashboard").is_dir()
    assert not any((plugin_dir / name).exists() for name in BOOTSTRAPS)


LEGACY_PACKAGE = "mordred_hermes"
LEGACY_BOOTSTRAPS = ("mordred_hermes_config_decrypt.pth", "mordred_hermes_runtime.pth")
LEGACY_STAGING = (".mordred_hermes.new", ".mordred_hermes.old")


def _seed_legacy(plugin_dir: Path) -> None:
    """What releases before the package rename left in the member folder."""
    (plugin_dir / LEGACY_PACKAGE / "sub").mkdir(parents=True)
    (plugin_dir / LEGACY_PACKAGE / "__init__.py").write_text("old = 1\n")
    (plugin_dir / LEGACY_PACKAGE / "sub" / "data.json").write_text("{}")
    for name in LEGACY_BOOTSTRAPS:
        (plugin_dir / name).write_text("import mordred_hermes\n")
    for name in LEGACY_STAGING:
        (plugin_dir / name).mkdir()
        (plugin_dir / name / "__init__.py").write_text("stale = 1\n")


def _legacy_left(plugin_dir: Path) -> list[str]:
    names = (LEGACY_PACKAGE, *LEGACY_BOOTSTRAPS, *LEGACY_STAGING)
    return [name for name in names if os.path.lexists(plugin_dir / name)]


@pytest.mark.usefixtures("posix_member_model")
def test_ensure_member_drops_a_pre_rename_member_once(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "home" / "plugins" / "mordred"
    _seed_legacy(plugin_dir)
    (plugin_dir / "dashboard").mkdir()
    (plugin_dir / "dashboard" / "plugin_api.py").write_text("shim")
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    assert _legacy_left(plugin_dir) == []
    assert sorted(p.name for p in plugin_dir.iterdir()) == sorted(
        ["dashboard", "hermes_mordred", "pyproject.toml", *BOOTSTRAPS]
    )
    assert (plugin_dir / "dashboard" / "plugin_api.py").read_text() == "shim"
    # Nothing left to change: no second write, so the caller re-stamps exactly once.
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is False


@pytest.mark.usefixtures("posix_member_model")
def test_ensure_member_drops_legacy_leftovers_beside_a_current_member(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    _seed_legacy(plugin_dir)
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    assert _legacy_left(plugin_dir) == []
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is False


@pytest.mark.usefixtures("posix_member_model")
def test_remove_member_drops_legacy_leftovers(tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugins" / "mordred"
    _seed_legacy(plugin_dir)
    (plugin_dir / "dashboard").mkdir()
    assert member.remove_member(plugin_dir) is True
    assert _legacy_left(plugin_dir) == [] and (plugin_dir / "dashboard").is_dir()
    assert member.remove_member(plugin_dir) is False


@pytest.mark.usefixtures("posix_member_model", "file_symlink")
def test_a_symlinked_legacy_package_loses_only_the_link(tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    plugin_dir.mkdir(parents=True)
    target = tmp_path / "elsewhere" / LEGACY_PACKAGE
    target.mkdir(parents=True)
    (target / "__init__.py").write_text("keep = 1\n")
    (plugin_dir / LEGACY_PACKAGE).symlink_to(target, target_is_directory=True)
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg)) is True
    assert not os.path.lexists(plugin_dir / LEGACY_PACKAGE)
    assert (target / "__init__.py").read_text() == "keep = 1\n"
    (plugin_dir / LEGACY_PACKAGE).symlink_to(target, target_is_directory=True)
    assert member.remove_member(plugin_dir) is True
    assert not os.path.lexists(plugin_dir / LEGACY_PACKAGE)
    assert (target / "__init__.py").read_text() == "keep = 1\n"


@pytest.mark.usefixtures("posix_member_model")
def test_editable_member_refuses_bootstraps_from_an_unrelated_checkout(tmp_path: Path) -> None:
    pkg = _package(tmp_path / "first")
    other = _package(tmp_path / "other")
    pth = other.parent.parent / "packaging" / "pth"
    pth.mkdir(parents=True)
    for name in BOOTSTRAPS:
        shutil.copyfile(PTH_SOURCE / name, pth / name)
    plugin_dir = tmp_path / "plugins" / "mordred"
    dist = _dist(other, editable=True)
    assert member.install_source(dist).path == str(other.parent.parent)
    with pytest.raises(OSError, match="editable"):
        member.ensure_member(plugin_dir, package_root=pkg, dist=dist)
    assert member.member_status(plugin_dir) == {"present": False}


def test_install_source_reads_direct_url(tmp_path: Path) -> None:
    source = member.install_source(DIST)
    direct = DIST.read_text("direct_url.json")
    assert source.version == DIST.version
    assert source.kind == ("path" if direct and '"file://' in direct else "pypi")


@pytest.mark.usefixtures("posix_member_model")
def test_install_ensure_member_only_on_pm_managed_hermes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Path] = []
    monkeypatch.setattr(member, "ensure_member", lambda plugin_dir: calls.append(plugin_dir) or True)
    monkeypatch.setattr(member, "pm_managed", lambda: False)
    assert install.ensure_member(tmp_path) is False and calls == []
    monkeypatch.setattr(member, "pm_managed", lambda: True)
    monkeypatch.setattr(member, "read_pm_selection", lambda: {})
    assert install.ensure_member(tmp_path) is True
    assert calls == [tmp_path / "plugins" / "mordred"]


def test_list_member_candidates_keeps_pm_home_order_and_enabling_homes_only(tmp_path: Path) -> None:
    root, disabled, profile = (tmp_path / name / "plugins" for name in ("root", "disabled", "profile"))
    selection = {root: ["zerc20", "mordred"], disabled: ["zerc20"], profile: ["mordred"]}
    assert member.list_member_candidates(selection, "mordred") == [root / "mordred", profile / "mordred"]


def _member_with_shim(plugin_dir: Path) -> Path:
    (plugin_dir / "dashboard").mkdir(parents=True)
    (plugin_dir / "dashboard" / "plugin_api.py").write_text("shim")
    (plugin_dir / "pyproject.toml").write_text(f"# {member.MARKER}\\n")
    (plugin_dir / member.PACKAGE).mkdir()
    return plugin_dir


@pytest.mark.usefixtures("posix_member_model")
@pytest.mark.parametrize(
    ("present_before", "valid_before", "written", "target", "kept"),
    [
        # Both homes hold a member: the first keeps it, the second loses it (issue #323).
        ({"first", "second"}, {"first", "second"}, set(), "first", {"first"}),
        # Only the second holds a valid one: it stays there, nothing is moved.
        ({"first", "second"}, {"second"}, set(), "second", {"second"}),
        # Running from pm's build writes nothing: the only member must not be removed.
        ({"second"}, set(), set(), "first", {"second"}),
        # Two members without bootstraps from older builds, nothing written: keep one.
        ({"first", "second"}, set(), set(), "first", {"first"}),
        # The target is written: the duplicate goes.
        ({"second"}, set(), {"first"}, "first", {"first"}),
    ],
)
def test_install_ensure_member_keeps_one_member_across_enabling_homes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    present_before: set[str],
    valid_before: set[str],
    written: set[str],
    target: str,
    kept: set[str],
) -> None:
    dirs = {name: _member_with_shim(tmp_path / name / "plugins" / "mordred") for name in ("first", "second")}
    for name in {"first", "second"} - present_before:
        (dirs[name] / "pyproject.toml").unlink()
    names = {path: name for name, path in dirs.items()}
    valid = set(valid_before)
    calls: list[str] = []

    def fake_ensure(plugin_dir: Path) -> bool:
        calls.append(names[plugin_dir])
        if names[plugin_dir] in written:
            valid.add(names[plugin_dir])
            (plugin_dir / "pyproject.toml").write_text(f"# {member.MARKER}\\n")
        return names[plugin_dir] in written

    monkeypatch.setattr(member, "ensure_member", fake_ensure)
    monkeypatch.setattr(
        member,
        "member_status",
        lambda plugin_dir: {
            "present": (plugin_dir / "pyproject.toml").exists(),
            "valid": names[plugin_dir] in valid and (plugin_dir / "pyproject.toml").exists(),
        },
    )
    monkeypatch.setattr(member, "pm_managed", lambda: True)
    monkeypatch.setattr(member, "read_pm_selection", lambda: {path.parent: ["mordred"] for path in dirs.values()})
    install.ensure_member(tmp_path / "second")
    assert calls == [target]
    assert {name for name, path in dirs.items() if (path / "pyproject.toml").exists()} == kept
    assert all((path / "dashboard" / "plugin_api.py").read_text() == "shim" for path in dirs.values())


@pytest.mark.usefixtures("posix_member_model")
def test_pm_reads_the_member_as_a_workspace_member(tmp_path: Path) -> None:
    """Hermes's own declaration reader accepts the member (needs a Hermes checkout's pm)."""
    declarations = pytest.importorskip("pm.plugin_declarations")
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    declaration = declarations.read_python_declaration(plugin_dir)
    assert declaration.is_member
    assert not any(r.startswith("hermes-agent") for r in declaration.install_requirements)


# -- the dashboard shim's fallback API ------------------------------------------------------


def _load_shim(monkeypatch: pytest.MonkeyPatch, plugin_dir: Path) -> ModuleType:
    """Load the shim from *plugin_dir*/dashboard as Hermes does, with Mordred absent."""
    pytest.importorskip("fastapi")
    target = plugin_dir / "dashboard" / "plugin_api.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(SHIM.read_bytes())
    monkeypatch.setitem(sys.modules, "hermes_mordred.desktop.api", None)  # import -> ImportError
    spec = importlib.util.spec_from_file_location("hermes_dashboard_plugin_mordred_test", target)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "sys", PlatformSys("linux"))
    return module


def _client(module: ModuleType) -> Any:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.include_router(module.router, prefix="/api/plugins/mordred")
    return TestClient(app)


def test_shim_reports_missing_mordred_and_refuses_repair_without_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin_dir = tmp_path / "plugins" / "mordred"
    client = _client(_load_shim(monkeypatch, plugin_dir))
    body = client.get("/api/plugins/mordred/status").json()
    assert body["ok"] is False and body["error"] == "mordred_not_installed" and body["installed"] is False
    assert "hermes_mordred" in body["reason"] and body["member"] == {"present": False}
    assert body["environment"]["python"]
    assert client.post("/api/plugins/mordred/repair", json={}).json()["error"] == "member_missing"


@pytest.mark.usefixtures("posix_member_model")
def test_shim_repair_runs_hermes_pm_install_venv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plugin_dir = tmp_path / "plugins" / "mordred"
    pkg = _package(tmp_path)
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    module = _load_shim(monkeypatch, plugin_dir)
    seen: list[list[str]] = []

    class _Result:
        returncode = 0
        stdout = "✓ venv\n"
        stderr = ""

    monkeypatch.setattr(module.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or _Result())

    class _Thread:
        def __init__(self, target: Any, **kw: Any) -> None:
            self.target = target

        def start(self) -> None:
            self.target()

    monkeypatch.setattr(module.threading, "Thread", _Thread)
    client = _client(module)
    status = client.get("/api/plugins/mordred/status").json()
    assert status["member"]["valid"] is True and status["member"]["version"] == DIST.version
    assert client.post("/api/plugins/mordred/repair", json={}).json()["ok"] is True
    assert seen == [[sys.executable, "-m", "hermes_cli.main", "pm", "install", "venv"]]
    repair = client.get("/api/plugins/mordred/repair").json()["repair"]
    assert repair["state"] == "done" and repair["code"] == 0 and "venv" in repair["output"]


def test_shim_uses_the_real_router_when_mordred_is_installed() -> None:
    pytest.importorskip("fastapi")
    spec = importlib.util.spec_from_file_location("hermes_dashboard_plugin_mordred_real", SHIM)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    from hermes_mordred.desktop import api

    assert module.router is api.router


@pytest.mark.usefixtures("posix_member_model")
def test_health_reports_version_environment_and_member(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    from hermes_mordred import __version__
    from hermes_mordred.desktop import api

    monkeypatch.setattr(install, "_home", lambda: tmp_path)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.include_router(api.router)
    body = TestClient(app).get("/health").json()
    assert body["ok"] and body["installed"] and body["version"] == __version__
    assert body["member"] == {"present": False} and body["environment"]["prefix"] == sys.prefix


@pytest.mark.parametrize("editable", [False, True])
@pytest.mark.usefixtures("posix_member_model")
def test_a_pm_built_install_never_rewrites_the_member(tmp_path: Path, editable: bool) -> None:
    pkg = _package(tmp_path)
    plugin_dir = tmp_path / "plugins" / "mordred"
    member.ensure_member(plugin_dir, package_root=pkg, dist=_dist(pkg))
    (plugin_dir / BOOTSTRAPS[0]).unlink(missing_ok=True)
    before = {p.relative_to(plugin_dir): p.read_bytes() for p in plugin_dir.rglob("*") if p.is_file()}
    env_dir = tmp_path / "environments" / "abc123"
    site, _ = _venv(env_dir / "venv")
    source = env_dir / "workspace" / "plugin-sources" / "mordred-579d"
    source.mkdir(parents=True)
    pm_package = (source if editable else site) / "hermes_mordred"
    shutil.copytree(pkg, pm_package)
    dist = _dist(pm_package, source=source, site=site, editable=editable)
    assert member.install_source(dist).path == str(source)
    for name in BOOTSTRAPS:
        (pkg.parent / name).unlink()
    assert member.ensure_member(plugin_dir, package_root=pm_package, dist=dist) is False
    assert {p.relative_to(plugin_dir): p.read_bytes() for p in plugin_dir.rglob("*") if p.is_file()} == before
    assert member.member_status(plugin_dir)["valid"] is False


@pytest.mark.parametrize("editable", [False, True])
@pytest.mark.parametrize("location", ["arbitrary", "other-environment"])
@pytest.mark.usefixtures("posix_member_model")
def test_source_named_plugin_sources_still_records_member(tmp_path: Path, editable: bool, location: str) -> None:
    site, _ = _venv(tmp_path / "environments" / "target" / "venv")
    if location == "arbitrary":
        source = tmp_path / "checkout" / "plugin-sources" / "mordred"
    else:
        source = tmp_path / "environments" / "other" / "workspace" / "plugin-sources" / "mordred"
    pkg = _package(source)
    if editable:
        pth = source / "packaging" / "pth"
        pth.mkdir(parents=True)
        for name in BOOTSTRAPS:
            shutil.copyfile(PTH_SOURCE / name, pth / name)
    dist = _dist(pkg, source=source, site=site, editable=editable)
    assert member.install_source(dist).path == str(source)
    if not editable:
        installed = site / "hermes_mordred"
        shutil.copytree(pkg, installed)
        for name in BOOTSTRAPS:
            shutil.copyfile(PTH_SOURCE / name, site / name)
        pkg = installed
    plugin_dir = tmp_path / "home" / "plugins" / "mordred"
    assert member.ensure_member(plugin_dir, package_root=pkg, dist=dist) is True
    status = member.member_status(plugin_dir)
    assert status["valid"] is True and status["source"] == "path"
    assert (plugin_dir / "hermes_mordred" / "__init__.py").read_text() == "x = 1\n"


# -- environment / foreign source -------------------------------------------------------------


def _venv(root: Path, *, windows: bool = False) -> tuple[Path, Path]:
    """A fake venv: returns (site-packages, interpreter)."""
    root.mkdir(parents=True)
    (root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    if windows:
        site, exe = root / "Lib" / "site-packages", root / "Scripts" / "python.exe"
    else:
        site, exe = root / "lib" / "python3.14" / "site-packages", root / "bin" / "python"
    site.mkdir(parents=True)
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    return site, exe


class _FakeDist:
    def __init__(self, site: Path) -> None:
        self._site = site

    def locate_file(self, path: str) -> Path:
        return self._site / path


@pytest.mark.parametrize("editable", [False, True])
@pytest.mark.parametrize(
    "location, managed",
    [
        ("member", True),
        ("arbitrary", False),
        ("other-environment", False),
        ("prefix", False),
        ("root", False),
        ("missing", False),
        ("relative", False),
        ("symlink-escape", False),
        ("file", False),
    ],
)
def test_built_from_member_requires_resolved_target_membership(
    tmp_path: Path, editable: bool, location: str, managed: bool, directory_redirect
) -> None:
    venv = tmp_path / "environments" / "target" / "venv"
    _venv(venv)
    sources = venv.parent / "workspace" / "plugin-sources"
    sources.mkdir(parents=True)
    paths = {
        "member": sources / "mordred",
        "arbitrary": tmp_path / "checkout" / "plugin-sources" / "mordred",
        "other-environment": tmp_path / "environments" / "other" / "workspace" / "plugin-sources" / "mordred",
        "prefix": sources.parent / "plugin-sources-other" / "mordred",
        "root": sources,
        "missing": sources / "missing",
        "relative": Path("workspace/plugin-sources/mordred"),
        "symlink-escape": sources / "escaped",
        "file": sources / "file",
    }
    source = paths[location]
    if location == "symlink-escape":
        outside = tmp_path / "outside"
        outside.mkdir()
        directory_redirect(source, outside)
    elif location == "file":
        source.write_text("not a source tree")
    elif location not in {"root", "missing", "relative"}:
        source.mkdir(parents=True)
    env = member.Environment(str(venv / "bin" / "python"), str(venv), True)
    installed = member.InstallSource("0.2.0a1", "path", str(source), editable, ())
    assert member.built_from_member(installed, env=env) is managed


@pytest.mark.parametrize("in_venv, dirname", [(False, "venv"), (True, ".venv")])
def test_built_from_member_requires_managed_venv_layout(tmp_path: Path, in_venv: bool, dirname: str) -> None:
    venv = tmp_path / dirname
    _venv(venv)
    source = tmp_path / "workspace" / "plugin-sources" / "mordred"
    source.mkdir(parents=True)
    env = member.Environment(str(venv / "bin" / "python"), str(venv), in_venv)
    installed = member.InstallSource("0.2.0a1", "path", str(source), False, ())
    assert member.built_from_member(installed, env=env) is False


@pytest.mark.parametrize("kind, path", [("pypi", None), ("path", None), ("path", ""), ("path", "bad\0path")])
def test_built_from_member_rejects_invalid_source(tmp_path: Path, kind: str, path: str | None) -> None:
    venv = tmp_path / "venv"
    _venv(venv)
    env = member.Environment(str(venv / "bin" / "python"), str(venv), True)
    installed = member.InstallSource("0.2.0a1", kind, path, False, ())
    assert member.built_from_member(installed, env=env) is False


@pytest.mark.parametrize("error", [OSError("unreadable"), ValueError("invalid path")])
def test_built_from_member_resolution_error_is_unmanaged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    venv = tmp_path / "venv"
    _venv(venv)
    source = tmp_path / "workspace" / "plugin-sources" / "mordred"
    source.mkdir(parents=True)
    env = member.Environment(str(venv / "bin" / "python"), str(venv), True)
    installed = member.InstallSource("0.2.0a1", "path", str(source), False, ())

    def fail(self: Path, *args: Any, **kwargs: Any) -> Path:
        raise error

    monkeypatch.setattr(Path, "resolve", fail)
    assert member.built_from_member(installed, env=env) is False


@pytest.mark.parametrize("redirect", ["workspace", "plugin-sources"])
def test_built_from_member_rejects_redirected_sources_root(tmp_path: Path, redirect: str, directory_redirect) -> None:
    venv = tmp_path / "environments" / "target" / "venv"
    _venv(venv)
    outside = tmp_path / "environments" / "other" / "workspace"
    source = outside / "plugin-sources" / "mordred"
    source.mkdir(parents=True)
    workspace = venv.parent / "workspace"
    if redirect == "workspace":
        directory_redirect(workspace, outside)
    else:
        workspace.mkdir()
        directory_redirect(workspace / "plugin-sources", outside / "plugin-sources")
    env = member.Environment(str(venv / "bin" / "python"), str(venv), True)
    installed = member.InstallSource("0.2.0a1", "path", str(workspace / "plugin-sources" / "mordred"), True, ())
    assert member.built_from_member(installed, env=env) is False


def test_built_from_member_accepts_alias_of_the_same_environment(tmp_path: Path, directory_redirect) -> None:
    actual = tmp_path / "environments" / "target"
    _venv(actual / "venv")
    source = actual / "workspace" / "plugin-sources" / "mordred"
    source.mkdir(parents=True)
    alias = tmp_path / "alias"
    directory_redirect(alias, actual)
    env = member.Environment(str(alias / "venv" / "bin" / "python"), str(alias / "venv"), True)
    installed = member.InstallSource(
        "0.2.0a1", "path", str(alias / "workspace" / "plugin-sources" / "mordred"), True, ()
    )
    assert member.built_from_member(installed, env=env) is True


def test_built_from_member_rejects_symlink_loop(tmp_path: Path, directory_redirect) -> None:
    venv = tmp_path / "venv"
    _venv(venv)
    sources = tmp_path / "workspace" / "plugin-sources"
    sources.mkdir(parents=True)
    loop = sources / "loop"
    directory_redirect(loop, loop)
    env = member.Environment(str(venv / "bin" / "python"), str(venv), True)
    installed = member.InstallSource("0.2.0a1", "path", str(loop), True, ())
    assert member.built_from_member(installed, env=env) is False


def test_venv_root_finds_pyvenv_cfg_within_three_parents(tmp_path: Path) -> None:
    site, _ = _venv(tmp_path / "pm" / "venv")
    assert member._venv_root(site) == tmp_path / "pm" / "venv"
    plain = tmp_path / "base" / "lib" / "python3.14" / "site-packages"
    plain.mkdir(parents=True)
    assert member._venv_root(plain) is None


def test_environment_targets_the_venv_interpreter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(member, "_platform", lambda: "linux")
    venv = tmp_path / "pm" / "venv"
    site, exe = _venv(venv)
    got = member.environment(_FakeDist(site))  # type: ignore[arg-type]
    assert got == member.Environment(str(exe), str(venv), True)


def test_environment_windows_uses_scripts_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(member, "_platform", lambda: "win32")
    venv = tmp_path / "pm" / "venv"
    site, exe = _venv(venv, windows=True)
    got = member.environment(_FakeDist(site))  # type: ignore[arg-type]
    assert got == member.Environment(str(exe), str(venv), True)


def test_environment_outside_a_venv_describes_this_process(tmp_path: Path) -> None:
    site = tmp_path / "base" / "lib" / "python3.14" / "site-packages"
    site.mkdir(parents=True)
    got = member.environment(_FakeDist(site))  # type: ignore[arg-type]
    assert got == member.Environment(sys.executable, sys.prefix, sys.prefix != sys.base_prefix)


def test_distribution_prefers_the_venv_resident_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plain = tmp_path / "base" / "lib" / "python3.14" / "site-packages"
    plain.mkdir(parents=True)
    site, _ = _venv(tmp_path / "pm" / "venv")
    stray, real = _FakeDist(plain), _FakeDist(site)
    monkeypatch.setattr(member.metadata, "distributions", lambda **kw: iter([stray, real]))
    assert member._distribution() is real
    monkeypatch.setattr(member.metadata, "distributions", lambda **kw: iter([stray]))
    assert member._distribution() is stray
    monkeypatch.setattr(member.metadata, "distributions", lambda **kw: iter([]))
    with pytest.raises(metadata.PackageNotFoundError):
        member._distribution()


def test_foreign_source(tmp_path: Path) -> None:
    site = tmp_path / "pm" / "site-packages"
    checkout = tmp_path / "checkout"
    elsewhere = tmp_path / "stray" / "hermes_mordred"
    for d in (site / "hermes_mordred", checkout / "src" / "hermes_mordred", elsewhere):
        d.mkdir(parents=True)
    pypi = member.InstallSource("0.2.0a1", "pypi", None, False, (), str(site))
    assert member.foreign_source(pypi, site / "hermes_mordred") is None
    assert member.foreign_source(pypi, elsewhere) == str(elsewhere.resolve())
    path_install = member.InstallSource("0.2.0a1", "path", str(checkout), True, (), str(site))
    assert member.foreign_source(path_install, checkout / "src" / "hermes_mordred") is None
    assert member.foreign_source(member.InstallSource("0.2.0a1", "pypi", None, False, ()), elsewhere) is None


def test_foreign_source_owns_the_managed_environment(tmp_path: Path) -> None:
    """An editable pm member updated to a wheel still runs from plugin-sources until the restart."""
    env_dir = tmp_path / "environments" / "abc123"
    site, _ = _venv(env_dir / "venv")
    old_build = env_dir / "workspace" / "plugin-sources" / "mordred-579d" / "hermes_mordred"
    stray = tmp_path / "tools" / "python-3.14" / "lib" / "python3.14" / "site-packages" / "hermes_mordred"
    checkout = tmp_path / "dev" / "checkout" / "src" / "hermes_mordred"
    sibling = env_dir / "mordred-checkout" / "src" / "hermes_mordred"  # beside the venv, not a member build
    for d in (old_build, stray, checkout, sibling):
        d.mkdir(parents=True)
    wheel = member.InstallSource("0.3.0a2", "pypi", None, False, (), str(site))
    managed = member.Environment(str(env_dir / "venv" / "bin" / "python"), str(env_dir / "venv"), True)

    def persists(running: Path) -> Callable[[], Path]:
        return lambda: running  # a fresh interpreter imports the same place

    assert member.foreign_source(wheel, old_build, env=managed, fresh=persists(old_build)) is None
    assert member.foreign_source(wheel, stray, env=managed, fresh=persists(stray)) == str(stray.resolve())
    assert member.foreign_source(wheel, checkout, env=managed, fresh=persists(checkout)) == str(checkout.resolve())
    assert member.foreign_source(wheel, sibling, env=managed, fresh=persists(sibling)) == str(sibling.resolve())
    # Without a venv there is no managed environment to own anything.
    base = member.Environment(sys.executable, sys.prefix, False)
    assert member.foreign_source(wheel, old_build, env=base, fresh=persists(old_build)) == str(old_build.resolve())


def test_foreign_source_is_stale_not_foreign_when_a_fresh_interpreter_imports_the_install(tmp_path: Path) -> None:
    """An editable checkout replaced by a wheel: this process still runs the checkout, a restart loads the wheel."""
    env_dir = tmp_path / "environments" / "abc123"
    site, _ = _venv(env_dir / "venv")
    checkout = tmp_path / "dev" / "checkout" / "src" / "hermes_mordred"
    installed = site / "hermes_mordred"
    for d in (checkout, installed):
        d.mkdir(parents=True)
    wheel = member.InstallSource("0.3.0a2", "pypi", None, False, (), str(site))
    managed = member.Environment(str(env_dir / "venv" / "bin" / "python"), str(env_dir / "venv"), True)
    assert member.foreign_source(wheel, checkout, env=managed, fresh=lambda: installed) is None
    # A fresh interpreter that still imports the checkout, or cannot be asked, leaves it foreign.
    assert member.foreign_source(wheel, checkout, env=managed, fresh=lambda: checkout) == str(checkout.resolve())
    assert member.foreign_source(wheel, checkout, env=managed, fresh=lambda: None) == str(checkout.resolve())
    # The owned case never asks.
    assert member.foreign_source(wheel, installed, env=managed, fresh=lambda: pytest.fail("asked")) is None


def test_fresh_import_location_matches_this_interpreter() -> None:
    """The real probe, on the test interpreter: a fresh process imports the same package as this one."""
    assert member.fresh_import_location() == member.running_package()
    assert member.fresh_import_location(python=str(Path("/nonexistent") / "python")) is None


def test_environment_info_reports_the_managed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        member, "environment", lambda: member.Environment("/x/bin/python", "/x/environments/abc123/venv", True)
    )
    info = member.environment_info()
    assert info["prefix"] == str(Path("/x/environments/abc123/venv")) and info["environment"] == "abc123"

    def boom() -> member.Environment:
        raise metadata.PackageNotFoundError("hermes-mordred")

    monkeypatch.setattr(member, "environment", boom)
    assert member.environment_info()["prefix"] == sys.prefix
