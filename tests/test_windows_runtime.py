from __future__ import annotations

import json
import subprocess

import pytest

from hermes_mordred._core import _windows_runtime as runtime
from tests._helpers import PlatformSys


def fixture_python(root, *, conda=False):
    root.mkdir(parents=True, exist_ok=True)
    if conda:
        (root / "conda-meta").mkdir()
        exe = root / "python.exe"
    else:
        (root / "pyvenv.cfg").write_text("home = base")
        (root / "Scripts").mkdir()
        exe = root / "Scripts/python.exe"
    exe.write_bytes(b"MZ")
    return exe


def runner_for(python, *, valid=True):
    def run(argv):
        if argv[1:3] == ["--run-module", "site"]:
            return subprocess.CompletedProcess(argv, 0, repr(str(python.parent.parent / "Lib/site-packages")), "")
        assert argv[0] == str(python)
        value = {
            "executable": str(python),
            "prefix": str(runtime.environment_root(python)),
            "hermes": valid,
            "environment": True,
        }
        return subprocess.CompletedProcess(argv, 0, json.dumps(value), "")

    return run


@pytest.mark.parametrize("conda", [False, True])
def test_authoritative_selected_interpreter(tmp_path, conda):
    exe = fixture_python(tmp_path / "Hermes 日本 & space", conda=conda)
    assert runtime.resolve_windows_python(tmp_path, override=str(exe), runner=runner_for(exe)) == exe
    assert runtime.resolve_windows_python(tmp_path, override=str(exe), runner=runner_for(exe, valid=False)) is None


def test_invalid_override_never_falls_back(tmp_path):
    fixture_python(tmp_path / "hermes-agent/venv")
    assert runtime.resolve_windows_python(tmp_path, override="missing.exe") is None


def test_desktop_environment_from_actual_launcher(tmp_path):
    exe = fixture_python(tmp_path / "Desktop env space")
    launcher = tmp_path / "hermes.exe"
    launcher.touch()
    assert runtime.resolve_windows_python(tmp_path, launcher=launcher, runner=runner_for(exe)) == exe


def test_system_python_is_rejected(tmp_path):
    exe = tmp_path / "python.exe"
    exe.touch()
    assert runtime.environment_root(exe) is None


def test_scrubbed_env_keeps_profile_but_removes_uv_redirects():
    result = runtime.scrubbed_environment({"HERMES_HOME": "profile", "PYTHONPATH": "bad", "UV_INDEX_URL": "bad"})
    assert result == {"HERMES_HOME": "profile", "UV_NO_CONFIG": "1"}


def test_wizard_windows_environment_uses_shared_resolver(monkeypatch, tmp_path):
    from hermes_mordred.wizard import _uninstall_hermes_env as env

    exe = fixture_python(tmp_path / "hermes-agent/venv")
    monkeypatch.setattr(env, "sys", PlatformSys("win32"))
    assert env.find_hermes_python(tmp_path, None, runner=runner_for(exe)) == exe
    detected = env.HermesEnv(None, exe, None, ())
    assert detected.console_script == exe.parent / "hermes-mordred.exe"


def test_wizard_preserves_unknown_windows_helper(tmp_path):
    from hermes_mordred.wizard import _uninstall_hermes_env as env

    directory = tmp_path / "bin"
    directory.mkdir()
    binary = directory / "hermes-mordred-winkey.exe"
    binary.write_bytes(b"MZ unknown")
    findings = env.classify_helpers(user_home=tmp_path, hermes_home=tmp_path, platform="win32")
    assert len(findings) == 1 and not findings[0].mordred_built


def test_desktop_site_repr_handles_doubled_native_backslashes(tmp_path):
    from pathlib import Path

    def run(argv):
        return subprocess.CompletedProcess(argv, 0, repr(r"C:\Hermes 日本 & space\venv\Lib\site-packages"), "")

    candidates = runtime._managed_candidates(tmp_path / "hermes.exe", run)
    assert candidates == [
        Path(r"C:\Hermes 日本 & space\venv") / "Scripts/python.exe",
        Path(r"C:\Hermes 日本 & space\venv") / "python.exe",
    ]


_OVERRIDES = [
    ("HERMES_MORDRED_PYTHON", "MORDRED_HERMES_PYTHON"),
    ("HERMES_MORDRED_UV", "MORDRED_HERMES_UV"),
    ("HERMES_MORDRED_RUNTIME_PYTHON", "MORDRED_HERMES_RUNTIME_PYTHON"),
]


def test_env_override_maps_exactly_the_three_renamed_settings():
    assert dict(_OVERRIDES) == dict(runtime.LEGACY_ENV_OVERRIDES)


@pytest.mark.parametrize(("name", "legacy"), _OVERRIDES)
@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({"NEW": "new"}, "new"),
        ({"OLD": "old"}, "old"),
        ({"NEW": "new", "OLD": "old"}, "new"),
        ({}, None),
        # Presence, not truthiness: an empty new name is set, as the read sites always treated it.
        ({"NEW": "", "OLD": "old"}, ""),
        ({"OLD": ""}, ""),
    ],
    ids=["new-only", "old-only", "both-new-wins", "neither", "empty-new-is-set", "empty-old-is-set"],
)
def test_env_override_prefers_new_name_then_legacy(name, legacy, environ, expected):
    mapping = {(name if key == "NEW" else legacy): value for key, value in environ.items()}
    assert runtime.env_override(name, mapping) == expected


def test_env_override_reads_process_environment_by_default(monkeypatch):
    monkeypatch.delenv("HERMES_MORDRED_UV", raising=False)
    monkeypatch.setenv("MORDRED_HERMES_UV", "C:/legacy/uv.exe")
    assert runtime.env_override("HERMES_MORDRED_UV") == "C:/legacy/uv.exe"


def test_env_override_rejects_names_without_a_legacy_spelling():
    with pytest.raises(KeyError):
        runtime.env_override("HERMES_HOME", {})


def test_wizard_runtime_guidance_honors_legacy_python_override(monkeypatch, tmp_path):
    from hermes_mordred.wizard import _runtime_gate, _uninstall_hermes_env

    seen = []
    selected = tmp_path / "legacy env/Scripts/python.exe"
    monkeypatch.setattr(_runtime_gate, "sys", PlatformSys("win32"))
    monkeypatch.setattr(_uninstall_hermes_env, "find_hermes_launcher", lambda home: None)
    monkeypatch.delenv("HERMES_MORDRED_PYTHON", raising=False)
    monkeypatch.setenv("MORDRED_HERMES_PYTHON", str(selected))

    def resolve(home, launcher, *, override=None):
        seen.append(override)
        return selected

    monkeypatch.setattr(runtime, "resolve_windows_python", resolve)
    assert _runtime_gate._expected_runtime_python(tmp_path) == selected
    assert seen == [str(selected)]


def test_wizard_runtime_guidance_uses_selected_windows_interpreter(monkeypatch, tmp_path):
    from hermes_mordred.keyvault import _runtime_probe
    from hermes_mordred.wizard import _runtime_gate, _uninstall_hermes_env

    monkeypatch.setattr(_runtime_probe, "discover_runtime_python", lambda **kw: None)
    selected = tmp_path / "selected env/Scripts/python.exe"
    monkeypatch.setattr(_runtime_gate, "sys", PlatformSys("win32"))
    monkeypatch.setattr(_runtime_probe, "sys", PlatformSys("win32"))
    monkeypatch.setattr(_uninstall_hermes_env, "sys", PlatformSys("win32"))
    monkeypatch.setattr(_uninstall_hermes_env, "find_hermes_launcher", lambda home: None)
    monkeypatch.setattr(runtime, "resolve_windows_python", lambda *args, **kwargs: selected)
    assert _runtime_gate._expected_runtime_python(tmp_path) == selected


def test_resolver_requires_runtime_environment_not_only_directory_markers(tmp_path):
    exe = fixture_python(tmp_path / "looks like venv")

    def run(argv):
        data = {"executable": str(exe), "prefix": str(exe.parent.parent), "hermes": True, "environment": False}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data), "")

    assert not runtime.validate_windows_python(exe, runner=run)


@pytest.mark.parametrize("prefix", ["HERMES_MORDRED", "MORDRED_HERMES"], ids=["current", "legacy"])
def test_windows_uninstall_honors_selected_uv_and_interpreter(monkeypatch, tmp_path, prefix):
    from hermes_mordred.wizard import _uninstall_hermes_env as env

    selected = fixture_python(tmp_path / "selected A")
    ambient = fixture_python(tmp_path / "ambient B")
    uv_a = tmp_path / "uv A.exe"
    uv_b = tmp_path / "uv B.exe"
    uv_a.touch()
    uv_b.touch()
    monkeypatch.setattr(env, "sys", PlatformSys("win32"))
    for name in ("HERMES_MORDRED_PYTHON", "HERMES_MORDRED_UV", "MORDRED_HERMES_PYTHON", "MORDRED_HERMES_UV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(f"{prefix}_PYTHON", str(selected))
    monkeypatch.setenv(f"{prefix}_UV", str(uv_a))
    calls = []

    def run(argv):
        calls.append(list(argv))
        if argv[0] == str(selected):
            return runner_for(selected)(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    found = env.detect_hermes_env(tmp_path, which=lambda name: str(uv_b) if name == "uv.exe" else None, runner=run)
    assert found.python == selected and found.uv == uv_a
    ok, _output = env.uninstall_packages(found, runner=run)
    assert ok
    assert calls[-1][:5] == [str(uv_a), "pip", "uninstall", "--python", str(selected)]
    assert all(str(ambient) not in command for command in calls)


@pytest.mark.parametrize("which_runner", ["runtime", "uninstall"])
def test_windows_runner_matches_utf8_child_output_and_capture(monkeypatch, which_runner):
    from hermes_mordred.wizard import _uninstall_hermes_env as env

    def run(argv, **kw):
        assert kw["env"]["PYTHONUTF8"] == "1"
        assert kw["env"]["PYTHONIOENCODING"] == "utf-8"
        assert kw["encoding"] == "utf-8"
        return subprocess.CompletedProcess(argv, 0, "Hermes 日本", "")

    monkeypatch.setattr(env, "sys", PlatformSys("win32"))
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    monkeypatch.setattr("subprocess.run", run)
    runner = runtime.default_runner if which_runner == "runtime" else env.default_runner
    assert runner(["python.exe"]).stdout == "Hermes 日本"
