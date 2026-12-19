"""Real Windows PowerShell argument/exit tests, without package/network installs.

A disposable interpreter sees the current test package via a test-owned .pth
(the package under test first, then the test site and its own .pth hooks).
The uv executable is a compiled fixture that logs argv and never uses network.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from tests._child_env import site_pth_for_package_under_test

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="native Windows PowerShell fixture gate")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(params=["powershell.exe", "pwsh.exe"])
def ps(request):
    executable = shutil.which(request.param)
    if executable is None:
        pytest.skip(f"{request.param} not installed")
    return executable


@pytest.fixture
def native_fixture(ps, tmp_path):
    root = tmp_path / "env 日本 & $ user's"
    # Pip is unused: metadata/dependencies come from the explicit read-only
    # test-site .pth, and uv is a compiled logging fixture. Avoid ensurepip's
    # unrelated nested-path failure while retaining native Unicode paths.
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(root)], check=True, timeout=60)
    python = root / "Scripts/python.exe"
    site = root / "Lib/site-packages"
    (site / "fixture.pth").write_text(site_pth_for_package_under_test(sysconfig.get_path("purelib")), encoding="utf-8")
    shutil.copy2(python, python.parent / "hermes-mordred.exe")
    uv = tmp_path / "uv fixture.exe"
    code = r"""
using System;
using System.IO;
using System.Text;
public class Fixture {
 public static int Main(string[] args) {
  File.AppendAllText(Environment.GetEnvironmentVariable("UV_FIXTURE_LOG"),
                     Environment.GetCommandLineArgs()[0] + "\t" + String.Join("\t", args) + "\n", Encoding.UTF8);
  if (args.Length > 1 && args[1] == "freeze") { Console.WriteLine("hermes-agent==0.19.0"); return 0; }
  string failure = Environment.GetEnvironmentVariable("UV_FIXTURE_FAIL");
  if (Array.IndexOf(args, "--dry-run") >= 0 && failure == "dry-run") return 37;
  if (args.Length > 1 && args[1] == "install" && Array.IndexOf(args, "--dry-run") < 0 && failure == "install")
   return 41;
  if (Environment.GetEnvironmentVariable("PYTHONPATH") != null ||
      Environment.GetEnvironmentVariable("UV_INDEX_URL") != null) return 51;
  return 0;
 }
}
"""
    # Framework compiler output runs under both PS5.1 and PS7. Add-Type's
    # ConsoleApplication output is unavailable on PS7/.NET Core.
    compilers = sorted(Path(os.environ["WINDIR"]).glob("Microsoft.NET/Framework*/v4.*/csc.exe"))
    assert compilers, "native fixtures require the Windows .NET Framework C# compiler"
    fixture_source = tmp_path / "fixture.cs"
    fixture_source.write_text(code, encoding="utf-8")
    result = subprocess.run(
        [str(compilers[-1]), "/nologo", "/target:exe", f"/out:{uv}", str(fixture_source)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    source = tmp_path / "unreleased 日本 & $ source.whl"
    source.touch()
    home = tmp_path / "profile 日本 & $"
    home.mkdir()
    log = tmp_path / "uv.log"
    env = dict(
        os.environ,
        HERMES_HOME=str(home),
        UV_FIXTURE_LOG=str(log),
        PYTHONPATH="invalid redirect",
        UV_INDEX_URL="https://invalid.invalid",
    )
    argv = [
        ps,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(ROOT / "scripts/install.ps1"),
        "-Python",
        str(python),
        "-Uv",
        str(uv),
        "-Source",
        str(source),
    ]
    return argv, env, home, log, python, source


def test_installer_literal_paths_selected_runtime_and_owned_upgrade(native_fixture):
    from hermes_mordred.wizard import _windows_install

    try:
        _windows_install._confidential_opener()
    except OSError:
        pytest.skip("native successful publication pending shared C1b ACL capability")
    argv, env, home, log, python, source = native_fixture
    for _ in range(2):
        result = subprocess.run(
            [*argv, "-InstallOnly"], env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "Installation-only validation completed" in result.stdout
        assert str(python) in result.stdout
    recorded = log.read_text(encoding="utf-8-sig")
    assert str(source) in recorded and str(python) in recorded
    assert (home / "bin/hermes-mordred.ps1.mordred-owner.json").is_file()
    assert not (home / "config.yaml").exists()


@pytest.mark.parametrize("stage", ["dry-run", "install"])
def test_installer_nonzero_native_exit_never_claims_success(native_fixture, stage):
    argv, env, home, _log, _python, _source = native_fixture
    result = subprocess.run(
        [*argv, "-InstallOnly"],
        env={**env, "UV_FIXTURE_FAIL": stage},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode != 0
    assert "completed" not in result.stdout
    assert not (home / "bin/hermes-mordred.ps1").exists()


@pytest.mark.parametrize(
    ("version", "spec"),
    [
        ("0.4.0a0", "hermes-mordred[keyvault,dbcrypt,extension]==0.4.0a0,>=0.4.0a0"),
        # A pre-rename release: the floor makes the pinned spec unsatisfiable.
        ("0.3.0a3", "hermes-mordred[keyvault,dbcrypt,extension]==0.3.0a3,>=0.4.0a0"),
    ],
)
def test_installer_version_pin_carries_the_renamed_package_floor(native_fixture, version, spec):
    from packaging.requirements import Requirement

    argv, env, _home, log, _python, source = native_fixture
    source_at = argv.index("-Source")
    versioned = [*argv[:source_at], "-Version", version, *argv[source_at + 2 :]]
    assert str(source) not in versioned
    result = subprocess.run(
        [*versioned, "-InstallOnly"],
        env={**env, "UV_FIXTURE_FAIL": "dry-run"},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode != 0
    dry_runs = [line for line in log.read_text(encoding="utf-8-sig").splitlines() if "--dry-run" in line]
    assert len(dry_runs) == 1 and dry_runs[0].split("\t")[-2] == spec
    assert Requirement(spec).specifier.contains(version, prereleases=True) is (version == "0.4.0a0")


def test_installer_unknown_launcher_preserved(native_fixture):
    argv, env, home, _log, _python, _source = native_fixture
    (home / "bin").mkdir()
    path = home / "bin/hermes-mordred.ps1"
    path.write_text("unknown launcher", encoding="utf-8")
    result = subprocess.run(
        [*argv, "-InstallOnly"], env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120
    )
    assert result.returncode != 0
    assert path.read_text() == "unknown launcher"
    assert "completed" not in result.stdout


def test_installer_configure_dispatch_nonzero_is_failure(native_fixture):
    from hermes_mordred.wizard import _windows_install

    try:
        _windows_install._confidential_opener()
    except OSError:
        pytest.skip("canonical dispatch follows native publication; pending shared C1b ACL capability")
    argv, env, _home, _log, _python, _source = native_fixture
    # Invalid configure flag must reach canonical parser and propagate rc2.
    result = subprocess.run(
        [*argv, "-Action", "configure", "-CommandArgs", "--unknown-fixture-flag"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode != 0
    assert "configure completed" not in result.stdout


def test_exposed_launcher_executes_cli_and_propagates_exit(native_fixture, ps, tmp_path):
    from hermes_mordred.wizard import _windows_install

    argv, env, _home, _log, python, _source = native_fixture
    launcher = tmp_path / "literal launcher 日本 & $.ps1"
    # Test-owned launcher fixture tests invocation before C1b publication lands.
    launcher.write_bytes(_windows_install._launcher_content(python))
    help_result = subprocess.run(
        [ps, "-NoProfile", "-File", str(launcher), "--help"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert help_result.returncode == 0
    assert "hermes-mordred" in help_result.stdout
    invalid = subprocess.run(
        [ps, "-NoProfile", "-File", str(launcher), "--unknown-fixture-flag"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert invalid.returncode == 2
    plan_env = {**env, "HERMES_MORDRED_PYTHON": str(python), "HERMES_MORDRED_UV": argv[argv.index("-Uv") + 1]}
    plan = subprocess.run(
        [ps, "-NoProfile", "-File", str(launcher), "uninstall", "--dry-run"],
        env=plan_env,
        capture_output=True,
        encoding="utf-8",
        errors="strict",
        timeout=60,
    )
    assert plan.returncode == 0, plan.stdout + plan.stderr
    assert str(python.parent.parent) in plan.stdout


def test_installer_explicit_uninstall_targets_environment_and_uv_a(native_fixture, tmp_path):
    from tests.test_private_fs_confidential_windows import powershell

    argv, env, home, log, python_a, _source = native_fixture
    # Uninstall takes the database lease, which needs a user-owned home. An
    # elevated runner's mkdir is Administrators-owned: set only the owner and
    # retain the inherited DACL, as a non-elevated profile home has.
    powershell(
        home,
        "$a=Get-Acl -LiteralPath $env:MORDRED_ACL_FIXTURE;"
        "$a.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User);"
        "Set-Acl -LiteralPath $env:MORDRED_ACL_FIXTURE -AclObject $a",
    )
    root_b = home / "hermes-agent/venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(root_b)], check=True, timeout=60)
    python_b = root_b / "Scripts/python.exe"
    (root_b / "Lib/site-packages/fixture.pth").write_text(
        site_pth_for_package_under_test(sysconfig.get_path("purelib")), encoding="utf-8"
    )
    uv_a = Path(argv[argv.index("-Uv") + 1])
    uv_b = root_b / "Scripts/uv.exe"
    shutil.copy2(uv_a, uv_b)
    env = {
        **env,
        "HERMES_MORDRED_PYTHON": str(python_b),
        "HERMES_MORDRED_UV": str(uv_b),
        "PATH": str(uv_b.parent) + os.pathsep + env["PATH"],
    }
    result = subprocess.run(
        [*argv, "-Action", "uninstall", "-CommandArgs", "--yes"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert str(python_a.parent.parent) in result.stdout
    lines = [line.split("\t") for line in log.read_text(encoding="utf-8-sig").splitlines()]
    uninstalls = [line for line in lines if line[1:3] == ["pip", "uninstall"]]
    assert uninstalls
    assert all(line[0] == str(uv_a) for line in uninstalls)
    assert all(line[line.index("--python") + 1] == str(python_a) for line in uninstalls)
    assert all(str(python_b) not in line for line in lines)


@pytest.mark.parametrize("selection", ["arguments", "legacy-environment", "current-over-legacy"])
def test_installer_uninstall_reaches_a_pre_rename_install(native_fixture, tmp_path, selection):
    argv, env, _home, _log, python, _source = native_fixture
    uv = argv[argv.index("-Uv") + 1]
    if selection != "arguments":
        # Without -Python/-Uv the selections come from the environment: the
        # current names win, and the pre-rename names apply when they are unset.
        index = argv.index("-Python")
        argv = argv[:index] + argv[index + 4 :]
        legacy_python, legacy_uv = str(python), uv
        env = {key: value for key, value in env.items() if not key.upper().startswith("HERMES_MORDRED_")}
        if selection == "current-over-legacy":
            env.update(HERMES_MORDRED_PYTHON=str(python), HERMES_MORDRED_UV=uv)
            legacy_python, legacy_uv = str(tmp_path / "stale/python.exe"), str(tmp_path / "stale/uv.exe")
        env.update(MORDRED_HERMES_PYTHON=legacy_python, MORDRED_HERMES_UV=legacy_uv)
    # A pre-rename environment: hermes_mordred is not importable, and only the
    # legacy mordred_hermes CLI exists. The stub records what uninstall hands it.
    legacy = tmp_path / "legacy site"
    (legacy / "mordred_hermes/wizard").mkdir(parents=True)
    (legacy / "mordred_hermes/__init__.py").touch()
    (legacy / "mordred_hermes/wizard/__init__.py").touch()
    record = tmp_path / "legacy.json"
    (legacy / "mordred_hermes/wizard/cli.py").write_text(
        "import json, os, sys\n"
        "def main():\n"
        f"    with open({str(record)!r}, 'w', encoding='utf-8') as stream:\n"
        "        json.dump(dict(argv=sys.argv[1:], python=os.environ.get('MORDRED_HERMES_PYTHON'),"
        " uv=os.environ.get('MORDRED_HERMES_UV')), stream)\n"
        "    return 0\n",
        encoding="utf-8",
    )
    site = python.parent.parent / "Lib/site-packages"
    # Sorted after fixture.pth, so it hides the package under test from every import.
    (site / "zz_pre_rename.pth").write_text(
        f"{legacy}\nimport sys; sys.modules['hermes_mordred'] = None\n", encoding="utf-8"
    )
    result = subprocess.run(
        [*argv, "-Action", "uninstall", "-CommandArgs", "--yes"],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    recorded = json.loads(record.read_text(encoding="utf-8"))
    assert recorded["argv"] == ["uninstall", "--yes"]
    assert os.path.samefile(recorded["python"], python)
    assert os.path.samefile(recorded["uv"], uv)


def test_winkey_bound_build_runs_from_fresh_restricted_parent(ps, native_fixture, tmp_path):
    _argv, env, _home, _log, python, _source = native_fixture
    source = tmp_path / "bound helper 日本 & $"
    source.mkdir()
    target = tmp_path / "probe target"
    target.mkdir()
    (source / "build.ps1").write_text(
        "param([string]$InstallDir, [string]$Python, [switch]$OwnedInstall)\n"
        "[IO.File]::WriteAllText((Join-Path $InstallDir 'entered.txt'), $env:PSExecutionPolicyPreference)\n",
        encoding="utf-8-sig",
    )
    code = (
        "import os, sys; assert os.environ.get('PSExecutionPolicyPreference') == 'Restricted'; "
        "os.environ.pop('PSExecutionPolicyPreference'); "
        "assert 'PSExecutionPolicyPreference' not in os.environ; "
        "from hermes_mordred.wizard import keyvault_native_cli as n; "
        "from pathlib import Path; "
        "import shutil; shutil.which = lambda name: os.environ['MORDRED_FIXTURE_PS']; "
        "rc, output = n._run_winkey_build(Path(sys.argv[1]), install_dir=Path(sys.argv[2])); "
        "print(output); raise SystemExit(rc)"
    )
    env = {
        **env,
        "MORDRED_FIXTURE_PYTHON": str(python),
        "MORDRED_FIXTURE_CODE": code,
        "MORDRED_FIXTURE_SOURCE": str(source),
        "MORDRED_FIXTURE_TARGET": str(target),
        "MORDRED_FIXTURE_PS": ps,
    }
    env.pop("PSExecutionPolicyPreference", None)
    command = (
        "[Console]::WriteLine('PARENT=' + $env:PSExecutionPolicyPreference); & $env:MORDRED_FIXTURE_PYTHON -c "
        "$env:MORDRED_FIXTURE_CODE $env:MORDRED_FIXTURE_SOURCE $env:MORDRED_FIXTURE_TARGET; exit $LASTEXITCODE"
    )
    result = subprocess.run(
        [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Restricted", "-Command", command],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PARENT=Restricted" in result.stdout
    assert (target / "entered.txt").read_text() == "Bypass"


def test_installer_removes_scrubbed_keys_from_native_python_environment(native_fixture, tmp_path):
    from hermes_mordred._core._windows_runtime import SCRUBBED_ENV

    argv, env, _home, _log, python, _source = native_fixture
    observed = tmp_path / "child environment keys.jsonl"
    spy = python.parent.parent / "Lib/site-packages/fixture_env_probe.py"
    spy.write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        f"keys = {SCRUBBED_ENV!r}\n"
        "present = sorted(set(keys).intersection(os.environ))\n"
        "with Path(os.environ['MORDRED_FIXTURE_ENV_LOG']).open('a', encoding='utf-8') as stream:\n"
        " stream.write(json.dumps(present) + '\\n')\n",
        encoding="utf-8",
    )
    (spy.parent / "env-probe.pth").write_text("import fixture_env_probe\n", encoding="utf-8")
    result = subprocess.run(
        [*argv, "-InstallOnly"],
        env={**env, "MORDRED_FIXTURE_ENV_LOG": str(observed), "UV_SYSTEM_PYTHON": "1"},
        capture_output=True,
        encoding="utf-8",
        errors="strict",
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    import json

    records = [json.loads(line) for line in observed.read_text(encoding="utf-8").splitlines()]
    assert records
    assert all(record == [] for record in records), records
