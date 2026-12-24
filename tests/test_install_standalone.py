"""Hermetic tests for ``scripts/install-standalone.sh``: what it refuses before installing anything."""

from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-standalone.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _run(
    tmp_path: Path, *args: str, system: str = "Darwin", machine: str = "arm64", tools_installed: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run the installer with a stand-in ``uname`` and an empty home; nothing it could install exists.

    ``xcode-select`` and ``osascript`` are stand-ins that log their arguments to ``$HOME/xcode-select`` and
    ``$HOME/osascript``; ``xcode-select -p`` fails unless ``tools_installed``.
    """
    shims = tmp_path / "shims"
    shims.mkdir(exist_ok=True)
    uname = shims / "uname"
    uname.write_text(f'#!/bin/sh\nif [ "$1" = -m ]; then echo {machine}; else echo {system}; fi\n')
    uname.chmod(0o755)
    path_status = 0 if tools_installed else 2
    for name, body in (
        ("curl", "exit 1"),  # no download
        ("defaults", "exit 0"),  # no languages: English whatever this Mac's language is
        ("git", "exit 0"),  # a fresh Mac's /usr/bin/git: present even without the tools
        ("xcode-select", f'echo "$*" >>"$HOME/xcode-select"\n[ "$1" = -p ] && exit {path_status}\nexit 0'),
        ("osascript", 'echo "$*" >>"$HOME/osascript"\ncat >/dev/null'),
    ):
        shim = shims / name
        shim.write_text(f"#!/bin/sh\n{body}\n")
        shim.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {
        "HOME": str(home),
        "PATH": f"{shims}{os.pathsep}{os.environ.get('PATH', '')}",
        "LANG": "C",
        "MORDRED_PROGRESS_WINDOW": "0",  # never build or open a real window
    }
    return subprocess.run(
        ["bash", str(INSTALLER), *args], env=env, capture_output=True, text=True, timeout=60, check=False
    )


def test_help_lists_every_option(tmp_path: Path) -> None:
    result = _run(tmp_path, "--help")
    assert result.returncode == 0
    parsed = set(re.findall(r"^\s+(--[a-z-]+)", result.stdout, flags=re.MULTILINE))
    in_code = set(re.findall(r"^\s+(--[a-z-]+)(?: \|[^)]*)?\)", INSTALLER.read_text(), flags=re.MULTILINE))
    in_code |= {
        "--home",
        "--bin-dir",
        "--from-source",
        "--backup-file",
        "--model-dir",
        "--small-port",
        "--large-port",
        "--extension-port",
    }
    assert parsed == in_code


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--bogus"], "unknown option: --bogus"),
        (["--home"], "--home needs a value"),
        (["--small-port", "47713"], "different ports"),
        (["--small-port", "x"], "ports must be numbers"),
        (["--extension-port", "x"], "ports must be numbers"),
        (["--extension-port", "47712"], "a port of its own"),
    ],
)
def test_bad_arguments_are_refused(tmp_path: Path, args: list[str], message: str) -> None:
    result = _run(tmp_path, *args)
    assert result.returncode == 1
    assert message in result.stderr


@pytest.mark.parametrize(("system", "machine"), [("Linux", "x86_64"), ("Darwin", "x86_64")])
def test_only_apple_silicon_macs_are_supported(tmp_path: Path, system: str, machine: str) -> None:
    result = _run(tmp_path, system=system, machine=machine)
    assert result.returncode == 1
    assert "macOS" in result.stderr or "Apple silicon" in result.stderr
    assert not (tmp_path / "home" / ".hermes-mordred").exists()


NEEDS_TOOLS = "Mordred needs Apple's Command Line Tools."


def test_missing_command_line_tools_open_apples_installer_once_and_stop(tmp_path: Path) -> None:
    result = _run(tmp_path, "--dialogs", tools_installed=False)
    assert result.returncode == 1
    assert (tmp_path / "home" / "xcode-select").read_text().splitlines().count("--install") == 1
    assert NEEDS_TOOLS in (tmp_path / "home" / "osascript").read_text()
    assert not (tmp_path / "home" / ".hermes-mordred").exists()


def test_missing_command_line_tools_without_dialogs_stop_with_instructions(tmp_path: Path) -> None:
    result = _run(tmp_path, tools_installed=False)
    assert result.returncode == 1
    assert "xcode-select --install" in result.stderr
    assert "--install" not in (tmp_path / "home" / "xcode-select").read_text()
    assert not (tmp_path / "home" / "osascript").exists()
    assert not (tmp_path / "home" / ".hermes-mordred").exists()


def test_installed_command_line_tools_pass_the_check(tmp_path: Path) -> None:
    result = _run(tmp_path, "--dialogs", "--home", str(tmp_path / "home" / ".hermes"))
    assert result.returncode == 1
    assert "must not be ~/.hermes" in result.stderr  # the next check after the tools
    assert "--install" not in (tmp_path / "home" / "xcode-select").read_text()
    assert NEEDS_TOOLS not in (tmp_path / "home" / "osascript").read_text()


def test_the_other_hermes_home_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, "--home", str(tmp_path / "home" / ".hermes"))
    assert result.returncode == 1
    assert "must not be ~/.hermes" in result.stderr
    assert not (tmp_path / "home" / ".hermes").exists()


def _install_sh_marker(name: str) -> str:
    """A marker as ``scripts/install.sh`` defines it, so the two scripts cannot drift apart."""
    text = (ROOT / "scripts" / "install.sh").read_text()
    match = re.search(rf"^readonly {name}='([^']+)'", text, flags=re.MULTILINE)
    assert match
    return match.group(1)


def _old_launcher(path: Path) -> str:
    """Write the launcher an earlier ``install.sh`` left; returns its text."""
    text = f'#!/usr/bin/env bash\n{_install_sh_marker("LAUNCHER_MARKER")} Safe to delete.\necho "old install: $*"\n'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return text


@pytest.mark.parametrize("in_the_way", ["hermes-mordred", "hermes-mordred-previously-installed"])
def test_a_file_mordred_did_not_make_stops_the_install_before_it_starts(tmp_path: Path, in_the_way: str) -> None:
    bin_dir = tmp_path / "home" / ".local" / "bin"
    launcher = bin_dir / "hermes-mordred"
    old = _old_launcher(launcher)
    (bin_dir / in_the_way).write_text("#!/bin/sh\necho mine\n")

    result = _run(tmp_path)

    assert result.returncode == 1
    assert f"{bin_dir / in_the_way} is in the way" in result.stderr
    assert (bin_dir / in_the_way).read_text() == "#!/bin/sh\necho mine\n"
    if in_the_way != "hermes-mordred":
        assert launcher.read_text() == old
    assert not (tmp_path / "home" / ".hermes-mordred").exists()


@pytest.mark.parametrize("name", ["hermes-mordred", "hermes-mordred-previously-installed"])
def test_a_link_to_an_old_launcher_is_not_replaced(tmp_path: Path, name: str) -> None:
    bin_dir = tmp_path / "home" / ".local" / "bin"
    _old_launcher(bin_dir / "hermes-mordred")
    _old_launcher(tmp_path / "elsewhere")
    link = bin_dir / name
    link.unlink(missing_ok=True)
    link.symlink_to(tmp_path / "elsewhere")

    result = _run(tmp_path)

    assert result.returncode == 1
    assert f"{link} is in the way" in result.stderr
    assert link.is_symlink()


def test_an_install_sh_launcher_is_kept_under_another_name(tmp_path: Path) -> None:
    bin_dir = tmp_path / "home" / ".local" / "bin"
    launcher = bin_dir / "hermes-mordred"
    _old_launcher(launcher)

    # Twice: running the installer again must not replace the kept launcher with its own.
    result = _call(tmp_path, tmp_path / "none", "install_wrappers", "install_wrappers")

    assert result.returncode == 0, result.stderr
    assert "# Generated by hermes-mordred install-standalone.sh." in launcher.read_text()
    kept = bin_dir / "hermes-mordred-previously-installed"
    assert f"is now {kept}" in result.stdout
    ran = subprocess.run([str(kept), "uninstall"], capture_output=True, text=True, check=True)
    assert ran.stdout == "old install: uninstall\n"


def test_only_the_hermes_mordred_command_is_added(tmp_path: Path) -> None:
    bin_dir = tmp_path / "home" / ".local" / "bin"
    result = _call(tmp_path, tmp_path / "none", "install_wrappers")

    assert result.returncode == 0, result.stderr
    assert sorted(path.name for path in bin_dir.iterdir()) == ["hermes-mordred"]
    wrapper = (bin_dir / "hermes-mordred").read_text()
    home = tmp_path / "home" / ".hermes-mordred"
    assert f'MORDRED_SEKEY_HELPER="{home}/bin/hermes-mordred-sekey"' in wrapper
    assert f'exec "{home}/hermes-agent/.hermes/bin/hermes-mordred" "$@"' in wrapper


def test_every_command_uses_the_homes_own_helper(tmp_path: Path) -> None:
    result = _call(tmp_path, tmp_path / "none", "use_home", 'echo "helper: $MORDRED_SEKEY_HELPER"')
    assert result.returncode == 0, result.stderr
    assert f"helper: {tmp_path / 'home' / '.hermes-mordred' / 'bin' / 'hermes-mordred-sekey'}" in result.stdout


def test_the_default_home_is_hermes_mordred(tmp_path: Path) -> None:
    result = _reinstall_call(tmp_path, 'install_hermes() { echo "installing into: $MORDRED_HOME"; }')
    assert result.returncode == 0, result.stderr
    home = (tmp_path / "home").resolve() / ".hermes-mordred"
    assert f"installing into: {home}" in result.stdout
    assert f"Mordred lives in {home}. Commands: hermes-mordred (Mordred), hermes-mordred hermes (Hermes)." in (
        result.stdout + result.stderr
    )


def _pinned_commit() -> str:
    match = re.search(r'^readonly HERMES_AGENT_COMMIT="([0-9a-f]{40})"', INSTALLER.read_text(), flags=re.MULTILINE)
    assert match
    return match.group(1)


def test_a_fresh_hermes_is_marked_as_pinned(tmp_path: Path) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    stand_in = 'dir="$6"; mkdir -p "$dir/.hermes/bin"; touch "$dir/.hermes/bin/hermes"; '
    stand_in += 'chmod +x "$dir/.hermes/bin/hermes"'
    (tmp_path / "upstream.sh").write_text(stand_in + "\n")
    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        f'curl() {{ cp "{tmp_path / "upstream.sh"}" "${{@: -1}}"; }}',
        "install_hermes",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert (home / "mordred" / "pinned-hermes").read_text() == _pinned_commit() + "\n"
    assert (home / "mordred").stat().st_mode & 0o777 == 0o700


def test_an_installed_hermes_is_marked_as_pinned(tmp_path: Path) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    (home / "hermes-agent" / ".git").mkdir(parents=True)
    launcher = home / "hermes-agent" / ".hermes" / "bin" / "hermes"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("#!/bin/sh\n")
    launcher.chmod(0o755)
    result = _call(
        tmp_path,
        tmp_path / "none",
        'git() { echo "$HERMES_AGENT_COMMIT"; }',
        "curl() { echo DOWNLOADED; exit 9; }",
        "install_hermes",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "is already installed" in result.stdout + result.stderr
    assert (home / "mordred" / "pinned-hermes").read_text() == _pinned_commit() + "\n"


def test_a_failed_hermes_install_is_not_marked_as_pinned(tmp_path: Path) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    (tmp_path / "upstream.sh").write_text("exit 7\n")
    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        f'curl() {{ cp "{tmp_path / "upstream.sh"}" "${{@: -1}}"; }}',
        "install_hermes",
    )

    assert result.returncode == 7, result.stdout + result.stderr
    assert not (home / "mordred" / "pinned-hermes").exists()


def test_the_wrapper_leaves_a_record_for_uninstall(tmp_path: Path) -> None:
    result = _call(tmp_path, tmp_path / "none", "note_home_created", "install_wrappers")

    assert result.returncode == 0, result.stderr
    home = tmp_path / "home"
    record = home / ".hermes-mordred" / ".mordred-standalone"
    assert record.read_text() == f"version=1\nbin_dir={home / '.local' / 'bin'}\nhome_created=1\n"
    if os.name == "posix":
        assert record.stat().st_mode & 0o777 == 0o600
    assert sorted(path.name for path in (home / ".local" / "bin").iterdir()) == ["hermes-mordred"]


def _record_for(tmp_path: Path, folder: Path) -> str:
    result = _call(tmp_path, tmp_path / "none", f'MORDRED_HOME="{folder}"', "note_home_created", "install_wrappers")
    assert result.returncode == 0, result.stderr
    return (folder / ".mordred-standalone").read_text()


def test_the_record_says_whether_the_installer_created_the_folder(tmp_path: Path) -> None:
    created = tmp_path / "home" / "new-folder"
    assert "home_created=1\n" in _record_for(tmp_path, created)
    assert "home_created=1\n" in _record_for(tmp_path, created)  # a re-run over its own folder

    existing = tmp_path / "home" / "Documents"
    existing.mkdir(parents=True)
    (existing / "letter.txt").write_text("mine\n")
    assert "home_created=0\n" in _record_for(tmp_path, existing)

    empty = tmp_path / "home" / "empty"
    empty.mkdir()
    assert "home_created=1\n" in _record_for(tmp_path, empty)


def _flaky_curl(failures: int, *, then: str) -> str:
    """A stand-in ``curl`` that logs each call to ``$HOME/tries``, fails with status 56 (what macOS's curl
    returns for an HTTP 429 under ``-f``) ``failures`` times, and then runs ``then``."""
    return (
        f'curl() {{ echo "$*" >>"$HOME/tries"; [[ "$(wc -l <"$HOME/tries")" -gt {failures} ]] || return 56; {then}; }}'
    )


#: A stand-in ``sleep`` that logs each wait to ``$HOME/sleeps`` and returns at once.
LOGGED_SLEEP = 'sleep() { echo "$1" >>"$HOME/sleeps"; }'


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def test_a_download_that_fails_is_tried_again(tmp_path: Path) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    stand_in = 'dir="$6"; mkdir -p "$dir/.hermes/bin"; touch "$dir/.hermes/bin/hermes"; '
    stand_in += 'chmod +x "$dir/.hermes/bin/hermes"'
    (tmp_path / "upstream.sh").write_text(stand_in + "\n")
    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        _flaky_curl(2, then=f'cp "{tmp_path / "upstream.sh"}" "${{@: -1}}"'),
        LOGGED_SLEEP,
        "install_hermes",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert len(_lines(tmp_path / "home" / "tries")) == 3
    assert _lines(tmp_path / "home" / "sleeps") == ["2", "4"]
    assert "trying again in 2 seconds" in result.stdout
    assert (home / "mordred" / "pinned-hermes").read_text() == _pinned_commit() + "\n"


def test_a_download_that_keeps_failing_stops_the_install(tmp_path: Path) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        _flaky_curl(99, then="return 0"),
        LOGGED_SLEEP,
        "install_hermes",
    )

    assert result.returncode == 1
    assert "could not download the Hermes Agent installer" in result.stderr
    assert len(_lines(tmp_path / "home" / "tries")) == 5
    assert _lines(tmp_path / "home" / "sleeps") == ["2", "4", "8", "16"]
    assert not (home / "mordred" / "pinned-hermes").exists()


def test_a_repository_file_is_downloaded_with_the_same_retries(tmp_path: Path) -> None:
    result = _call(
        tmp_path,
        tmp_path / "none",
        'SOURCE_DIR=""',
        _flaky_curl(1, then='echo downloaded >"${@: -1}"'),
        LOGGED_SLEEP,
        'repo_file scripts/install.sh "$HOME/out"',
    )

    assert result.returncode == 0, result.stdout + result.stderr
    tries = _lines(tmp_path / "home" / "tries")
    assert len(tries) == 2
    assert all("https://raw.githubusercontent.com/" in line for line in tries)
    assert (tmp_path / "home" / "out").read_text() == "downloaded\n"


@pytest.mark.parametrize("option", ["", "--with-telegram"])
def test_the_telegram_importer_is_always_installed(tmp_path: Path, option: str) -> None:
    source = tmp_path / "source"
    (source / "scripts").mkdir(parents=True)
    (source / "scripts" / "install.sh").write_text('printf "%s\\n" "$@" >"$HOME/install-args"\n')

    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        f'parse_args --from-source "{source}" {option}',
        "install_mordred",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert _lines(tmp_path / "home" / "install-args") == [
        "--with-extension",
        "--with-telegram",
        "--from-source",
        str(source),
    ]


def test_a_folder_this_run_creates_is_recorded_before_anything_is_installed(tmp_path: Path) -> None:
    home = tmp_path / "home"
    created = home / "new-folder"
    result = _call(tmp_path, tmp_path / "none", f'MORDRED_HOME="{created}"', "note_home_created", "claim_home")

    assert result.returncode == 0, result.stdout + result.stderr
    record = created / ".mordred-standalone"
    assert record.read_text() == f"version=1\nbin_dir={home / '.local' / 'bin'}\nhome_created=1\n"
    if os.name == "posix":
        assert record.stat().st_mode & 0o777 == 0o600
        assert created.stat().st_mode & 0o777 == 0o700

    existing = home / "Documents"
    existing.mkdir()
    (existing / "letter.txt").write_text("mine\n")
    empty = home / "empty-target"
    empty.mkdir()
    link = home / "link"
    link.symlink_to(empty)
    for folder in (existing, link):
        result = _call(tmp_path, tmp_path / "none", f'MORDRED_HOME="{folder}"', "note_home_created", "claim_home")
        assert result.returncode == 0, result.stdout + result.stderr
        assert not (folder / ".mordred-standalone").exists()
    assert sorted(path.name for path in existing.iterdir()) == ["letter.txt"]


def test_a_run_that_stops_early_still_records_that_it_created_the_folder(tmp_path: Path) -> None:
    created = tmp_path / "home" / "new-folder"
    result = _call(
        tmp_path,
        tmp_path / "none",
        f'MORDRED_HOME="{created}"',
        'WORK_DIR="$HOME"',
        "curl() { return 56; }",
        "sleep() { :; }",
        "note_home_created",
        "claim_home",
        "install_hermes",
    )
    assert result.returncode == 1
    assert (created / "config.yaml").exists()  # the folder is no longer empty

    assert "home_created=1\n" in _record_for(tmp_path, created)


def test_the_install_records_its_folder_before_its_first_step(tmp_path: Path) -> None:
    created = tmp_path / "home" / "new-folder"
    result = _reinstall_call(tmp_path, 'install_hermes() { fail "no network"; }', args=f'--home "{created}"')

    assert result.returncode == 1
    assert "no network" in result.stderr
    assert "home_created=1\n" in (created / ".mordred-standalone").read_text()


def test_a_checkout_that_is_not_hermes_mordred_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, "--from-source", str(tmp_path))
    assert result.returncode == 1
    assert "not a hermes-mordred checkout" in result.stderr


def test_the_runtime_requirements_are_exact_pins() -> None:
    lines = [
        line
        for line in (ROOT / "scripts" / "bonsai-runtime-macos.txt").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert lines
    assert all(re.fullmatch(r"[A-Za-z0-9._-]+==[A-Za-z0-9.+-]+", line) for line in lines)
    assert any(line.startswith("mlx-vlm==") for line in lines)


@pytest.mark.skipif(sys.platform != "darwin" or shutil.which("lsof") is None, reason="macOS lsof and launchctl")
def test_a_port_another_program_listens_on_is_refused_before_installing(tmp_path: Path) -> None:
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        small_port = free.getsockname()[1]  # nothing listens on it
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        result = _run(
            tmp_path,
            *("--small-port", str(small_port), "--extension-port", str(port)),
            *("--home", str(tmp_path / "home" / "mordred")),
        )
    assert result.returncode == 1
    assert f"port {port} (extension server) is in use" in result.stderr
    assert not (tmp_path / "home" / "mordred").exists()


def _model_copy(root: Path, name: str, revision: str) -> Path:
    """A folder shaped like `hf download --local-dir`: its files and the download record."""
    folder = root / name
    record = folder / ".cache" / "huggingface" / "download"
    record.mkdir(parents=True)
    (folder / "config.json").write_text("{}")
    (folder / "model.safetensors").write_bytes(b"\0")
    (record / "config.json.metadata").write_text(f"{revision}\nabc\n1\n")
    return folder


def _call(tmp_path: Path, model_dir: Path, *lines: str) -> subprocess.CompletedProcess[str]:
    """Run installer functions (everything but the final ``main``) against a stand-in home."""
    body = "\n".join(INSTALLER.read_text().splitlines()[:-1])
    script = tmp_path / "functions.sh"
    script.write_text(body + "\n" + "\n".join(lines) + "\n")
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {
        "HOME": str(home),
        "PATH": os.environ.get("PATH", ""),
        "LANG": "C",
        "MORDRED_HOME": str(home / "mordred"),
        "MORDRED_PROGRESS_WINDOW": "0",  # never build or open a real window
    }
    return subprocess.run(
        ["bash", str(script), str(model_dir)], env=env, capture_output=True, text=True, timeout=60, check=False
    )


SMALL = ("prism-ml/Ternary-Bonsai-2-2B-mlx-2bit", "Ternary-Bonsai-2-2B-mlx-2bit")


def _revision(name: str) -> str:
    match = re.search(rf'^readonly {name}="([0-9a-f]+)"', INSTALLER.read_text(), flags=re.MULTILINE)
    assert match
    return match.group(1)


def test_a_model_in_model_dir_is_used_where_it_is(tmp_path: Path) -> None:
    models = tmp_path / "models"
    src = _model_copy(models, SMALL[1], _revision("SMALL_MODEL_REVISION"))
    old_link = tmp_path / "home" / "mordred" / "models" / SMALL[1]
    old_link.parent.mkdir(parents=True)
    old_link.symlink_to(src)  # what an earlier installer left
    result = _call(
        tmp_path,
        models,
        'MODEL_DIR="$1"; MORDRED_HOME="$HOME/mordred"',
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
        'model_path "$SMALL_MODEL_REPO"',
    )
    assert result.returncode == 0, result.stderr
    assert "no download" in result.stdout
    assert result.stdout.strip().splitlines()[-1] == str(src)
    # No link inside the home: the database inventory refuses one.
    assert not old_link.exists() and not old_link.is_symlink()


def test_another_revision_in_model_dir_is_refused(tmp_path: Path) -> None:
    models = tmp_path / "models"
    _model_copy(models, SMALL[1], "0" * 40)
    result = _call(
        tmp_path,
        models,
        'MODEL_DIR="$1"; MODEL_DIR_GIVEN=1; MORDRED_HOME="$HOME/mordred"',
        "skip_unusable_default_models",
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
    )
    assert result.returncode == 1
    assert "is not revision" in result.stderr
    assert not (tmp_path / "home" / "mordred" / "models" / SMALL[1]).exists()


_DOWNLOAD = 'dest="${@: -1}"; mkdir -p "$dest"; echo "{}" >"$dest/config.json"'
#: download_model polls the background `hf` every 2 s; in these calls the poll
#: interval is shortened (a shell function shadows `sleep` in the installer's own
#: shell only; the stand-in `hf` is a separate process and keeps the real one).
_FAST_POLL = "sleep() { command sleep 0.1; }"


@pytest.mark.parametrize("damage", ["revision", "incomplete"])
def test_an_unusable_copy_in_the_default_folder_is_downloaded_instead(tmp_path: Path, damage: str) -> None:
    # The Mac package cannot pass --model-dir: a copy it finds by itself must not stop it.
    models = tmp_path / "models"
    revision = "0" * 40 if damage == "revision" else _revision("SMALL_MODEL_REVISION")
    src = _model_copy(models, SMALL[1], revision)
    if damage == "incomplete":
        (src / "model.safetensors").unlink()
    before = sorted(p.relative_to(src) for p in src.rglob("*"))
    _fake_hf(tmp_path, _DOWNLOAD)
    result = _call(
        tmp_path,
        models,
        'MODEL_DIR="$1"; MORDRED_HOME="$HOME/mordred"',
        _FAST_POLL,
        "skip_unusable_default_models",
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
        'model_path "$SMALL_MODEL_REPO"',
    )
    assert result.returncode == 0, result.stderr
    downloaded = tmp_path / "home" / "mordred" / "models" / SMALL[1]
    assert f"{src} is not" in result.stdout
    assert "downloaded instead" in result.stdout
    assert result.stdout.strip().splitlines()[-1] == str(downloaded)
    assert (downloaded / "config.json").is_file()
    assert sorted(p.relative_to(src) for p in src.rglob("*")) == before  # left as it was


def test_a_download_never_goes_through_a_link_an_earlier_installer_left(tmp_path: Path) -> None:
    models = tmp_path / "models"
    src = _model_copy(models, SMALL[1], "0" * 40)
    old_link = tmp_path / "home" / "mordred" / "models" / SMALL[1]
    old_link.parent.mkdir(parents=True)
    old_link.symlink_to(src)
    _fake_hf(tmp_path, _DOWNLOAD)
    (src / "config.json").write_text("mine")
    result = _call(
        tmp_path,
        models,
        'MODEL_DIR="$1"; MORDRED_HOME="$HOME/mordred"',
        _FAST_POLL,
        "skip_unusable_default_models",
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
    )
    assert result.returncode == 0, result.stderr
    assert not old_link.is_symlink() and (old_link / "config.json").read_text() == "{}\n"
    assert (src / "config.json").read_text() == "mine"


def test_a_downloaded_copy_is_left_alone_and_reported(tmp_path: Path) -> None:
    models = tmp_path / "models"
    _model_copy(models, SMALL[1], _revision("SMALL_MODEL_REVISION"))
    downloaded = tmp_path / "home" / "mordred" / "models" / SMALL[1]
    downloaded.mkdir(parents=True)
    result = _call(
        tmp_path,
        models,
        'MODEL_DIR="$1"; MORDRED_HOME="$HOME/mordred"',
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
    )
    assert result.returncode == 0, result.stderr
    assert "no longer used" in result.stdout
    assert downloaded.is_dir()


def _fake_hf(tmp_path: Path, body: str) -> None:
    hf = tmp_path / "home" / "mordred" / "models" / "runtime" / "bin" / "hf"
    hf.parent.mkdir(parents=True)
    hf.write_text("#!/bin/bash\n" + body + "\n")
    hf.chmod(0o755)


def test_a_download_reports_its_progress_and_completion(tmp_path: Path) -> None:
    # The stand-in writes 2 MB in two steps, then the config: what `hf download --local-dir` leaves.
    _fake_hf(
        tmp_path,
        'dest="${@: -1}"; mkdir -p "$dest"; head -c 1048576 /dev/zero >"$dest/a"; sleep 0.5; '
        'head -c 1048576 /dev/zero >"$dest/b"; sleep 0.5; echo "{}" >"$dest/config.json"',
    )
    result = _call(
        tmp_path,
        tmp_path / "none",
        'MORDRED_HOME="$HOME/mordred"',
        _FAST_POLL,
        # The log line is throttled to one per 10 s of the shell's SECONDS; start the
        # clock there instead of making the stand-in run for 10 s.
        "SECONDS=10",
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 4',
    )
    assert result.returncode == 0, result.stderr
    assert "Downloading prism-ml/Ternary-Bonsai-2-2B-mlx-2bit (about 4 MB)" in result.stdout
    assert re.search(r"downloaded [0-9]+ of about 4 MB \([0-9]+%\)", result.stdout)
    assert result.stdout.strip().endswith("downloaded prism-ml/Ternary-Bonsai-2-2B-mlx-2bit")


def test_a_failed_download_stops_the_install(tmp_path: Path) -> None:
    _fake_hf(tmp_path, "exit 3")
    result = _call(
        tmp_path,
        tmp_path / "none",
        'MORDRED_HOME="$HOME/mordred"',
        _FAST_POLL,
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 1100',
    )
    assert result.returncode == 1
    assert "did not download" in result.stderr
    assert "exited with status 3" in result.stdout  # for the log


def _setup_call(tmp_path: Path, *lines: str) -> subprocess.CompletedProcess[str]:
    """``run_setup`` with a stand-in ``hermes-mordred`` answering each call with the next status."""
    return _call(
        tmp_path,
        tmp_path / "none",
        'resolve_backup_file() { BACKUP_FILE="$HOME/backup.mrkv"; }',
        "require_home_unused() { :; }",
        'calls="$HOME/calls"',
        'hermes-mordred() { echo "$*" >>"$calls"; local status; '
        'status="$(sed -n "$(wc -l <"$calls")p" "$HOME/statuses")"; return "${status:-0}"; }',
        *lines,
    )


def test_a_missed_touch_id_is_offered_again(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("75\n0\n")
    result = _setup_call(
        tmp_path,
        'dialog() { echo "dialog: $1" >>"$HOME/dialogs"; [[ $# -gt 2 ]] && echo "${@: -1}"; return 0; }',
        "DIALOGS=1",
        "run_setup",
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "home" / "calls").read_text().count("setup --skip-hermes-setup --no-prompts") == 2
    dialogs = (tmp_path / "home" / "dialogs").read_text()
    assert dialogs.count("Next, confirm with Touch ID") == 2  # before each try: someone looks when it opens
    assert "Touch ID was not confirmed, so nothing was set up yet. Try again?" in dialogs


def test_unattended_keys_get_no_touch_id_notice(tmp_path: Path) -> None:
    result = _setup_call(
        tmp_path,
        'dialog() { echo "dialog: $1" >>"$HOME/dialogs"; }',
        "DIALOGS=1",
        "KEY_ARGS=(--unattended-keys)",
        "run_setup",
    )
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "home" / "dialogs").exists()


@pytest.mark.parametrize(
    ("home_line", "flagged"),
    [
        ("", True),
        ('MORDRED_HOME="$HOME/custom"', False),
        ('mkdir -p "$HOME/real"; ln -s "$HOME/real" "$HOME/.hermes-mordred"', False),
    ],
    ids=["default-home", "custom-home", "linked-default-home"],
)
def test_setup_checks_only_its_own_gateway_in_the_default_home(tmp_path: Path, home_line: str, flagged: bool) -> None:
    result = _setup_call(tmp_path, home_line, "run_setup")
    assert result.returncode == 0, result.stderr
    assert ("--standalone-installer" in (tmp_path / "home" / "calls").read_text()) is flagged


def test_a_missed_touch_id_without_dialogs_stops_the_install(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("75\n")
    result = _setup_call(tmp_path, "run_setup")
    assert result.returncode == 1
    assert "Touch ID was not confirmed" in result.stderr
    assert (tmp_path / "home" / "calls").read_text().count("--no-prompts") == 1


def test_a_refused_backup_folder_is_explained_and_not_retried(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("77\n0\n")
    result = _setup_call(tmp_path, "run_setup")
    assert result.returncode == 1
    assert f"may not save your backup file in {tmp_path / 'home'}" in result.stderr
    assert "Files and Folders" in result.stderr
    assert (tmp_path / "home" / "calls").read_text().count("--no-prompts") == 1


DATED_BACKUP = r"mordred-keyvault-backup-\d{8}-\d{6}\.mrkv"


def test_an_earlier_installs_backup_is_kept_and_a_new_name_is_used(tmp_path: Path) -> None:
    """Regression: an uninstall keeps ~/Downloads, so a reinstall found its old backup and stopped for good."""
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True)
    earlier = downloads / "mordred-keyvault-backup.mrkv"
    earlier.write_bytes(b"the earlier install's backup")
    (tmp_path / "home" / "statuses").write_text("78\n0\n")
    result = _setup_call(
        tmp_path,
        f'resolve_backup_file() {{ BACKUP_FILE="{earlier}"; }}',
        'dialog() { echo "dialog: $1" >>"$HOME/dialogs"; }',
        "DIALOGS=1",
        "run_setup",
    )
    assert result.returncode == 0, result.stderr
    calls = (tmp_path / "home" / "calls").read_text().splitlines()
    assert len(calls) == 2
    assert f"--backup-file {earlier} " in calls[0] + " "
    second = re.search(r"--backup-file (\S+)", calls[1])
    assert second
    assert Path(second.group(1)).parent == downloads
    assert re.fullmatch(DATED_BACKUP, Path(second.group(1)).name)
    remembered = tmp_path / "home" / ".hermes-mordred" / "mordred" / "backup-file-location"
    assert remembered.read_text() == second.group(1) + "\n"  # the next run and the final dialog use it
    assert earlier.read_bytes() == b"the earlier install's backup"
    assert (tmp_path / "home" / "dialogs").read_text().count("Next, confirm with Touch ID") == 1
    assert "it is kept" in result.stdout


def test_a_new_name_that_is_taken_too_stops_with_a_message(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("78\n78\n0\n")
    result = _setup_call(tmp_path, 'dialog() { echo "${@: -1}"; }', "DIALOGS=1", "run_setup")
    assert result.returncode == 1
    assert "Mordred never replaces a backup file" in result.stderr
    assert "stopped unexpectedly" not in result.stderr
    assert (tmp_path / "home" / "calls").read_text().count("--no-prompts") == 2


def test_a_backup_file_the_user_chose_is_not_renamed(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("78\n0\n")
    result = _setup_call(tmp_path, "BACKUP_FILE_GIVEN=1", "run_setup")
    assert result.returncode == 1
    assert f"A file already exists at {tmp_path / 'home' / 'backup.mrkv'}." in result.stderr
    assert (tmp_path / "home" / "calls").read_text().count("--no-prompts") == 1


def test_the_backup_option_is_remembered_as_chosen(tmp_path: Path) -> None:
    result = _call(tmp_path, tmp_path / "none", "parse_args --backup-file /x/b.mrkv", 'echo "$BACKUP_FILE_GIVEN"')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == "1"


def test_a_later_run_reuses_the_new_name(tmp_path: Path) -> None:
    dated = tmp_path / "home" / "Downloads" / "mordred-keyvault-backup-20261218-101500.mrkv"
    remembered = tmp_path / "home" / ".hermes-mordred" / "mordred" / "backup-file-location"
    remembered.parent.mkdir(parents=True)
    remembered.write_text(f"{dated}\n")
    result = _call(tmp_path, tmp_path / "none", "resolve_backup_file", 'echo "$BACKUP_FILE"')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == str(dated)


@pytest.mark.parametrize(
    ("backup", "vault", "told"),
    [("Downloads/b.mrkv", False, True), ("Downloads/b.mrkv", True, False), ("b.mrkv", False, False)],
    ids=["first-install", "reinstall", "another-folder"],
)
def test_the_downloads_question_is_announced_when_macos_may_ask_it(
    tmp_path: Path, backup: str, vault: bool, told: bool
) -> None:
    if vault:
        (tmp_path / "home" / ".hermes-mordred" / "mordred" / "vault").mkdir(parents=True)
    result = _setup_call(
        tmp_path,
        f'resolve_backup_file() {{ BACKUP_FILE="$HOME/{backup}"; }}',
        'dialog() { echo "dialog: $1" >>"$HOME/dialogs"; }',
        "DIALOGS=1",
        "run_setup",
    )
    assert result.returncode == 0, result.stderr
    dialogs = (tmp_path / "home" / "dialogs").read_text()
    assert "Next, confirm with Touch ID" in dialogs
    assert ("may access your Downloads folder" in dialogs) is told


def test_another_setup_failure_is_not_retried(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "statuses").write_text("1\n")
    result = _setup_call(tmp_path, 'dialog() { echo "${@: -1}"; }', "DIALOGS=1", "set -e", "run_setup")
    assert result.returncode == 1
    assert (tmp_path / "home" / "calls").read_text().count("--no-prompts") == 1
    assert "keys and encryption could not be set up" in result.stderr  # not "a step stopped unexpectedly"


@pytest.mark.skipif(sys.platform != "darwin" or shutil.which("lsof") is None, reason="macOS lsof")
def test_a_default_port_another_program_uses_moves_to_a_free_one(tmp_path: Path) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        result = _call(
            tmp_path,
            tmp_path / "none",
            f"EXTENSION_PORT={port}",  # the default, not given on the command line
            "agent_pid() { :; }",
            'check_ports; echo "extension=$EXTENSION_PORT"',
        )
    assert result.returncode == 0, result.stderr
    assert f"port {port} (extension server) is in use by another program" in result.stdout
    moved = int(result.stdout.strip().rsplit("extension=", 1)[1])
    assert 47714 <= moved < 47800 and moved != port


def test_the_login_agent_labels_match_the_extension_agent_command(tmp_path: Path) -> None:
    from hermes_mordred.extension.launch_agent import label_for

    home = tmp_path / "home" / "mordred"
    home.mkdir(parents=True)
    result = _call(tmp_path, tmp_path / "none", f'MORDRED_HOME="{home}"', "extension_agent_label; model_agent_label")
    assert result.returncode == 0, result.stderr
    extension, model = result.stdout.split()
    assert extension == label_for(home)
    assert re.fullmatch(r"com\.mordred\.hermes_mordred\.model-small\.[0-9a-f]{10}", model)


def _keys(home: Path, *, backup: bool, vault: bool) -> None:
    keyvault = home / "mordred" / "mordred" / "keyvault"
    keyvault.mkdir(parents=True)
    (keyvault / "meta.json").write_text('{"version": 1, "keys": {"default": {}}}')
    if backup:
        (home / "backup.mrkv").write_text("backup")
    if vault:
        (home / "mordred" / "mordred" / "vault").mkdir()


@pytest.mark.parametrize(
    ("backup", "vault", "reset"),
    [(False, False, True), (True, False, False), (False, True, False)],
)
def test_keys_left_without_a_backup_are_started_over(tmp_path: Path, backup: bool, vault: bool, reset: bool) -> None:
    home = tmp_path / "home"
    _keys(home, backup=backup, vault=vault)
    result = _call(
        tmp_path,
        tmp_path / "none",
        'MORDRED_HOME="$HOME/mordred"',
        'BACKUP_FILE="$HOME/backup.mrkv"',
        'hermes-mordred() { echo "$*" >>"$HOME/calls"; }',
        "restart_unbacked_keys",
    )
    assert result.returncode == 0, result.stderr
    calls = (home / "calls").read_text() if (home / "calls").exists() else ""
    assert ("keyvault reset --yes" in calls) is reset
    assert ("starting the keys over" in result.stdout) is reset


def test_a_failure_dialog_opens_the_log(tmp_path: Path) -> None:
    (tmp_path / "home").mkdir()
    log = tmp_path / "home" / "install.log"
    log.write_text("what happened\n")
    result = _call(
        tmp_path,
        tmp_path / "none",
        f'MORDRED_INSTALL_LOG="{log}"',
        "DIALOGS=1",
        'dialog() { echo "dialog: $1 [${*:2}]" >>"$HOME/dialogs"; echo "Show Log"; }',
        'open() { echo "open $*" >>"$HOME/opened"; }',
        'fail "the network is down"',
    )
    assert result.returncode == 1
    dialogs = (tmp_path / "home" / "dialogs").read_text()
    assert "Mordred could not be installed: the network is down [Show Log OK]" in dialogs
    assert (tmp_path / "home" / "opened").read_text() == f"open -a Console {log}\n"


def test_a_leftover_mordred_process_is_stopped_when_asked(tmp_path: Path) -> None:
    home = tmp_path / "home"
    lock = home / "mordred" / "mordred" / "db-encryption.lock"
    lock.parent.mkdir(parents=True)
    lock.touch()
    holder = subprocess.Popen(  # holds the lock like a leftover setup
        [sys.executable, "-c", f"import time; f = open({str(lock)!r}); time.sleep(60)"]
    )
    try:
        time.sleep(0.5)
        result = _call(
            tmp_path,
            tmp_path / "none",
            'MORDRED_HOME="$HOME/mordred"',
            "DIALOGS=1",
            'dialog() { echo "Stop and Continue"; }',
            "require_home_unused; echo free",
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip().endswith("free")
        assert holder.wait(5) is not None  # stopped
    finally:
        holder.kill()


def test_a_leftover_process_without_dialogs_stops_the_install(tmp_path: Path) -> None:
    home = tmp_path / "home"
    lock = home / "mordred" / "mordred" / "db-encryption.lock"
    lock.parent.mkdir(parents=True)
    lock.touch()
    holder = subprocess.Popen([sys.executable, "-c", f"import time; f = open({str(lock)!r}); time.sleep(60)"])
    try:
        time.sleep(0.5)
        result = _call(tmp_path, tmp_path / "none", 'MORDRED_HOME="$HOME/mordred"', "require_home_unused")
        assert result.returncode == 1
        assert "Ctrl+C" in result.stderr
        assert holder.poll() is None  # left alone
    finally:
        holder.kill()


def _background_call(tmp_path: Path, *lines: str) -> subprocess.CompletedProcess[str]:
    """``main --background`` with stand-ins for the checks and for launchd, whose calls go to a file in the home."""
    source = tmp_path / "payload"
    (source / "scripts").mkdir(parents=True)
    (source / "marker").write_text("new")
    return _call(
        tmp_path,
        tmp_path / "none",
        'launchctl() { echo "$*" >>"$HOME/launchctl"; [[ "$1" != print ]]; }',
        'dialog() { echo "$DIALOG_SECONDS $1" >>"$HOME/dialogs"; }',
        "defaults() { :; }",  # Linux has none
        "check_host() { :; }",
        "check_ports() { :; }",
        'install_hermes() { echo "INSTALLED IN THE FOREGROUND"; exit 9; }',
        *lines,
        f'main --from-source "{source}" --dialogs --background',
    )


def test_background_starts_a_job_from_its_own_copy_and_returns(tmp_path: Path) -> None:
    job = tmp_path / "home" / "Library" / "Caches" / "com.mordred.installer"
    job.mkdir(parents=True)
    (job / "left-over").write_text("old")

    result = _background_call(tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp_path / "home" / ".hermes-mordred").exists()  # the job, not this pass, installs
    assert (job / "source" / "marker").read_text() == "new"
    assert not (job / "left-over").exists()
    plist = plistlib.loads((job / "job.plist").read_bytes())
    script = str(job / "source" / "scripts" / "install-standalone.sh")
    assert plist["ProgramArguments"][-5:] == [
        "/bin/bash",
        script,
        "--from-source",
        str(job / "source"),
        "--dialogs",
    ]
    log = str(tmp_path / "home" / "Library" / "Logs" / "Mordred" / "install.log")
    assert plist["EnvironmentVariables"]["MORDRED_INSTALL_LOG"] == plist["StandardOutPath"] == log
    calls = (tmp_path / "home" / "launchctl").read_text().splitlines()
    domain = f"gui/{os.getuid()}"
    # A finished job stays registered: it has to go before the same label can start.
    assert calls.index(f"bootout {domain}/com.mordred.installer.run") < calls.index(
        f"bootstrap {domain} {job / 'job.plist'}"
    )


def test_background_leaves_a_running_install_alone(tmp_path: Path) -> None:
    job = tmp_path / "home" / "Library" / "Caches" / "com.mordred.installer"
    job.mkdir(parents=True)
    (job / "in-use").write_text("running")

    result = _background_call(tmp_path, 'agent_pid() { [[ "$1" == com.mordred.installer.run ]] && echo 4242; }')

    assert result.returncode == 0, result.stdout + result.stderr
    assert (job / "in-use").read_text() == "running"
    assert not (tmp_path / "home" / "launchctl").exists()
    assert "Mordred is already being installed." in (tmp_path / "home" / "dialogs").read_text()


def test_background_reports_a_failed_check_and_starts_nothing(tmp_path: Path) -> None:
    result = _background_call(tmp_path, 'check_ports() { fail "no free port"; }')

    assert result.returncode == 1
    assert "no free port" in (tmp_path / "home" / "dialogs").read_text()
    assert "bootstrap" not in (
        (tmp_path / "home" / "launchctl").read_text() if (tmp_path / "home" / "launchctl").exists() else ""
    )


def test_an_unanswered_result_dialog_does_not_keep_the_install_running(tmp_path: Path) -> None:
    result = _call(
        tmp_path,
        tmp_path / "none",
        'dialog() { echo "$DIALOG_SECONDS" >>"$HOME/seconds"; while [[ ! -e "$HOME/answer" ]]; do sleep 0.1; done; }',
        'show_result "Mordred is installed."',
        'echo "returned"; touch "$HOME/answer"; wait',
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "returned\n"
    assert int((tmp_path / "home" / "seconds").read_text()) > 24 * 60 * 60  # still there the next day


def _reinstall_call(tmp_path: Path, *lines: str, args: str = "--dialogs") -> subprocess.CompletedProcess[str]:
    """``main`` over an installed home, with stand-ins for every install step and for launchd.

    ``$HOME/server`` holds the extension server's pid while launchd has it. The server runs as 1001 before the
    install, as 2002 after the script loads it, and as 3003 after ``extension agent install``.
    """
    steps = "check_host check_ports install_hermes install_mordred install_helper install_wrappers install_runtime"
    steps += " download_model configure_models configure_mordred run_setup install_small_model_agent"
    return _call(
        tmp_path,
        tmp_path / "none",
        f'for step in {steps}; do eval "$step() {{ :; }}"; done',
        'mktemp() { mkdir "$HOME/work"; echo "$HOME/work"; }',
        "sleep() { :; }",
        'dialog() { echo "$1" >>"$HOME/dialogs"; }',
        "defaults() { :; }",  # Linux has none
        'echo 1001 >"$HOME/server"',
        """launchctl() {
          echo "$1" >>"$HOME/launchctl"
          case "$1" in
            print) [[ -e "$HOME/server" ]] && echo "  pid = $(cat "$HOME/server")" ;;
            bootout) rm -f "$HOME/server" ;;
            bootstrap) echo 2002 >"$HOME/server" ;;
          esac
        }""",
        'hermes-mordred() { [[ "$*" != "extension agent install"* ]] || echo 3003 >"$HOME/server"; }',
        *lines,
        f"main {args}",
    )


def test_an_install_downloads_both_models_without_asking(tmp_path: Path) -> None:
    result = _reinstall_call(tmp_path, 'download_model() { echo "$1" >>"$HOME/downloads"; }')
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "home" / "downloads").read_text().splitlines() == [
        "prism-ml/Ternary-Bonsai-2-2B-mlx-2bit",
        "mlx-community/gemma-4-E4B-it-qat-4bit",
    ]
    dialogs = tmp_path / "home" / "dialogs"
    assert not dialogs.exists() or "Gemma" not in dialogs.read_text()


#: launchd that still runs the old server when the installer stops waiting for it (30 checks), and lets go later.
SLOW_STOP = """launchctl() {
  echo "$1" >>"$HOME/launchctl"
  case "$1" in
    print)
      [[ "$(grep -c print "$HOME/launchctl")" -lt 40 || -e "$HOME/again" ]] || rm -f "$HOME/server"
      [[ -e "$HOME/server" ]] && echo "  pid = $(cat "$HOME/server")" ;;
    bootout) : ;;
    bootstrap) touch "$HOME/again"; echo 2002 >"$HOME/server" ;;
  esac
}"""


@pytest.mark.parametrize(
    ("failure", "args", "status", "server", "loads"),
    [
        ('run_setup() { fail "Touch ID was not confirmed"; }', "--dialogs", 1, "2002", 1),
        ("run_setup() { return 5; }", "", 5, "2002", 1),
        (SLOW_STOP, "--dialogs", 1, "2002", 1),
        ("install_small_model_agent() { return 5; }", "", 5, "2002", 1),
        (
            'hermes-mordred() { [[ "$2" != browsers ]] || return 5; echo 3003 >"$HOME/server"; }',
            "",
            5,
            "3003",
            0,
        ),
        ('rm "$HOME/server"; run_setup() { return 5; }', "", 5, None, 0),
        ("", "--no-services", 0, "2002", 1),
        ("", "", 0, "3003", 0),
    ],
    ids=[
        "touch-id-cancelled",
        "setup-failed",
        "server-slow-to-stop",
        "failed-after-setup",
        "failed-after-restart",
        "server-was-not-running",
        "success-without-services",
        "success",
    ],
)
def test_an_install_leaves_the_extension_server_as_it_was(
    tmp_path: Path, failure: str, args: str, status: int, server: str | None, loads: int
) -> None:
    result = _reinstall_call(tmp_path, failure, args=args)

    home = tmp_path / "home"
    assert result.returncode == status, result.stdout + result.stderr
    assert ((home / "server").read_text().strip() if (home / "server").exists() else None) == server
    assert (home / "launchctl").read_text().splitlines().count("bootstrap") == loads
    assert result.stdout.count("started this home's extension server again") == (server is not None)
    assert not (home / "work").exists()
    if status and "--dialogs" in args:
        assert len((home / "dialogs").read_text().splitlines()) == 1


def test_a_server_that_does_not_start_again_is_reported(tmp_path: Path) -> None:
    result = _reinstall_call(
        tmp_path,
        'launchctl() { case "$1" in print) [[ -e "$HOME/server" ]] && echo "  pid = 1001" ;; '
        'bootout) rm "$HOME/server" ;; *) return 5 ;; esac; }',
        'run_setup() { fail "Touch ID was not confirmed"; }',
    )

    assert result.returncode == 1
    assert "Touch ID was not confirmed" in result.stderr
    assert "Mordred's server could not be started again." in result.stderr
    assert (tmp_path / "home" / "dialogs").read_text().count("could not be started again") == 1
    assert not (tmp_path / "home" / "work").exists()


def test_a_new_server_that_launchd_loads_but_that_does_not_run_is_reported(tmp_path: Path) -> None:
    result = _reinstall_call(
        tmp_path,
        """launchctl() {
          echo "$1" >>"$HOME/launchctl"
          case "$1" in
            print) [[ -e "$HOME/server" ]] && { [[ -e "$HOME/crashed" ]] || echo "  pid = 1001"; } ;;
            bootout) rm "$HOME/server" ;;
          esac
        }""",
        'hermes-mordred() { [[ "$*" != "extension agent install"* ]] || touch "$HOME/server" "$HOME/crashed"; }',
        args="",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "Mordred's server could not be started again." in result.stderr
    assert "bootstrap" not in (tmp_path / "home" / "launchctl").read_text()


def _configure_call(tmp_path: Path, statuses: str, *lines: str) -> subprocess.CompletedProcess[str]:
    """``configure_models`` and ``run_setup`` with stand-ins that log how ``hermes`` and ``setup`` were called."""
    (tmp_path / "home").mkdir(exist_ok=True)
    (tmp_path / "home" / "encryption").write_text(statuses)
    return _call(
        tmp_path,
        tmp_path / "none",
        "set -e",
        'hermes() { echo "$*" >>"$HOME/hermes"; }',
        "resolve_backup_file() { :; }",
        'hermes-mordred() { if [[ "$1" == encryption ]]; then cat "$HOME/encryption"; '
        'else printf "%s\\n" "$@" >>"$HOME/setup"; fi; }',
        *lines,
        "configure_models",
        '[[ "$RUN_SETUP" != 1 ]] || run_setup',
    )


RECALL_NAMES = [
    "MORDRED_RECALL_AGENT_ENDPOINT",
    "MORDRED_RECALL_AGENT_MODEL",
    "MORDRED_RECALL_LLM_ENDPOINT",
    "MORDRED_RECALL_LLM_MODEL",
    "MORDRED_RECALL_LLM_COMMAND",
]


@pytest.mark.skipif(shutil.which("plutil") is None, reason="macOS plutil")
@pytest.mark.parametrize(
    ("active", "run_setup", "on_disk", "in_vault"),
    [
        ("false", 1, RECALL_NAMES, []),
        ("true", 1, [], RECALL_NAMES),
        ("true", 0, [], []),
    ],
    ids=["not-encrypted", "encrypted", "encrypted-without-setup"],
)
def test_recall_settings_reach_an_encrypted_env_only_through_setup(
    tmp_path: Path, active: str, run_setup: int, on_disk: list[str], in_vault: list[str]
) -> None:
    statuses = f'[{{"target": "env", "active": {active}}}, {{"target": "config", "active": false}}]'
    result = _configure_call(tmp_path, statuses, f"RUN_SETUP={run_setup}")

    assert result.returncode == 0, result.stdout + result.stderr
    home = tmp_path / "home"
    written = [line.split()[2] for line in (home / "hermes").read_text().splitlines()]
    assert [name for name in written if name.startswith("MORDRED_")] == on_disk
    assert "model.default" in written  # Hermes's own settings live in config.yaml
    arguments = (home / "setup").read_text().splitlines() if (home / "setup").exists() else []
    passed = [arguments[i + 1] for i, argument in enumerate(arguments) if argument == "--recall-setting"]
    assert [setting.partition("=")[0] for setting in passed] == in_vault
    assert ("the previous values stay in effect" in result.stdout) is (active == "true" and not run_setup)


@pytest.mark.skipif(shutil.which("plutil") is None, reason="macOS plutil")
@pytest.mark.parametrize("statuses", ["", "[]", '[{"target": "config", "active": false}]'])
def test_an_unreadable_encryption_status_stops_before_recall_settings_are_written(
    tmp_path: Path, statuses: str
) -> None:
    result = _configure_call(tmp_path, statuses)

    assert result.returncode == 1
    assert "could not read the encryption status" in result.stderr
    assert "MORDRED_RECALL_" not in (tmp_path / "home" / "hermes").read_text()


@pytest.mark.parametrize(
    ("before", "vault", "upstream", "after"),
    [
        (None, True, 'cp "$dir/.env.example" "$home/.env"', None),
        (None, True, 'touch "$home/.env"', None),
        (None, True, 'cp "$dir/.env.example" "$home/.env"; exit 7', None),
        (None, True, 'echo KEY=1 >"$home/.env"', "KEY=1\n"),
        ("A=1\n", True, ":", "A=1\n"),
        ("TEMPLATE=1\n", True, ":", "TEMPLATE=1\n"),
        (None, False, 'cp "$dir/.env.example" "$home/.env"', "TEMPLATE=1\n"),
    ],
    ids=["template", "empty", "failed-install", "other-content", "kept", "kept-equal-to-template", "no-vault"],
)
def test_hermes_installer_leaves_no_env_template_in_a_home_with_a_vault(
    tmp_path: Path, before: str | None, vault: bool, upstream: str, after: str | None
) -> None:
    home = tmp_path / "home" / ".hermes-mordred"
    home.mkdir(parents=True)
    if vault:
        (home / "mordred" / "vault").mkdir(parents=True)
    if before is not None:
        (home / ".env").write_text(before)
    stand_in = (
        'home="$4"; dir="$6"; mkdir -p "$dir/.hermes/bin"; echo TEMPLATE=1 >"$dir/.env.example"; '
        'touch "$dir/.hermes/bin/hermes"; chmod +x "$dir/.hermes/bin/hermes"; ' + upstream
    )
    (tmp_path / "upstream.sh").write_text(stand_in + "\n")
    result = _call(
        tmp_path,
        tmp_path / "none",
        'WORK_DIR="$HOME"',
        f'curl() {{ cp "{tmp_path / "upstream.sh"}" "${{@: -1}}"; }}',
        "install_hermes",
    )

    assert result.returncode == (7 if "exit 7" in upstream else 0), result.stdout + result.stderr
    assert ((home / ".env").read_text() if (home / ".env").exists() else None) == after


# The progress window's status file (progress_* in the installer). The window itself is
# tests/test_install_progress_window.py; here only what the installer writes.

PROGRESS_STEPS = "hermes mordred helper runtime smallModel largeModel configure setup services"
STATUS_FILE = Path("Library") / "Caches" / "com.mordred.installer" / "progress" / "status.json"


def _progress_call(tmp_path: Path, *lines: str) -> subprocess.CompletedProcess[str]:
    """Installer functions with a status file in the home and English texts whatever this Mac's language is."""
    return _call(tmp_path, tmp_path / "none", "defaults() { :; }", 'PROGRESS_FILE="$HOME/status.json"', *lines)


def _status(path: Path) -> dict[str, object]:
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_the_status_file_is_json_whatever_the_text(tmp_path: Path) -> None:
    persian = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"  # with a zero-width non-joiner
    text = f'a "quote" \\ back\nnext\tline \x01\x1b[0m {persian} $HOME `tick`'
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "detail").write_text(text, encoding="utf-8")
    result = _progress_call(
        tmp_path,
        "PROGRESS_STEPS=(hermes); PROGRESS_STEP=hermes",
        'PROGRESS_DETAIL="$(cat "$HOME/detail")"',
        "progress_write",
    )
    assert result.returncode == 0, result.stderr
    status = _status(tmp_path / "home" / "status.json")
    assert status["detail"] == f'a "quote" \\ back\nnext\tline [0m {persian} $HOME `tick`'
    assert status["step_line"] == "Step 1 of 1: Installing Hermes Agent"
    assert not (tmp_path / "home" / "status.json.tmp").exists()


def test_the_bar_only_moves_forward_and_ends_full(tmp_path: Path) -> None:
    result = _progress_call(
        tmp_path,
        f"PROGRESS_STEPS=({PROGRESS_STEPS})",
        'n=0; snap() { n=$((n + 1)); cp "$PROGRESS_FILE" "$HOME/s.$n"; }',
        "for key in hermes mordred helper runtime; do progress_step $key; snap; done",
        "progress_step smallModel; snap",
        'progress_sub 50 "550 of about 1100 MB (50%)"; snap',
        "progress_step largeModel; snap",
        "for key in configure setup services; do progress_step $key; snap; done",
        'progress_finish "done"; snap',
    )
    assert result.returncode == 0, result.stderr
    snaps = sorted((tmp_path / "home").glob("s.*"), key=lambda path: int(path.suffix[1:]))
    statuses = [_status(path) for path in snaps]
    permilles = [int(str(status["permille"])) for status in statuses]
    assert permilles == sorted(permilles)
    assert permilles[0] == 0 and permilles[-1] == 1000
    assert statuses[-1]["state"] == "done"
    assert statuses[-1]["step_line"] == "Mordred is installed."
    small, halfway, large, configure = statuses[4:8]
    assert (small["step_index"], small["step_total"]) == (5, 9)
    assert small["step_line"] == "Step 5 of 9: Downloading the small model"
    assert halfway["detail"] == "550 of about 1100 MB (50%)"
    assert (large["step_index"], large["step_total"]) == (6, 9)
    assert (configure["step_index"], configure["step_total"]) == (7, 9)


@pytest.mark.parametrize(
    ("args", "total"),
    [("", 9), ("--no-setup", 8), ("--no-services", 8), ("--no-setup --no-services", 7)],
)
def test_steps_that_will_not_run_are_not_counted(tmp_path: Path, args: str, total: int) -> None:
    lines = ("defaults() { :; }", f"parse_args {args}", "DIALOGS=1", "progress_start")
    result = _call(tmp_path, tmp_path / "none", *lines)
    assert result.returncode == 0, result.stderr
    status = _status(tmp_path / "home" / STATUS_FILE)
    assert (status["state"], status["permille"], status["step_index"], status["step_total"]) == ("running", 0, 0, total)
    assert status["title"] == "Installing Mordred"
    assert status["elapsed"] == "Elapsed: {time}"  # the window fills in the time


def test_the_weights_cover_every_step(tmp_path: Path) -> None:
    result = _progress_call(
        tmp_path,
        f'for key in {PROGRESS_STEPS}; do progress_weight "$key"; echo "$key $REPLY $(progress_label "$key")"; done',
    )
    assert result.returncode == 0, result.stderr
    rows = [line.split(" ", 2) for line in result.stdout.splitlines()]
    assert [row[0] for row in rows] == PROGRESS_STEPS.split()
    assert all(int(row[1]) > 0 and row[2] for row in rows)
    assert sum(int(row[1]) for row in rows) == 100


def test_a_failure_tells_the_window(tmp_path: Path) -> None:
    result = _progress_call(
        tmp_path,
        "DIALOGS=1",
        "PROGRESS_STEPS=(hermes); PROGRESS_STEP=hermes",
        'dialog() { echo "$1" >>"$HOME/dialogs"; }',
        'fail "the network is down"',
    )
    assert result.returncode == 1
    status = _status(tmp_path / "home" / "status.json")
    assert (status["state"], status["message"]) == ("failed", "the network is down")


def test_an_exit_without_a_message_still_ends_the_status(tmp_path: Path) -> None:
    result = _progress_call(
        tmp_path, "PROGRESS_STEPS=(hermes); PROGRESS_STEP=hermes", 'WORK_DIR="$HOME/w"', "trap clean_up EXIT", "exit 3"
    )
    assert result.returncode == 3
    assert _status(tmp_path / "home" / "status.json")["state"] == "failed"


def test_without_dialogs_no_status_file_is_written(tmp_path: Path) -> None:
    result = _call(
        tmp_path,
        tmp_path / "none",
        "defaults() { :; }",
        "progress_start; progress_step hermes; progress_finish failed",
        'echo "[$PROGRESS_FILE]"',
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "[]\n"
    assert not (tmp_path / "home" / "Library").exists()


#: The window started on its own, not through ``progress_start`` (whose ``|| true`` would hide a missing guard).
START_DIRECTLY = (
    "MORDRED_PROGRESS_WINDOW=0 progress_start",
    "start_progress_window",
)


@pytest.mark.parametrize(
    "broken",
    ["msg() { false; }", "defaults() { return 1; }"],
    ids=["text-fails", "language-fails"],
)
def test_a_failing_text_does_not_run_the_installers_err_trap(tmp_path: Path, broken: str) -> None:
    # With `set -E`, bash runs the inherited ERR trap inside $(...) even under `|| true`:
    # it would show "a step stopped unexpectedly" while the install goes on.
    result = _call(
        tmp_path,
        tmp_path / "none",
        broken,
        "DIALOGS=1",
        "set -eE",
        # A file, not stdout: inside $(...) the trap's output would land in the variable.
        'trap \'echo "$LINENO" >>"$HOME/err-trap"\' ERR',
        "progress_start || true",
        "progress_step setup",
        "progress_sub 50 half",
        'progress_finish "done"',
        "echo alive",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp_path / "home" / "err-trap").exists()
    assert result.stdout.splitlines()[-1] == "alive"
    assert _status(tmp_path / "home" / STATUS_FILE)["state"] == "done"


def _window_call(
    tmp_path: Path, *lines: str, start: tuple[str, ...] = ("progress_start",)
) -> subprocess.CompletedProcess[str]:
    """Start the window in the Mac installer's job (the ERR trap as ``main`` sets it), with a stand-in source."""
    source = tmp_path / "source"
    swift = source / "packaging" / "macos" / "progress" / "MordredProgress.swift"
    swift.parent.mkdir(parents=True)
    swift.write_text("// stand-in\n")
    return _call(
        tmp_path,
        tmp_path / "none",
        "defaults() { :; }",
        "unset MORDRED_PROGRESS_WINDOW",
        f'SOURCE_DIR="{source}"',
        "DIALOGS=1",
        'dialog() { echo "$1" >>"$HOME/dialogs"; }',
        "set -E",
        "trap 'unexpected_failure \"$LINENO\"' ERR",
        *lines,
        *start,
        'wait "$PROGRESS_WINDOW_PID"',
        "echo alive",
    )


@pytest.mark.parametrize(
    ("broken", "start"),
    [
        ("swiftc() { return 1; }", ("progress_start",)),
        # A command that fails while the build runs: with `set -E` it would run the installer's ERR trap.
        ("swiftc() { command sleep 1; return 1; }; sleep() { return 1; }", START_DIRECTLY),
    ],
    ids=["compile-fails", "step-fails-during-build"],
)
def test_a_window_that_cannot_be_built_does_not_stop_the_install(
    tmp_path: Path, broken: str, start: tuple[str, ...]
) -> None:
    result = _window_call(tmp_path, broken, start=start)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[-1] == "alive"
    assert "could not be built; the install goes on without it" in result.stdout
    assert not (tmp_path / "home" / "dialogs").exists()
    assert _status(tmp_path / "home" / STATUS_FILE)["state"] == "running"


#: A stand-in compiler whose "binary" records how it was started.
FAKE_SWIFTC = r"""swiftc() {
  local out=""
  while [[ $# -gt 0 ]]; do
    [[ "$1" != -o ]] || out="$2"
    shift
  done
  printf '#!/bin/bash\nprintf "%%s\\n" "$@" >"$HOME/window-args"\n' >"$out"
  chmod +x "$out"
}"""


@pytest.mark.parametrize(
    ("language", "extra"),
    [("en", []), ("ar", ["-AppleTextDirection", "YES", "-NSForceRightToLeftWritingDirection", "YES"])],
)
def test_the_window_is_started_with_the_status_file(tmp_path: Path, language: str, extra: list[str]) -> None:
    result = _window_call(tmp_path, FAKE_SWIFTC, f"UI_LANGUAGE={language}")
    assert result.returncode == 0, result.stdout + result.stderr
    status = str(tmp_path / "home" / STATUS_FILE)
    assert (tmp_path / "home" / "window-args").read_text().splitlines() == [status, *extra]
    assert (tmp_path / "home" / STATUS_FILE).with_name("Mordred Installer").is_file()


@pytest.mark.parametrize("window", [True, False], ids=["window", "no-window"])
def test_a_download_shows_in_the_window_instead_of_notifications(tmp_path: Path, window: bool) -> None:
    _fake_hf(
        tmp_path,
        'dest="${@: -1}"; mkdir -p "$dest"; head -c 2097152 /dev/zero >"$dest/a"; sleep 0.5; '
        'echo "{}" >"$dest/config.json"',
    )
    result = _progress_call(
        tmp_path,
        'MORDRED_HOME="$HOME/mordred"',
        _FAST_POLL,
        "DIALOGS=1",
        'osascript() { echo "$2" >>"$HOME/notifications"; cat >/dev/null; }',
        "PROGRESS_STEPS=(smallModel); PROGRESS_STEP=smallModel",
        f"PROGRESS_WINDOW_PID={'$$' if window else ''}",
        'download_model "$SMALL_MODEL_REPO" "$SMALL_MODEL_REVISION" 4',
    )
    assert result.returncode == 0, result.stderr
    assert re.fullmatch(r"\d+ of about 4 MB \(\d+%\)", str(_status(tmp_path / "home" / "status.json")["detail"]))
    assert (tmp_path / "home" / "notifications").exists() is not window


@pytest.mark.parametrize(
    ("failure", "status", "state"),
    [("", 0, "done"), ('run_setup() { fail "Touch ID was not confirmed"; }', 1, "failed")],
    ids=["success", "failure"],
)
def test_the_install_job_ends_its_status(tmp_path: Path, failure: str, status: int, state: str) -> None:
    result = _reinstall_call(tmp_path, failure)
    assert result.returncode == status, result.stdout + result.stderr
    written = _status(tmp_path / "home" / STATUS_FILE)
    assert written["state"] == state
    assert written["step_total"] == 9
    if state == "done":
        assert written["permille"] == 1000
    else:
        assert written["step_line"] == "Step 8 of 9: Setting up keys and encryption"
        assert written["message"] == "Touch ID was not confirmed"
