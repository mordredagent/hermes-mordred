"""The Mac installer's progress window (``packaging/macos/progress/MordredProgress.swift``).

The installer writes the status file the window shows (``progress_*`` in ``scripts/install-standalone.sh``,
tested in ``tests/test_install_standalone.py``); these tests keep the two sides in step and check that the
window still compiles.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-standalone.sh"
WINDOW = ROOT / "packaging" / "macos" / "progress" / "MordredProgress.swift"
EN_STRINGS = ROOT / "src" / "mordred_hermes" / "i18n" / "strings" / "en.json"


def _written_status(tmp_path: Path) -> dict[str, object]:
    """A status file as the installer writes it, mid-install."""
    body = "\n".join(INSTALLER.read_text().splitlines()[:-1])  # everything but the final `main`
    script = tmp_path / "functions.sh"
    script.write_text(
        body
        + "\n"
        + "\n".join(
            [
                "defaults() { :; }",
                'PROGRESS_FILE="$HOME/status.json"',
                "PROGRESS_STEPS=(hermes smallModel); PROGRESS_STEP=smallModel",
                'progress_sub 40 "440 of about 1100 MB (40%)"',
            ]
        )
        + "\n"
    )
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": os.environ.get("PATH", ""), "LANG": "C", "MORDRED_PROGRESS_WINDOW": "0"}
    result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr
    loaded = json.loads((home / "status.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_the_window_reads_what_the_installer_writes(tmp_path: Path) -> None:
    match = re.search(r"enum CodingKeys: String, CodingKey \{\s*case ([^\n]+)", WINDOW.read_text())
    assert match
    read = {key.strip() for key in match.group(1).split(",")}
    written = _written_status(tmp_path)
    assert read <= set(written)
    assert written["state"] == "running"
    assert written["permille"] == (14 * 1000 + 14 * 40 * 10) // 28


def test_the_window_has_no_words_of_its_own() -> None:
    source = re.sub(r"//[^\n]*", "", WINDOW.read_text())  # comments may quote the status file
    assert "NSLocalizedString" not in source
    assert not re.search(r"\b(?:progress|installer|button)\.[a-z][A-Za-z]+\b", source)
    # The only literal texts are the status file's keys and values, symbol names and the usage line.
    literals = set(re.findall(r'"((?:[^"\\]|\\.)*)"', source))
    assert literals <= {
        "running",
        "done",
        "failed",
        "{time}",
        "w",
        "q",
        "",
        "com.apple.Console",
        "arrow.down.circle.fill",
        "usage: Mordred Installer STATUS_FILE\\n",
    }


def test_every_progress_text_is_shown_by_the_installer() -> None:
    strings = json.loads(EN_STRINGS.read_text(encoding="utf-8"))
    script = INSTALLER.read_text()
    for key in strings.get("progress", {}):
        assert f"msg progress.{key} " in script, key


@pytest.mark.skipif(
    sys.platform != "darwin" or shutil.which("swiftc") is None, reason="macOS with Apple's Command Line Tools"
)
def test_the_window_compiles() -> None:
    result = subprocess.run(
        ["swiftc", "-typecheck", "-swift-version", "5", str(WINDOW)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if "xcode-select" in result.stderr or "license" in result.stderr:
        pytest.skip(f"the Swift compiler is not usable here: {result.stderr.strip()[:200]}")
    assert result.returncode == 0, result.stderr
