"""Tests for :func:`hermes_mordred._core._audit_support.append_profile_audit`."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred._core import _audit_support
from hermes_mordred._core._audit_support import append_profile_audit
from tests.test_audit_factory import clean_shared_writer_registry  # noqa: F401 - pytest fixture

_LOGGER = logging.getLogger("tests.append_profile_audit")


class _RecordingWriter:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def append(self, entry: Mapping[str, Any]) -> None:
        self.entries.append(dict(entry))


def test_writes_to_the_profile_audit_log_of_the_given_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    writer = _RecordingWriter()
    paths: list[Path] = []

    def build(path: Path) -> _RecordingWriter:
        paths.append(path)
        return writer

    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    append_profile_audit({"event": "x.y"}, logger=_LOGGER, home=lambda: tmp_path)
    assert paths == [tmp_path / "mordred" / "audit.log"]
    assert writer.entries == [{"event": "x.y"}]


def test_default_home_is_hermes_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from hermes_mordred._core import _home

    paths: list[Path] = []

    def build(path: Path) -> _RecordingWriter:
        paths.append(path)
        return _RecordingWriter()

    monkeypatch.setattr(_home, "hermes_home", lambda: tmp_path)
    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    append_profile_audit({"event": "x.y"}, logger=_LOGGER)
    assert paths == [tmp_path / "mordred" / "audit.log"]


def test_home_is_resolved_at_call_time(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[str] = []
    monkeypatch.setattr(_audit_support, "build_audit_writer", lambda path: _RecordingWriter())

    def home() -> Path:
        calls.append("home")
        return tmp_path

    append_profile_audit({"event": "a"}, logger=_LOGGER, home=home)
    append_profile_audit({"event": "b"}, logger=_LOGGER, home=home)
    assert calls == ["home", "home"]


@pytest.mark.parametrize("stage", ["home", "build", "append"])
def test_never_raises_and_logs_only_the_class_name_at_the_given_level(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path, stage: str
) -> None:
    def home() -> Path:
        if stage == "home":
            raise RuntimeError("HOME-SECRET")
        return tmp_path

    class _BrokenWriter:
        def append(self, entry: Mapping[str, Any]) -> None:
            raise OSError("APPEND-SECRET")

    def build(path: Path) -> Any:
        if stage == "build":
            raise PermissionError("BUILD-SECRET")
        return _BrokenWriter()

    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    with caplog.at_level(logging.DEBUG, logger=_LOGGER.name):
        append_profile_audit(
            {"event": "x"}, logger=_LOGGER, home=home, level=logging.WARNING, message="probe failed (%s)"
        )
    records = [r for r in caplog.records if r.name == _LOGGER.name]
    if stage == "append":
        # safe_audit_append swallows and reports a failing writer itself.
        assert [r.levelno for r in records] == [logging.ERROR]
        return
    expected = {"home": "RuntimeError", "build": "PermissionError"}[stage]
    assert [(r.levelno, r.getMessage()) for r in records] == [(logging.WARNING, f"probe failed ({expected})")]
    assert "SECRET" not in caplog.text


def test_default_level_is_debug(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def build(path: Path) -> Any:
        raise OSError("disk")

    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    with caplog.at_level(logging.DEBUG, logger=_LOGGER.name):
        append_profile_audit({"event": "x"}, logger=_LOGGER, home=lambda: Path("/nonexistent"))
    assert [(r.levelno, r.getMessage()) for r in caplog.records if r.name == _LOGGER.name] == [
        (logging.DEBUG, "audit append failed (OSError)")
    ]


def test_level_none_is_silent(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def build(path: Path) -> Any:
        raise OSError("disk")

    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    with caplog.at_level(logging.DEBUG, logger=_LOGGER.name):
        append_profile_audit({"event": "x"}, logger=_LOGGER, home=lambda: Path("/nonexistent"), level=None)
    assert [r for r in caplog.records if r.name == _LOGGER.name] == []


def test_base_exception_still_propagates(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class _Refusal(BaseException):
        pass

    def build(path: Path) -> Any:
        raise _Refusal

    monkeypatch.setattr(_audit_support, "build_audit_writer", build)
    with pytest.raises(_Refusal):
        append_profile_audit({"event": "x"}, logger=_LOGGER, home=lambda: tmp_path)


def test_real_shared_writer_appends_ndjson(tmp_path: Path, clean_shared_writer_registry: None) -> None:  # noqa: F811
    home = tmp_path / "home"
    (home / "mordred").mkdir(parents=True)
    append_profile_audit({"event": "profile.audit.probe", "count": 1}, logger=_LOGGER, home=lambda: home)
    lines = (home / "mordred" / "audit.log").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["event"] for line in lines] == ["profile.audit.probe"]
