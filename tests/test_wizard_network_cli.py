"""Tests for ``hermes mordred network {use,status}``.

- ``network use <path>`` writes ``plugins.mordred_network.default_path`` into
  ``config.yaml`` for registration-time activation in the next Hermes process.
  If a runtime singleton is already registered, :func:`api.use` confirms a
  same-route no-op or refuses a conflicting frozen route with restart guidance.
  Live in-session switching is deliberately unsupported because provider
  clients snapshot their transport when the process starts.
- ``network status`` prints in-process runtime status if available, else the
  configured-but-not-active disk state.
"""

from __future__ import annotations

import json
import os
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from hermes_mordred.network import api
from hermes_mordred.network._exceptions import BringupFailed, PathSwitchRequiresRestart
from hermes_mordred.wizard import cli, network_cli


class _FakeRuntime:
    def __init__(self, active_path: str = "clearnet", ready: bool = False, dropped: bool = False) -> None:
        self.use_calls: list[str] = []
        self.use_raises: BaseException | None = None
        self._active_path = active_path
        self._ready = ready
        self.dropped = dropped

    def use(self, path: str) -> None:
        self.use_calls.append(path)
        if self.use_raises is not None:
            raise self.use_raises
        self._active_path = path
        self._ready = True

    def status(self) -> Any:
        from hermes_mordred.network.api import NetworkStatus

        return NetworkStatus(active_path=self._active_path, ready=self._ready, last_health=True)

    def health(self) -> bool:
        return True

    def stop(self) -> None:
        pass

    def is_dropped(self) -> bool:
        return self.dropped


@pytest.fixture(autouse=True)
def _reset_api() -> Any:
    api.reset_runtime_for_tests()
    yield
    api.reset_runtime_for_tests()


def _live(**kw: Any) -> _FakeRuntime:
    rt = _FakeRuntime(**kw)
    api.set_runtime(rt)
    return rt


def _plugins(config: Path) -> dict[str, Any]:
    return YAML(typ="safe", pure=True).load(config.read_text(encoding="utf-8"))["plugins"]


# --------------------------------------------------------------------------- #
# network use                                                                 #
# --------------------------------------------------------------------------- #


class TestNetworkUse:
    @pytest.mark.parametrize("path", ["tor", "vpn"])
    def test_live_runtime_switches_through_api_use(self, tmp_path: Path, capsys, path: str) -> None:
        rt = _live()
        config = tmp_path / "config.yaml"
        config.write_text("plugins:\n  mordred_privacy_check:\n    policy: strict\n", encoding="utf-8")
        assert cli._handle_network_use(Namespace(path=path, config_path=config)) == 0
        assert rt.use_calls == [path]
        assert path in capsys.readouterr().out.lower()
        # A missing network section is created without touching other plugins.
        plugins = _plugins(config)
        assert plugins["mordred_network"] == {"default_path": path}
        assert plugins["mordred_privacy_check"]["policy"] == "strict"

    def test_conflicting_frozen_route_is_saved_and_prints_restart_guidance(self, tmp_path: Path, capsys) -> None:
        rt = _live()
        rt.use_raises = PathSwitchRequiresRestart("Restart Hermes to apply the saved route.")
        config = tmp_path / "config.yaml"
        assert cli._handle_network_use(Namespace(path="vpn", config_path=config)) != 0
        assert "restart hermes" in capsys.readouterr().err.lower()
        assert "default_path: vpn" in config.read_text(encoding="utf-8")

    def test_bringup_failure_reports_to_stderr(self, tmp_path: Path, capsys) -> None:
        _live().use_raises = BringupFailed("tor timeout")
        assert network_cli.handle_use(Namespace(path="tor", config_path=tmp_path / "config.yaml")) == 1
        assert "tor timeout" in capsys.readouterr().err

    def test_write_failure_reports_to_stderr_with_rc_1(self, tmp_path: Path, monkeypatch, capsys) -> None:
        def _boom(config_path: Path, default_path: str) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(network_cli, "_write_default_path_to_config", _boom)
        assert network_cli.handle_use(Namespace(path="tor", config_path=tmp_path / "config.yaml")) == 1
        captured = capsys.readouterr()
        assert "disk full" in captured.err
        assert captured.out == ""

    def test_use_merges_and_never_clobbers_other_settings(self, tmp_path: Path) -> None:
        """Regression: repeated ``use`` must keep other plugins and Tor/Mullvad sub-fields."""
        config = tmp_path / "config.yaml"
        config.write_text(
            "plugins:\n"
            "  mordred_privacy_check:\n    policy: strict\n"
            "  mordred_llm_guard:\n    harness_primary: codex\n"
            "  mordred_network:\n"
            "    tor_binary_path: /opt/tor/bin/tor\n"
            "    tor_socks_port: 19050\n"
            "    mullvad_account_id_env: MORDRED_MULLVAD_ACCOUNT\n"
            "    mullvad_relay_country: jp\n",
            encoding="utf-8",
        )
        assert cli._handle_network_use(Namespace(path="tor", config_path=config)) == 0
        assert _plugins(config)["mordred_network"]["default_path"] == "tor"
        assert cli._handle_network_use(Namespace(path="clearnet", config_path=config)) == 0

        plugins = _plugins(config)
        assert plugins["mordred_privacy_check"]["policy"] == "strict"
        assert plugins["mordred_llm_guard"]["harness_primary"] == "codex"
        assert "mordred" in plugins["enabled"]
        assert plugins["mordred_network"] == {
            "default_path": "clearnet",
            "tor_binary_path": "/opt/tor/bin/tor",
            "tor_socks_port": 19050,
            "mullvad_account_id_env": "MORDRED_MULLVAD_ACCOUNT",
            "mullvad_relay_country": "jp",
        }
        assert not config.with_name(config.name + ".tmp").exists()

    def test_no_runtime_writes_disk_only_and_returns_zero(self, tmp_path: Path, capsys) -> None:
        config = tmp_path / "config.yaml"
        assert cli._handle_network_use(Namespace(path="tor", config_path=config)) == 0
        assert config.exists()
        out = capsys.readouterr().out
        # The change applies on the next session, not the running process.
        assert "next" in out.lower() and "session" in out.lower()
        assert "tor" in out and "'tor'" not in out

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("tor", ["Tor is not available yet", "brew install tor", "--tor-binary"]),
            ("vpn", ["Mullvad CLI is not available yet", "mullvad account login", "network init --path vpn"]),
        ],
    )
    def test_no_runtime_missing_dependency_prints_install_guidance(
        self, tmp_path: Path, capsys, monkeypatch, path: str, expected: list[str]
    ) -> None:
        monkeypatch.setattr("hermes_mordred.network.guidance.shutil.which", lambda _name: None)
        if path == "vpn":
            monkeypatch.setattr("pathlib.Path.exists", lambda _self: False)
        assert cli._handle_network_use(Namespace(path=path, config_path=tmp_path / "config.yaml")) == 0
        out = capsys.readouterr().out
        assert [text for text in expected if text not in out] == []

    def test_dependency_warning_is_styled_yellow_on_a_tty(self, tmp_path: Path, monkeypatch, capsys) -> None:
        # The advisory follows the route-set success lines on stdout, as a warning.
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.setattr(network_cli, "_runtime_registered", lambda: False)
        monkeypatch.setattr(
            network_cli, "_dependency_warning_for_configured_path", lambda *a, **k: "tor is not installed"
        )
        assert network_cli.handle_use(Namespace(config_path=tmp_path / "config.yaml", path="tor")) == 0
        out = capsys.readouterr().out
        assert "tor is not installed" in out
        assert "\033[33m" in out

    @pytest.mark.parametrize("forced", [True, False], ids=["force-color", "off-tty"])
    def test_unknown_path_error(self, monkeypatch, capsys, forced: bool) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        if forced:
            monkeypatch.setenv("FORCE_COLOR", "1")
        else:
            monkeypatch.delenv("FORCE_COLOR", raising=False)
        assert network_cli.handle_use(Namespace(path="bogus")) == 2
        err = capsys.readouterr().err
        if forced:
            assert "\033[31m" in err and "unknown network path" in err
        else:
            # Off a tty the output stays byte-identical to a plain `error:` print.
            assert err.startswith("error: unknown network path")
            assert "\033" not in err


def test_wireguard_dependency_warning_does_not_name_mullvad(monkeypatch, tmp_path: Path) -> None:
    """A non-Mullvad VPN user must not be told to install Mullvad."""
    from hermes_mordred.network import guidance

    monkeypatch.setattr("hermes_mordred.network.guidance.shutil.which", lambda _name: None)
    warning = guidance.dependency_warning(
        "vpn", vpn_provider="wireguard", wireguard_config_path=str(tmp_path / "missing.conf")
    )
    assert warning is not None
    assert "Mullvad" not in warning


# --------------------------------------------------------------------------- #
# network status                                                              #
# --------------------------------------------------------------------------- #


class TestNetworkStatus:
    @pytest.mark.parametrize("dropped", [False, True])
    def test_live_runtime_status(self, tmp_path: Path, capsys, dropped: bool) -> None:
        _live(active_path="tor", ready=True, dropped=dropped)
        assert network_cli.handle_status(Namespace(config_path=tmp_path / "config.yaml")) == 0
        out = capsys.readouterr().out
        assert "tor" in out.lower() and "ready" in out.lower() and "'tor'" not in out
        assert ("drop" in out.lower() and "restart hermes" in out.lower()) is dropped

        assert network_cli.handle_status(Namespace(config_path=tmp_path / "config.yaml", json=True)) == 0
        body = json.loads(capsys.readouterr().out)
        assert (body["live"], body["active_path"], body["ready"], body["dropped"]) == (True, "tor", True, dropped)

    @pytest.mark.parametrize(
        ("config", "expected"),
        [("plugins:\n  mordred_network:\n    default_path: vpn\n", "vpn"), (None, "clearnet")],
        ids=["configured", "missing-config"],
    )
    def test_no_runtime_falls_back_to_disk(self, tmp_path: Path, capsys, config: str | None, expected: str) -> None:
        path = tmp_path / "config.yaml"
        if config is not None:
            path.write_text(config, encoding="utf-8")
        assert cli._handle_network_status(Namespace(config_path=path)) == 0
        out = capsys.readouterr().out
        assert expected in out.lower() and f"'{expected}'" not in out
        assert "not active" in out.lower() or "configured" in out.lower()

        assert network_cli.handle_status(Namespace(config_path=path, json=True)) == 0
        assert json.loads(capsys.readouterr().out) == {"live": False, "configured_path": expected}

    @pytest.mark.parametrize(
        "config",
        [
            "plugins: [\n  TOP-SECRET-SENTINEL: {",
            "plugins:\n  mordred_network:\n    default_path: TOP-SECRET-SENTINEL\n",
        ],
        ids=["malformed-yaml", "invalid-path"],
    )
    def test_damaged_config_is_unavailable_not_the_clearnet_default(
        self, tmp_path: Path, config: str, capsys, caplog
    ) -> None:
        path = tmp_path / "config.yaml"
        path.write_text(config, encoding="utf-8")

        assert network_cli.handle_status(Namespace(config_path=path)) == 0
        text = capsys.readouterr().out
        assert text == "configured default_path = unavailable  (configuration could not be safely read)\n"

        assert network_cli.handle_status(Namespace(config_path=path, json=True)) == 0
        output = capsys.readouterr().out
        assert json.loads(output) == {"live": False, "configured_path": "unavailable"}
        assert "TOP-SECRET-SENTINEL" not in text + output + caplog.text

    def test_status_json_flag_is_wired(self) -> None:
        import argparse

        parser = argparse.ArgumentParser(prog="hermes-mordred")
        cli._setup_subparser(parser)
        assert parser.parse_args(["network", "status", "--json"]).json is True


# --------------------------------------------------------------------------- #
# Invalid configuration refuses before any runtime switch or secret write     #
# --------------------------------------------------------------------------- #


class TestInvalidConfiguration:
    @pytest.fixture
    def protected_files(self, tmp_path: Path, monkeypatch) -> dict[Path, bytes]:
        files = {
            tmp_path / "config.yaml": b"plugins: {}\n",
            tmp_path / ".env": b"MORDRED_MULLVAD_ACCOUNT=KEEP-SECRET\n",
            tmp_path / "mordred" / "credentials" / "network.json": b'{"existing": true}\n',
        }
        for path, contents in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        monkeypatch.setattr(network_cli, "HERMES_BASE", tmp_path)

        def never(*args: object, **kwargs: object) -> None:
            pytest.fail("invalid config must refuse before switching runtime or writing secrets/credentials")

        monkeypatch.setattr(network_cli.api, "use", never)
        monkeypatch.setattr(network_cli, "_runtime_registered", lambda: True)
        monkeypatch.setattr(network_cli.DotEnvFileWriter, "upsert", never)
        monkeypatch.setattr(network_cli.JSONCredentialsWriter, "write_network", never)
        return files

    def _invoke(self, command: str, tmp_path: Path) -> int:
        args = Namespace(path="tor", config_path=tmp_path / "config.yaml", non_interactive=True, clear_mullvad=True)
        return network_cli.handle_use(args) if command == "use" else network_cli.handle_init(args)

    @staticmethod
    def _assert_refused(capsys, protected_files: dict[Path, bytes], leaked: str) -> None:
        captured = capsys.readouterr()
        assert "invalid" in captured.err.lower() and "config" in captured.err.lower()
        assert captured.out == ""
        assert "SENTINEL" not in leaked.upper() + captured.err.upper()
        assert {path: path.read_bytes() for path in protected_files} == protected_files

    @pytest.mark.skipif(os.name == "nt", reason="generic YAML writer; checked Windows validation has separate coverage")
    @pytest.mark.parametrize("command", ["use", "init"])
    def test_malformed_yaml_refuses_without_leaking_or_changing_files(
        self, command: str, tmp_path: Path, protected_files, capsys, caplog
    ) -> None:
        config = tmp_path / "config.yaml"
        protected_files[config] = b"plugins: [\n  TOP-SECRET-SENTINEL: {"
        config.write_bytes(protected_files[config])
        assert self._invoke(command, tmp_path) == 1
        self._assert_refused(capsys, protected_files, caplog.text)

    @pytest.mark.parametrize("command", ["use", "init"])
    def test_checked_validation_refuses_without_leaking_or_changing_files(
        self, command: str, tmp_path: Path, protected_files, monkeypatch, capsys
    ) -> None:
        from hermes_mordred.wizard.policy_writer import PolicyWriter

        def reject(self: object, sections: object) -> None:
            raise ValueError("canonical config validation: TOP-SECRET-SENTINEL")

        monkeypatch.setattr(PolicyWriter, "merge_mordred_sections", reject)
        assert self._invoke(command, tmp_path) == 1
        self._assert_refused(capsys, protected_files, "")

    @pytest.mark.parametrize("command", ["use", "init"])
    def test_unexpected_writer_failure_propagates(
        self, command: str, tmp_path: Path, protected_files, monkeypatch
    ) -> None:
        from hermes_mordred.wizard.policy_writer import PolicyWriter

        def bug(self: object, sections: object) -> None:
            raise RuntimeError("unexpected writer bug")

        monkeypatch.setattr(PolicyWriter, "merge_mordred_sections", bug)
        with pytest.raises(RuntimeError, match="unexpected writer bug"):
            self._invoke(command, tmp_path)
        assert {path: path.read_bytes() for path in protected_files} == protected_files

    @pytest.mark.parametrize(
        "data",
        [b"plugins:\n", b"plugins:\n  mordred_network:\n"],
        ids=["blank-plugins", "blank-section"],
    )
    def test_blank_keys_seed_init_as_unconfigured(self, data: bytes, tmp_path: Path) -> None:
        config = tmp_path / "config.yaml"
        config.write_bytes(data)
        assert network_cli._read_network_seed(config) == {}

    def test_advisory_read_collapses_every_parser_failure(self, tmp_path: Path) -> None:
        config = tmp_path / "config.yaml"
        config.write_bytes(b"a: !!bool TOP-SECRET-SENTINEL\n")
        assert network_cli._read_existing_network_section(config) == {}

    @pytest.mark.parametrize(
        "data",
        [
            b"plugins: [\n  TOP-SECRET-SENTINEL: {",
            b"- TOP-SECRET-SENTINEL\n",
            b"plugins: [TOP-SECRET-SENTINEL]\n",
            b"plugins:\n  mordred_network: TOP-SECRET-SENTINEL\n",
            b"a: !!bool TOP-SECRET-SENTINEL\n",
            b"[" * 3000 + b"]" * 3000,
        ],
        ids=[
            "malformed-yaml",
            "non-mapping-root",
            "non-mapping-plugins",
            "non-mapping-section",
            "keyerror",
            "too-deep",
        ],
    )
    def test_interactive_init_refuses_unreadable_seed_before_prompting(
        self, data: bytes, tmp_path: Path, protected_files, capsys, caplog
    ) -> None:
        from hermes_mordred.wizard.policy_writer import PolicyWriter

        class NoPrompts:
            def __getattr__(self, name: str) -> Any:
                pytest.fail(f"an unreadable seed must refuse before prompting ({name})")

        config = tmp_path / "config.yaml"
        protected_files[config] = data
        config.write_bytes(data)
        mordred = tmp_path / "mordred"
        rc = network_cli.run_init(
            prompt_io=NoPrompts(),  # type: ignore[arg-type]
            policy_writer=PolicyWriter(config, mordred / "policy.json", mordred),
            env_writer=network_cli.DotEnvFileWriter(),
            credentials_writer=network_cli.JSONCredentialsWriter(),
        )
        assert rc == 1
        captured = capsys.readouterr()
        assert "invalid or unavailable network configuration" in captured.err
        assert captured.out == ""
        assert "TOP-SECRET-SENTINEL" not in captured.err + caplog.text
        assert {path: path.read_bytes() for path in protected_files} == protected_files
