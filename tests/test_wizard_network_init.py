"""Tests for ``hermes mordred network init`` -- on-demand network privacy setup.

Contract:
- ``collect_network_answers`` always asks the privacy-path question first,
  then only the prompts the selected route needs (``clearnet``: nothing more;
  ``tor``: Tor binary/port; ``vpn``: provider plus that provider's settings).
  Every prompt seeds its default from the existing ``plugins.mordred_network``
  section, and every setting a route does NOT ask about is preserved from that
  section (or the static safe default), never blanked.
- The Mullvad secret never lands in :class:`NetworkAnswers` (env-var REFERENCE
  only) and is redacted from the transient inputs object's repr.
- A blank Mullvad answer KEEPS the existing secret (re-run safe) rather than
  stripping the ``.env`` line; only ``--clear-mullvad`` removes it.
- ``run_init`` merges (never whole-replaces) ``plugins.mordred_network`` so
  unrelated user fields survive, routes the secret to the env writer, and the
  relay/killswitch indirection to the credentials writer.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from hermes_mordred.wizard import network_cli as nc
from hermes_mordred.wizard._network_init import (
    _MULLVAD_ACCOUNT_DESCRIPTION,
    _MULLVAD_KILLSWITCH_DESCRIPTION,
    _MULLVAD_RELAY_DESCRIPTION,
    _NETWORK_PATH_DESCRIPTIONS,
    _TOR_BINARY_DESCRIPTION,
    _TOR_SOCKS_PORT_DESCRIPTION,
)
from hermes_mordred.wizard.credentials_writer import JSONCredentialsWriter
from hermes_mordred.wizard.env_file_writer import DotEnvFileWriter
from hermes_mordred.wizard.network_cli import (
    _VALID_PATHS,
    NetworkAnswers,
    _init_summary,
    _persist_network,
    collect_network_answers,
    handle_init,
    network_answers_from_args,
    run_init,
)

from ._helpers import _writer


@pytest.fixture(params=["host", "windows-path-admission"])
def _network_path_admission(request, monkeypatch):
    """Run persistence cases with Windows path admission on any host.

    Only the adapter's structural dispatch is modeled. Its validator is real;
    PolicyWriter and the env/credential consumers keep their host backends.
    Native checked filesystem acceptance lives in test_wizard_config_native_windows.
    """
    if request.param == "windows-path-admission":
        from types import SimpleNamespace

        from hermes_mordred.wizard import policy_writer

        monkeypatch.setattr(
            nc,
            "_policy_writer",
            SimpleNamespace(_windows=lambda: True, _canonical_paths=policy_writer._canonical_paths),
        )


# --------------------------------------------------------------------------- #
# Test doubles                                                                #
# --------------------------------------------------------------------------- #


@dataclass
class _ScriptedPromptIO:
    """Pops a pre-recorded answer per call; records (kind, label, default).

    ``help_by_label`` captures the inline ``descriptions`` (choice) or the
    ``description`` help line (text/bool/password) passed alongside each prompt.
    Imported by the Windows config test modules.
    """

    answers: list[object]
    seen: list[tuple[str, str, object]] = field(default_factory=list)
    help_by_label: dict[str, object] = field(default_factory=dict)

    def _pop(self, kind: str, label: str, default: object, help_text: object = None) -> object:
        if not self.answers:
            raise AssertionError(f"_ScriptedPromptIO ran out of answers at {kind}({label!r})")
        a = self.answers.pop(0)
        self.seen.append((kind, label, default))
        self.help_by_label[label] = help_text
        return a

    def ask_choice(
        self,
        label: str,
        choices: Sequence[str],
        default: str,
        *,
        descriptions: Mapping[str, str] | None = None,
    ) -> str:
        return str(self._pop("choice", label, default, descriptions))

    def ask_text(self, label: str, default: str = "", *, description: str | None = None) -> str:
        return str(self._pop("text", label, default, description))

    def ask_bool(self, label: str, default: bool, *, description: str | None = None) -> bool:
        return bool(self._pop("bool", label, default, description))

    def ask_password(self, label: str, default: str = "", *, description: str | None = None) -> str:
        return str(self._pop("password", label, default, description))


@dataclass
class _DefaultEchoPromptIO:
    """Returns the supplied default for every prompt (simulates pressing Enter)."""

    def ask_choice(
        self,
        label: str,
        choices: Sequence[str],
        default: str,
        *,
        descriptions: Mapping[str, str] | None = None,
    ) -> str:
        return default

    def ask_text(self, label: str, default: str = "", *, description: str | None = None) -> str:
        return default

    def ask_bool(self, label: str, default: bool, *, description: str | None = None) -> bool:
        return default

    def ask_password(self, label: str, default: str = "", *, description: str | None = None) -> str:
        return default


class _SpyEnvFileWriter:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, str, str]] = []

    def upsert(self, path: Path, *, key: str, value: str) -> None:
        self.calls.append((path, key, value))


class _SpyCredentialsWriter:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, str, str, bool]] = []

    def write_network(
        self,
        path: Path,
        *,
        mullvad_account_id_env: str,
        mullvad_relay_country: str,
        mullvad_killswitch: bool,
    ) -> None:
        self.calls.append((path, mullvad_account_id_env, mullvad_relay_country, mullvad_killswitch))


# Per-route scripted answers, in prompt order: exactly what that route consumes.
_ANSWERS_CLEARNET: list[object] = ["clearnet"]
_ANSWERS_TOR: list[object] = ["tor", "/usr/bin/tor", "9150"]
# path, VPN provider, mullvad secret (blank = keep current), relay country, killswitch.
_ANSWERS_VPN_MULLVAD: list[object] = ["vpn", "mullvad", "MULL-secret-99", "jp", True]
_ANSWERS_VPN_WIREGUARD: list[object] = ["vpn", "wireguard", "/etc/wireguard/wg0.conf"]
_ANSWERS_VPN_CUSTOM: list[object] = [
    "vpn",
    "custom",
    "expressvpn connect",
    "expressvpn disconnect",
    "expressvpn status",
]
_ACCOUNT_LABEL = "Mullvad account number (blank = keep current; stored in ~/.hermes/.env)"
_ACCOUNT_ENV = "MORDRED_MULLVAD_ACCOUNT"


def _creds(home: Path) -> Path:
    return home / "mordred" / "credentials" / "network.json"


def _run_init(home: Path, prompts: Any, env_writer: Any, credentials_writer: Any) -> int:
    return run_init(
        prompt_io=prompts,
        policy_writer=_writer(home),
        env_writer=env_writer,
        credentials_writer=credentials_writer,
        env_path=home / ".env",
        credentials_path=_creds(home),
    )


def _plugins(home: Path) -> dict[str, Any]:
    return YAML(typ="safe", pure=True).load((home / "config.yaml").read_text(encoding="utf-8"))["plugins"]


def _na(path: str = "tor", killswitch: bool = True, **kw: Any) -> NetworkAnswers:
    return NetworkAnswers(
        default_network_path=path,
        tor_binary_path="/usr/bin/tor",
        tor_socks_port=9150,
        mullvad_account_id_env=_ACCOUNT_ENV,
        mullvad_relay_country="jp",
        mullvad_killswitch=killswitch,
        **kw,
    )


def _flag_args(**kw: Any) -> argparse.Namespace:
    base = dict(path=None, tor_binary=None, tor_socks_port=None, mullvad_relay=None, mullvad_killswitch=None)
    return argparse.Namespace(**{**base, **kw})


# --------------------------------------------------------------------------- #
# collect_network_answers / network_answers_from_args                         #
# --------------------------------------------------------------------------- #


class TestCollectNetworkAnswers:
    @pytest.mark.parametrize(
        ("answers", "expected", "section", "forbidden"),
        [
            (_ANSWERS_CLEARNET, {"default_network_path": "clearnet"}, {}, ["Tor", "VPN", "Mullvad"]),
            (
                _ANSWERS_TOR,
                {"default_network_path": "tor", "tor_binary_path": "/usr/bin/tor", "tor_socks_port": 9150},
                {},
                ["VPN", "Mullvad"],
            ),
            (
                _ANSWERS_VPN_MULLVAD,
                {
                    "default_network_path": "vpn",
                    "mullvad_account_id_env": _ACCOUNT_ENV,
                    "mullvad_relay_country": "jp",
                    "mullvad_killswitch": True,
                },
                {"vpn_provider": "mullvad"},
                ["Tor"],
            ),
            (
                _ANSWERS_VPN_WIREGUARD,
                {"vpn_provider": "wireguard", "wireguard_config_path": "/etc/wireguard/wg0.conf"},
                {"vpn_provider": "wireguard", "wireguard_config_path": "/etc/wireguard/wg0.conf"},
                ["Tor", "Mullvad"],
            ),
            (
                _ANSWERS_VPN_CUSTOM,
                {
                    "vpn_provider": "custom",
                    "custom_up_cmd": ("expressvpn", "connect"),
                    "custom_down_cmd": ("expressvpn", "disconnect"),
                    "custom_health_cmd": ("expressvpn", "status"),
                },
                {"custom_up_cmd": ["expressvpn", "connect"]},  # persisted as YAML lists
                ["Tor", "Mullvad"],
            ),
        ],
        ids=["clearnet", "tor", "vpn-mullvad", "vpn-wireguard", "vpn-custom"],
    )
    def test_route_asks_only_its_own_prompts(self, answers, expected, section, forbidden) -> None:
        prompts = _ScriptedPromptIO(answers=list(answers))
        na = collect_network_answers(prompts).network_answers
        assert prompts.answers == [], "the route's answer list must be fully consumed"
        labels = [label for _, label, _ in prompts.seen]
        assert len(labels) == len(answers)
        assert not [label for label in labels for word in forbidden if word in label]
        if "VPN provider" in labels:
            assert labels.index("VPN provider") == 1, "provider is asked before any provider setting"
        assert {name: getattr(na, name) for name in expected} == expected
        rendered = na.to_config_yaml_section()
        assert {key: rendered[key] for key in section} == section
        if na.vpn_provider == "mullvad":
            assert "wireguard_config_path" not in rendered and "custom_up_cmd" not in rendered

    @pytest.mark.parametrize(
        "port", ["not-a-port", "70000", "65535"], ids=["malformed", "out-of-range", "control-overflow"]
    )
    def test_invalid_tor_socks_port_falls_back_to_default(self, port: str) -> None:
        # SOCKS 65535 is also invalid: the control port needs the following port.
        prompts = _ScriptedPromptIO(answers=["tor", "/usr/bin/tor", port])
        assert collect_network_answers(prompts).network_answers.tor_socks_port == 9050

    @pytest.mark.parametrize("country,expected", [("unitedstates", "auto"), ("JP", "jp")])
    def test_relay_country_is_normalized(self, country: str, expected: str) -> None:
        prompts = _ScriptedPromptIO(answers=["vpn", "mullvad", "", country, False])
        assert collect_network_answers(prompts).network_answers.mullvad_relay_country == expected

    def test_prompt_secret_false_skips_password_prompt(self) -> None:
        prompts = _ScriptedPromptIO(answers=["vpn", "mullvad", "auto", False])
        inputs = collect_network_answers(prompts, prompt_secret=False)
        assert inputs._mullvad_account_secret == ""
        kinds = [k for k, _, _ in prompts.seen]
        assert "password" not in kinds and len(kinds) == 4

    def test_every_prompt_carries_an_explanation(self) -> None:
        """Each prompt explains what it does and which route it applies to.

        Prompts are route-gated, so four runs on one ``PromptIO`` accumulate
        help text for every prompt that exists.
        """
        prompts = _ScriptedPromptIO(answers=[])
        for answers in (_ANSWERS_TOR, _ANSWERS_VPN_MULLVAD, _ANSWERS_VPN_WIREGUARD, _ANSWERS_VPN_CUSTOM):
            prompts.answers = list(answers)
            collect_network_answers(prompts)
        help_by_label = prompts.help_by_label
        assert all("Phase" not in label for _, label, _ in prompts.seen)
        for desc in (_TOR_BINARY_DESCRIPTION, _TOR_SOCKS_PORT_DESCRIPTION):
            assert "Tor route only" in desc
        for desc in (_MULLVAD_ACCOUNT_DESCRIPTION, _MULLVAD_RELAY_DESCRIPTION, _MULLVAD_KILLSWITCH_DESCRIPTION):
            assert "VPN route only" in desc
        # The label already says "Mullvad account number"; the help must not repeat it.
        assert "account number" not in _MULLVAD_ACCOUNT_DESCRIPTION.lower()

        # Parity with the source of truth: a route added to _VALID_PATHS without
        # a description would render bare in the dialog.
        assert help_by_label["Network privacy path"] == _NETWORK_PATH_DESCRIPTIONS
        assert set(_NETWORK_PATH_DESCRIPTIONS) == set(_VALID_PATHS)
        assert help_by_label["Tor binary path"] == _TOR_BINARY_DESCRIPTION
        assert help_by_label["Tor SOCKS port"] == _TOR_SOCKS_PORT_DESCRIPTION
        assert help_by_label[_ACCOUNT_LABEL] == _MULLVAD_ACCOUNT_DESCRIPTION
        assert help_by_label["Mullvad relay country (`auto` or 2-letter code)"] == _MULLVAD_RELAY_DESCRIPTION
        assert help_by_label["Mullvad killswitch (lockdown-mode)"] == _MULLVAD_KILLSWITCH_DESCRIPTION
        assert all(help_by_label.values()), f"a network-init prompt has no explanation: {help_by_label}"

    def test_secret_never_reaches_answers_or_repr(self) -> None:
        """Tracebacks, --showlocals and debuggers call repr on the inputs object."""
        prompts = _ScriptedPromptIO(answers=["vpn", "mullvad", "DO-NOT-LEAK-XYZ", "auto", True])
        inputs = collect_network_answers(prompts)
        na = inputs.network_answers
        assert "DO-NOT-LEAK-XYZ" not in [getattr(na, f.name) for f in dataclasses.fields(na)]
        assert inputs._mullvad_account_secret == "DO-NOT-LEAK-XYZ"
        assert "DO-NOT-LEAK-XYZ" not in repr(inputs)
        assert "DO-NOT-LEAK-XYZ" not in str(inputs)

    @pytest.mark.parametrize(
        ("answers", "existing", "expected"),
        [
            (
                _ANSWERS_CLEARNET,
                {
                    "tor_binary_path": "/opt/tor",
                    "tor_socks_port": 9150,
                    "vpn_provider": "wireguard",
                    "wireguard_config_path": "/etc/wg.conf",
                    "mullvad_relay_country": "se",
                    "mullvad_killswitch": True,
                },
                {
                    "default_network_path": "clearnet",
                    "tor_binary_path": "/opt/tor",
                    "tor_socks_port": 9150,
                    "vpn_provider": "wireguard",
                    "wireguard_config_path": "/etc/wg.conf",
                    "mullvad_relay_country": "se",
                    "mullvad_killswitch": True,
                },
            ),
            (
                _ANSWERS_TOR,
                {
                    "default_path": "tor",
                    "vpn_provider": "custom",
                    "custom_up_cmd": ["expressvpnctl", "connect"],
                    "custom_down_cmd": ["expressvpnctl", "disconnect"],
                    "custom_health_cmd": ["expressvpnctl", "status"],
                },
                {
                    "default_network_path": "tor",
                    "vpn_provider": "custom",
                    "custom_up_cmd": ("expressvpnctl", "connect"),
                    "custom_down_cmd": ("expressvpnctl", "disconnect"),
                    "custom_health_cmd": ("expressvpnctl", "status"),
                },
            ),
        ],
        ids=["clearnet-keeps-tor-and-vpn", "tor-keeps-custom-vpn"],
    )
    def test_rerun_on_another_route_preserves_unasked_settings(self, answers, existing, expected) -> None:
        prompts = _ScriptedPromptIO(answers=list(answers))
        na = collect_network_answers(prompts, existing=existing).network_answers
        assert {name: getattr(na, name) for name in expected} == expected
        assert prompts.answers == []

    @pytest.mark.parametrize(
        "build",
        [
            lambda existing: collect_network_answers(_DefaultEchoPromptIO(), existing=existing).network_answers,
            lambda existing: network_answers_from_args(_flag_args(), existing=existing or {}).network_answers,
        ],
        ids=["enter-on-every-prompt", "no-flags"],
    )
    @pytest.mark.parametrize(
        ("existing", "expected"),
        [
            (
                {
                    "default_path": "vpn",
                    "vpn_provider": "mullvad",
                    "tor_binary_path": "/opt/tor/bin/tor",
                    "tor_socks_port": 19050,
                    "mullvad_relay_country": "se",
                    "mullvad_killswitch": True,
                },
                ("vpn", "/opt/tor/bin/tor", 19050, "se", True),
            ),
            (None, ("clearnet", "tor", 9050, "auto", False)),
            # A hand-edited quoted "false" must not flip the killswitch on (bool("false") would).
            ({"mullvad_killswitch": "false"}, ("clearnet", "tor", 9050, "auto", False)),
        ],
        ids=["existing", "safe-defaults", "string-false-killswitch"],
    )
    def test_unasked_values_seed_from_existing_config(self, build, existing, expected) -> None:
        na = build(existing)
        assert (
            na.default_network_path,
            na.tor_binary_path,
            na.tor_socks_port,
            na.mullvad_relay_country,
            na.mullvad_killswitch,
        ) == expected

    def test_answers_from_flags_never_take_the_secret(self) -> None:
        """The Mullvad secret is never a flag (it would leak via ps / shell history)."""
        args = _flag_args(
            path="tor", tor_binary="/usr/bin/tor", tor_socks_port=9150, mullvad_relay="jp", mullvad_killswitch=True
        )
        inputs = network_answers_from_args(args, existing={})
        assert inputs.network_answers == _na("tor", killswitch=True)
        assert inputs._mullvad_account_secret == ""

    def test_flag_port_and_relay_are_coerced(self) -> None:
        args = _flag_args(path="clearnet", tor_socks_port=70000, mullvad_relay="unitedstates")
        na = network_answers_from_args(args, existing={}).network_answers
        assert na.tor_socks_port == 9050
        assert na.mullvad_relay_country == "auto"

    def test_to_config_yaml_section_shape(self) -> None:
        assert _na("vpn").to_config_yaml_section() == {
            "default_path": "vpn",
            "tor_binary_path": "/usr/bin/tor",
            "tor_socks_port": 9150,
            "mullvad_account_id_env": _ACCOUNT_ENV,
            "mullvad_relay_country": "jp",
            "mullvad_killswitch": True,
            "vpn_provider": "mullvad",
        }


# --------------------------------------------------------------------------- #
# Post-init summary                                                           #
# --------------------------------------------------------------------------- #


_CUSTOM = dict(
    vpn_provider="custom",
    custom_up_cmd=("expressvpnctl", "connect", "smart"),
    custom_down_cmd=("expressvpnctl", "disconnect"),
    custom_health_cmd=("expressvpnctl", "get", "connectionstate"),
)


@pytest.mark.parametrize(
    ("na", "written", "cleared", "installed", "present", "absent"),
    [
        (_na("tor"), False, False, True, ["tor", "/usr/bin/tor", "9150"], ["mullvad"]),
        (_na("vpn"), True, False, True, ["jp", "enabled", "stored"], ["tor binary", "tor socks port"]),
        (
            _na("clearnet", killswitch=False),
            False,
            False,
            True,
            ["clearnet", "no anonymising layer"],
            ["tor binary", "mullvad"],
        ),
        # --clear-mullvad is route-independent: the confirmation must surface even
        # where no other Mullvad line is shown, or the clear would be silent.
        (_na("vpn"), False, True, True, ["cleared"], []),
        (_na("clearnet"), False, True, True, ["cleared"], []),
        (
            _na("vpn", vpn_provider="wireguard", wireguard_config_path="/etc/wireguard/wg0.conf"),
            False,
            True,
            True,
            ["cleared"],
            [],
        ),
        (
            _na("vpn", **_CUSTOM),
            False,
            False,
            True,
            ["custom", "expressvpnctl connect smart", "expressvpnctl disconnect", "expressvpnctl get connectionstate"],
            ["mullvad", "[warning]"],
        ),
        # Missing dependencies of the selected route produce install guidance.
        (_na("tor"), False, False, False, ["tor is not available yet", "--tor-binary"], []),
        (_na("vpn"), False, False, False, ["mullvad cli is not available yet", "mullvad account login"], []),
        (
            _na("vpn", vpn_provider="custom", custom_up_cmd=("expressvpnctl", "connect", "smart")),
            False,
            False,
            False,
            ["expressvpnctl", "[warning]", "is not available yet"],
            ["mullvad"],
        ),
    ],
    ids=[
        "tor",
        "vpn",
        "clearnet",
        "cleared-vpn",
        "cleared-clearnet",
        "cleared-wireguard",
        "custom",
        "tor-missing",
        "mullvad-missing",
        "custom-missing",
    ],
)
def test_init_summary_shows_only_the_selected_route(monkeypatch, na, written, cleared, installed, present, absent):
    resolved = "/usr/local/bin/dependency" if installed else None
    monkeypatch.setattr("hermes_mordred.network.guidance.shutil.which", lambda _name: resolved)
    if not installed:
        monkeypatch.setattr("pathlib.Path.exists", lambda _self: False)
    out = _init_summary(na, secret_written=written, secret_cleared=cleared).lower()
    assert [text for text in present if text not in out] == []
    assert [text for text in absent if text in out] == []


# --------------------------------------------------------------------------- #
# run_init / handle_init persistence                                          #
# --------------------------------------------------------------------------- #


@pytest.mark.usefixtures("_network_path_admission")
class TestRunInitPersistence:
    def test_merges_section_routes_secret_and_prints_summary(self, tmp_path: Path, capsys) -> None:
        (tmp_path / "config.yaml").write_text(
            "plugins:\n"
            "  mordred_privacy_check:\n    policy: strict\n"
            "  mordred_network:\n    default_path: tor\n    custom_user_field: keep-me\n",
            encoding="utf-8",
        )
        env_w, cred_w = _SpyEnvFileWriter(), _SpyCredentialsWriter()
        assert _run_init(tmp_path, _ScriptedPromptIO(list(_ANSWERS_VPN_MULLVAD)), env_w, cred_w) == 0
        assert env_w.calls == [(tmp_path / ".env", _ACCOUNT_ENV, "MULL-secret-99")]
        assert cred_w.calls == [(_creds(tmp_path), _ACCOUNT_ENV, "jp", True)]

        plugins = _plugins(tmp_path)
        assert plugins["mordred_privacy_check"]["policy"] == "strict"
        assert "mordred" in plugins["enabled"]
        # Unasked Tor keys fall back to the safe static defaults; the user's
        # hand-added field survives the merge.
        assert plugins["mordred_network"] == {
            "default_path": "vpn",
            "custom_user_field": "keep-me",
            "tor_binary_path": "tor",
            "tor_socks_port": 9050,
            "mullvad_account_id_env": _ACCOUNT_ENV,
            "mullvad_relay_country": "jp",
            "mullvad_killswitch": True,
            "vpn_provider": "mullvad",
        }
        out = capsys.readouterr().out
        assert "vpn" in out and "jp" in out and "stored" in out.lower()
        assert "MULL-secret-99" not in out

    def test_blank_secret_keeps_existing_env_line(self, tmp_path: Path) -> None:
        """A blank Mullvad answer must not call the env writer (it would wipe the line)."""
        env_path = tmp_path / ".env"
        env_path.write_text(f"{_ACCOUNT_ENV}=OLD-SECRET-KEEP\n", encoding="utf-8")
        cred_w = _SpyCredentialsWriter()
        prompts = _ScriptedPromptIO(answers=["vpn", "mullvad", "", "auto", False])
        assert _run_init(tmp_path, prompts, DotEnvFileWriter(), cred_w) == 0
        assert env_path.read_text(encoding="utf-8") == f"{_ACCOUNT_ENV}=OLD-SECRET-KEEP\n"
        assert cred_w.calls == [(_creds(tmp_path), _ACCOUNT_ENV, "auto", False)]
        assert _plugins(tmp_path)["mordred_network"]["default_path"] == "vpn"

    def test_enter_on_every_prompt_keeps_existing_values(self, tmp_path: Path) -> None:
        (tmp_path / "config.yaml").write_text(
            "plugins:\n"
            "  mordred_network:\n"
            "    default_path: tor\n"
            "    tor_binary_path: /opt/tor/bin/tor\n"
            "    tor_socks_port: 19050\n"
            "    mullvad_relay_country: se\n"
            "    mullvad_killswitch: true\n",
            encoding="utf-8",
        )
        env_w, cred_w = _SpyEnvFileWriter(), _SpyCredentialsWriter()
        assert _run_init(tmp_path, _DefaultEchoPromptIO(), env_w, cred_w) == 0
        assert env_w.calls == []
        assert cred_w.calls == [(_creds(tmp_path), _ACCOUNT_ENV, "se", True)]
        plugins = _plugins(tmp_path)
        assert "mordred" in plugins["enabled"]
        section = plugins["mordred_network"]
        assert (section["default_path"], section["tor_binary_path"], section["tor_socks_port"]) == (
            "tor",
            "/opt/tor/bin/tor",
            19050,
        )
        assert (section["mullvad_relay_country"], section["mullvad_killswitch"]) == ("se", True)

    def test_clear_mullvad_strips_only_the_secret_line(self, tmp_path: Path, capsys) -> None:
        env_path = tmp_path / ".env"
        env_path.write_text(f"{_ACCOUNT_ENV}=OLD\nOTHER=keep\n", encoding="utf-8")
        rc = _persist_network(
            network_answers_from_args(_flag_args(path="clearnet"), existing={}),
            policy_writer=_writer(tmp_path),
            env_writer=DotEnvFileWriter(),
            credentials_writer=JSONCredentialsWriter(),
            env_path=env_path,
            credentials_path=_creds(tmp_path),
            clear_mullvad=True,
        )
        assert rc == 0
        assert "cleared" in capsys.readouterr().out.lower()
        assert env_path.read_text(encoding="utf-8") == "OTHER=keep\n"

    @pytest.mark.parametrize("clear", [False, True])
    def test_omitted_paths_follow_policy_writer_home(self, tmp_path, monkeypatch, clear):
        from hermes_mordred._private_fs import open_private_directory

        selected = tmp_path / "selected home 日本語"
        other = tmp_path / "import-time home"
        monkeypatch.setattr(nc, "HERMES_BASE", other)
        with open_private_directory(selected, create=True) as directory, directory.transaction() as transaction:
            transaction.create_bytes(".env", b"OTHER=keep\nMORDRED_MULLVAD_ACCOUNT=old\n")
        prompts = _ScriptedPromptIO(
            ["vpn", "mullvad", "jp", True] if clear else ["vpn", "mullvad", "new-secret", "jp", True]
        )
        rc = run_init(
            prompt_io=prompts,
            policy_writer=_writer(selected),
            env_writer=DotEnvFileWriter(),
            credentials_writer=JSONCredentialsWriter(),
            clear_mullvad=clear,
        )
        assert rc == 0
        assert (selected / ".env").read_bytes() == (
            b"OTHER=keep\n" if clear else b"OTHER=keep\nMORDRED_MULLVAD_ACCOUNT=new-secret\n"
        )
        assert json.loads(_creds(selected).read_bytes())["mullvad"]["relay_country"] == "jp"
        assert not other.exists()

    @pytest.mark.parametrize(
        "writer_name,method,message",
        [
            ("policy_writer", "merge_mordred_sections", "disk full"),
            ("env_writer", "upsert", "permission denied"),
            ("credentials_writer", "write_network", "read-only filesystem"),
        ],
    )
    def test_writer_failure_reports_to_stderr_with_rc_1(
        self, tmp_path: Path, monkeypatch, capsys, writer_name: str, method: str, message: str
    ) -> None:
        """A disk-write failure is ``error:`` + exit 1, never a traceback."""
        writers = {
            "policy_writer": _writer(tmp_path),
            "env_writer": _SpyEnvFileWriter(),
            "credentials_writer": _SpyCredentialsWriter(),
        }

        def _boom(*args: object, **kwargs: object) -> None:
            raise OSError(message)

        monkeypatch.setattr(writers[writer_name], method, _boom)
        prompts = _ScriptedPromptIO(answers=list(_ANSWERS_VPN_MULLVAD))
        assert run_init(prompt_io=prompts, **writers) == 1  # type: ignore[arg-type]
        captured = capsys.readouterr()
        assert message in captured.err
        if writer_name == "policy_writer":
            assert captured.out == ""


def test_explicit_paths_reach_writers_under_posix_admission(tmp_path, monkeypatch):
    """Model only POSIX adapter admission; host storage guards stay real."""
    from types import SimpleNamespace

    from hermes_mordred.wizard import policy_writer

    monkeypatch.setattr(
        nc, "_policy_writer", SimpleNamespace(_windows=lambda: False, _canonical_paths=policy_writer._canonical_paths)
    )
    env_w, cred_w = _SpyEnvFileWriter(), _SpyCredentialsWriter()
    env_path = tmp_path / "custom.env"
    credentials_path = tmp_path / "credentials" / "custom-network.json"
    rc = run_init(
        prompt_io=_ScriptedPromptIO(list(_ANSWERS_VPN_MULLVAD)),
        policy_writer=_writer(tmp_path),
        env_writer=env_w,
        credentials_writer=cred_w,
        env_path=env_path,
        credentials_path=credentials_path,
    )
    assert rc == 0
    assert env_w.calls == [(env_path, _ACCOUNT_ENV, "MULL-secret-99")]
    assert cred_w.calls == [(credentials_path, _ACCOUNT_ENV, "jp", True)]
    assert "default_path: vpn" in (tmp_path / "config.yaml").read_text(encoding="utf-8")


@pytest.mark.usefixtures("_network_path_admission")
class TestHandleInit:
    def _ns(self, tmp_path: Path, **kw: Any) -> argparse.Namespace:
        return _flag_args(
            **{"non_interactive": True, "clear_mullvad": False, **kw}, config_path=tmp_path / "config.yaml"
        )

    @pytest.mark.parametrize(
        ("path", "clear", "env_after"),
        [("tor", False, f"{_ACCOUNT_ENV}=KEEP\n"), ("clearnet", True, "")],
        ids=["keeps-secret", "clear-mullvad"],
    )
    def test_non_interactive_is_flag_driven(self, monkeypatch, tmp_path: Path, path, clear, env_after) -> None:
        """No prompt; the secret is unchanged unless ``--clear-mullvad`` removes it."""
        monkeypatch.setattr(nc, "HERMES_BASE", tmp_path)
        monkeypatch.setattr(nc, "PromptToolkitIO", lambda: pytest.fail("non-interactive init prompted"))
        (tmp_path / ".env").write_text(f"{_ACCOUNT_ENV}=KEEP\n", encoding="utf-8")
        assert handle_init(self._ns(tmp_path, path=path, clear_mullvad=clear)) == 0
        assert _plugins(tmp_path)["mordred_network"]["default_path"] == path
        assert (tmp_path / ".env").read_text(encoding="utf-8") == env_after

    def test_non_interactive_write_failure_reports_to_stderr(self, monkeypatch, tmp_path: Path, capsys) -> None:
        def _boom(self: object, sections: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(nc.PolicyWriter, "merge_mordred_sections", _boom)
        assert handle_init(self._ns(tmp_path, path="tor")) == 1
        assert "disk full" in capsys.readouterr().err

    def test_interactive_path_persists_and_prints(self, monkeypatch, tmp_path: Path, capsys) -> None:
        """Production wiring: real writers, scripted prompts, paths from a patched HERMES_BASE."""
        scripted = _ScriptedPromptIO(answers=["vpn", "mullvad", "MULL-xyz", "jp", True])
        monkeypatch.setattr(nc, "PromptToolkitIO", lambda: scripted)
        monkeypatch.setattr(nc, "HERMES_BASE", tmp_path)
        assert handle_init(argparse.Namespace(non_interactive=False, config_path=tmp_path / "config.yaml")) == 0
        assert _plugins(tmp_path)["mordred_network"]["default_path"] == "vpn"
        assert f"{_ACCOUNT_ENV}=MULL-xyz" in (tmp_path / ".env").read_text(encoding="utf-8")
        assert _creds(tmp_path).exists()
        assert "default path" in capsys.readouterr().out.lower()
