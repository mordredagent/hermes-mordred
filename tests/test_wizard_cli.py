"""Wizard CLI parser, dispatch, and standalone entry-point contracts.

Exercise flag defaults and refusals, native-helper adapters, graceful command
failures, and top-level discovery through the public parser and dispatcher.
Also covers the CLI's shared plumbing: terminal styling (``wizard._term``) and
the lazy production-default seams (``wizard._defaults``).
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import inspect
import io
import os
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.wizard import _defaults, _term, keyvault_native_cli, register, status_cli
from hermes_mordred.wizard._prompt_io import NonInteractiveAbort
from hermes_mordred.wizard.cli import _setup_subparser, dispatch, main

_ABSENT = object()


class _CapturingContext:
    """Records the single ``register_cli_command`` invocation."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def register_cli_command(
        self,
        name: str,
        help: str,
        setup_fn: Callable[[argparse.ArgumentParser], None],
        handler_fn: Callable[[argparse.Namespace], Any] | None = None,
        description: str = "",
    ) -> None:
        self.calls.append({"name": name, "help": help, "setup_fn": setup_fn, "description": description})


def _build_parser() -> argparse.ArgumentParser:
    """Build an isolated ``hermes mordred`` parser the same way Hermes would."""
    root = argparse.ArgumentParser(prog="hermes")
    sub = root.add_subparsers(dest="command")
    plugin_parser = sub.add_parser("mordred")
    _setup_subparser(plugin_parser)
    return root


def _raising(exc: BaseException) -> Callable[[argparse.Namespace], int]:
    def _handler(args: argparse.Namespace) -> int:
        raise exc

    return _handler


def test_register_calls_register_cli_command_once() -> None:
    ctx = _CapturingContext()
    register(ctx)
    assert len(ctx.calls) == 1
    call = ctx.calls[0]
    assert call["name"] == "mordred"
    assert "Mordred privacy layer" in call["help"]
    assert call["setup_fn"] is _setup_subparser
    assert call["description"]  # non-empty description for `--help` discoverability


class TestSubcommandTree:
    """Every documented subcommand must be reachable via ``argparse``."""

    @pytest.mark.parametrize(
        "argv",
        [
            "install some-skill",
            "network use tor",
            "network use vpn",
            "network use clearnet",
            "network status",
            "policy show",
            "policy explain skill-id",
            "policy dry-run /tmp/SKILL.md",
            "policy reload",
            "audit grep policy.strict",
            "audit decrypt --date 2026-05-10",
            "audit purge --before 2026-01-01",
            "keyvault list",
            "keyvault verify-digest",
            "keyvault export --output /tmp/keyvault-backup.mrkv",
            "keyvault recover --blob /tmp/x",
            "plugins list",
        ],
    )
    def test_argv_parses_and_wires_a_handler(self, argv: str) -> None:
        ns = _build_parser().parse_args(["mordred", *argv.split()])
        assert hasattr(ns, "func"), f"set_defaults(func=...) missing for {argv!r}"

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            ("upgrade --reset --non-interactive", {"reset": True, "non_interactive": True}),
            *((f"upgrade --audit-merge {c}", {"audit_merge": c}) for c in ("skip", "append-all", "abort")),
            *(
                (f"upgrade --policy-conflict {c}", {"policy_conflict": c})
                for c in ("keep-existing", "overwrite", "abort")
            ),
            (
                "network init --non-interactive --path tor --clear-mullvad --no-mullvad-killswitch"
                " --tor-socks-port 9150",
                {
                    "non_interactive": True,
                    "path": "tor",
                    "clear_mullvad": True,
                    "mullvad_killswitch": False,
                    "tor_socks_port": 9150,
                },
            ),
            ("audit tail -n 5", {"lines": 5}),
            (
                "vault migrate /tmp/.env /tmp/config.yaml --root /tmp/vault",
                {"source": ["/tmp/.env", "/tmp/config.yaml"], "root": "/tmp/vault"},
            ),
            ("keyvault init", {"store_seed_for_hd": True}),
            ("keyvault init --store-seed-for-hd", {"store_seed_for_hd": True}),
            ("keyvault init --paper-only", {"store_seed_for_hd": False}),
            # configure reads one shared dest; the deprecated skip flag is a no-op
            # and must not leave a separate Namespace attribute behind.
            ("configure", {"with_hermes_setup": False, "skip_hermes_setup": _ABSENT}),
            ("configure --with-hermes-setup", {"with_hermes_setup": True, "skip_hermes_setup": _ABSENT}),
            ("configure --skip-hermes-setup", {"with_hermes_setup": False, "skip_hermes_setup": _ABSENT}),
            # configure --non-interactive is flag-driven (like network init).
            (
                "configure --non-interactive --policy strict --harness codex --cloud-allowlist anthropic",
                {"policy": "strict", "harness": "codex", "cloud_allowlist": "anthropic"},
            ),
        ],
    )
    def test_flags_map_to_handler_arguments(self, argv: str, expected: dict[str, object]) -> None:
        ns = _build_parser().parse_args(["mordred", *argv.split()])
        assert callable(ns.func)
        for attr, value in expected.items():
            if value is _ABSENT:
                assert not hasattr(ns, attr)
            else:
                assert getattr(ns, attr) == value

    @pytest.mark.parametrize(
        "argv",
        [
            # Mutually exclusive: both must error rather than silently pick a winner.
            "configure --with-hermes-setup --skip-hermes-setup",
            "upgrade --audit-merge bogus",
            # Native helper installers never take unattended use.
            "keyvault enable-se --unattended",
            "keyvault enable-tpm --unattended",
        ],
    )
    def test_invalid_argv_is_a_usage_error(self, argv: str) -> None:
        with pytest.raises(SystemExit) as exc:
            _build_parser().parse_args(["mordred", *argv.split()])
        assert exc.value.code == 2


class TestDispatch:
    def test_missing_func_raises_systemexit(self) -> None:
        with pytest.raises(SystemExit):
            dispatch(argparse.Namespace())

    @pytest.mark.parametrize("exc", [KeyboardInterrupt, EOFError], ids=["ctrl-c", "ctrl-d"])
    def test_prompt_interrupt_prints_aborted_and_returns_130(
        self, capsys: pytest.CaptureFixture[str], exc: type[BaseException]
    ) -> None:
        """^C / ^D at a prompt aborts cleanly instead of dumping a traceback; the
        prompt layer re-raises on purpose and every handler funnels through dispatch."""
        assert dispatch(argparse.Namespace(func=_raising(exc()))) == 130  # 128 + SIGINT
        captured = capsys.readouterr()
        assert "Aborted." in captured.err
        assert captured.out == ""

    def test_non_interactive_abort_prints_error_and_returns_2(self, capsys: pytest.CaptureFixture[str]) -> None:
        abort = NonInteractiveAbort("--non-interactive set but prompt required: 'Passphrase'")
        assert dispatch(argparse.Namespace(func=_raising(abort))) == 2
        assert capsys.readouterr().err.startswith("error:")

    @pytest.mark.parametrize("missing", ["argon2", "cryptography", "blake3", "argon2.low_level"])
    def test_missing_keyvault_stack_becomes_install_hint(
        self, capsys: pytest.CaptureFixture[str], missing: str
    ) -> None:
        """A minimal install (no ``[keyvault]`` extra) once died with a raw
        ``No module named 'argon2'`` traceback inside ``vault status``."""
        exc = ModuleNotFoundError(f"No module named {missing!r}", name=missing)
        assert dispatch(argparse.Namespace(func=_raising(exc))) == 1
        err = capsys.readouterr().err
        assert err.startswith("error:")
        assert "hermes-mordred[keyvault]" in err
        assert missing.partition(".")[0] in err

    @pytest.mark.parametrize(
        "exc",
        [
            ModuleNotFoundError("No module named 'numpy'", name="numpy"),
            # Hand-raised, no ``name``: must not be misclassified as missing crypto.
            ModuleNotFoundError("mystery import failure"),
        ],
        ids=["unrelated", "nameless"],
    )
    def test_other_module_not_found_propagates(self, exc: ModuleNotFoundError) -> None:
        with pytest.raises(ModuleNotFoundError) as raised:
            dispatch(argparse.Namespace(func=_raising(exc)))
        assert raised.value is exc


class TestMainStandaloneEntry:
    """`hermes-mordred` console-script entry (Codex P1 workaround for Hermes 0.11)."""

    def test_help_exits_cleanly(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        for needle in (
            "configure",
            "upgrade",
            "--no-color",
            "policy",
            "Quickstart",
            "hermes-mordred configure",
            "hermes-mordred status",
            "encryption",
            "--version",
        ):
            assert needle in out

    def test_no_args_prints_friendly_help(self, capsys: pytest.CaptureFixture[str]) -> None:
        # Bare `hermes-mordred` is a discovery moment, not an error.
        assert main([]) == 0
        out = capsys.readouterr().out
        assert "Quickstart" in out
        assert "configure" in out

    def test_no_color_flag_applies_with_a_subcommand(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The flag must take effect before dispatch so the command's renderer sees NO_COLOR.
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setattr(status_cli, "cli_status", lambda args: 0)
        assert main(["--no-color", "status"]) == 0
        assert os.environ.get("NO_COLOR") == "1"

    def test_unknown_subcommand_argparse_exits_cleanly(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["bogus-subcommand"])
        assert exc.value.code == 2
        assert "invalid choice" in capsys.readouterr().err

    @pytest.mark.parametrize("integrated", [False, True], ids=["standalone", "hermes"])
    def test_version_prints_and_exits_zero(self, integrated: bool, capsys: pytest.CaptureFixture[str]) -> None:
        from hermes_mordred.__about__ import __version__

        with pytest.raises(SystemExit) as excinfo:
            if integrated:
                _build_parser().parse_args(["mordred", "--version"])
            else:
                main(["--version"])
        assert excinfo.value.code == 0
        output = capsys.readouterr()
        prog = "hermes mordred" if integrated else "hermes-mordred"
        assert output.out == f"{prog} {__version__}\n"
        assert output.err == ""

    def test_integrated_help_lists_version(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as excinfo:
            _build_parser().parse_args(["mordred", "--help"])
        assert excinfo.value.code == 0
        assert "--version" in capsys.readouterr().out


@pytest.mark.parametrize("helper", ["se", "tpm"])
class TestNativeHelperWiring:
    """Both native helper installers expose install-dir, never unattended use."""

    @pytest.mark.parametrize("install_dir", [None, "/tmp/bin"], ids=["default", "explicit"])
    def test_adapter_forwards_install_dir(
        self, monkeypatch: pytest.MonkeyPatch, helper: str, install_dir: str | None
    ) -> None:
        captured: dict[str, Any] = {}
        monkeypatch.setattr(keyvault_native_cli, f"enable_{helper}", lambda **kw: (captured.update(kw), 0)[-1])
        argv = ["mordred", "keyvault", f"enable-{helper}"]
        if install_dir is not None:
            argv.extend(["--install-dir", install_dir])
        ns = _build_parser().parse_args(argv)
        assert getattr(keyvault_native_cli, f"cli_enable_{helper}")(ns) == 0
        assert captured["install_dir"] == (Path(install_dir) if install_dir is not None else None)
        assert "unattended" not in captured

    def test_dispatch_routes_handler_to_native_cli(self, monkeypatch: pytest.MonkeyPatch, helper: str) -> None:
        # The parser's handler must import the post-split native module and propagate its return code.
        seen: list[argparse.Namespace] = []
        monkeypatch.setattr(keyvault_native_cli, f"cli_enable_{helper}", lambda args: (seen.append(args), 7)[-1])
        ns = _build_parser().parse_args(["mordred", "keyvault", f"enable-{helper}"])
        assert dispatch(ns) == 7
        assert seen == [ns]


# --- wizard._term -- the single TTY / NO_COLOR / FORCE_COLOR gate and styling ---
class _FakeStream:
    """Minimal stand-in for a stdout/stderr stream with controllable tty + encoding."""

    def __init__(self, *, tty: bool, encoding: str | None = "utf-8") -> None:
        self._tty = tty
        self.encoding = encoding

    def isatty(self) -> bool:
        return self._tty


class TestTerm:
    @pytest.mark.parametrize(
        ("stream", "env", "expected"),
        [
            pytest.param(_FakeStream(tty=False), {}, False, id="not-a-tty"),
            pytest.param(_FakeStream(tty=True), {}, True, id="tty"),
            pytest.param(_FakeStream(tty=True), {"NO_COLOR": "1"}, False, id="no-color"),
            # https://no-color.org -- presence disables, regardless of value.
            pytest.param(_FakeStream(tty=True), {"NO_COLOR": ""}, False, id="no-color-empty"),
            pytest.param(_FakeStream(tty=False), {"FORCE_COLOR": "1"}, True, id="force-color"),
            pytest.param(_FakeStream(tty=False), {"FORCE_COLOR": "0"}, False, id="force-color-zero"),
            pytest.param(_FakeStream(tty=True), {"TERM": "dumb"}, False, id="term-dumb"),
            # Fail-safe to plain output when both are set.
            pytest.param(_FakeStream(tty=True), {"NO_COLOR": "1", "FORCE_COLOR": "1"}, False, id="no-color-wins"),
            pytest.param(object(), {}, False, id="no-isatty"),
        ],
    )
    def test_should_color(self, stream: object, env: dict[str, str], expected: bool) -> None:
        assert _term.should_color(stream, env=env) is expected

    @pytest.mark.parametrize("helper", ["success", "error", "warn", "hint", "bold", "heading"])
    def test_string_helpers_are_byte_identical_when_disabled(self, helper: str) -> None:
        assert getattr(_term, helper)("text", enabled=False) == "text"

    @pytest.mark.parametrize("name", ["on", "off", "paused"])
    def test_glyph_ascii_fallback(self, name: str) -> None:
        assert _term.glyph(name, ascii_only=True).isascii()

    @pytest.mark.parametrize(
        ("stream", "expected"),
        [
            (_FakeStream(tty=True, encoding="UTF-8"), True),
            (_FakeStream(tty=True, encoding="ascii"), False),
            (_FakeStream(tty=True, encoding=None), False),
            (object(), False),
        ],
        ids=["utf8", "ascii", "no-encoding", "no-attribute"],
    )
    def test_supports_unicode(self, stream: object, expected: bool) -> None:
        assert _term.supports_unicode(stream) is expected

    @pytest.mark.parametrize(
        ("emit", "prefix"), [(_term.emit_error, "error: boom"), (_term.emit_warn, "warning: boom")]
    )
    def test_emit_writes_plain_prefix_to_non_tty(self, emit: Callable[..., None], prefix: str) -> None:
        buf = io.StringIO()  # not a tty -> no colour
        emit("boom", stream=buf, env={})
        assert buf.getvalue().startswith(prefix)
        assert "\033" not in buf.getvalue()

    def test_emit_error_colours_when_forced(self) -> None:
        buf = io.StringIO()
        _term.emit_error("boom", stream=buf, env={"FORCE_COLOR": "1"})
        assert buf.getvalue().startswith("\033[")
        assert "\033[0m boom" in buf.getvalue()

    def test_emit_note_defaults_to_stderr(self, capsys: pytest.CaptureFixture[str]) -> None:
        # A note is a diagnostic: stdout stays reserved for primary command output.
        _term.emit_note("fyi", env={})
        captured = capsys.readouterr()
        assert captured.err.startswith("note: fyi")
        assert "\033" not in captured.err
        assert captured.out == ""


# --- wizard._defaults -- lazy production defaults ---
class TestLazyProductionDefaults:
    @pytest.mark.parametrize(
        ("resolver", "module", "cls", "helper"),
        [
            ("resolve_backend", "hermes_mordred.keyvault._seckey_backend", "_SecKeyBackend", None),
            ("resolve_store", "hermes_mordred.keyvault._anchor_keychain", "KeychainAnchorStore", None),
            (
                "resolve_store",
                "hermes_mordred.keyvault._anchor_keychain",
                "HelperAnchorStore",
                "/x/hermes-mordred-sekey",
            ),
            ("resolve_prompt_io", "hermes_mordred.wizard.configure", "PromptToolkitIO", None),
        ],
        ids=["backend", "keychain-store", "helper-owned-store", "prompt-io"],
    )
    def test_none_builds_the_production_class_at_call_time(
        self, monkeypatch: pytest.MonkeyPatch, resolver: str, module: str, cls: str, helper: str | None
    ) -> None:
        """Resolved at *call* time, so a monkeypatched class in the source module
        is honoured (the import happens inside the function, not at module import)."""
        from hermes_mordred.keyvault import _seckey_helper

        class _Fake:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr(_seckey_helper, "find_sekey_helper", lambda: helper)
        monkeypatch.setattr(f"{module}.{cls}", _Fake)
        assert isinstance(getattr(_defaults, resolver)(None), _Fake)

    def test_defaults_imports_without_heavy_stacks(self) -> None:
        """Importing ``_defaults`` must not require the ``[keyvault]`` extra.
        Checked in a subprocess: blocking in-process would race copies other tests imported."""
        script = textwrap.dedent(
            """
            import sys

            class _Blocker:
                BLOCKED = ("cryptography", "blake3", "argon2", "prompt_toolkit")

                def find_spec(self, name, path=None, target=None):
                    if name.split(".")[0] in self.BLOCKED:
                        raise ModuleNotFoundError(f"No module named {name!r} (blocked by test)")
                    return None

            sys.meta_path.insert(0, _Blocker())

            import hermes_mordred.wizard._defaults  # noqa: F401
            """
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, check=False)
        assert proc.returncode == 0, f"_defaults needs a heavy stack at import time:\n{proc.stderr}"


class TestLazyHandlers:
    """The ``_handle_*`` delegates built by ``_lazy_handler`` resolve, keep their names, and stay lazy."""

    @staticmethod
    def _lazy_targets() -> dict[str, tuple[str, str]]:
        from hermes_mordred.wizard import _cli_parsers

        targets: dict[str, tuple[str, str]] = {}
        for name, value in vars(_cli_parsers).items():
            if not (name.startswith("_handle_") and inspect.isfunction(value)):
                continue
            cells = inspect.getclosurevars(value).nonlocals
            if {"module", "attr"} <= cells.keys():
                targets[name] = (cells["module"], cells["attr"])
        return targets

    def test_every_delegate_names_itself_and_resolves_to_a_callable(self) -> None:
        from hermes_mordred.wizard import _cli_parsers

        targets = self._lazy_targets()
        assert len(targets) > 40
        for name, (module, attr) in targets.items():
            # Sibling wizard modules only: import-linter cannot see a string import, so an edge
            # into another component must stay a plain ``from ..x import y`` handler.
            assert module.startswith(".") and not module.startswith(".."), name
            handler = getattr(_cli_parsers, name)
            assert (handler.__name__, handler.__qualname__) == (name, name)
            target = getattr(importlib.import_module(module, "hermes_mordred.wizard"), attr)
            assert callable(target), name
            # mypy no longer sees these calls: each target must still take the parsed namespace alone.
            inspect.signature(target).bind(argparse.Namespace())

    def test_building_the_parser_imports_no_delegate_target(self) -> None:
        """Checked in a subprocess: other tests have already imported the command modules here."""
        targets = sorted(
            {importlib.util.resolve_name(m, "hermes_mordred.wizard") for m, _ in self._lazy_targets().values()}
        )
        script = textwrap.dedent(
            f"""
            import argparse, sys
            from hermes_mordred.wizard.cli import _setup_subparser

            _setup_subparser(argparse.ArgumentParser())
            # ``mail_cli`` supplies the ``mail`` subparsers, so it is imported to build the tree.
            print("\\n".join(m for m in {targets!r} if m in sys.modules and m != "hermes_mordred.wizard.mail_cli"))
            """
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, check=False)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "", f"imported at parse time:\n{proc.stdout}"

    def test_delegate_looks_up_its_target_at_call_time(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from hermes_mordred.wizard import _cli_parsers

        seen: list[argparse.Namespace] = []
        monkeypatch.setattr(status_cli, "cli_status", lambda args: (seen.append(args), 5)[-1])
        ns = argparse.Namespace()
        assert _cli_parsers._handle_status(ns) == 5
        assert seen == [ns]
