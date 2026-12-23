"""htbs: the parser, its help, and main handing tw-connect to a faked connect.TwConnect."""

import argparse
import logging
import sys
import types

import pytest

import HydrologicalTwinBetaSeries
from HydrologicalTwinBetaSeries import cli

EPILOG = """\
examples:
  pixi run htbs tw-connect synthcase --email me@example.org
  pixi run htbs tw-connect synthcase --gate molo1 --email me@example.org
  pixi run htbs tw-connect synthcase --dry-run

exit codes: 0 served; 2 a problem on this machine (NAME, an option, the local space, genkey);
3 registration needed; 4 no GATE for this machine (KYC), the twin is sent to its public
repository; 5 the GATE refused, timed out or answered badly.
"""


@pytest.fixture
def fake_connect(monkeypatch):
    """A fake connect module whose TwConnect records its keyword arguments; run() returns fake.code."""
    fake = types.ModuleType("HydrologicalTwinBetaSeries.connect")
    fake.calls = []
    fake.code = 0

    class TwConnect:
        def __init__(self, **kwargs):
            fake.calls.append(kwargs)

        def run(self):
            return fake.code

    fake.TwConnect = TwConnect
    monkeypatch.setitem(sys.modules, "HydrologicalTwinBetaSeries.connect", fake)
    return fake


def _subparsers(parser):
    """The _SubParsersAction of parser, or None."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _walk(parser):
    """Every parser of the tool, the root first."""
    yield parser
    sub = _subparsers(parser)
    if sub is not None:
        for child in sub.choices.values():
            yield from _walk(child)


def _command_names(parser):
    names = set()
    for p in _walk(parser):
        sub = _subparsers(p)
        if sub is not None:
            names.update(sub.choices)
    return names


# --- help and version ---------------------------------------------------------------------------


def test_help_lists_tw_connect(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--help"])
    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: htbs")
    assert "tw-connect" in out


def test_tw_connect_help_shows_epilog_verbatim(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["tw-connect", "--help"])
    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: htbs tw-connect")
    for option in ("NAME", "--gate ALIAS", "--email EMAIL", "--dry-run"):
        assert option in out
    assert out.endswith(EPILOG)


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out == f"htbs {HydrologicalTwinBetaSeries.__version__}\n"


def test_no_command_prints_help_to_stderr_and_returns_2(capsys, fake_connect):
    assert cli.main([]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("usage: htbs")
    assert "tw-connect" in captured.err
    assert fake_connect.calls == []


def test_main_reads_sys_argv_when_none(monkeypatch, fake_connect):
    monkeypatch.setattr(sys, "argv", ["htbs", "tw-connect", "synthcase"])
    assert cli.main() == 0
    assert fake_connect.calls[0]["name"] == "synthcase"


# --- usage errors -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["no-such-command"],
        ["tw-connect"],
        ["tw-connect", "synthcase", "extra"],
        ["tw-connect", "synthcase", "--gate"],
        ["tw-connect", "synthcase", "--no-such-option"],
        ["--no-such-option"],
    ],
)
def test_usage_errors_exit_2(argv, capsys, fake_connect):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(argv)
    assert exit_info.value.code == 2
    assert "usage: htbs" in capsys.readouterr().err
    assert fake_connect.calls == []


# --- main hands tw-connect to TwConnect ---------------------------------------------------------


def test_main_passes_every_option(fake_connect):
    argv = ["tw-connect", "synthcase", "--gate", "molo1", "--email", "me@example.org", "--dry-run"]
    assert cli.main(argv) == 0
    assert fake_connect.calls == [
        {"name": "synthcase", "gate": "molo1", "email": "me@example.org", "dry_run": True, "prompter": None}
    ]


def test_main_defaults(fake_connect):
    assert cli.main(["tw-connect", "synthcase"]) == 0
    assert fake_connect.calls == [
        {"name": "synthcase", "gate": None, "email": None, "dry_run": False, "prompter": None}
    ]


def test_main_asks_questions_only_on_a_terminal(fake_connect, monkeypatch):
    from HydrologicalTwinBetaSeries import interactive

    monkeypatch.setattr(interactive, "is_interactive", lambda *a: True)
    assert cli.main(["tw-connect", "synthcase"]) == 0
    assert isinstance(fake_connect.calls[-1]["prompter"], interactive.Prompter)
    assert cli.main(["tw-connect", "synthcase", "--dry-run"]) == 0
    assert fake_connect.calls[-1]["prompter"] is None


@pytest.mark.parametrize("code", [0, 2, 3, 5])
def test_main_returns_run_code(code, fake_connect):
    fake_connect.code = code
    assert cli.main(["tw-connect", "synthcase", "--gate", "molo1"]) == code


def test_help_needs_no_connect(monkeypatch, capsys):
    # A connect module that fails on import: help, version and no command never import it.
    monkeypatch.setitem(sys.modules, "HydrologicalTwinBetaSeries.connect", None)
    assert cli.main([]) == 2
    for argv in (["--help"], ["--version"], ["tw-connect", "--help"]):
        with pytest.raises(SystemExit):
            cli.main(argv)
    capsys.readouterr()


# --- logging ------------------------------------------------------------------------------------


def test_logging_configured_when_root_has_no_handler(monkeypatch, fake_connect):
    calls = []
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **kwargs: calls.append(kwargs))
    cli.main(["tw-connect", "synthcase"])
    assert calls == [{"level": logging.INFO, "format": "htbs: %(message)s", "stream": sys.stderr}]


def test_logging_left_alone_when_root_has_a_handler(monkeypatch, fake_connect):
    calls = []
    monkeypatch.setattr(logging.getLogger(), "handlers", [logging.NullHandler()])
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **kwargs: calls.append(kwargs))
    cli.main(["tw-connect", "synthcase"])
    assert calls == []


def test_no_logging_setup_without_command(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **kwargs: calls.append(kwargs))
    assert cli.main([]) == 2
    assert calls == []
    capsys.readouterr()


# --- DevSpecs CLI Grammar, rules 1, 3, 4 and 5 ---------------------------------------------------


def test_grammar_rule_1_subcommands_are_plain_words():
    names = _command_names(cli.build_parser())
    assert names == {"tw-connect"}
    for name in names:
        assert not name.startswith("-")
        assert name == name.lower()
        assert all(word.isalnum() for word in name.split("-")), name


def test_grammar_rule_3_short_options_only_shorten_long_ones():
    for parser in _walk(cli.build_parser()):
        for action in parser._actions:
            strings = action.option_strings
            short = [s for s in strings if s.startswith("-") and not s.startswith("--")]
            long = [s for s in strings if s.startswith("--")]
            if short:
                assert long, f"{parser.prog}: {short} has no --long form"
                assert all(len(s) == 2 for s in short), f"{parser.prog}: {short}"


def test_grammar_rule_4_hyphens_join_one_name_never_a_command():
    parser = cli.build_parser()
    commands = _command_names(parser)
    names = set(commands)
    for p in _walk(parser):
        for action in p._actions:
            names.update(s[2:] for s in action.option_strings if s.startswith("--"))
    for name in names:
        words = name.split("-")
        if len(words) > 1:
            assert all(words), name
            assert not commands.intersection(words), f"{name} glues a command: {words}"


def test_grammar_rule_5_a_command_has_subcommands_or_acts_never_both():
    for parser in _walk(cli.build_parser()):
        sub = _subparsers(parser)
        if sub is not None:
            positionals = [a for a in parser._actions if not a.option_strings and a is not sub]
            assert positionals == [], f"{parser.prog} has subcommands and arguments of its own"
