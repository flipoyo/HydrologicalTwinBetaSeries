"""The interactive side of tw-connect: the questions, the GATE list, the UniversalKey made by genkey."""

import io
import sys

from HydrologicalTwinBetaSeries import interactive
from HydrologicalTwinBetaSeries.interactive import (
    Prompter,
    create_ukey,
    is_interactive,
    known_gates,
)


def prompter(*answers):
    queue = list(answers)
    asked = []

    def ask(question):
        asked.append(question)
        return queue.pop(0)

    return Prompter(ask, io.StringIO()), asked


def test_text_returns_the_answer_or_the_default():
    p, asked = prompter("  me@example.org ", "")
    assert p.text("E-mail") == "me@example.org"
    assert p.text("GATE", "molo1") == "molo1"
    assert asked == ["E-mail: ", "GATE [molo1]: "]


def test_yes_follows_the_default_and_asks_again_on_a_bad_answer():
    p, _ = prompter("", "n", "maybe", "oui")
    assert p.yes("Make one?") is True
    assert p.yes("Make one?") is False
    assert p.yes("Make one?") is True
    p, _ = prompter("")
    assert p.yes("Make one?", default=False) is False


def test_choose_lists_the_options_on_the_output():
    out = io.StringIO()
    p = Prompter(lambda q: "", out)
    assert p.choose("GATE", ("htb1", "molo1"), "molo1") == "molo1"
    assert out.getvalue() == "GATE: htb1, molo1\n"


def test_is_interactive_needs_two_terminals():
    class Stream:
        def __init__(self, tty):
            self.tty = tty

        def isatty(self):
            return self.tty

    assert is_interactive(Stream(True), Stream(True)) is True
    assert is_interactive(Stream(True), Stream(False)) is False
    assert is_interactive(Stream(False), Stream(True)) is False


def test_known_gates_lists_the_file_names_and_opens_no_file(tmp_path):
    (tmp_path / "hosts").mkdir()
    for name in ("MOLO1.toml", "HTB1.toml", "notes.toml", "README.md"):
        (tmp_path / "hosts" / name).write_bytes(b"\x00GITCRYPT")
    (tmp_path / "hosts" / "MOLO1.toml").chmod(0)  # unreadable: the names are enough
    assert known_gates(tmp_path) == ("htb1", "molo1")


def test_known_gates_reads_the_environment_variable(tmp_path, monkeypatch):
    (tmp_path / "hosts").mkdir()
    (tmp_path / "hosts" / "MOLO1.toml").write_bytes(b"")
    monkeypatch.setenv(interactive.SECRETS_DIR_VAR, str(tmp_path))
    assert known_gates() == ("molo1",)


def test_known_gates_is_empty_with_no_clone(tmp_path, monkeypatch):
    monkeypatch.delenv(interactive.SECRETS_DIR_VAR, raising=False)
    assert known_gates() == ()
    assert known_gates(tmp_path) == ()


def test_create_ukey_calls_genkey_create_in_process():
    calls = []
    assert create_ukey("me@example.org", "molo1", "laptop", lambda argv: calls.append(argv) or 0) == 0
    assert calls == [["create", "--universal", "--email", "me@example.org", "--server", "molo1", "--host", "laptop"]]


def test_create_ukey_reports_a_missing_sshkeygen(monkeypatch):
    monkeypatch.setitem(sys.modules, "sshKeyGen.cli", None)
    assert create_ukey("me@example.org", "molo1", "laptop") == 1


def test_the_module_exports_its_names():
    assert interactive.__all__ == ["Prompter", "SECRETS_DIR_VAR", "create_ukey", "is_interactive", "known_gates"]
