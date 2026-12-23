"""The interactive side of tw-connect: the questions, the GATE list, the UniversalKey made by genkey."""

import io
import sys

from HydrologicalTwinBetaSeries import interactive
from HydrologicalTwinBetaSeries.interactive import (
    Prompter,
    create_ukey,
    is_interactive,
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
    assert p.text("GATE", "MOLO1") == "MOLO1"
    assert asked == ["E-mail: ", "GATE [MOLO1]: "]


def test_yes_follows_the_default_and_asks_again_on_a_bad_answer():
    p, _ = prompter("", "n", "maybe", "oui")
    assert p.yes("Make one?") is True
    assert p.yes("Make one?") is False
    assert p.yes("Make one?") is True
    p, _ = prompter("")
    assert p.yes("Make one?", default=False) is False


def test_is_interactive_needs_two_terminals():
    class Stream:
        def __init__(self, tty):
            self.tty = tty

        def isatty(self):
            return self.tty

    assert is_interactive(Stream(True), Stream(True)) is True
    assert is_interactive(Stream(True), Stream(False)) is False
    assert is_interactive(Stream(False), Stream(True)) is False


def test_create_ukey_calls_genkey_create_in_process():
    calls = []
    assert create_ukey("me@example.org", "MOLO1", "laptop", main=lambda argv: calls.append(argv) or 0) == 0
    assert calls == [["create", "--universal", "--email", "me@example.org", "--server", "MOLO1", "--host", "laptop"]]


def test_create_ukey_gives_genkey_the_address_and_the_login_of_the_host_block():
    calls = []
    create_ukey("me@example.org", "MOLO1", "laptop", "141.95.64.239", "me", lambda argv: calls.append(argv) or 0)
    assert calls == [[
        "create", "--universal", "--email", "me@example.org", "--server", "MOLO1",
        "--address", "141.95.64.239", "--user", "me", "--host", "laptop",
    ]]


def test_create_ukey_reports_a_missing_sshkeygen(monkeypatch):
    monkeypatch.setitem(sys.modules, "sshKeyGen.cli", None)
    assert create_ukey("me@example.org", "MOLO1", "laptop") == 1


def test_the_module_exports_its_names():
    assert interactive.__all__ == ["Prompter", "create_ukey", "identity_public", "is_interactive", "lower_host_block"]


def test_identity_public_finds_the_pub_of_the_host_block(tmp_path):
    (tmp_path / "id_ed25519_MOLO1_pc.pub").write_text("ssh-ed25519 AAAA x\n")
    (tmp_path / "config").write_text(
        f"Host MOLO1\n    HostName 141.95.64.239\n    IdentityFile {tmp_path}/id_ed25519_MOLO1_pc\n"
    )
    assert interactive.identity_public("MOLO1", tmp_path) == tmp_path / "id_ed25519_MOLO1_pc.pub"
    assert interactive.identity_public("HTB1", tmp_path) is None


def test_identity_public_is_none_without_a_config_or_a_pub(tmp_path):
    assert interactive.identity_public("MOLO1", tmp_path) is None
    (tmp_path / "config").write_text(f"Host MOLO1\n    IdentityFile {tmp_path}/missing\n")
    assert interactive.identity_public("MOLO1", tmp_path) is None


def test_lower_host_block_sees_a_host_block_in_lower_case_only(tmp_path):
    (tmp_path / "config").write_text("Host htb1\n    HostName x\nHost molo1\n    HostName y\n")
    assert interactive.lower_host_block("MOLO1", tmp_path) is True
    (tmp_path / "config").write_text("Host molo1 MOLO1\n    HostName y\n")
    assert interactive.lower_host_block("MOLO1", tmp_path) is False
    assert interactive.lower_host_block("MOLO1", tmp_path / "none") is False
