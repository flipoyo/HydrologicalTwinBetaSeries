"""The interactive side of ``htbs tw-connect``: the questions, and the two libraries it may call.

Asked only when stdin and stdout are a terminal (:func:`is_interactive`); otherwise htbs keeps its
plain behaviour and exit codes. Questions go to stderr, so that stdout stays the product.

sshKeyGen (``genkey``) is imported here, inside the function, so that ``htbs --help`` and every
non-interactive run need no genkey. adminSys is not used: htbs knows adminSys-secrets alone. The master password is never asked by htbs: it
is typed into genkey's own prompt, which :func:`create_ukey` runs in this process.

This module imports no other HTBS module.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, TextIO

__all__ = ["Prompter", "SECRETS_DIR_VAR", "create_ukey", "is_interactive", "known_gates"]

_log = logging.getLogger(__name__)

_YES: Final = ("y", "yes", "o", "oui")
_NO: Final = ("n", "no", "non")
SECRETS_DIR_VAR: Final = "ADMINSYS_SECRETS"
"""The environment variable that names the clone of adminSys-secrets."""
_GATE_FILE: Final = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)*")


def is_interactive(stdin: TextIO | None = None, stdout: TextIO | None = None) -> bool:
    """Whether stdin and stdout are both a terminal."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    return bool(stdin.isatty() and stdout.isatty())


@dataclass(frozen=True)
class Prompter:
    """Asks X a question and returns the answer; ``ask`` and ``out`` are replaced by tests."""

    ask: Callable[[str], str] = input
    out: TextIO | None = field(default=None, repr=False)

    def _say(self, text: str) -> None:
        stream = sys.stderr if self.out is None else self.out
        stream.write(text)
        stream.flush()

    def text(self, question: str, default: str | None = None) -> str:
        """The stripped answer; an empty one gives ``default`` (``""`` when there is none)."""
        suffix = f" [{default}]" if default else ""
        self._say("")
        answer = self.ask(f"{question}{suffix}: ").strip()
        return answer or (default or "")

    def yes(self, question: str, default: bool = True) -> bool:
        """A yes or no question; an empty answer is ``default``, an unclear one asks again."""
        hint = "[Y/n]" if default else "[y/N]"
        while True:
            answer = self.ask(f"{question} {hint} ").strip().lower()
            if not answer:
                return default
            if answer in _YES:
                return True
            if answer in _NO:
                return False
            self._say("Please answer y or n.\n")

    def choose(self, question: str, options: Sequence[str], default: str) -> str:
        """One of ``options`` or any typed value; an empty answer is ``default``."""
        if options:
            self._say(f"{question}: " + ", ".join(options) + "\n")
        return self.text(question, default)


def known_gates(secrets_dir: Path | str | None = None) -> tuple[str, ...]:
    """The ssh aliases of the GATEs adminSys-secrets names, or ``()`` when there is no clone to look in.

    adminSys-secrets holds one file ``hosts/NAME.toml`` per GATE. git-crypt hides the contents, not
    the names, so htbs lists the file names of the clone in ``secrets_dir`` (default: the folder
    ``$ADMINSYS_SECRETS``) and **opens no file**: no address, no login is ever read. A name is kept
    when it is an upper case host name; its alias is its lower case (``MOLO1`` gives ``molo1``).
    """
    base = secrets_dir if secrets_dir is not None else os.environ.get(SECRETS_DIR_VAR)
    if not base:
        return ()
    try:
        files = sorted((Path(base) / "hosts").glob("*.toml"))
    except OSError:
        return ()
    return tuple(f.stem.lower() for f in files if _GATE_FILE.fullmatch(f.stem))


def create_ukey(email: str, gate: str, host: str, main: Callable[[list[str]], int] | None = None) -> int:
    """Make X's UniversalKey with genkey, in this process: ``genkey create --universal``.

    genkey asks the master password itself and writes the ``Host`` block of ``gate``. ``main`` is
    ``sshKeyGen.cli.main`` by default.

    Returns:
        genkey's exit code; 1 when sshKeyGen is not installed.
    """
    if main is None:
        try:
            from sshKeyGen.cli import main
        except ImportError:
            _log.error("sshKeyGen is not installed: run pixi install")
            return 1
    return main(["create", "--universal", "--email", email, "--server", gate, "--host", host])
