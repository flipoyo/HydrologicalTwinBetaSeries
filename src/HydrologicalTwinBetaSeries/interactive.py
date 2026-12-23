"""The interactive side of ``htbs tw-connect``: the questions, and the two libraries it may call.

Asked only when stdin and stdout are a terminal (:func:`is_interactive`); otherwise htbs keeps its
plain behaviour and exit codes. Questions go to stderr, so that stdout stays the product.

sshKeyGen (``genkey``) and adminSys are imported here, inside the functions, so that ``htbs --help``
and every non-interactive run need neither of them. The master password is never asked by htbs: it
is typed into genkey's own prompt, which :func:`create_ukey` runs in this process.

This module imports no other HTBS module.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Final, TextIO

__all__ = ["Prompter", "create_ukey", "is_interactive", "known_gates"]

_log = logging.getLogger(__name__)

_YES: Final = ("y", "yes", "o", "oui")
_NO: Final = ("n", "no", "non")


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


def known_gates() -> tuple[str, ...]:
    """The ssh aliases of the GATEs adminSys's inventory names, or ``()`` when it cannot be read.

    Uses ``adminsys.hosts.load_inventory`` and keeps only the names, lower-cased: an address read
    there never leaves it. A missing adminSys, a missing or still locked secrets directory, or a
    bad inventory gives ``()``, never an error.
    """
    try:
        from adminsys.hosts import load_inventory
    except ImportError:
        _log.info("adminSys is not installed: no GATE list")
        return ()
    try:
        return tuple(name.lower() for name in load_inventory())
    except Exception as exc:  # the inventory refuses with several classes; none must stop htbs
        _log.info("adminSys inventory not read: %s", type(exc).__name__)
        return ()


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
