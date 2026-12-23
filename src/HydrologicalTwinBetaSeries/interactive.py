"""The interactive side of ``htbs tw-connect``: the questions, and the two libraries it may call.

Asked only when stdin and stdout are a terminal (:func:`is_interactive`); otherwise htbs keeps its
plain behaviour and exit codes. Questions go to stderr, so that stdout stays the product.

sshKeyGen (``genkey``) is imported here, inside the function, so that ``htbs --help`` and every
non-interactive run need no genkey. Neither adminSys nor adminSys-secrets is read here. The master password is never asked by htbs: it
is typed into genkey's own prompt, which :func:`create_ukey` runs in this process.

This module imports no other HTBS module.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, TextIO

__all__ = ["Prompter", "create_ukey", "identity_public", "is_interactive", "lower_host_block"]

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


def identity_public(gate: str, ssh_dir: Path | str | None = None) -> Path | None:
    """The public key file ``.pub`` of the ``IdentityFile`` that ``~/.ssh/config`` gives the ``Host``
    ``gate`` (the block genkey wrote), when it exists; else ``None``. Read through sshKeyGen's
    ``KeyGen.host_identity_files``, imported here: no key is opened, only the ``.pub`` path is built."""
    try:
        from sshKeyGen.keygen import KeyGen
    except ImportError:
        return None
    base = Path(ssh_dir) if ssh_dir is not None else Path.home() / ".ssh"
    try:
        files = KeyGen.host_identity_files(base / "config", gate)
    except Exception as exc:  # the config may be missing or odd; no key is no error
        _log.info("ssh config not read: %s", type(exc).__name__)
        return None
    for name in files:
        public = Path(os.path.expanduser(name + ".pub"))
        if public.is_file():
            return public
    return None


def lower_host_block(gate: str, ssh_dir: Path | str | None = None) -> bool:
    """Whether ``~/.ssh/config`` has a ``Host`` block for ``gate`` in lower case (``Host molo1``) and
    none in capitals (``Host MOLO1``). ssh matches a ``Host`` pattern with the case it is written in,
    so ``ssh MOLO1`` never uses a ``Host molo1`` block. Only the ``Host`` lines are read."""
    base = Path(ssh_dir) if ssh_dir is not None else Path.home() / ".ssh"
    try:
        lines = (base / "config").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    names: set[str] = set()
    for line in lines:
        words = line.split()
        if len(words) >= 2 and words[0].lower() == "host":
            names.update(words[1:])
    return gate not in names and gate.lower() in names


def create_ukey(
    email: str,
    gate: str,
    host: str,
    address: str | None = None,
    user: str | None = None,
    main: Callable[[list[str]], int] | None = None,
) -> int:
    """Make X's UniversalKey with genkey, in this process: ``genkey create --universal``.

    genkey asks the master password itself and writes the ``Host`` block of ``gate``, with
    ``HostName`` ``address`` and ``User`` ``user`` when they are given. ``main`` is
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
    argv = ["create", "--universal", "--email", email, "--server", gate]
    if address:
        argv += ["--address", address]
    if user:
        argv += ["--user", user]
    return main([*argv, "--host", host])
