"""Whois, the KYC of X: whether X has a UniversalKey and an adminSys-secrets key, and its public lines.

htbs never opens X's UniversalKey store (``~/.cgs/.ukey/``) and never reads a secret: it asks
genkey, through a :data:`Runner`, and keeps only what genkey prints on stdout. ``genkey where``
asks no password and lists the sealed files of the store by kind: a ``ukey`` row is a
UniversalKey, a ``crypt`` row (``<uid>.crypt.ukey``) a git-crypt key store, taken as X's access
key to adminSys-secrets, the repository that knows the GATEs; ``genkey list --public --email EMAIL`` has X type the master password into
genkey, on the terminal, never into htbs. Nothing here stores the e-mail.

This module imports no other HTBS module.
"""

from __future__ import annotations

import logging
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

__all__ = ["GENKEY", "PUBLIC_KEY_PATTERN", "Runner", "WHERE_TIMEOUT", "Whois", "WhoisError", "redact", "run"]

_log = logging.getLogger(__name__)

Runner = Callable[[Sequence[str], "float | None"], "subprocess.CompletedProcess[str]"]
"""Runs one command, ``runner(argv, timeout)``, and returns its completed process; tests replace it."""

GENKEY: Final = "genkey"
"""The program htbs asks who X is (sshKeyGen's command)."""

WHERE_TIMEOUT: Final = 30.0
"""Seconds ``genkey where`` may take: it asks no password, so it never waits for X."""

PUBLIC_KEY_PATTERN: Final = re.compile(
    r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com"
    r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( \S.*)?")
"""One OpenSSH public line, matched with ``fullmatch``: a key type, its base64 blob, an optional comment."""

_UNIVERSAL_KEYS: Final = re.compile(r"UniversalKeys: (\d+)")
_NONE_YET: Final = "none yet:"
_CRYPT_ROW: Final = "crypt\t"
_UID: Final = re.compile(r"\b[0-9a-f]{32,}\b")
_IPV4: Final = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def redact(text: str) -> str:
    """``text`` that another program printed, with what htbs never reveals hidden: a uid (32 or more
    hexadecimal digits, the name of a sealed file ``<uid>.ukey``) becomes ``<uid>``, an IPv4
    address becomes ``<address>``. Only for what comes from outside: htbs's own texts keep their
    hashes, such as a Merkle root."""
    return _IPV4.sub("<address>", _UID.sub("<uid>", text or ""))


def run(argv: Sequence[str], timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    """Run ``argv`` with no shell and return its completed process, stdout and stderr captured as text.

    stdin is inherited, so genkey and ssh ask their passwords on X's terminal. A non-zero exit is
    returned, not raised.

    Raises:
        TypeError: ``argv`` is a single string (a shell line), not a sequence of arguments.
        ValueError: ``argv`` is empty.
        FileNotFoundError: the program does not exist (propagated from :func:`subprocess.run`).
        subprocess.TimeoutExpired: the command ran longer than ``timeout`` seconds (propagated).
    """
    if isinstance(argv, (str, bytes)):
        raise TypeError("argv is a sequence of arguments, never a shell line")
    args = list(argv)
    if not args:
        raise ValueError("argv is empty: no program to run")
    _log.debug("run: %s", args[0])
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


class WhoisError(RuntimeError):
    """genkey is missing, failed (its stderr in the message), timed out, printed a bad public line,
    or a UniversalKey exists and no e-mail was given."""


@dataclass(frozen=True)
class Whois:
    """What genkey says of X: whether a UniversalKey and an adminSys-secrets key exist, and the
    public line of each key.

    Attributes:
        has_ukey: ``genkey where`` counts at least one UniversalKey.
        has_crypt: ``genkey where`` lists at least one ``crypt`` file (``<uid>.crypt.ukey``), X's
            access key to adminSys-secrets.
        public_keys: the lines of ``genkey list --public``, each a full OpenSSH public line; empty
            when X has no UniversalKey, or one that holds no key yet.

    Raises:
        WhoisError: a public line does not fullmatch :data:`PUBLIC_KEY_PATTERN`, ``public_keys`` is
            not a tuple of strings, ``has_ukey`` or ``has_crypt`` is not a bool, or there are keys
            with no UniversalKey.
    """

    has_ukey: bool
    public_keys: tuple[str, ...] = ()
    has_crypt: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.has_ukey, bool):
            raise WhoisError(f"has_ukey must be a bool, not {type(self.has_ukey).__name__}")
        if not isinstance(self.has_crypt, bool):
            raise WhoisError(f"has_crypt must be a bool, not {type(self.has_crypt).__name__}")
        if not isinstance(self.public_keys, tuple):
            raise WhoisError(f"public_keys must be a tuple, not {type(self.public_keys).__name__}")
        for line in self.public_keys:
            if not isinstance(line, str) or not PUBLIC_KEY_PATTERN.fullmatch(line):
                raise WhoisError(f"genkey printed a line that is not an ssh public key: {line!r}")
        if self.public_keys and not self.has_ukey:
            raise WhoisError("public keys with no UniversalKey: genkey where and genkey list disagree")

    @property
    def public_key(self) -> str | None:
        """The first public line, or ``None`` when there is none."""
        return self.public_keys[0] if self.public_keys else None

    @classmethod
    def ask(cls, email: str | None, runner: Runner = run) -> Whois:
        """Ask genkey who X is, through ``runner`` and nothing else: :meth:`kyc`, then :meth:`keys`.

        1. ``genkey where`` (timeout :data:`WHERE_TIMEOUT`). Its ``UniversalKeys: N`` line gives the
           count; with no such line (genkey's ``none yet: no sealed file here. ...``) it is 0. Zero
           returns ``Whois(False)`` and runs nothing more. A ``crypt`` row sets ``has_crypt``.
        2. A UniversalKey and no ``email``: :class:`WhoisError`.
        3. ``genkey list --public --email EMAIL``, with no timeout, since X types the master password.
           Each non-blank stdout line, stripped, is a public line.

        Raises:
            WhoisError: genkey is missing, timed out or exited non-zero; a UniversalKey exists and
                ``email`` is ``None``; or genkey printed a bad public line.
        """
        found = cls.kyc(runner)
        return found.keys(email, runner) if found.has_ukey else found

    @classmethod
    def kyc(cls, runner: Runner = run) -> Whois:
        """The KYC of X, with no password: ``genkey where`` alone; ``public_keys`` stays empty.

        Raises:
            WhoisError: genkey is missing, timed out or exited non-zero.
        """
        where = cls._genkey(runner, ["where"], WHERE_TIMEOUT)
        count = cls._ukey_count(where.stdout)
        crypt = cls._has_crypt(where.stdout)
        _log.info("genkey where: %d UniversalKey(s), adminSys-secrets key: %s", count, "yes" if crypt else "no")
        return cls(count > 0, (), crypt)

    def keys(self, email: str | None, runner: Runner = run) -> Whois:
        """This KYC with the public lines of ``genkey list --public --email EMAIL``.

        Raises:
            WhoisError: X has no UniversalKey, ``email`` is ``None``, genkey failed, or genkey
                printed a bad public line.
        """
        if not self.has_ukey:
            raise WhoisError("no UniversalKey: genkey has no public line to list")
        if email is None:
            raise WhoisError(
                "a UniversalKey exists: give --email EMAIL, the e-mail of your UniversalKey, "
                "so that genkey lists its public lines")
        listed = self._genkey(runner, ["list", "--public", "--email", email], None)
        lines = tuple(line.strip() for line in listed.stdout.splitlines() if line.strip())
        _log.info("genkey list --public: %d public line(s)", len(lines))
        return Whois(True, lines, self.has_crypt)

    @staticmethod
    def _genkey(runner: Runner, args: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        """Run ``genkey ARGS`` through ``runner``; any failure is a :class:`WhoisError`."""
        command = f"{GENKEY} {args[0]}"
        try:
            done = runner([GENKEY, *args], timeout)
        except FileNotFoundError:
            raise WhoisError(f"{GENKEY} not found: run pixi install, sshKeyGen comes with it") from None
        except subprocess.TimeoutExpired:
            raise WhoisError(f"{command} timed out after {timeout} s") from None
        except OSError as exc:
            raise WhoisError(f"{command} could not run: {exc}") from None
        if done.returncode != 0:
            detail = redact((done.stderr or "").strip()) or f"exit {done.returncode}"
            _log.error("%s failed, exit %d", command, done.returncode)
            raise WhoisError(f"{command} failed (exit {done.returncode}): {detail}")
        return done

    @staticmethod
    def _has_crypt(stdout: str) -> bool:
        """Whether a row of the ``genkey where`` table has the kind ``crypt``."""
        return any(line.startswith(_CRYPT_ROW) for line in (stdout or "").splitlines())

    @staticmethod
    def _ukey_count(stdout: str) -> int:
        """The integer of the first ``UniversalKeys: N`` line of ``genkey where``, else 0."""
        lines = [line.strip() for line in (stdout or "").splitlines()]
        for line in lines:
            match = _UNIVERSAL_KEYS.fullmatch(line)
            if match:
                return int(match.group(1))
        if not any(line.startswith(_NONE_YET) for line in lines):
            _log.warning("genkey where printed neither UniversalKeys: N nor none yet: counted as 0")
        return 0
