"""TwConnect: ``htbs tw-connect NAME``, a person X asks a GATE for the twin NAME and keeps its answer.

htbs is the local client. It runs genkey and ssh, each through its :data:`~.whois.Runner` and never
through a shell, and git clone and ``cgitsync bootstrap`` (once served): never asys. asys, the forced command of as-usrx
on the GATE, consumes NAME and serves TWX; it answers I2, one TOML document on the stdout of
``ssh -o ConnectTimeout=15 ALIAS tw-connect NAME``, which carries the twin's STATE
(``PREFIX-NAME-i.gts``, the GitTree State of the twin, identified by its Merkle root).

ComplexGitSync is used on X only as a library, by :func:`check_state`, imported inside it, so that
this module imports without it: every stored hash of the STATE must recompute, and its
``gittree_root`` must equal the answer's ``merkle_root``. A bad I2 or a bad Merkle root exits
:data:`EXIT_GATE` and writes nothing of the answer in the local space.

Before any GATE, htbs runs a KYC (Know Your Consumer): genkey says whether X has a UniversalKey
and an adminSys-secrets key (a ``crypt`` file). With no UniversalKey, or with no GATE known (no
``--gate``, none kept in ``env.toml``, and no adminSys-secrets key to reach the default GATE of the
pipeline record), htbs asks no GATE: it sends the twin to its public repository,
``transfer/PREFIX-NAME``, and exits :data:`EXIT_TRANSFER`.

Only the product goes to stdout (the dry-run script, the genkey command, the request I1, the served
summary); every operational event is logged.
"""

from __future__ import annotations

import getpass
import json
import logging
import re
import shlex
import socket
import subprocess
import sys
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Final, Literal, TextIO

from .interactive import Prompter, create_ukey, identity_public, lower_host_block
from .local import LOCAL_PATTERN, CgsParts, LocalSpace, LocalSpaceError
from .names import NAME_PATTERN, PipelineRecord, TwinName, TwinNameError, TwinState
from .whois import Runner, Whois, WhoisError, redact, run

__all__ = [
    "Answer",
    "AnswerError",
    "CONNECT_TIMEOUT",
    "COPY_ID_TIMEOUT",
    "EXIT_GATE",
    "EXIT_REGISTER",
    "EXIT_SERVED",
    "EXIT_TRANSFER",
    "EXIT_USAGE",
    "GATE_ALIAS_PATTERN",
    "PRIVATE_TWIN",
    "ROLES",
    "ROLE_TASK",
    "GateSession",
    "Refused",
    "RegistrationRequest",
    "SSH_TIMEOUT",
    "TwConnect",
    "check_pixi",
    "check_state",
    "config_name",
]

_log = logging.getLogger(__name__)

EXIT_SERVED: Final = 0
"""Exit code: served."""

EXIT_USAGE: Final = 2
"""Exit code: a problem on X (NAME, an option, no GATE alias, the local space, genkey)."""

EXIT_REGISTER: Final = 3
"""Exit code: registration needed (no ukey, or a key the GATE does not know)."""

EXIT_TRANSFER: Final = 4
"""Exit code: no GATE for X (KYC: no ukey, or no adminSys-secrets key and no GATE given); the
twin is sent to its public repository."""

EXIT_GATE: Final = 5
"""Exit code: the GATE refused, timed out, or answered badly (a bad I2 or a bad Merkle root)."""

SSH_TIMEOUT: Final = 300.0
"""Seconds htbs waits for the answer of the GATE."""

CONNECT_TIMEOUT: Final = 15
"""Seconds ssh may take to connect (``-o ConnectTimeout``)."""

GATE_ALIAS_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
"""A GATE alias, a bare ``Host`` of ``~/.ssh/config`` (``fullmatch``): no dot, ``@`` or colon."""

_MERKLE_ROOT_PATTERN: Final = re.compile(r"[0-9a-f]{64}")
_PERMISSION_DENIED: Final = "Permission denied"
_SSH_FAILURE: Final = 255

# The twelve keys of I2, in the order of their checks (TwConnect §5.2).
_I2_KEYS: Final = (
    "tw",
    "i",
    "twx",
    "state",
    "branch",
    "pipeline",
    "local",
    "cgs",
    "home",
    "host_ts",
    "merkle_root",
    "gts",
)
# The same twelve keys, in the order of the answer (TwConnect §2.4), as to_dict gives them.
_I2_ORDER: Final = (
    "tw",
    "twx",
    "i",
    "branch",
    "pipeline",
    "local",
    "cgs",
    "home",
    "host_ts",
    "state",
    "merkle_root",
    "gts",
)

_REASONS: Final = ("unknown-key", "refused", "timeout", "unreachable")
PRIVATE_TWIN: Final = "Private twin only, you must present a ukey.\n"
_UKEY_CREATE: Final = "ukey: none on this machine, so ukey create:\n"
_UKEY_PASSWD: Final = "ukey: present, so ukey passwd: genkey asks your master password.\n"
_PRIVATE_CLONE: Final = re.compile(
    r"terminal prompts disabled|could not read (Username|Password)|Authentication failed"
    r"|Repository not found|HTTP Basic: Access denied|403|401"
)
"""What git says on stderr when the repository asks for a password: the twin is private."""

_CLONE_BASES: Final = {"github": "https://github.com/", "gitlab": "https://gitlab.com/"}

ROLES: Final = ("usrx", "devx")
"""The profiles of X on a GATE that I2 may name (``role``, optional, ``usrx`` when absent)."""

ROLE_TASK: Final = {"usrx": "htas", "devx": "htas-dev"}
"""The one task the ``pixi.toml`` of a role holds: ``htas`` for a USRX, ``htas-dev`` for a DEVX."""

COPY_ID_TIMEOUT: Final = 300.0
"""Seconds ``ssh-copy-id`` may take: X types the password of the GATE account."""

CLONE_TIMEOUT: Final = 600.0
"""Seconds ``git clone`` of the public twin may take."""

BOOTSTRAP_TIMEOUT: Final = 3600.0
"""Seconds ``cgitsync bootstrap`` of the Operating Space may take."""


def config_name(name: str, role: str, record: PipelineRecord) -> str:
    """The ``.cgs`` of X's Operating Space, in the local space's ``.config/``: ``NAME.cgs`` for a
    USRX, ``NAME-dev-SUFFIX.cgs`` for a DEVX, ``SUFFIX`` being the last part of the record's
    ``default_branch`` in lower case (``HT-BETA`` gives ``beta``)."""
    if role == "devx":
        return f"{name}-dev-{record.default_branch.split('-')[-1].lower()}.cgs"
    return f"{name}.cgs"


def _clone_url(repository: str) -> str | None:
    """The https URL of ``provider:owner/repository``, or None for a provider htbs does not know."""
    provider, _, path = repository.partition(":")
    return f"{_CLONE_BASES[provider]}{path}.git" if provider in _CLONE_BASES else None


def _render_transfer(twin: TwinName, repository: str, reason: str, cloned: Path | None) -> str:
    """The product of a transfer: why no GATE is asked, the public repository, where it was cloned
    (``cloned``), or the command to clone it by hand when htbs could not."""
    lines = [
        f"# htbs tw-connect {twin.name}: KYC: {reason}, so no GATE is asked.\n",
        "# The twin is sent to its public repository:\n",
        f"twin: {repository}\n",
    ]
    url = _clone_url(repository)
    if cloned is not None:
        lines.append(f"cloned into: {cloned}\n")
    elif url is not None:
        lines.append(f"get it: git clone {url}\n")
    return "".join(lines)


class AnswerError(ValueError):
    """I2 is not the frozen TOML document, disagrees with NAME or the record, or its STATE fails the Merkle check."""


def _bad_answer(message: str) -> AnswerError:
    """Log a refused answer at ERROR and return the error to raise."""
    _log.error("answer of the GATE refused: %s", message)
    return AnswerError(message)


def check_state(gts: str, merkle_root: str) -> None:
    """Check the STATE ``gts`` against the Merkle root ``merkle_root`` the answer names.

    ComplexGitSync is imported here, and only here: ``GtsDocument.from_dict(tomllib.loads(gts))``,
    the same as ``GtsDocument.from_toml`` on that text without writing it first. Every stored hash
    must recompute (``integrity_mismatches()`` empty) and ``gittree_root`` must equal
    ``merkle_root``.

    Raises:
        AnswerError: ComplexGitSync is missing; ``gts`` or ``merkle_root`` is not a string; ``gts``
            is not TOML; ComplexGitSync refuses the document (``ComplexGitSyncError``, or a document
            it cannot read); a stored hash does not recompute; or ``gittree_root != merkle_root``.
    """
    try:
        from ComplexGitSync import ComplexGitSyncError, GtsDocument
    except ImportError as exc:
        raise _bad_answer(
            "ComplexGitSync is missing: the Merkle root of the STATE cannot be checked "
            "(install the environment of htbs with pixi)"
        ) from exc
    if not isinstance(gts, str) or not isinstance(merkle_root, str):
        raise _bad_answer("the STATE and its Merkle root must be strings")
    try:
        data = tomllib.loads(gts)
    except tomllib.TOMLDecodeError as exc:
        raise _bad_answer(f"the STATE is not TOML: {exc}") from exc
    try:
        document = GtsDocument.from_dict(data)
        mismatches = document.integrity_mismatches()
        root = document.gittree_root
    except ComplexGitSyncError as exc:
        raise _bad_answer(f"ComplexGitSync refuses the STATE: {exc}") from exc
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise _bad_answer(f"ComplexGitSync cannot read the STATE: {exc}") from exc
    if mismatches:
        found = ", ".join(level if where is None else f"{level} {where}" for level, where in mismatches)
        raise _bad_answer(f"the STATE does not recompute: {found}")
    if root != merkle_root:
        raise _bad_answer(f"the STATE has the Merkle root {root!r}, the answer names {merkle_root!r}")
    _log.info("STATE checked: merkle root %s", merkle_root)


def check_pixi(text: str, role: str) -> None:
    """Check the ``pixi.toml`` the GATE transmits: TOML, with a ``tasks`` table whose only key is the
    task of ``role`` (:data:`ROLE_TASK`), the only one X may run.

    Raises:
        AnswerError: not TOML, no ``tasks`` table, or any task but the one of the role.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise _bad_answer(f"pixi is not TOML: {exc}") from exc
    tasks = data.get("tasks")
    want = ROLE_TASK[role]
    if not isinstance(tasks, dict) or sorted(tasks) != [want]:
        found = sorted(tasks) if isinstance(tasks, dict) else tasks
        raise _bad_answer(f"the pixi.toml of a {role} holds the one task {want!r}, not {found!r}")


@dataclass(frozen=True)
class Answer:
    """The answer I2 of the GATE, checked against the twin it was asked for.

    ``twin_state`` is the state ``i`` of the twin, and its twin is the one asked for. Every other
    field is a key of I2. The checks, in the order of TwConnect §5.2, are the class's own: ``tw``,
    ``i``, ``twx``, ``state``, ``branch``, the three parts, ``home``, ``host_ts``, ``merkle_root``
    and ``gts`` (not empty). The Merkle check of the STATE itself is :func:`check_state`'s.

    Raises:
        AnswerError: a field of the wrong type, or one that breaks its check.
    """

    tw: str
    twx: str
    i: int
    branch: str
    pipeline: str
    local: str
    cgs: str
    home: str
    host_ts: str
    state: str
    merkle_root: str
    gts: str
    twin_state: TwinState = field(repr=False)
    role: str = "usrx"
    pixi: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.twin_state, TwinState):
            raise _bad_answer(f"twin_state {self.twin_state!r} is not a TwinState")
        twin = self.twin_state.twin
        record = twin.record
        if self._text("tw") != twin.tw:
            raise _bad_answer(f"tw = {self.tw!r}, asked for {twin.tw!r}")
        if isinstance(self.i, bool) or not isinstance(self.i, int):
            raise _bad_answer(f"i = {self.i!r} is not an integer")
        if self.i != self.twin_state.i:
            raise _bad_answer(f"i = {self.i!r} disagrees with the state {self.twin_state.i!r}")
        if self._text("twx") != self.twin_state.twx:
            raise _bad_answer(f"twx = {self.twx!r}, expected {self.twin_state.twx!r}")
        if self._text("state") != self.twin_state.gts:
            raise _bad_answer(f"state = {self.state!r}, expected {self.twin_state.gts!r}")
        if self._text("branch") not in (record.default_branch, record.fallback_branch):
            raise _bad_answer(
                f"branch = {self.branch!r} is neither {record.default_branch!r} "
                f"nor {record.fallback_branch!r}"
            )
        try:
            CgsParts(pipeline=self._text("pipeline"), local=self._text("local"), cgs=self._text("cgs"))
        except LocalSpaceError as exc:
            raise _bad_answer(str(exc)) from exc
        if self._text("home") != f"/home/{self.twx}":
            raise _bad_answer(f"home = {self.home!r}, expected {'/home/' + self.twx!r}")
        if not LOCAL_PATTERN.fullmatch(self._text("host_ts")):
            raise _bad_answer(f"host_ts = {self.host_ts!r} does not match {LOCAL_PATTERN.pattern}")
        if not _MERKLE_ROOT_PATTERN.fullmatch(self._text("merkle_root")):
            raise _bad_answer(
                f"merkle_root = {self.merkle_root!r} does not match {_MERKLE_ROOT_PATTERN.pattern}"
            )
        if not self._text("gts"):
            raise _bad_answer("gts, the text of the STATE, is empty")
        if self.role not in ROLES:
            raise _bad_answer(f"role = {self.role!r} is neither of {', '.join(ROLES)}")
        if not isinstance(self.pixi, str):
            raise _bad_answer(f"pixi = {self.pixi!r} is not a string")
        if self.pixi:
            check_pixi(self.pixi, self.role)

    def _text(self, key: str) -> str:
        """The string field ``key``, or AnswerError when it is not a string."""
        value = getattr(self, key)
        if not isinstance(value, str):
            raise _bad_answer(f"{key} = {value!r} is not a string")
        return value

    @classmethod
    def from_dict(cls, data: Mapping[str, object], twin: TwinName) -> Answer:
        """Build the answer from the table of I2, for the twin ``twin``.

        The twelve keys are required; an unknown key is ignored, so adminSys may add one.

        Raises:
            AnswerError: ``data`` is not a table, a key is missing, or a check of §5.2 fails.
        """
        if not isinstance(twin, TwinName):
            raise TypeError(f"twin {twin!r} is not a TwinName")
        if not isinstance(data, Mapping):
            raise _bad_answer("the answer is not a TOML table")
        missing = [key for key in _I2_KEYS if key not in data]
        if missing:
            raise _bad_answer(f"the answer misses the key(s) {', '.join(missing)}")
        tw, i = data["tw"], data["i"]
        if not isinstance(tw, str):
            raise _bad_answer(f"tw = {tw!r} is not a string")
        if tw != twin.tw:
            raise _bad_answer(f"tw = {tw!r}, asked for {twin.tw!r}")
        if isinstance(i, bool) or not isinstance(i, int):
            raise _bad_answer(f"i = {i!r} is not an integer")
        try:
            twin_state = TwinState(twin, i)
        except TwinNameError as exc:
            raise _bad_answer(str(exc)) from exc
        role = data.get("role", "usrx")  # optional: the profile of X on the GATE, usrx when absent
        return cls(**{key: data[key] for key in _I2_ORDER}, twin_state=twin_state, role=role, pixi=data.get("pixi", ""))

    @classmethod
    def parse(cls, text: str, twin: TwinName) -> Answer:
        """Read I2, one TOML document, for the twin ``twin``: its TOML reader.

        Raises:
            AnswerError: ``text`` is not TOML, or :meth:`from_dict` refuses it.
        """
        if not isinstance(text, str):
            raise _bad_answer(f"the answer is a {type(text).__name__}, not a text")
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise _bad_answer(f"the answer is not TOML: {exc}") from exc
        answer = cls.from_dict(data, twin)
        _log.info("answer read: %s, %s, branch %s", answer.twx, answer.state, answer.branch)
        return answer

    @property
    def parts(self) -> CgsParts:
        """The three parts of ``name.cgs``: ``.pipeline``, ``.local`` and the project ``.cgs``."""
        return CgsParts(pipeline=self.pipeline, local=self.local, cgs=self.cgs)

    def to_dict(self) -> dict[str, str | int]:
        """The twelve keys of I2, then ``role`` when it is not ``usrx`` and ``pixi`` when there is one."""
        data: dict[str, str | int] = {key: getattr(self, key) for key in _I2_ORDER}
        if self.role != "usrx":
            data["role"] = self.role
        if self.pixi:
            data["pixi"] = self.pixi
        return data


@dataclass(frozen=True)
class Refused:
    """The GATE did not serve: why, and what ssh or asys said.

    Raises:
        ValueError: ``reason`` is not one of the four, or ``detail`` is not a string.
    """

    reason: Literal["unknown-key", "refused", "timeout", "unreachable"]
    detail: str

    def __post_init__(self) -> None:
        if self.reason not in _REASONS:
            raise ValueError(f"reason {self.reason!r} is not one of {', '.join(_REASONS)}")
        if not isinstance(self.detail, str):
            raise ValueError(f"detail {self.detail!r} is not a string")

    @property
    def exit_code(self) -> int:
        """:data:`EXIT_REGISTER` for a key the GATE does not know, else :data:`EXIT_GATE`."""
        return EXIT_REGISTER if self.reason == "unknown-key" else EXIT_GATE


@dataclass(frozen=True)
class GateSession:
    """One question to the GATE ``alias``: ``ssh -o ConnectTimeout=15 ALIAS tw-connect NAME``.

    Raises:
        ValueError: ``alias`` does not fullmatch :data:`GATE_ALIAS_PATTERN`.
    """

    alias: str
    runner: Runner = run
    timeout: float = SSH_TIMEOUT

    def __post_init__(self) -> None:
        if not isinstance(self.alias, str) or not GATE_ALIAS_PATTERN.fullmatch(self.alias):
            raise ValueError(
                f"GATE {self.alias!r} is not a bare ssh alias ({GATE_ALIAS_PATTERN.pattern})"
            )

    def argv(self, twin: TwinName) -> list[str]:
        """The exact command htbs runs: it sends the GATE nothing but ``tw-connect NAME``."""
        return ["ssh", "-o", f"ConnectTimeout={CONNECT_TIMEOUT}", self.alias, "tw-connect", twin.name]

    def tw_connect(self, twin: TwinName) -> Answer | Refused:
        """Ask the GATE for ``twin`` and return its answer, or why it did not serve.

        A timeout is ``Refused("timeout")``; no ssh, or ssh failing to start, is
        ``Refused("unreachable")``; ssh exiting 255 with ``Permission denied`` is
        ``Refused("unknown-key")``, another 255 ``Refused("unreachable")``; another non-zero exit
        (asys refused) is ``Refused("refused")``. Exit 0 is :meth:`Answer.parse` of stdout.

        Raises:
            AnswerError: the GATE served, but its answer is bad.
        """
        argv = self.argv(twin)
        _log.info("ssh: asking the GATE %s for %s", self.alias, twin.name)
        try:
            done = self.runner(argv, self.timeout)
        except subprocess.TimeoutExpired:
            return self._refused("timeout", f"no answer from {self.alias} in {self.timeout:g} s")
        except FileNotFoundError:
            return self._refused("unreachable", "ssh not found")
        except OSError as exc:
            return self._refused("unreachable", f"ssh could not run: {exc}")
        stderr = redact((done.stderr or "").strip())
        if done.returncode == _SSH_FAILURE and _PERMISSION_DENIED in stderr:
            return self._refused("unknown-key", stderr)
        if done.returncode == _SSH_FAILURE:
            return self._refused("unreachable", stderr or f"ssh exit {done.returncode}")
        if done.returncode != 0:
            return self._refused("refused", stderr or f"exit {done.returncode}")
        _log.info("ssh: the GATE %s answered", self.alias)
        return Answer.parse(done.stdout or "", twin)

    def _refused(self, reason: str, detail: str) -> Refused:
        _log.warning("the GATE %s did not serve (%s): %s", self.alias, reason, detail)
        return Refused(reason, detail)


@dataclass(frozen=True)
class RegistrationRequest:
    """What X sends to ORX: the genkey command when X has no public line, else the request I1.

    Raises:
        ValueError: ``twin`` is not a TwinName, ``gate`` not a bare alias, ``host`` empty, or
            ``public_keys`` not a tuple of one-line strings.
    """

    twin: TwinName
    gate: str
    host: str
    email: str | None = None
    public_keys: tuple[str, ...] = ()
    login: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.twin, TwinName):
            raise ValueError(f"twin {self.twin!r} is not a TwinName")
        if not isinstance(self.gate, str) or not GATE_ALIAS_PATTERN.fullmatch(self.gate):
            raise ValueError(f"GATE {self.gate!r} is not a bare ssh alias")
        if not isinstance(self.host, str) or not self.host or any(c.isspace() for c in self.host):
            raise ValueError(f"host {self.host!r} is not a short host name")
        if self.email is not None and not isinstance(self.email, str):
            raise ValueError(f"email {self.email!r} is not a string")
        if not isinstance(self.public_keys, tuple) or not all(
            isinstance(line, str) and "\n" not in line for line in self.public_keys
        ):
            raise ValueError("public_keys must be a tuple of one-line strings")

    def render(self) -> str:
        """The genkey command when ``public_keys`` is empty, else the request I1 (TwConnect §5.3)."""
        name, gate = self.twin.name, self.gate
        if not self.public_keys:
            email = "EMAIL" if self.email is None else shlex.quote(self.email)
            return (
                f"# htbs tw-connect {name}: no UniversalKey on this machine (genkey where).\n"
                f"# Make one, then run htbs tw-connect {name} again:\n"
                f"genkey create --universal --email {email} "
                f"--server {shlex.quote(gate)}"
                + (f" --user {shlex.quote(self.login)}" if self.login else "")
                + f" --host {shlex.quote(self.host)}\n"
            )
        keys = "".join(f"    {json.dumps(line)},\n" for line in self.public_keys)
        return (
            f"# htbs tw-connect {name}: registration request for the ORX of {gate}.\n"
            f"# Send this block as it is. ORX runs asys register, and installs the repository "
            f"of {self.twin.tw} on the GATE in its current state if it is not there yet; "
            f"then run htbs tw-connect {name} again.\n"
            f'kind = "tw-connect"\n'
            f"name = {json.dumps(name)}\n"
            f"gate = {json.dumps(gate)}\n"
            + (f"login = {json.dumps(self.login)}\n" if self.login else "")
            + f"public_keys = [\n{keys}]\n"
        )


def _utc_now() -> datetime:
    """Now, in UTC."""
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class TwConnect:
    """``htbs tw-connect NAME``: ask the GATE for the twin NAME and write its answer in the local space.

    ``home``, ``record``, ``host`` and ``out`` default, at run time, to ``Path.home()``,
    ``PipelineRecord.load()``, X's short host name and ``sys.stdout``; ``runner`` runs genkey and
    ssh, ``checker`` checks the STATE, ``now`` names a new local space. Tests replace them.
    """

    name: str
    gate: str | None = None
    email: str | None = None
    dry_run: bool = False
    home: Path | None = None
    record: PipelineRecord | None = None
    runner: Runner = run
    checker: Callable[[str, str], None] = check_state
    now: Callable[[], datetime] = _utc_now
    host: str | None = None
    out: TextIO | None = None
    prompter: Prompter | None = None
    ukey_maker: Callable[..., int] = create_ukey
    login: str | None = None
    identity: Callable[[str], Path | None] = identity_public
    lower_host: Callable[[str], bool] = lower_host_block

    def run(self) -> int:
        """Run ``tw-connect`` and return one of the four ``EXIT_`` codes; never raises for its cases.

        1. the twin (2 when NAME or the record is bad); 2. ``--dry-run``: print :meth:`script` and
        return 0, running and writing nothing; 3. the local space (2); 4. the GATE given, ``--gate``
        or ``env.toml`` (2 when bad); 5. the KYC, ``genkey where`` (2; no UniversalKey: transfer, 4;
        no GATE given: the record's GATE with an adminSys-secrets key, else transfer, 4); 6. whois,
        ``genkey list`` (2; no public line: the genkey command, 3); 7. the GATE (a bad answer: 5; a key
        it does not know: I1, 3; refused, timed out, unreachable: 5); 8. the STATE check (5,
        nothing written); 9. the served write (2), then the summary, 0.
        """
        _log.info("tw-connect %s: start", self.name)
        # 1. the twin
        try:
            record = self.record if self.record is not None else PipelineRecord.load()
            twin = TwinName(record, self.name)
        except TwinNameError as exc:
            return self._stop(EXIT_USAGE, f"bad NAME or pipeline record: {exc}")
        home = Path.home() if self.home is None else Path(self.home)

        # 2. --dry-run: nothing runs, nothing is written, not even the local space
        if self.dry_run:
            return self._dry_run(home, record)

        # 3. the local space
        try:
            space = LocalSpace.find_or_make(home, self.now())
        except (LocalSpaceError, OSError) as exc:
            return self._stop(EXIT_USAGE, f"the local space: {exc}")

        # 4. the GATE given: --gate, else env.toml; a bad one stops before anything runs
        try:
            gate = self._gate(space)
        except (LocalSpaceError, ValueError) as exc:
            return self._stop(EXIT_USAGE, str(exc))

        copied = False
        # 5. KYC, no password: no UniversalKey, or no GATE known, and the twin is transferred
        try:
            kyc = Whois.kyc(self.runner)
        except WhoisError as exc:
            return self._stop(EXIT_USAGE, f"genkey: {exc}")
        email = self._ask_email(self.email) if kyc.has_ukey else self.email
        if not kyc.has_ukey:
            code = self._transfer(twin, record, "no UniversalKey on this machine", home)
            if code is not None:
                return code
            # a private twin and no ukey: ukey create
            if self.prompter is None:  # nobody to ask: the command is printed, exit 3
                self._print(_UKEY_CREATE)
                self._print(RegistrationRequest(twin, gate or record.gate_alias, self._host(), email, (), self._login()).render())
                return self._stop(EXIT_REGISTER, "private twin, no UniversalKey: ukey create")
            made = self._present_ukey(kyc, gate, email, record)
            if isinstance(made, int):
                return self._stop(made, "private twin, no UniversalKey made")
            kyc, gate, email = made
            if not kyc.has_ukey:
                return self._stop(EXIT_REGISTER, "private twin, still no UniversalKey")
            copied = self._copy_id(gate)  # the new key goes to the GATE: its address is known now
        if gate is None and (kyc.has_crypt or self.prompter is not None):
            gate = record.gate_alias
            _log.info("GATE: the default of the pipeline record, %s (adminSys-secrets key found)", record.gate)
        if gate is None:
            code = self._transfer(twin, record, "no adminSys-secrets key and no --gate", home)
            if code is not None:
                return code
            # a private twin and a ukey: ukey passwd, the master password typed into genkey
            self._print(_UKEY_PASSWD)
            gate = record.gate_alias
        _log.info("GATE: %s", gate)

        # 6. whois(X): the public lines, the master password typed into genkey
        try:
            whois = kyc.keys(email, self.runner)
        except WhoisError as exc:
            return self._stop(EXIT_USAGE, f"genkey: {exc}")
        host = self._host()
        if whois.public_key is None:
            self._print(RegistrationRequest(twin, gate, host, email, (), self._login()).render())
            return self._stop(EXIT_REGISTER, "no UniversalKey public line: the genkey command printed")

        # 7. ask the GATE
        try:
            answer = GateSession(gate, self.runner).tw_connect(twin)
        except AnswerError as exc:
            return self._stop(EXIT_GATE, f"bad answer: {exc}")
        if (
            isinstance(answer, Refused)
            and answer.reason == "unknown-key"
            and not copied
            and self._copy_id(gate)
        ):  # a ukey the GATE refuses: put its key there, once, then ask again
            try:
                answer = GateSession(gate, self.runner).tw_connect(twin)
            except AnswerError as exc:
                return self._stop(EXIT_GATE, f"bad answer: {exc}")
        if isinstance(answer, Refused):
            if answer.reason == "unknown-key":
                request = RegistrationRequest(twin, gate, host, email, whois.public_keys, self._login())
                self._print(request.render())
                return self._stop(EXIT_REGISTER, "the GATE does not know the key: request I1 printed")
            if answer.reason == "unreachable" and self.lower_host(gate):
                self._print(
                    f"# Your ~/.ssh/config names the GATE {gate.lower()}: GATE names are in capitals.\n"
                    f"# Write its block as  Host {gate}  and run htbs tw-connect {twin.name} again.\n"
                )
            return self._stop(answer.exit_code, f"the GATE {gate}: {answer.reason}: {answer.detail}")

        # 8. the Merkle root of STATE
        try:
            self.checker(answer.gts, answer.merkle_root)
        except AnswerError as exc:
            return self._stop(EXIT_GATE, f"bad STATE, nothing written: {exc}")

        # 9. the served write, all or nothing
        try:
            cgs = LocalSpace.render_cgs(
                answer.parts,
                project=answer.tw,
                branch=record.default_branch if answer.role == "devx" else answer.branch,
                fallback_branch=record.fallback_branch,
            )
            config = config_name(twin.name, answer.role, record)
            env = LocalSpace.render_env(
                {
                    "gate": gate,
                    "tw": answer.tw,
                    "twx": answer.twx,
                    "i": answer.i,
                    "branch": answer.branch,
                    "state": answer.state,
                    "merkle_root": answer.merkle_root,
                    "home": answer.home,
                    "host_ts": answer.host_ts,
                    "pipeline": record.to_dict(),
                }
            )
            space.write_served(state=answer.state, gts=answer.gts, cgs=cgs, env=env, config=(config, cgs))
        except LocalSpaceError as exc:
            return self._stop(EXIT_USAGE, f"the local space: {exc}")
        _log.info("tw-connect %s: served %s in %s", self.name, answer.twx, space.root)

        # 10. the Operating Space: cgitsync bootstrap of .config/NAME.cgs (a DEVX: NAME-dev-SUFFIX.cgs)
        source = space.root / ".config" / config
        self._print(self._summary(space, gate, answer))
        opened = self._bootstrap(source, answer, home)
        if opened is None:
            self._print(f"bootstrap it by hand: cgitsync bootstrap {shlex.quote(str(source))} {answer.tw}\n")
            return self._stop(EXIT_USAGE, "cgitsync bootstrap failed: the local space is written, the Operating Space is not")
        task = ROLE_TASK[answer.role]
        if answer.pixi:
            try:
                self._place_pixi(opened, answer.pixi)
            except OSError as exc:
                return self._stop(EXIT_USAGE, f"pixi.toml not placed in {opened}: {exc}")
            self._print(f"operating space: {opened}\ngo there: cd {shlex.quote(str(opened))} && pixi run {task}\n")
            if answer.role == "devx":
                self._print("choose a state: cgitsync release load RELEASE, from the Operating Space\n")
        else:
            self._print(f"operating space: {opened}\ngo there: cd {shlex.quote(str(opened))}\n")
            _log.warning("the GATE sent no pixi.toml: none placed in %s", opened)
        return EXIT_SERVED

    def script(self, space: LocalSpace | None, gate: str | None, record: PipelineRecord | None = None) -> str:
        """The dry-run text: each step of ``tw-connect`` as plain bash (TwConnect §5.4).

        With a local space found, its root replaces the lines that make one; with no gate,
        ``GATE`` stands for it; with no e-mail, ``EMAIL``. The transfer repository and the default
        GATE come from ``record``, else ``self.record``, else HTBS's own pipeline record.

        Raises:
            TwinNameError: NAME breaks ``NAME_PATTERN``.
            ValueError: ``gate`` is not a bare ssh alias.
        """
        if not isinstance(self.name, str) or not NAME_PATTERN.fullmatch(self.name):
            raise TwinNameError(f"NAME {self.name!r} does not match {NAME_PATTERN.pattern}")
        if gate is not None and (not isinstance(gate, str) or not GATE_ALIAS_PATTERN.fullmatch(gate)):
            raise ValueError(f"GATE {gate!r} is not a bare ssh alias")
        name = self.name
        email = "EMAIL" if self.email is None else shlex.quote(self.email)
        if record is None:
            record = self.record if self.record is not None else PipelineRecord.load()
        transfer = record.transfer_repository(name)
        default = record.gate_alias
        if space is None:
            local = (
                "TS=$(date -u +%Y%m%d%H%M%S)\n"
                'LOCAL="$HOME/.cgs/htbs-$TS"\n'
                'install -d -m 0700 "$LOCAL" "$LOCAL/.config" "$LOCAL/.cgitsync"\n'
                'install -m 0600 /dev/null "$LOCAL/env.toml"\n'
                'install -m 0600 /dev/null "$LOCAL/name.cgs"\n'
            )
        else:
            local = f"LOCAL={shlex.quote(str(space.root))}\n"
        return (
            "#!/usr/bin/env bash\n"
            f"# htbs tw-connect {name} --dry-run: each step as plain bash; htbs ran none of it.\n"
            "# Run it from the HTBS clone, inside pixi shell.\n"
            "set -euo pipefail\n"
            "# 1. the local space\n"
            f"{local}"
            "# 2. KYC: genkey where lists the ukey and crypt files; no ukey: no GATE, "
            f"transfer to {transfer} (exit 4)\n"
            "genkey where\n"
            f"genkey list --public --email {email}\n"
            f"# 3. the GATE: --gate, else env.toml, else {default} with an adminSys-secrets key (crypt), "
            "else transfer (exit 4)\n"
            "# 4. no public line, or a key the GATE refuses: send the registration request to ORX (exit 3)\n"
            "# 5. served: the GATE answers I2, one TOML document on stdout\n"
            f"ssh -o ConnectTimeout={CONNECT_TIMEOUT} {gate or 'GATE'} tw-connect {name}\n"
            "# 6. check the Merkle root of STATE, then write .cgitsync/STATE (0400), "
            'name.cgs and env.toml in "$LOCAL"\n'
            "# 7. the Operating Space, in $HOME/.cgs; a DEVX bootstraps "
            f"{config_name(name, 'devx', record)} instead\n"
            f'cgitsync bootstrap "$LOCAL/.config/{config_name(name, "usrx", record)}" {record.prefix}-{name}\n'
        )

    # -- the steps ----------------------------------------------------------------------------

    def _dry_run(self, home: Path, record: PipelineRecord | None = None) -> int:
        """Step 2: find the local space (make nothing), name the gate, print the script."""
        try:
            space = LocalSpace.find(home)
        except LocalSpaceError as exc:
            return self._stop(EXIT_USAGE, f"the local space: {exc}")
        try:
            gate = self._gate(space)
            text = self.script(space, gate, record)
        except (LocalSpaceError, ValueError) as exc:
            return self._stop(EXIT_USAGE, str(exc))
        self._print(text)
        _log.info("tw-connect %s --dry-run: script printed, nothing run", self.name)
        return EXIT_SERVED

    def _gate(self, space: LocalSpace | None) -> str | None:
        """``--gate``, else the ``gate`` kept in ``env.toml``, else None (the KYC may then give
        the pipeline record's GATE).

        Raises:
            LocalSpaceError: ``env.toml`` is not TOML or cannot be read.
            ValueError: the gate is not a bare ssh alias.
        """
        gate: object = self.gate
        source = "--gate"
        if gate is None and space is not None and space.env_path.is_file():
            gate = space.read_env().get("gate")
            source = str(space.env_path)
        if gate is None:
            return None
        if not isinstance(gate, str) or not GATE_ALIAS_PATTERN.fullmatch(gate):
            raise ValueError(
                f"GATE {gate!r} from {source} is not a bare ssh alias ({GATE_ALIAS_PATTERN.pattern})"
            )
        return gate

    def _ask_email(self, email: str | None) -> str | None:
        """Interactive only: ask ``Enter your email`` when X gave no ``--email``; ``None`` if empty."""
        if email is not None or self.prompter is None:
            return email
        return self.prompter.text("Enter your email") or None

    def _present_ukey(
        self, kyc: Whois, gate: str | None, email: str | None, record: PipelineRecord
    ) -> tuple[Whois, str | None, str | None] | int:
        """Interactive only, a private twin and no UniversalKey: ask the e-mail, and nothing else,
        then make the UniversalKey through :attr:`ukey_maker`, which runs genkey in this process,
        for the GATE given or the record's. Returns the KYC asked again, the GATE and the e-mail;
        :data:`EXIT_REGISTER` when no e-mail is given; :data:`EXIT_USAGE` when genkey fails.
        """
        email = self._ask_email(email)
        if not email:
            return EXIT_REGISTER
        gate = gate or record.gate_alias
        if self.ukey_maker(email, gate, self._host(), record.gate_address, self._login()) != 0:
            return EXIT_USAGE
        try:
            kyc = Whois.kyc(self.runner)
        except WhoisError as exc:
            _log.error("genkey: %s", exc)
            return EXIT_USAGE
        return kyc, gate, email

    def _transfer(self, twin: TwinName, record: PipelineRecord, reason: str, home: Path) -> int | None:
        """Clone the public repository of ``twin`` over https into ``$HOME/.cgs/PREFIX-NAME``, print
        where, and return :data:`EXIT_TRANSFER`; :data:`EXIT_USAGE` when the clone fails, or the
        folder is already there (nothing is overwritten). ``None`` when the repository is private,
        that is when git asks a password (it is never allowed to ask on the terminal): htbs has
        printed :data:`PRIVATE_TWIN`, and the caller goes on to the ukey."""
        repository = record.transfer_repository(twin.name)
        url = _clone_url(repository)
        target = home / ".cgs" / f"{record.prefix}-{twin.name}"
        if url is None:
            self._print(_render_transfer(twin, repository, reason, None))
            return self._stop(EXIT_TRANSFER, f"{reason}: transferred to {repository}")
        if target.exists():
            self._print(_render_transfer(twin, repository, reason, target))
            return self._stop(EXIT_TRANSFER, f"{reason}: {target} is already there, nothing cloned")
        try:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            done = self.runner(["env", "GIT_TERMINAL_PROMPT=0", "git", "clone", url, str(target)], CLONE_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            done = None
            detail = redact(f"{type(exc).__name__}: {exc}")
        else:
            detail = redact((done.stderr or "").strip()) or f"exit {done.returncode}"
        if done is not None and done.returncode != 0 and _PRIVATE_CLONE.search(done.stderr or ""):
            self._print(PRIVATE_TWIN)
            _log.info("%s is private: git asked for a password", repository)
            return None
        if done is None or done.returncode != 0:
            self._print(_render_transfer(twin, repository, reason, None))
            return self._stop(EXIT_USAGE, f"git clone of {repository} failed: {detail}")
        self._print(_render_transfer(twin, repository, reason, target))
        return self._stop(EXIT_TRANSFER, f"{reason}: {repository} cloned into {target}")

    @staticmethod
    def _place_pixi(opened: Path, text: str) -> None:
        """Write the GATE's ``pixi.toml`` at the root of the Operating Space ``opened``. One that is
        already there with the same bytes is kept; with other bytes it is never overwritten.

        Raises:
            OSError: the file exists with other bytes, or cannot be written.
        """
        target = opened / "pixi.toml"
        data = text.encode("utf-8")
        if target.exists():
            if target.read_bytes() != data:
                raise FileExistsError(f"{target} exists with other bytes; it is never overwritten")
            return
        target.write_bytes(data)
        _log.info("pixi.toml placed: %s", target)

    def _bootstrap(self, source: Path, answer: Answer, home: Path) -> Path | None:
        """Run ``cgitsync bootstrap SOURCE PROJECT`` through the runner; it makes a fresh
        ``$HOME/.cgs/PROJECT-<timestamp>/``. Return that folder (the newest one), or None when
        cgitsync failed or made none."""
        base = home / ".cgs"
        before = set(base.glob(f"{answer.tw}-*"))
        try:
            done = self.runner(["cgitsync", "bootstrap", str(source), answer.tw], BOOTSTRAP_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            _log.error("cgitsync bootstrap: %s: %s", type(exc).__name__, exc)
            return None
        if done.returncode != 0:
            _log.error("cgitsync bootstrap failed, exit %d: %s", done.returncode, redact((done.stderr or "").strip()))
            return None
        made = sorted(set(base.glob(f"{answer.tw}-*")) - before, key=lambda p: p.stat().st_mtime)
        if not made:
            _log.error("cgitsync bootstrap made no %s-* folder in %s", answer.tw, base)
            return None
        return made[-1]

    def _copy_id(self, gate: str) -> bool:
        """Interactive only: ``ssh-copy-id -o PubkeyAuthentication=no -i KEY.pub GATE``, X typing the
        password of the GATE account on the terminal. KEY is the identity of the ``Host`` ``gate``.
        True when the key was copied; False when there is no terminal, no key, or ssh-copy-id failed."""
        if self.prompter is None:
            return False
        public = self.identity(gate)
        if public is None:
            _log.warning("no public key found for the Host %s in ~/.ssh/config: nothing to copy", gate)
            return False
        argv = ["ssh-copy-id", "-o", "PubkeyAuthentication=no", "-i", str(public), gate]
        try:
            done = self.runner(argv, COPY_ID_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            _log.error("ssh-copy-id: %s: %s", type(exc).__name__, exc)
            return False
        if done.returncode != 0:
            _log.error("ssh-copy-id failed, exit %d: %s", done.returncode, redact((done.stderr or "").strip()))
            return False
        _log.info("ssh-copy-id: %s copied to %s", public.name, gate)
        return True

    def _login(self) -> str | None:
        """X's login on the GATE, proposed to ORX: ``login``, else the name of X's user on this
        machine, made fit for a unix login (``^[a-z_][a-z0-9_-]{0,31}$``); ``None`` when none fits.
        An e-mail is never a login: the profile of X on the GATE is the group of its login."""
        if self.login is not None:
            return self.login
        raw = re.sub(r"[^a-z0-9_-]", "-", getpass.getuser().lower())[:32]
        return raw if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", raw) else None

    def _host(self) -> str:
        """X's short host name."""
        return self.host if self.host is not None else socket.gethostname().split(".")[0]

    @staticmethod
    def _summary(space: LocalSpace, gate: str, answer: Answer) -> str:
        """The served summary (TwConnect §5.5)."""
        return (
            f"served: {answer.twx} ({answer.tw}, i = {answer.i}, branch {answer.branch})\n"
            f"state: {space.cgitsync_dir / answer.state}, merkle root {answer.merkle_root}\n"
            f"local space: {space.root}\n"
            f"twin: {gate}:{answer.home}\n"
            f"open it: code --remote ssh-remote+{gate} {answer.home}\n"
        )

    def _print(self, text: str) -> None:
        """Write the product on ``out``, ``sys.stdout`` read now when None."""
        stream = sys.stdout if self.out is None else self.out
        stream.write(text)
        stream.flush()

    def _stop(self, code: int, message: str) -> int:
        """Log why ``tw-connect`` stops with ``code``, and return it."""
        level = logging.INFO if code in (EXIT_REGISTER, EXIT_TRANSFER) else logging.ERROR
        _log.log(level, "tw-connect %s: exit %d: %s", self.name, code, message)
        return code
