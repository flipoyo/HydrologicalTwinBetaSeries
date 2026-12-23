"""A twin's names: the pipeline record of HTBS, the twin TW and its states TWX and STATE.

The pipeline record (``.config/pipeline.toml``) gives the prefix; a NAME makes the twin
``TW = PREFIX-NAME`` (``ht-synthcase``); an index ``i`` makes its state ``TWX = NAME-i``
(``synthcase-1``), whose GitTree State file is ``STATE = PREFIX-NAME-i.gts``
(``ht-synthcase-1.gts``). ``i`` only grows: htbs reads it from the answer of the GATE.
"""

import logging
import re
import tomllib
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

__all__ = [
    "NAME_PATTERN",
    "PIPELINE_TOML",
    "PipelineRecord",
    "TwinName",
    "TwinNameError",
    "TwinState",
]

_log = logging.getLogger(__name__)

NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9]*")
"""The rule of a NAME, an alias and a prefix, used with ``fullmatch``."""

PIPELINE_TOML: Final[Path] = Path(__file__).resolve().parents[2] / ".config" / "pipeline.toml"
"""HTBS's pipeline record, ``.config/pipeline.toml`` at the root of the repository."""

_PROJECT_PATTERN: Final = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_OWNER_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*@[a-z]+")
_TAG_PATTERN: Final = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
_BRANCH_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_GATE_NAME_PATTERN: Final = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)*")  # a host name of adminSys-secrets
_REPOSITORY_PATTERN: Final = re.compile(r"(github|gitlab):[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
_ADDRESS_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
_TRANSFER_PATTERN: Final = re.compile(r"(github|gitlab):[A-Za-z0-9][A-Za-z0-9_.-]*")

_RECORD_KEYS: Final = (
    "name",
    "alias",
    "prefix",
    "owner",
    "state",
    "default_branch",
    "fallback_branch",
    "gate",
    "transfer",
    "secrets",
    "gate_address",
)


class TwinNameError(ValueError):
    """A NAME, a record field or an index that breaks its rule; the message names the value and the rule."""


def _check(field: str, value: object, pattern: re.Pattern[str], *, empty: bool = False) -> None:
    """Raise TwinNameError unless ``value`` is a str matching ``pattern`` (or ``""`` if ``empty``)."""
    if not isinstance(value, str):
        raise TwinNameError(f"{field} {value!r} is not a string")
    if empty and value == "":
        return
    if not pattern.fullmatch(value):
        rule = f'"" or {pattern.pattern}' if empty else pattern.pattern
        raise TwinNameError(f"{field} {value!r} does not match {rule}")


@dataclass(frozen=True)
class PipelineRecord:
    """The pipeline record of a project: its name, alias, prefix, owner, release state, branches,
    default GATE and transfer owner.

    ``state`` is the release tag of a Merkle root, written by ``cgitsync release freeze``;
    ``""`` means no release yet. ``gate`` is the GATE htbs asks when X passed none and holds an
    adminSys-secrets key, as adminSys-secrets names it, always in capitals (``MOLO1``); it is also
    its ssh alias. ``transfer`` is ``provider:owner`` (``gitlab:htas1``): a twin htbs cannot
    serve from a GATE is sent to ``transfer/PREFIX-NAME``. ``gate_address`` is the seed of the GATE (an IP or a host name), which genkey writes as
    the ``HostName`` of its ssh alias, since adminSys-secrets, which holds the address, is
    encrypted and X has no key to it. ``secrets`` is the repository that
    holds the GATE ids, ``provider:owner/repository`` (``github:flipoyo/adminSys-secrets``); htbs
    never reads it.

    Raises:
        TwinNameError: a field that is not a str or breaks its rule.
    """

    name: str
    alias: str
    prefix: str
    owner: str
    state: str
    default_branch: str
    fallback_branch: str
    gate: str
    transfer: str
    secrets: str
    gate_address: str

    def __post_init__(self) -> None:
        _check("name", self.name, _PROJECT_PATTERN)
        _check("alias", self.alias, NAME_PATTERN)
        _check("prefix", self.prefix, NAME_PATTERN)
        _check("owner", self.owner, _OWNER_PATTERN)
        _check("state", self.state, _TAG_PATTERN, empty=True)
        _check("default_branch", self.default_branch, _BRANCH_PATTERN)
        _check("fallback_branch", self.fallback_branch, _BRANCH_PATTERN)
        _check("gate", self.gate, _GATE_NAME_PATTERN)
        _check("transfer", self.transfer, _TRANSFER_PATTERN)
        _check("secrets", self.secrets, _REPOSITORY_PATTERN)
        _check("gate_address", self.gate_address, _ADDRESS_PATTERN)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "PipelineRecord":
        """Build a record from exactly the eleven keys.

        Raises:
            TwinNameError: ``data`` is not a mapping, a key is missing or unknown, or a field is bad.
        """
        if not isinstance(data, Mapping):
            raise TwinNameError(f"pipeline record {data!r} is not a table")
        missing = [key for key in _RECORD_KEYS if key not in data]
        if missing:
            raise TwinNameError(f"pipeline record misses the key(s) {', '.join(missing)}")
        unknown = sorted(str(key) for key in data if key not in _RECORD_KEYS)
        if unknown:
            raise TwinNameError(f"pipeline record has the unknown key(s) {', '.join(unknown)}")
        return cls(**{key: data[key] for key in _RECORD_KEYS})

    @classmethod
    def from_toml(cls, path: Path) -> "PipelineRecord":
        """Read a record from the TOML file ``path``.

        Raises:
            TwinNameError: the file cannot be read, is not TOML, or holds a bad record.
        """
        try:
            with Path(path).open("rb") as stream:
                data = tomllib.load(stream)
        except OSError as error:
            _log.error("pipeline record %s cannot be read: %s", path, error)
            raise TwinNameError(f"pipeline record {str(path)!r} cannot be read: {error}") from error
        except tomllib.TOMLDecodeError as error:
            _log.error("pipeline record %s is not TOML: %s", path, error)
            raise TwinNameError(f"pipeline record {str(path)!r} is not TOML: {error}") from error
        try:
            record = cls.from_dict(data)
        except TwinNameError as error:
            _log.error("pipeline record %s refused: %s", path, error)
            raise
        _log.info("pipeline record %s loaded: %s, prefix %s", path, record.name, record.prefix)
        return record

    @classmethod
    def load(cls, path: Path | None = None) -> "PipelineRecord":
        """Read the record at ``path``, HTBS's ``PIPELINE_TOML`` by default.

        Raises:
            TwinNameError: as ``from_toml``.
        """
        return cls.from_toml(PIPELINE_TOML if path is None else path)

    def to_dict(self) -> dict[str, str]:
        """The eleven fields, in the order of ``.config/pipeline.toml``."""
        return {key: getattr(self, key) for key in _RECORD_KEYS}

    @property
    def released(self) -> bool:
        """Whether the record names a release tag (``state`` not empty)."""
        return self.state != ""

    @property
    def gate_alias(self) -> str:
        """The ssh alias of the default GATE: its name, always in capitals (``MOLO1``)."""
        return self.gate

    def transfer_repository(self, name: str) -> str:
        """``transfer/PREFIX-NAME`` (``gitlab:htas1/ht-synthcase``), where a twin goes with no GATE.

        Raises:
            TwinNameError: ``name`` breaks ``NAME_PATTERN``.
        """
        _check("NAME", name, NAME_PATTERN)
        return f"{self.transfer}/{self.prefix}-{name}"

    def branch(self, existing: Collection[str]) -> str:
        """The branch to use among ``existing``: ``default_branch``, else ``fallback_branch``.

        Raises:
            TwinNameError: neither branch is in ``existing``.
        """
        if self.default_branch in existing:
            return self.default_branch
        if self.fallback_branch in existing:
            _log.info(
                "branch %s does not exist, falling back to %s",
                self.default_branch,
                self.fallback_branch,
            )
            return self.fallback_branch
        _log.error(
            "neither branch %s nor %s exists among %s",
            self.default_branch,
            self.fallback_branch,
            sorted(existing),
        )
        raise TwinNameError(
            f"neither default_branch {self.default_branch!r} nor fallback_branch "
            f"{self.fallback_branch!r} exists among {sorted(existing)!r}"
        )


@dataclass(frozen=True)
class TwinName:
    """The twin ``TW = PREFIX-NAME`` of a pipeline record.

    Raises:
        TwinNameError: ``record`` is not a PipelineRecord, or ``name`` breaks ``NAME_PATTERN``.
    """

    record: PipelineRecord
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.record, PipelineRecord):
            raise TwinNameError(f"record {self.record!r} is not a PipelineRecord")
        _check("NAME", self.name, NAME_PATTERN)

    @property
    def tw(self) -> str:
        """``PREFIX-NAME``, e.g. ``ht-synthcase``."""
        return f"{self.record.prefix}-{self.name}"

    def state(self, i: int) -> "TwinState":
        """The state ``i`` of this twin.

        Raises:
            TwinNameError: as ``TwinState``.
        """
        return TwinState(self, i)


@dataclass(frozen=True)
class TwinState:
    """The state ``i`` of a twin: ``TWX = NAME-i`` and ``STATE = PREFIX-NAME-i.gts``.

    ``i`` only grows: ``next()`` gives ``i + 1`` and there is no way down.

    Raises:
        TwinNameError: ``twin`` is not a TwinName, or ``i`` is not an int (a bool is refused) >= 1.
    """

    twin: TwinName
    i: int

    def __post_init__(self) -> None:
        if not isinstance(self.twin, TwinName):
            raise TwinNameError(f"twin {self.twin!r} is not a TwinName")
        if isinstance(self.i, bool) or not isinstance(self.i, int):
            raise TwinNameError(f"i {self.i!r} is not an integer")
        if self.i < 1:
            raise TwinNameError(f"i {self.i!r} is not >= 1")

    @property
    def twx(self) -> str:
        """``NAME-i``, e.g. ``synthcase-1``."""
        return f"{self.twin.name}-{self.i}"

    @property
    def gts(self) -> str:
        """The STATE file name ``PREFIX-NAME-i.gts``, e.g. ``ht-synthcase-1.gts``."""
        return f"{self.twin.tw}-{self.i}.gts"

    def next(self) -> "TwinState":
        """The next state, ``i + 1``."""
        return TwinState(self.twin, self.i + 1)
