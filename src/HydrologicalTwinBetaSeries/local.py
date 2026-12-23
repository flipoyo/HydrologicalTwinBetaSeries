"""The local space of htbs on X: $HOME/.cgs/htbs-<TS>/, its name.cgs, its env.toml and its STATE files.

The local space is one folder per machine, mode 0700, holding ``.config/``, ``.cgitsync/``,
``env.toml`` and ``name.cgs``. It is made empty by the first ``htbs tw-connect`` and served, all or
nothing, by each served one, which adds ``.cgitsync/<STATE>`` (read only, never rewritten) and
rewrites ``name.cgs`` and ``env.toml``. It holds no secret and no e-mail.

htbs writes its TOML by hand: a string is ``json.dumps(value)``, a valid TOML basic string, and an
integer is ``str(value)``; no TOML writer is needed.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

__all__ = [
    "CgsParts",
    "LOCAL_PATTERN",
    "LocalSpace",
    "LocalSpaceError",
    "REPO_ID_PATTERN",
    "STATE_PATTERN",
]

_log = logging.getLogger(__name__)

LOCAL_PATTERN: Final = re.compile(r"htbs-\d{14}")
"""The name of the local space folder, used with ``fullmatch``: ``htbs-<UTC %Y%m%d%H%M%S>``."""

REPO_ID_PATTERN: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]*:[^\s/:\\]+(/[^\s/:\\]+)+")
"""A repository id ``provider:owner/repository``, as cgitsync ``parse_repo_id`` reads it (``fullmatch``)."""

STATE_PATTERN: Final = re.compile(r"[a-z][a-z0-9]*-[a-z][a-z0-9]*-[1-9][0-9]*\.gts")
"""The name of a STATE file, ``PREFIX-NAME-i.gts``, used with ``fullmatch``."""

_KEY_PATTERN: Final = re.compile(r"[a-z][a-z0-9_]*")
_TS_FORMAT: Final = "%Y%m%d%H%M%S"
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o600
_CONFIG_FILE: Final = re.compile(r"[a-z][a-z0-9]*(-dev-[a-z0-9]+)?\.cgs")
_STATE_MODE: Final = 0o400
_CGS_HEADER: Final = (
    "# name.cgs of {project}, written by htbs tw-connect from the answer of the GATE; do not edit.\n"
    "# .cgs the project, .pipeline private/distant (read-only), .local private/local (writable).\n"
)
_ENV_HEADER: Final = (
    "# env.toml of the htbs local space, written by htbs tw-connect; no secret, no e-mail.\n"
)


class LocalSpaceError(RuntimeError):
    """The local space cannot be found, made or written: several htbs-<TS> (each named, sorted), a mode
    not 0700, a STATE that would change, a bad part, a failed write."""


def _refuse(message: str) -> LocalSpaceError:
    """Log a refusal at ERROR and return the error to raise."""
    _log.error("local space refused: %s", message)
    return LocalSpaceError(message)


@dataclass(frozen=True)
class CgsParts:
    """The three parts of ``name.cgs``, each a repository id ``provider:owner/repository``.

    ``pipeline`` is ``.pipeline`` (private/distant, read-only on X), ``local`` is ``.local``
    (private/local, writable, as asys names it) and ``cgs`` is the project, the root of the tree.

    Raises:
        LocalSpaceError: a part that is not a string fully matching ``REPO_ID_PATTERN``.
    """

    pipeline: str
    local: str
    cgs: str

    def __post_init__(self) -> None:
        for field in ("pipeline", "local", "cgs"):
            value = getattr(self, field)
            if not isinstance(value, str) or not REPO_ID_PATTERN.fullmatch(value):
                raise _refuse(
                    f"the part {field} = {value!r} is not a repository id provider:owner/repository"
                )


@dataclass(frozen=True)
class LocalSpace:
    """The local space ``$HOME/.cgs/htbs-<TS>/`` of htbs on X, one per machine.

    Its lifecycle: absent, then made (the four entries, ``env.toml`` and ``name.cgs`` empty) by
    ``find_or_make``, then served by ``write_served``.
    """

    root: Path

    @property
    def ts(self) -> str:
        """The folder name, ``htbs-<TS>``."""
        return self.root.name

    @property
    def config_dir(self) -> Path:
        """``root/.config``."""
        return self.root / ".config"

    @property
    def cgitsync_dir(self) -> Path:
        """``root/.cgitsync``, where the STATE files live."""
        return self.root / ".cgitsync"

    @property
    def env_path(self) -> Path:
        """``root/env.toml``."""
        return self.root / "env.toml"

    @property
    def cgs_path(self) -> Path:
        """``root/name.cgs``."""
        return self.root / "name.cgs"

    # -- finding and making -------------------------------------------------------------------

    @classmethod
    def find(cls, home: Path) -> LocalSpace | None:
        """The local space under ``home/.cgs``, or None when there is none. Makes nothing.

        Raises:
            LocalSpaceError: several ``htbs-<TS>`` folders (D1 a), each named, sorted; or
                ``home/.cgs`` cannot be listed.
        """
        base = Path(home) / ".cgs"
        if not base.is_dir():
            return None
        try:
            found = sorted(
                p for p in base.iterdir() if LOCAL_PATTERN.fullmatch(p.name) and p.is_dir()
            )
        except OSError as exc:
            raise _refuse(f"cannot list {base}: {exc}") from exc
        if not found:
            return None
        if len(found) > 1:
            names = ", ".join(str(p) for p in found)
            raise _refuse(f"several local spaces, keep one: {names}")
        _log.info("local space found: %s", found[0])
        return cls(found[0])

    @classmethod
    def find_or_make(cls, home: Path, now: datetime) -> LocalSpace:
        """Find the local space, or make ``htbs-<now in UTC>`` with its four entries.

        ``home/.cgs`` is made 0700 when absent. Found or made, the folder must be 0700, and each
        missing entry is made: ``.config/`` and ``.cgitsync/`` 0700, ``env.toml`` and ``name.cgs``
        empty, 0600. What exists is never chmodded. A naive ``now`` is taken as UTC.

        Raises:
            LocalSpaceError: from ``find``; a folder not 0700; an entry of the wrong kind; a
                failed make.
        """
        space = cls.find(home)
        if space is None:
            base = Path(home) / ".cgs"
            utc = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
            root = base / f"htbs-{utc.strftime(_TS_FORMAT)}"
            try:
                if not base.is_dir():
                    cls._make_dir(base)
                cls._make_dir(root)
            except OSError as exc:
                raise _refuse(f"cannot make {root}: {exc}") from exc
            _log.info("local space made: %s", root)
            space = cls(root)
        space._check_mode()
        space._make_entries()
        return space

    @staticmethod
    def _make_dir(path: Path) -> None:
        """Make one directory, 0700 whatever the umask; it must not exist."""
        path.mkdir(mode=_DIR_MODE)
        os.chmod(path, _DIR_MODE)

    def _check_mode(self) -> None:
        mode = stat.S_IMODE(self.root.stat().st_mode)
        if mode != _DIR_MODE:
            raise _refuse(f"{self.root} has mode {mode:04o}, not 0700")

    def _make_entries(self) -> None:
        for path in (self.config_dir, self.cgitsync_dir):
            if path.is_dir():
                continue
            if path.exists() or path.is_symlink():
                raise _refuse(f"{path} exists and is not a directory")
            try:
                self._make_dir(path)
            except OSError as exc:
                raise _refuse(f"cannot make {path}: {exc}") from exc
            _log.info("local space entry made: %s", path)
        for path in (self.env_path, self.cgs_path):
            if path.is_file():
                continue
            if path.exists() or path.is_symlink():
                raise _refuse(f"{path} exists and is not a file")
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
                try:
                    os.fchmod(fd, _FILE_MODE)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise _refuse(f"cannot make {path}: {exc}") from exc
            _log.info("local space entry made: %s", path)

    # -- reading ------------------------------------------------------------------------------

    def read_env(self) -> dict[str, object]:
        """``env.toml`` read with tomllib; ``{}`` when it is empty.

        Raises:
            LocalSpaceError: ``env.toml`` cannot be read, or is not TOML.
        """
        try:
            text = self.env_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise _refuse(f"cannot read {self.env_path}: {exc}") from exc
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise _refuse(f"{self.env_path} is not TOML: {exc}") from exc

    # -- rendering ----------------------------------------------------------------------------

    @staticmethod
    def render_cgs(parts: CgsParts, *, project: str, branch: str, fallback_branch: str) -> str:
        """The text of ``name.cgs``: the project at the root, ``.pipeline`` and ``.local``.

        Raises:
            LocalSpaceError: ``parts`` is not a ``CgsParts``, or ``project``, ``branch`` or
                ``fallback_branch`` is not a non-empty string free of white space and control
                characters.
        """
        if not isinstance(parts, CgsParts):
            raise _refuse(f"the parts of name.cgs must be CgsParts, not {type(parts).__name__}")
        for label, value in (("project", project), ("branch", branch), ("fallback_branch", fallback_branch)):
            if not isinstance(value, str) or not value or any(c.isspace() or not c.isprintable() for c in value):
                raise _refuse(f"name.cgs {label} = {value!r} is not a bare name")
        q = json.dumps
        fb = q(fallback_branch)
        return (
            _CGS_HEADER.format(project=project)
            + f"project = {{ name = {q(project)}, default_branch = {q(branch)} }}\n"
            + "\n"
            + "repos = [\n"
            + f"    {{ repository = {q(parts.cgs)}, fallback_branch = {fb} }},\n"
            + f"    {{ repository = {q(parts.pipeline)}, relative_path = \".pipeline\", "
            f"fallback_branch = {fb}, private = true }},\n"
            + f"    {{ repository = {q(parts.local)}, relative_path = \".local\", "
            f"fallback_branch = {fb}, private = true, writable = true }},\n"
            + "]\n"
        )

    @staticmethod
    def render_env(values: Mapping[str, str | int | Mapping[str, str | int]]) -> str:
        """The text of ``env.toml``: the header line, each scalar in the order given, then each table.

        A table is a blank line, ``[key]`` and its scalars. A string is written with ``json.dumps``
        and an integer with ``str``.

        Raises:
            LocalSpaceError: a key not fully matching ``[a-z][a-z0-9_]*``; a ``bool`` or a value
                that is neither a string, an integer nor (at the top) a table of those.
        """
        if not isinstance(values, Mapping):
            raise _refuse(f"env.toml values must be a mapping, not {type(values).__name__}")
        scalars: list[str] = []
        tables: list[str] = []
        for key, value in values.items():
            LocalSpace._check_key(key)
            if isinstance(value, Mapping):
                lines = [f"[{key}]"]
                for sub_key, sub_value in value.items():
                    LocalSpace._check_key(sub_key)
                    lines.append(f"{sub_key} = {LocalSpace._scalar(f'{key}.{sub_key}', sub_value)}")
                tables.append("\n" + "\n".join(lines) + "\n")
            else:
                scalars.append(f"{key} = {LocalSpace._scalar(key, value)}\n")
        return _ENV_HEADER + "".join(scalars) + "".join(tables)

    @staticmethod
    def _check_key(key: object) -> None:
        if not isinstance(key, str) or not _KEY_PATTERN.fullmatch(key):
            raise _refuse(f"env.toml key {key!r} does not match [a-z][a-z0-9_]*")

    @staticmethod
    def _scalar(key: str, value: object) -> str:
        if isinstance(value, bool):
            raise _refuse(f"env.toml {key} is a bool; htbs writes no bool in env.toml")
        if isinstance(value, str):
            return json.dumps(value)
        if isinstance(value, int):
            return str(int(value))
        raise _refuse(f"env.toml {key} is a {type(value).__name__}, not a string or an integer")

    # -- serving ------------------------------------------------------------------------------

    def write_served(
        self, *, state: str, gts: str, cgs: str, env: str, config: tuple[str, str] | None = None
    ) -> None:
        """Write a served answer, all or nothing: ``.cgitsync/<state>``, ``name.cgs``, ``env.toml``,
        and ``.config/<file>`` when ``config`` is ``(file, text)``, the ``.cgs`` that
        ``cgitsync bootstrap`` reads (mode 0600, ``file`` a bare ``*.cgs`` name).

        ``.cgitsync/<state>`` gets ``gts``, read only (0400); when it exists with the same bytes it
        is kept, and with other bytes the call is refused before anything is written. Each file is
        written to ``<target>.tmp`` in its folder, given its mode (STATE 0400, ``name.cgs`` and
        ``env.toml`` 0600), then ``os.replace``'d in that order. Any failure removes the ``.tmp``
        files, undoes the replacements already made, and raises.

        Raises:
            LocalSpaceError: a ``state`` not fully matching ``STATE_PATTERN``; a text that is not a
                string; a STATE that would change; a failed write.
        """
        if not isinstance(state, str) or not STATE_PATTERN.fullmatch(state):
            raise _refuse(f"STATE {state!r} does not match PREFIX-NAME-i.gts")
        for label, text in (("gts", gts), ("cgs", cgs), ("env", env)):
            if not isinstance(text, str):
                raise _refuse(f"the {label} text must be a string, not {type(text).__name__}")
        state_path = self.cgitsync_dir / state
        data = gts.encode("utf-8")
        keep_state = False
        if state_path.exists() or state_path.is_symlink():
            try:
                existing = state_path.read_bytes()
            except OSError as exc:
                raise _refuse(f"cannot read {state_path}: {exc}") from exc
            if existing != data:
                raise _refuse(f"{state_path} exists with other bytes; a STATE is never rewritten")
            keep_state = True
            _log.info("STATE kept, same bytes: %s", state_path)

        targets: list[tuple[Path, bytes, int]] = []
        if not keep_state:
            targets.append((state_path, data, _STATE_MODE))
        targets.append((self.cgs_path, cgs.encode("utf-8"), _FILE_MODE))
        targets.append((self.env_path, env.encode("utf-8"), _FILE_MODE))
        if config is not None:
            file, text = config
            if not isinstance(file, str) or not _CONFIG_FILE.fullmatch(file) or not isinstance(text, str):
                raise _refuse(f"the config file {file!r} is not a bare NAME.cgs")
            targets.append((self.root / ".config" / file, text.encode("utf-8"), _FILE_MODE))

        # The previous bytes of what will be replaced, to undo a half-done serve.
        previous: dict[Path, bytes | None] = {}
        tmps: list[Path] = []
        done: list[Path] = []
        try:
            for path, _, _ in targets:
                previous[path] = path.read_bytes() if path.is_file() else None
            for path, payload, mode in targets:
                tmp = path.with_name(path.name + ".tmp")
                tmp.unlink(missing_ok=True)
                tmps.append(tmp)
                self._write_new(tmp, payload, mode)
            for (path, _, _), tmp in zip(targets, tmps, strict=True):
                os.replace(tmp, path)
                done.append(path)
        except OSError as exc:
            self._undo(done, previous, tmps)
            raise _refuse(f"cannot write the served answer in {self.root}: {exc}") from exc
        for path in done:
            _log.info("written: %s", path)
        _log.info("local space served: %s, STATE %s", self.root, state)

    @staticmethod
    def _write_new(path: Path, data: bytes, mode: int) -> None:
        """Create ``path`` (it must not exist), write ``data`` in full, sync it and give it ``mode``."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)

    @staticmethod
    def _undo(done: list[Path], previous: Mapping[Path, bytes | None], tmps: list[Path]) -> None:
        """Remove every .tmp and put back what a half-done serve replaced; log what cannot be undone."""
        for tmp in tmps:
            try:
                tmp.unlink(missing_ok=True)
            except OSError as exc:
                _log.error("cannot remove %s: %s", tmp, exc)
        for path in reversed(done):
            old = previous.get(path)
            try:
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    tmp = path.with_name(path.name + ".tmp")
                    LocalSpace._write_new(tmp, old, _FILE_MODE)
                    os.replace(tmp, path)
                _log.warning("undone: %s", path)
            except OSError as exc:
                _log.error("cannot undo %s: %s", path, exc)
