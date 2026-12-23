"""A sandbox: a temporary root that plays a user's machine, and is destroyed after the test."""

from __future__ import annotations

import atexit
import dataclasses
import hashlib
import json
import os
import re
import secrets as _secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent

HTBS_ROOT: Path = Path(os.environ.get("HTBS_IT_ROOT") or HERE.parents[1]).resolve()
"""The tree under test: ``$HTBS_IT_ROOT`` when set, else the root of this repository."""

SEED_ADDRESS_TEST: str = "192.0.2.10"  # a documentation address: never contacted at the hermetic tier
TWIN: str = "synthcase"
CLONE_URL: str = "https://gitlab.com/htas1/ht-synthcase.git"
FAKE_MASTER: str = "FAKE-user-master-password-0001"
FAKE_PASSPHRASE: str = "FAKE-user-key-passphrase-0001"

MARKER = ".htbs-it-marker"
"""The file of a sandbox root that holds the pid of the run that made it."""
ROOT_PREFIX = "htbs-it-"


def _seed_address_live() -> str:
    try:
        record = tomllib.loads((HTBS_ROOT / ".config" / "pipeline.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return ""
    value = record.get("gate_address", "")
    return value if isinstance(value, str) else ""


SEED_ADDRESS_LIVE: str = _seed_address_live()
"""``gate_address`` of ``.config/pipeline.toml`` (what ``PipelineRecord.load()`` reads)."""

_SHIM_NAMES = ("ssh", "ssh-copy-id", "git", "cgitsync")
_SHIM_DIR = HERE / "shims"


def env_bin() -> Path:
    """The ``bin/`` of the pixi environment of the tree under test (else that of this interpreter)."""
    candidate = HTBS_ROOT / ".pixi" / "envs" / "default" / "bin"
    return candidate if candidate.is_dir() else Path(sys.executable).parent


def tool_path(name: str) -> str | None:
    """The absolute path of a program: the environment's ``bin/``, this interpreter's, then ``PATH``."""
    for folder in (env_bin(), Path(sys.executable).parent):
        found = folder / name
        if found.is_file() and os.access(found, os.X_OK):
            return str(found)
    return shutil.which(name)


@dataclasses.dataclass(frozen=True)
class Run:
    """What one command printed and returned."""

    code: int
    stdout: str
    stderr: str
    argv: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Call:
    """One call a shim recorded in ``<root>/ctl/calls.jsonl``."""

    prog: str
    argv: tuple[str, ...]
    env: dict[str, str]
    cwd: str


# -- the registry of live roots, and what clears them ------------------------------------------------

_LIVE: dict[Path, Sandbox] = {}
_CREATED: set[str] = set()
"""Names of every root this process ever made."""


def _unlock(path: Path) -> None:
    """Make every folder under ``path`` writable (a STATE is 0400, a local space 0700)."""
    try:
        if path.is_symlink() or not path.is_dir():
            return
        os.chmod(path, 0o700)
        for child in list(path.iterdir()):
            _unlock(child)
    except OSError:
        pass


def remove_tree(path: Path) -> None:
    """Remove ``path`` however its modes are; never raise."""
    _unlock(path)
    shutil.rmtree(path, ignore_errors=True)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _marker_pid(root: Path) -> int | None:
    try:
        return int((root / MARKER).read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _is_ours(root: Path) -> bool:
    """A root this run made, or one whose run is dead (a relic)."""
    pid = _marker_pid(root)
    return root.name in _CREATED or pid == os.getpid() or (pid is not None and not _pid_alive(pid))


def remove_stale_roots(tmp: Path | None = None) -> list[Path]:
    """Remove the ``htbs-it-*`` roots of a dead run (a ``kill -9``): marker file, dead pid."""
    base = Path(tmp) if tmp is not None else Path(tempfile.gettempdir())
    removed: list[Path] = []
    for root in sorted(base.glob(ROOT_PREFIX + "*")):
        pid = _marker_pid(root)
        if pid is not None and pid != os.getpid() and not _pid_alive(pid):
            remove_tree(root)
            removed.append(root)
    return removed


def destroy_all() -> None:
    """Destroy every sandbox still alive in this process."""
    for sandbox in list(_LIVE.values()):
        sandbox.destroy()


atexit.register(destroy_all)


def make_root(prefix: str = ROOT_PREFIX) -> Path:
    """A new temporary root, with its marker, in the temporary folder."""
    root = Path(tempfile.mkdtemp(prefix=prefix))
    (root / MARKER).write_text(f"{os.getpid()}\n", encoding="utf-8")
    _CREATED.add(root.name)
    return root


def _killpg(pgid: int) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError):
            return


class Sandbox:
    """One random user. Make it with :func:`new_sandbox` or the fixtures of ``conftest.py``,
    never with the constructor.

    A sandbox is a root ``<tmp>/htbs-it-XXXX/`` holding ``home/`` (``HOME``), ``bin/`` (the shims, or
    the ssh wrapper), ``ctl/`` (what the shims read and the calls they record), ``cache/``, ``tmp/``,
    ``gnupg/``, ``gitconfig`` and, at the hermetic tier, ``twin.git`` (the public twin). Nothing of it
    is outside the root, and :meth:`destroy` removes the root.
    """

    root: Path
    home: Path
    ssh_config: Path
    login: str
    email: str
    tier: str
    env: dict[str, str]
    gate: object | None

    def __init__(self, tier: str = "hermetic") -> None:
        if tier not in ("hermetic", "live"):
            raise ValueError(f"tier {tier!r} is neither 'hermetic' nor 'live'")
        self.tier = tier
        self.root = make_root()
        self._destroyed = False
        self._procs: list[subprocess.Popen] = []
        self._pgids: set[int] = set()
        _LIVE[self.root] = self
        try:
            self._build()
        except BaseException:
            self.destroy()
            raise

    # -- construction ----------------------------------------------------------------------------

    def _build(self) -> None:
        root = self.root
        self.home = root / "home"
        for name in ("home", "bin", "ctl", "cache", "tmp", "gnupg"):
            (root / name).mkdir()
        (root / "gnupg").chmod(0o700)
        self.ssh_config = self.home / ".ssh" / "config"
        token = _secrets.token_hex(3)
        self.login = f"htbs-it-{token}"
        self.email = f"{self.login}@fake.invalid"
        (root / "gitconfig").write_text(
            "[user]\n\tname = FAKE htbs-it\n\temail = fake@fake.invalid\n"
            "[init]\n\tdefaultBranch = HT-BETA\n[protocol \"file\"]\n\tallow = always\n",
            encoding="utf-8",
        )
        real = {
            "ssh": shutil.which("ssh") or "/usr/bin/ssh",
            "git": shutil.which("git") or "/usr/bin/git",
        }
        (root / "ctl" / "real.json").write_text(json.dumps(real), encoding="utf-8")
        (root / "ctl" / "calls.jsonl").write_text("", encoding="utf-8")
        self._real = real
        self.env = {
            "HOME": str(self.home),
            "LOGNAME": self.login,
            "USER": self.login,
            "PATH": f"{root / 'bin'}:{env_bin()}:/usr/bin:/bin",
            "XDG_CACHE_HOME": str(root / "cache"),
            "TMPDIR": str(root / "tmp"),
            "GNUPGHOME": str(root / "gnupg"),
            "GIT_CONFIG_GLOBAL": str(root / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "LANG": "C.UTF-8",
            "HTBS_IT_CTL": str(root / "ctl"),
        }
        if self.tier == "hermetic":
            from htbs_gate import FakeGate

            for name in _SHIM_NAMES + ("_shim.py",):
                target = root / "bin" / name
                text = (_SHIM_DIR / name).read_text(encoding="utf-8")
                if text.startswith("#!"):
                    text = f"#!{sys.executable}\n" + text.split("\n", 1)[1]
                target.write_text(text, encoding="utf-8")
                target.chmod(0o755 if name != "_shim.py" else 0o644)
            self.gate = FakeGate(root / "ctl")
            self.twin_public(False)
            self.cgitsync_fails(False)
        else:
            wrapper = root / "bin" / "ssh"
            wrapper.write_text(
                f'#!/bin/sh\nexec {real["ssh"]} -F "$HOME/.ssh/config" '
                '-o UserKnownHostsFile="$HOME/.ssh/known_hosts" '
                '-o StrictHostKeyChecking=accept-new "$@"\n',
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
            self.gate = None

    # -- running commands ------------------------------------------------------------------------

    def _exec(
        self,
        argv: Sequence[str],
        secrets: Sequence[str],
        timeout: float,
        cwd: Path | None = None,
    ) -> Run:
        text = "".join(f"{line}\n" for line in secrets)
        proc = subprocess.Popen(
            list(argv),
            env=self.env,
            cwd=str(cwd or self.root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
        self._pgids.add(proc.pid)
        try:
            try:
                out, err = proc.communicate(text, timeout=timeout)
            except subprocess.TimeoutExpired:
                _killpg(proc.pid)
                proc.communicate()
                raise
        finally:
            _killpg(proc.pid)
            if proc.poll() is None:
                proc.wait()
            self._pgids.discard(proc.pid)
        return Run(proc.returncode, out, err, tuple(argv))

    def run(self, *args: str, secrets: Sequence[str] = (), timeout: float = 120.0) -> Run:
        """Run ``pixi run --as-is /usr/bin/env PATH=<root>/bin:<env bin>:/usr/bin:/bin htbs *args``
        from ``HTBS_ROOT``, with ``env``, in a new session (no controlling terminal), the standard
        input a pipe that holds ``secrets``, one per line, and nothing when there are none (an
        empty, closed pipe). Return its :class:`Run`; an exit code is never an exception.

        Raises:
            subprocess.TimeoutExpired: the command ran longer than ``timeout`` seconds; its whole
                process group has been killed first.
        """
        pixi = shutil.which("pixi") or str(Path.home() / ".pixi" / "bin" / "pixi")
        argv = [
            pixi, "run", "--as-is", "/usr/bin/env", f"PATH={self.env['PATH']}", "htbs", *args,
        ]
        return self._exec(argv, secrets, timeout, cwd=HTBS_ROOT)

    def genkey(self, *args: str, secrets: Sequence[str] = (), timeout: float = 120.0) -> Run:
        """Run the real ``genkey ARGS`` with ``env`` and the same rules as :meth:`run`."""
        program = tool_path("genkey") or "genkey"
        return self._exec([program, *args], secrets, timeout)

    def spawn(self, argv: Sequence[str]) -> subprocess.Popen:
        """Start a long-lived process in its own session, killed by :meth:`destroy`."""
        proc = subprocess.Popen(
            list(argv), env=self.env, cwd=str(self.root), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        self._procs.append(proc)
        self._pgids.add(proc.pid)
        return proc

    # -- keys ------------------------------------------------------------------------------------

    @staticmethod
    def short_host() -> str:
        """The short host name, as htbs computes it."""
        return socket.gethostname().split(".")[0]

    def make_ukey(
        self, *, address: str | None = None, email: str | None = None,
        password: str = FAKE_MASTER, passphrase: str = FAKE_PASSPHRASE,
    ) -> str:
        """Make this user's UniversalKey with the real ``genkey create --universal ...``; return the
        public line (``ssh-ed25519 AAAA... E``).

        Raises:
            AssertionError: genkey failed; the message holds its exit code and stderr.
        """
        if address is None:
            address = SEED_ADDRESS_TEST if self.tier == "hermetic" else SEED_ADDRESS_LIVE
        email = email or self.email
        done = self.genkey(
            "create", "--universal", "--email", email, "--server", "MOLO1", "--address", address,
            "--user", self.login, "--host", self.short_host(), "--password-fd", "0", "--no-agent",
            "--new-store", secrets=[password, passphrase],
        )
        assert done.code == 0, f"genkey create failed, exit {done.code}: {done.stderr}"
        return self.public_line(email=email, password=password)

    def public_line(self, *, email: str | None = None, password: str = FAKE_MASTER) -> str:
        """``genkey list --public --email E``: the one public line of this user's key."""
        done = self.genkey(
            "list", "--public", "--email", email or self.email, "--password-fd", "0",
            secrets=[password],
        )
        assert done.code == 0, f"genkey list failed, exit {done.code}: {done.stderr}"
        lines = [ln for ln in done.stdout.splitlines() if ln.startswith("ssh-")]
        assert lines, f"genkey list printed no public line: {done.stdout!r}"
        return lines[0]

    def uid(self) -> str | None:
        """The 64-digit uid of this user's UniversalKey, or None when it has no key."""
        store = self.home / ".cgs" / ".ukey"
        if not store.is_dir():
            return None
        for path in sorted(store.iterdir()):
            match = re.fullmatch(r"([0-9a-f]{64})\.ukey", path.name)
            if match:
                return match.group(1)
        return None

    def rewrite_host_block(self, alias: str = "MOLO1", *, as_: str = "molo1") -> None:
        """Rename ``Host ALIAS`` to ``Host AS_`` in ``ssh_config``: the lower-case defect of C11."""
        text = self.ssh_config.read_text(encoding="utf-8")
        new = re.sub(rf"(?m)^Host {re.escape(alias)}$", f"Host {as_}", text)
        assert new != text, f"no 'Host {alias}' line in {self.ssh_config}"
        self.ssh_config.write_text(new, encoding="utf-8")

    # -- what the test reads ---------------------------------------------------------------------

    def tree(self) -> dict[str, str]:
        """What is under ``home`` now: ``{relative path: sha256 hex of the bytes, or "dir"}``."""
        found: dict[str, str] = {}

        def walk(folder: Path) -> None:
            for entry in sorted(os.scandir(folder), key=lambda e: e.name):
                rel = str(Path(entry.path).relative_to(self.home))
                if entry.is_symlink():
                    found[rel] = "link:" + os.readlink(entry.path)
                elif entry.is_dir(follow_symlinks=False):
                    found[rel] = "dir"
                    walk(Path(entry.path))
                else:
                    found[rel] = hashlib.sha256(Path(entry.path).read_bytes()).hexdigest()

        walk(self.home)
        return found

    def _cgs_dirs(self, pattern: str) -> list[Path]:
        base = self.home / ".cgs"
        if not base.is_dir():
            return []
        return sorted(p for p in base.iterdir() if p.is_dir() and re.fullmatch(pattern, p.name))

    def local_spaces(self) -> list[Path]:
        """The ``home/.cgs/htbs-<TS>`` folders, oldest first."""
        return self._cgs_dirs(r"htbs-\d{14}")

    def operating_spaces(self, tw: str = "ht-synthcase") -> list[Path]:
        """The ``home/.cgs/<tw>-<TS>`` folders (a served Operating Space), oldest first."""
        return self._cgs_dirs(re.escape(tw) + r"-\d{14}")

    def calls(self, prog: str | None = None) -> list[Call]:
        """The calls the shims recorded, in order, all or those of ``prog``."""
        path = self.root / "ctl" / "calls.jsonl"
        if not path.is_file():
            return []
        found = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            data = json.loads(line)
            call = Call(data["prog"], tuple(data["argv"]), dict(data["env"]), data["cwd"])
            if prog is None or call.prog == prog:
                found.append(call)
        return found

    # -- the hermetic switches -------------------------------------------------------------------

    def _write_ctl(self, name: str, data: dict) -> None:
        (self.root / "ctl" / name).write_text(json.dumps(data), encoding="utf-8")

    def twin_public(self, public: bool) -> None:
        """Hermetic: what the ``git`` shim answers to ``clone``: a private twin (False, the
        default: exit 128 with GitLab's own text) or a clone of ``twin.git`` (True)."""
        repo = self.root / "twin.git"
        if public and not repo.exists():
            work = self.root / "twin-work"
            git = self._real["git"]
            for argv in (
                [git, "init", "-q", "-b", "HT-BETA", str(work)],
                [git, "-C", str(work), "commit", "-q", "--allow-empty", "-m", "FAKE twin"],
                [git, "clone", "-q", "--bare", str(work), str(repo)],
            ):
                done = subprocess.run(argv, env=self.env, capture_output=True, text=True)
                assert done.returncode == 0, f"{argv}: {done.stderr}"
            shutil.rmtree(work)
        self._write_ctl("twin.json", {"public": bool(public), "repo": str(repo)})

    def cgitsync_fails(self, fails: bool = True) -> None:
        """Hermetic: the ``cgitsync`` shim exits 1 on ``bootstrap`` (C14)."""
        self._write_ctl("cgitsync.json", {"fail": bool(fails)})

    # -- the end ---------------------------------------------------------------------------------

    def destroy(self) -> None:
        """Remove everything this sandbox made, and stop what it started. Idempotent, and it does
        not raise: it kills every process of its sessions, makes every folder of the root writable,
        then removes the root."""
        if getattr(self, "_destroyed", False):
            return
        self._destroyed = True
        try:
            for pgid in list(self._pgids):
                _killpg(pgid)
            for proc in self._procs:
                try:
                    proc.wait(timeout=5)
                except Exception:  # noqa: BLE001 - destroy never raises
                    pass
            self._pgids.clear()
            remove_tree(self.root)
        except Exception:  # noqa: BLE001 - destroy never raises
            remove_tree(self.root)
        finally:
            _LIVE.pop(self.root, None)


@contextmanager
def new_sandbox(*, tier: str = "hermetic") -> Iterator[Sandbox]:
    """Make a sandbox, yield it, and destroy it in a ``finally``, whatever the body did."""
    sandbox = Sandbox(tier)
    try:
        yield sandbox
    finally:
        sandbox.destroy()


# -- the session check: nothing real changed ----------------------------------------------------------


def _listing(base: Path) -> dict[str, tuple[int, int]]:
    """Recursive ``{relative name: (size, mtime_ns)}`` of ``base``; empty when it is absent."""
    found: dict[str, tuple[int, int]] = {}
    if not base.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(base):
        for name in dirnames + filenames:
            full = Path(dirpath) / name
            try:
                st = full.lstat()
            except OSError:
                continue
            found[str(full.relative_to(base))] = (
                0 if stat.S_ISDIR(st.st_mode) else st.st_size, st.st_mtime_ns,
            )
    return found


def _processes(tmp: Path) -> list[str]:
    """The command lines that hold the root of a sandbox of this run (or of a dead run)."""
    needle = str(tmp / ROOT_PREFIX)
    mine = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        for match in re.finditer(re.escape(needle) + r"[^/\s:]*", cmd):
            if _is_ours(Path(match.group(0))):
                mine.append(f"{entry.name}: {cmd.strip()[:160]}")
                break
    return sorted(mine)


def world_snapshot(*, home: Path | None = None, tmp: Path | None = None) -> dict[str, object]:
    """What a test run must not change: ``~/.ssh`` and ``~/.cgs/.ukey`` (names, sizes, mtimes), the
    ``htbs-*``, ``ht-synthcase*`` and ``.ukey`` names of ``~/.cgs``, ``~/.gitconfig``, the ssh agent's
    ``ssh-add -l``, the ``htbs-it-*`` folders of the temporary folder that this run made (or a dead
    run left), and the processes that hold such a root. ``home`` and ``tmp`` name stand-ins (tests of
    the check); by default the real ones.
    """
    real_home = home is None
    base = Path(home) if home is not None else Path.home()
    temp = Path(tmp) if tmp is not None else Path(tempfile.gettempdir())
    cgs = base / ".cgs"
    names = sorted(
        p.name for p in cgs.iterdir()
        if p.name.startswith(("htbs-", "ht-synthcase")) or p.name == ".ukey"
    ) if cgs.is_dir() else []
    gitconfig = base / ".gitconfig"
    agent = None
    if real_home and os.environ.get("SSH_AUTH_SOCK"):
        try:
            done = subprocess.run(["ssh-add", "-l"], capture_output=True, text=True, timeout=5)
            agent = done.stdout
        except (OSError, subprocess.TimeoutExpired):
            agent = "unavailable"
    return {
        "~/.ssh": _listing(base / ".ssh"),
        "~/.cgs/.ukey": _listing(cgs / ".ukey"),
        "~/.cgs names": names,
        "~/.gitconfig": (
            (gitconfig.stat().st_size, gitconfig.stat().st_mtime_ns) if gitconfig.is_file() else None
        ),
        "ssh-add -l": agent,
        "temp roots": sorted(
            p.name for p in temp.glob(ROOT_PREFIX + "*") if p.is_dir() and _is_ours(p)
        ),
        "processes": _processes(temp),
    }


def world_diff(before: dict[str, object], after: dict[str, object]) -> list[str]:
    """The differences between two :func:`world_snapshot`, one line each, paths named."""
    problems: list[str] = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if isinstance(old, dict) and isinstance(new, dict):
            for name in sorted(set(old) | set(new)):
                if name not in old:
                    problems.append(f"{key}/{name}: added")
                elif name not in new:
                    problems.append(f"{key}/{name}: removed")
                elif old[name] != new[name]:
                    problems.append(f"{key}/{name}: changed")
        elif isinstance(old, list) and isinstance(new, list):
            for name in sorted(set(new) - set(old)):
                problems.append(f"{key}: {name} added")
            for name in sorted(set(old) - set(new)):
                problems.append(f"{key}: {name} removed")
        else:
            problems.append(f"{key}: {old!r} -> {new!r}")
    return problems
