"""FAKE keys and a FAKE encrypted registry, made once into tests/integration/.fakes/ (ignored by git)."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAKES_DIR: Path = HERE / ".fakes"
FAKE_EMAIL: str = "fake-orx@fake.invalid"
# Departure from the frozen text: genkey refuses a master password that holds the e-mail's local part
# ("the password must not contain your login"), so "FAKE-orx-master-password-0001" cannot be used.
FAKE_MASTER: str = "FAKE-master-password-of-orx-0001"
FAKE_PASSPHRASE: str = "FAKE-key-passphrase-of-orx-0001"
FAKE_HOST: str = "FAKE-ORX-HOST"
FAKE_REGISTRY: str = "FAKE/adminSys-secrets"
FAKE_USER = "fakeorx"
FAKE_ADDRESS = "192.0.2.10"

_MAGIC = b"\0GITCRYPT\0"
_README = (
    "FAKE: made by tests/integration/make_fakes.py, ignored by git, holds nothing real.\n"
    "store/: the three sealed files of a FAKE UniversalKey (genkey), registry/: a locked git-crypt\n"
    "work tree standing for adminSys-secrets. Delete this folder to have it made again.\n"
)
_HOSTS = f'[MOLO1]\naddress = "{FAKE_ADDRESS}"\nport = 22\nlogin = "{FAKE_USER}"\n'
_HOST_MOLO1 = '# FAKE host file\nname = "MOLO1"\nnote = "FAKE host, documentation address"\n'


@dataclasses.dataclass(frozen=True)
class Fakes:
    """Where the fakes are, read-only for every test."""

    store: Path
    registry: Path
    uid: str
    email: str
    master: str
    sha256: dict[str, str]


def _import_sandbox():
    sys.path.insert(0, str(HERE))
    try:
        import htbs_sandbox
    finally:
        sys.path.remove(str(HERE))
    return htbs_sandbox


def _version(argv: list[str]) -> str | None:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (done.stdout + done.stderr).strip()
    return text.splitlines()[-1] if done.returncode == 0 and text else None


def _gitcrypt() -> tuple[str, str]:
    """The path and the version of a git-crypt >= 0.7, or RuntimeError."""
    box = _import_sandbox()
    seen = []
    candidates = [box.env_bin() / "git-crypt", Path(sys.executable).parent / "git-crypt"]
    found = shutil.which("git-crypt")
    if found:
        candidates.append(Path(found))
    for path in candidates:
        if not path.is_file():
            continue
        version = _version([str(path), "--version"])
        match = re.search(r"(\d+)\.(\d+)", version or "")
        if match and (int(match.group(1)), int(match.group(2))) >= (0, 7):
            return str(path), version or ""
        seen.append(f"{path}: {version}")
    raise RuntimeError(
        "git-crypt >= 0.7 is missing (genkey crypt-init cannot export a key with 0.6): add it with "
        '`pixi add "git-crypt>=0.7"` and run `pixi install`. Seen: ' + ("; ".join(seen) or "none")
    )


def _genkey() -> tuple[str, str]:
    box = _import_sandbox()
    path = box.tool_path("genkey")
    if not path:
        raise RuntimeError("genkey is missing: install the environment with `pixi install`")
    return path, _version([path, "--version"]) or ""


def _hash_tree(base: Path) -> dict[str, str]:
    found = {}
    for path in sorted(base.rglob("*")):
        if path.is_symlink():
            found[str(path.relative_to(base))] = "link:" + os.readlink(path)
        elif path.is_file():
            found[str(path.relative_to(base))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def _stale_tmp() -> None:
    """Remove the ``.fakes.tmp-<pid>`` folders of a dead run."""
    for path in FAKES_DIR.parent.glob(".fakes.tmp-*"):
        match = re.fullmatch(r"\.fakes\.tmp-(\d+)", path.name)
        pid = int(match.group(1)) if match else -1
        alive = False
        if pid > 0 and pid != os.getpid():
            try:
                os.kill(pid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
        if pid == os.getpid() or not alive:
            shutil.rmtree(path, ignore_errors=True)


def _uid(store: Path) -> str:
    for path in sorted(store.glob("*.ukey")):
        match = re.fullmatch(r"([0-9a-f]{64})\.ukey", path.name)
        if match:
            return match.group(1)
    raise RuntimeError(f"no UniversalKey in {store}")


def _load(versions: dict[str, str], *, strict: bool = True) -> Fakes | None:
    """The fakes when ``.fakes/`` matches its manifest (and the tool versions), else None."""
    manifest = FAKES_DIR / "manifest.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        files = _hash_tree(FAKES_DIR)
        files.pop("manifest.json", None)
        if data["sha256"] != files:
            return None
        if strict and (data["genkey"] != versions["genkey"] or data["git-crypt"] != versions["git-crypt"]):
            return None
        store, registry = FAKES_DIR / "store", FAKES_DIR / "registry"
        if not (registry / "hosts.toml").read_bytes().startswith(_MAGIC):
            return None
        uid = _uid(store)
        if not (store / f"{uid}.crypt.ukey").is_file() or not (store / f"{uid}.id.ukey").is_file():
            return None
    except (OSError, ValueError, KeyError, RuntimeError):
        return None
    return Fakes(store, registry, uid, FAKE_EMAIL, FAKE_MASTER, files)


def _build(genkey: str, gitcrypt: str, versions: dict[str, str]) -> None:
    box = _import_sandbox()
    tmp = FAKES_DIR.parent / f".fakes.tmp-{os.getpid()}"
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        with box.new_sandbox() as sb:
            # the sandbox's PATH puts its bin/ first: git-crypt >= 0.7 is found there
            link = sb.root / "bin" / "git-crypt"
            link.symlink_to(gitcrypt)
            made = sb.genkey(
                "create", "--universal", "--email", FAKE_EMAIL, "--server", "MOLO1",
                "--address", FAKE_ADDRESS, "--user", FAKE_USER, "--host", FAKE_HOST,
                "--password-fd", "0", "--no-agent", "--new-store",
                secrets=[FAKE_MASTER, FAKE_PASSPHRASE],
            )
            assert made.code == 0, f"genkey create failed, exit {made.code}: {made.stderr}"
            repo = sb.root / "registry"
            repo.mkdir()

            def git(*args: str) -> None:
                done = subprocess.run(
                    ["git", "-C", str(repo), *args], env=sb.env, capture_output=True, text=True,
                )
                assert done.returncode == 0, f"git {args}: {done.stderr}"

            git("init", "-q", "-b", "main")
            git("remote", "add", "origin", f"https://example.invalid/{FAKE_REGISTRY}.git")
            (repo / ".gitattributes").write_text(
                "hosts.toml filter=git-crypt diff=git-crypt\nhosts/** filter=git-crypt diff=git-crypt\n",
                encoding="utf-8",
            )
            init = sb.genkey(
                "crypt-init", "--email", FAKE_EMAIL, "--name", FAKE_REGISTRY, "--password-fd", "0",
                str(repo), secrets=[FAKE_MASTER],
            )
            assert init.code == 0, f"genkey crypt-init failed, exit {init.code}: {init.stderr}"
            (repo / "hosts").mkdir()
            (repo / "hosts.toml").write_text(_HOSTS, encoding="utf-8")
            (repo / "hosts" / "MOLO1.toml").write_text(_HOST_MOLO1, encoding="utf-8")
            git("add", "-A")
            git("commit", "-q", "-m", "FAKE registry")
            locked = subprocess.run(
                [gitcrypt, "lock"], cwd=repo, env=sb.env, capture_output=True, text=True,
            )
            assert locked.returncode == 0, f"git-crypt lock failed: {locked.stderr}"
            assert (repo / "hosts.toml").read_bytes().startswith(_MAGIC), "the registry is not locked"

            tmp.mkdir()
            shutil.copytree(sb.home / ".cgs" / ".ukey", tmp / "store")
            shutil.copytree(repo, tmp / "registry", symlinks=True)
        (tmp / "FAKE.txt").write_text(_README, encoding="utf-8")
        files = _hash_tree(tmp)
        (tmp / "manifest.json").write_text(
            json.dumps({**versions, "sha256": files}, indent=1, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        uid = _uid(tmp / "store")
        assert (tmp / "store" / f"{uid}.crypt.ukey").is_file(), "genkey made no crypt key"
        shutil.rmtree(FAKES_DIR, ignore_errors=True)
        tmp.rename(FAKES_DIR)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def ensure(*, force: bool = False) -> Fakes:
    """Return the fakes, making them first when ``.fakes/`` is missing, stale (its manifest does not
    match the files, genkey or git-crypt) or ``force``. Everything is made in a temporary root
    (own ``HOME``, own ``GNUPGHOME``) destroyed in a ``finally``, written to ``.fakes.tmp-<pid>`` and
    renamed: a failure leaves no ``.fakes`` and no ``.fakes.tmp-*``.

    Raises:
        RuntimeError: genkey or git-crypt >= 0.7 is missing, with the command that adds it.
    """
    genkey, genkey_version = _genkey()
    gitcrypt, gitcrypt_version = _gitcrypt()
    versions = {"genkey": genkey_version, "git-crypt": gitcrypt_version}
    _stale_tmp()
    if not force:
        found = _load(versions)
        if found is not None:
            return found
    try:
        _build(genkey, gitcrypt, versions)
    except BaseException:
        shutil.rmtree(FAKES_DIR, ignore_errors=True)
        raise
    found = _load(versions)
    if found is None:
        shutil.rmtree(FAKES_DIR, ignore_errors=True)
        raise RuntimeError("the fakes just made do not match their manifest")
    return found


def main(argv: list[str] | None = None) -> int:
    """``python tests/integration/make_fakes.py [--force] [--check]``; ``--check`` makes nothing and
    exits 1 when ``.fakes/`` is missing or stale."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="make the fakes again")
    parser.add_argument("--check", action="store_true", help="make nothing; exit 1 if missing or stale")
    args = parser.parse_args(argv)
    try:
        if args.check:
            _, genkey_version = _genkey()
            _, gitcrypt_version = _gitcrypt()
            found = _load({"genkey": genkey_version, "git-crypt": gitcrypt_version})
            print(f"{FAKES_DIR}: {'ok' if found else 'missing or stale'}")
            return 0 if found else 1
        found = ensure(force=args.force)
    except RuntimeError as exc:
        print(f"make_fakes: {exc}", file=sys.stderr)
        return 1
    print(f"{FAKES_DIR}: FAKE uid {found.uid}, {len(found.sha256)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
