"""The harness itself: the sandbox, the shims, the fake GATE, the fakes, and that nothing is left behind."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

import htbs_sandbox
import make_fakes
import pytest
from htbs_sandbox import (
    FAKE_MASTER,
    HTBS_ROOT,
    Sandbox,
    new_sandbox,
    remove_stale_roots,
    world_diff,
    world_snapshot,
)

ENV_KEYS = {
    "HOME", "LOGNAME", "USER", "PATH", "XDG_CACHE_HOME", "TMPDIR", "GNUPGHOME", "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM", "LANG", "HTBS_IT_CTL",
}


def sh(sandbox: Sandbox, *argv: str, timeout: float = 60) -> subprocess.CompletedProcess:
    """Run a program of the sandbox's PATH (a shim) with its exact environment."""
    return subprocess.run(
        list(argv), env=sandbox.env, cwd=sandbox.root, capture_output=True, text=True,
        stdin=subprocess.DEVNULL, timeout=timeout,
    )


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie is dead
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


# -- the sandbox ----------------------------------------------------------------------------------


def test_the_environment_is_built_from_nothing(usr_noukey):
    sb = usr_noukey
    assert set(sb.env) == ENV_KEYS
    assert sb.env["HOME"] == str(sb.home) == str(sb.root / "home")
    assert re.fullmatch(r"htbs-it-[0-9a-f]{6}", sb.login)
    assert sb.env["LOGNAME"] == sb.env["USER"] == sb.login
    assert sb.email == f"{sb.login}@fake.invalid"
    assert sb.env["PATH"].startswith(f"{sb.root / 'bin'}:")
    assert not any(k in sb.env for k in ("SSH_AUTH_SOCK", "ATCGS_UKEYS", "GIT_ASKPASS"))
    for key in ("XDG_CACHE_HOME", "TMPDIR", "GNUPGHOME", "GIT_CONFIG_GLOBAL"):
        assert Path(sb.env[key]).parent == sb.root
    assert sb.tree() == {}
    assert sb.uid() is None and sb.calls() == [] and sb.gate is not None


def test_a_command_has_no_terminal_and_a_closed_pipe_for_input(usr_noukey):
    sb = usr_noukey
    done = sb._exec(["/bin/sh", "-c", "tty; cat | wc -c"], [], 30)
    assert "not a tty" in done.stdout
    assert done.stdout.strip().endswith("0")
    done = sb._exec(["/bin/cat"], ["one", "two"], 30)
    assert done.stdout == "one\ntwo\n"


def test_a_timeout_kills_the_whole_process_group(usr_noukey):
    sb = usr_noukey
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        sb._exec(["/bin/sh", "-c", "sleep 300 & echo $! > pid; wait"], [], 1.0)
    assert time.monotonic() - started < 20
    pid = int((sb.root / "pid").read_text())
    time.sleep(0.2)
    assert not alive(pid)
    assert not sb._pgids


def test_make_ukey_writes_the_key_and_the_host_block_in_the_sandbox(usr_noukey):
    sb = usr_noukey
    line = sb.make_ukey()
    assert line.startswith("ssh-ed25519 ") and line.endswith(f" {sb.email}")
    assert re.fullmatch(r"[0-9a-f]{64}", sb.uid())
    config = sb.ssh_config.read_text()
    assert "Host MOLO1" in config and f"User {sb.login}" in config
    assert htbs_sandbox.SEED_ADDRESS_TEST in config
    assert sb.public_line() == line
    tree = sb.tree()
    assert ".ssh/config" in tree and f".cgs/.ukey/{sb.uid()}.ukey" in tree
    sb.rewrite_host_block()
    assert "Host molo1" in sb.ssh_config.read_text()
    with pytest.raises(AssertionError):
        sb.rewrite_host_block()


def test_a_wrong_master_password_is_an_assertion(usr_ukey):
    with pytest.raises(AssertionError, match="genkey list failed"):
        usr_ukey.public_line(password="FAKE-wrong-master-password-0001")


def test_a_sandbox_left_by_an_exception_is_gone_root_files_and_process():
    saved = {}
    with pytest.raises(RuntimeError, match="on purpose"):
        with new_sandbox() as sb:
            saved["root"] = sb.root
            sb.make_ukey()
            space = sb.home / ".cgs" / "htbs-20261223101500"
            (space / ".cgitsync").mkdir(parents=True)
            state = space / ".cgitsync" / "ht-synthcase-1.gts"
            state.write_text("x")
            state.chmod(0o400)
            (space / ".cgitsync").chmod(0o500)
            space.chmod(0o500)
            proc = sb.spawn(["/bin/sleep", "300"])
            saved["pid"] = proc.pid
            assert alive(proc.pid)
            raise RuntimeError("on purpose")
    assert not saved["root"].exists()
    assert not alive(saved["pid"])
    assert not [p for p in Path(os.environ.get("TMPDIR", "/tmp")).glob("htbs-it-*")
                if htbs_sandbox._marker_pid(p) == os.getpid()]


def test_destroy_is_idempotent_and_never_raises():
    sb = Sandbox()
    root = sb.root
    sb.destroy()
    sb.destroy()
    assert not root.exists()
    assert root not in htbs_sandbox._LIVE


def test_a_failing_build_leaves_nothing(monkeypatch):
    before = set(Path(htbs_sandbox.tempfile.gettempdir()).glob("htbs-it-*"))
    monkeypatch.setattr(Sandbox, "_build", lambda self: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(OSError):
        Sandbox()
    assert set(Path(htbs_sandbox.tempfile.gettempdir()).glob("htbs-it-*")) == before


def test_the_live_sandbox_has_only_the_ssh_wrapper_and_no_gate():
    with new_sandbox(tier="live") as sb:
        assert sb.gate is None and sb.tier == "live"
        assert [p.name for p in (sb.root / "bin").iterdir()] == ["ssh"]
        text = (sb.root / "bin" / "ssh").read_text()
        assert '-F "$HOME/.ssh/config"' in text and "StrictHostKeyChecking=accept-new" in text
        assert sb.calls() == []
    with pytest.raises(ValueError):
        Sandbox("other")


def test_the_session_check_sees_a_file_added_to_a_stand_in(tmp_path):
    home, tmp = tmp_path / "home", tmp_path / "tmp"
    (home / ".ssh").mkdir(parents=True)
    (home / ".cgs" / ".ukey").mkdir(parents=True)
    tmp.mkdir()
    before = world_snapshot(home=home, tmp=tmp)
    assert world_diff(before, world_snapshot(home=home, tmp=tmp)) == []
    (home / ".ssh" / "id_x").write_text("x")
    (home / ".cgs" / ".ukey" / "a.ukey").write_text("x")
    (home / ".cgs" / "htbs-20261223101500").mkdir()
    (home / ".gitconfig").write_text("x")
    problems = world_diff(before, world_snapshot(home=home, tmp=tmp))
    assert "~/.ssh/id_x: added" in problems
    assert "~/.cgs/.ukey/a.ukey: added" in problems
    assert "~/.cgs names: htbs-20261223101500 added" in problems
    assert any(p.startswith("~/.gitconfig") for p in problems)
    (home / ".ssh" / "id_x").unlink()
    assert "~/.ssh/id_x: added" not in world_diff(before, world_snapshot(home=home, tmp=tmp))


def test_the_session_check_sees_a_root_and_a_process_left_in_the_temporary_folder(tmp_path):
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    before = world_snapshot(home=tmp_path / "home", tmp=tmp)
    root = tmp / "htbs-it-left"
    root.mkdir()
    (root / htbs_sandbox.MARKER).write_text(f"{os.getpid()}\n")
    proc = subprocess.Popen(["/bin/sh", "-c", "sleep 300", str(root / "x")], start_new_session=True)
    try:
        problems = world_diff(before, world_snapshot(home=tmp_path / "home", tmp=tmp))
        assert "temp roots: htbs-it-left added" in problems
        assert any(p.startswith("processes: ") and "htbs-it-left" in p for p in problems)
    finally:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def test_a_root_of_a_dead_run_is_removed_at_the_next_start(tmp_path):
    tmp = tmp_path / "tmp"
    stale = tmp / "htbs-it-dead"
    (stale / "home").mkdir(parents=True)
    (stale / htbs_sandbox.MARKER).write_text("999999999\n")
    (stale / "home" / "ro").write_text("x")
    (stale / "home" / "ro").chmod(0o400)
    (stale / "home").chmod(0o500)
    mine = tmp / "htbs-it-mine"
    mine.mkdir()
    (mine / htbs_sandbox.MARKER).write_text(f"{os.getpid()}\n")
    assert remove_stale_roots(tmp) == [stale]
    assert not stale.exists() and mine.exists()


# -- the fakes ---------------------------------------------------------------------------------------


def test_the_fakes_are_labelled_fake_locked_and_ignored_by_git(fakes):
    root = make_fakes.FAKES_DIR
    assert "FAKE" in (root / "FAKE.txt").read_text()
    assert fakes.email == "fake-orx@fake.invalid" == make_fakes.FAKE_EMAIL
    assert "FAKE" in fakes.master and "FAKE" in make_fakes.FAKE_REGISTRY
    assert re.fullmatch(r"[0-9a-f]{64}", fakes.uid)
    assert {p.name for p in fakes.store.iterdir()} == {
        f"{fakes.uid}.ukey", f"{fakes.uid}.id.ukey", f"{fakes.uid}.crypt.ukey",
    }
    assert (fakes.registry / "hosts.toml").read_bytes().startswith(b"\0GITCRYPT\0")
    assert (fakes.registry / "hosts" / "MOLO1.toml").read_bytes().startswith(b"\0GITCRYPT\0")
    assert "FAKE" in subprocess.run(
        ["git", "-C", str(fakes.registry), "remote", "-v"], capture_output=True, text=True,
    ).stdout
    repo = Path(__file__).resolve().parents[2]
    for path in ("tests/integration/.fakes/manifest.json", "tests/integration/.fakes.tmp-123/x"):
        assert subprocess.run(["git", "check-ignore", "-q", path], cwd=repo).returncode == 0, path
    tracked = subprocess.run(
        ["git", "ls-files", "tests/integration/.fakes"], cwd=repo, capture_output=True, text=True,
    )
    assert tracked.stdout == ""
    manifest = (root / "manifest.json").read_text()
    for relative, digest in fakes.sha256.items():
        assert relative in manifest and digest in manifest


def test_ensure_reuses_what_exists_and_sees_a_stale_store(fakes, tmp_path, monkeypatch):
    again = make_fakes.ensure()
    assert again.sha256 == fakes.sha256 and again.uid == fakes.uid
    copy = tmp_path / ".fakes"
    shutil.copytree(make_fakes.FAKES_DIR, copy, symlinks=True)
    monkeypatch.setattr(make_fakes, "FAKES_DIR", copy)
    assert make_fakes.main(["--check"]) == 0
    victim = next(copy.joinpath("store").glob("*.crypt.ukey"))
    victim.write_bytes(victim.read_bytes() + b"x")
    assert make_fakes.main(["--check"]) == 1
    shutil.rmtree(copy)
    assert make_fakes.main(["--check"]) == 1


def test_ensure_interrupted_leaves_no_fakes_and_no_tmp(fakes, tmp_path, monkeypatch):
    class Interrupt(Exception):
        pass

    def boom(_store):
        raise Interrupt

    monkeypatch.setattr(make_fakes, "FAKES_DIR", tmp_path / ".fakes")
    monkeypatch.setattr(make_fakes, "_uid", boom)
    with pytest.raises(Interrupt):
        make_fakes.ensure(force=True)
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_ensure_without_git_crypt_stops_with_the_command_that_adds_it(tmp_path, monkeypatch):
    monkeypatch.setattr(make_fakes, "FAKES_DIR", tmp_path / ".fakes")
    monkeypatch.setattr(make_fakes._import_sandbox(), "env_bin", lambda: tmp_path)
    monkeypatch.setattr(make_fakes, "_genkey", lambda: ("genkey", "v"))
    monkeypatch.setattr(make_fakes.shutil, "which", lambda name: None)
    monkeypatch.setattr(make_fakes.sys, "executable", str(tmp_path / "python"))
    with pytest.raises(RuntimeError, match="pixi add"):
        make_fakes.ensure()
    assert list(tmp_path.iterdir()) == []


def test_orx_like_holds_the_fake_profile_and_never_writes_the_store(orx_like, fakes):
    sb = orx_like
    assert sb.uid() == fakes.uid and sb.email == fakes.email
    assert (sb.home / ".cgs" / ".ukey" / f"{fakes.uid}.crypt.ukey").is_file()
    registry = sb.home / ".cgs" / "FAKE-adminSys-secrets"
    assert (registry / "hosts.toml").read_bytes().startswith(b"\0GITCRYPT\0")
    config = sb.ssh_config.read_text()
    assert "Host MOLO1" in config
    line = sb.public_line(email=fakes.email, password=fakes.master)
    assert line.startswith("ssh-ed25519 ") and line.endswith(f" {fakes.email}")
    where = sb.genkey("where")
    assert where.code == 0 and "crypt" in where.stdout
    assert make_fakes._hash_tree(make_fakes.FAKES_DIR).keys() >= set(fakes.sha256)
    assert make_fakes.ensure().sha256 == fakes.sha256


# -- the shims and the fake GATE ---------------------------------------------------------------------


def test_the_shims_come_first_and_record_their_calls(usr_noukey):
    sb = usr_noukey
    assert sorted(p.name for p in (sb.root / "bin").iterdir()) == [
        "_shim.py", "cgitsync", "git", "ssh", "ssh-copy-id",
    ]
    for name in ("ssh", "ssh-copy-id", "git", "cgitsync"):
        found = shutil.which(name, path=sb.env["PATH"])
        assert found == str(sb.root / "bin" / name)
        assert (sb.root / "bin" / name).read_text().startswith(f"#!{os.sys.executable}\n")
    done = sh(sb, "ssh-copy-id", "-i", "k", "MOLO1")
    assert done.returncode == 99 and "must not run without a terminal" in done.stderr
    assert [c.prog for c in sb.calls()] == ["ssh-copy-id"]
    assert sb.calls("git") == [] and sb.calls("ssh-copy-id")[0].argv == ("-i", "k", "MOLO1")


def test_the_git_shim_refuses_a_private_clone_as_gitlab_does(usr_noukey):
    sb = usr_noukey
    target = sb.home / ".cgs" / "ht-synthcase"
    env_off = sb.env | {"GIT_TERMINAL_PROMPT": "0"}
    done = subprocess.run(
        ["git", "clone", htbs_sandbox.CLONE_URL, str(target)], env=env_off, capture_output=True,
        text=True,
    )
    assert done.returncode == 128
    assert "fatal: could not read Username for 'https://gitlab.com': terminal prompts disabled" in done.stderr
    assert not target.exists()
    call = sb.calls("git")[0]
    assert call.argv == ("clone", htbs_sandbox.CLONE_URL, str(target))
    assert call.env == {"GIT_TERMINAL_PROMPT": "0", "HOME": str(sb.home)}
    assert sh(sb, "git", "clone", htbs_sandbox.CLONE_URL, str(target)).returncode == 97
    assert sh(sb, "git", "--version").returncode == 0
    assert len(sb.calls("git")) == 2  # only clone is recorded


def test_the_git_shim_clones_the_public_twin(usr_noukey):
    sb = usr_noukey
    sb.twin_public(True)
    target = sb.home / ".cgs" / "ht-synthcase"
    done = subprocess.run(
        ["git", "clone", htbs_sandbox.CLONE_URL, str(target)], env=sb.env | {"GIT_TERMINAL_PROMPT": "0"},
        capture_output=True, text=True,
    )
    assert done.returncode == 0, done.stderr
    assert (target / ".git").is_dir()
    sb.twin_public(False)


def test_the_cgitsync_shim_bootstraps_or_fails_when_told(usr_noukey):
    sb = usr_noukey
    cgs = sb.root / "x.cgs"
    cgs.write_text("")
    assert sh(sb, "cgitsync", "bootstrap", str(sb.root / "x.txt"), "ht-synthcase").returncode == 2
    assert sh(sb, "cgitsync", "bootstrap", str(cgs), "ht-synthcase").returncode == 0
    assert len(sb.operating_spaces()) == 1
    assert (sb.operating_spaces()[0] / ".cgitsync").is_dir()
    sb.cgitsync_fails()
    done = sh(sb, "cgitsync", "bootstrap", str(cgs), "ht-synthcase")
    assert (done.returncode, done.stderr) == (1, "boom\n")
    assert len(sb.operating_spaces()) == 1


def test_the_ssh_shim_plays_the_gate_from_the_sandbox_config(usr_ukey):
    sb = usr_ukey
    ask = ("-o", "ConnectTimeout=15", "MOLO1", "tw-connect", "synthcase")
    done = sh(sb, "ssh", *ask)
    assert done.returncode == 255
    assert done.stderr == f"{sb.login}@MOLO1: Permission denied (publickey).\n"
    assert sh(sb, "ssh", "MOLO1").returncode == 98
    assert sh(sb, "ssh", "-o", "ConnectTimeout=15", "MOLO1", "ls", "x").returncode == 98

    line = sb.public_line()
    sb.gate.register(line)
    done = sh(sb, "ssh", *ask)
    assert done.returncode == 1 and done.stderr == "asys: no answer is set\n"
    sb.gate.answer()
    done = sh(sb, "ssh", *ask)
    assert done.returncode == 0 and done.stderr == ""
    import tomllib

    i2 = tomllib.loads(done.stdout)
    assert i2["tw"] == "ht-synthcase" and i2["twx"] == "synthcase-1" and i2["i"] == 1
    assert i2["merkle_root"] == sb.gate.merkle_root() and "role" not in i2
    assert tomllib.loads(i2["pixi"])["tasks"] == {"htas": "pixi shell"}
    assert i2["gts"].startswith("[") or "[document]" in i2["gts"]

    sb.gate.answer(role="devx", i=2)
    i2 = tomllib.loads(sh(sb, "ssh", *ask).stdout)
    assert i2["role"] == "devx" and i2["twx"] == "synthcase-2" and list(tomllib.loads(i2["pixi"])["tasks"]) == ["htas-dev"]
    sb.gate.answer(pixi="")
    assert "pixi" not in tomllib.loads(sh(sb, "ssh", *ask).stdout)
    sb.gate.answer(merkle_ok=False)
    assert tomllib.loads(sh(sb, "ssh", *ask).stdout)["merkle_root"] != sb.gate.merkle_root()

    sb.gate.unreachable()
    done = sh(sb, "ssh", *ask)
    assert done.returncode == 255 and "Connection timed out" in done.stderr
    assert htbs_sandbox.SEED_ADDRESS_TEST not in done.stderr
    sb.gate.refuse("asys: no such twin")
    done = sh(sb, "ssh", *ask)
    assert (done.returncode, done.stderr) == (1, "asys: no such twin\n")

    sb.gate.answer()
    sb.rewrite_host_block()
    done = sh(sb, "ssh", *ask)
    assert done.returncode == 255
    assert done.stderr == "ssh: Could not resolve hostname MOLO1: Name or service not known\n"
    assert all(c.prog == "ssh" for c in sb.calls())


def test_the_ssh_shim_never_reads_the_real_ssh_directory(usr_noukey):
    sb = usr_noukey
    done = sh(sb, "ssh", "-o", "ConnectTimeout=15", "MOLO1", "tw-connect", "synthcase")
    assert done.returncode == 255 and "Could not resolve hostname MOLO1" in done.stderr


# -- smoke: the real htbs through the harness --------------------------------------------------------


def test_smoke_the_dry_run_writes_nothing_and_calls_no_shim(usr_noukey):
    sb = usr_noukey
    done = sb.run("tw-connect", "synthcase", "--dry-run")
    assert done.code == 0, done.stderr
    assert "ssh -o ConnectTimeout=15 GATE tw-connect synthcase" in done.stdout
    assert sb.tree() == {} and sb.calls() == []


def test_smoke_no_ukey_and_a_private_twin(usr_noukey):
    sb = usr_noukey
    done = sb.run("tw-connect", "synthcase")
    assert done.code == 3, (done.stdout, done.stderr)
    assert done.stdout.startswith("Private twin only, you must present a ukey.\n")
    assert "genkey create" not in done.stdout and "--address" not in done.stdout
    assert done.stdout.endswith("it makes your key for you.\n")
    assert [c.prog for c in sb.calls()] == ["git"]


def test_smoke_a_ukey_registered_is_served_and_the_master_password_is_never_asked_by_htbs(usr_ukey):
    sb = usr_ukey
    args = ("tw-connect", "synthcase", "--email", sb.email)
    bad = sb.run(*args, secrets=["FAKE-wrong-master-password-0001"])
    assert bad.code == 2 and sb.uid() not in bad.stderr + bad.stdout
    first = sb.run(*args, secrets=[FAKE_MASTER])
    assert first.code == 3, (first.stdout, first.stderr)
    assert "kind = \"tw-connect\"" in first.stdout and f"login = \"{sb.login}\"" in first.stdout
    assert sb.calls("ssh")
    sb.gate.register(sb.public_line())
    sb.gate.answer()
    served = sb.run(*args, secrets=[FAKE_MASTER])
    assert served.code == 0, (served.stdout, served.stderr)
    assert "served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)" in served.stdout
    [space] = sb.local_spaces()
    state = space / ".cgitsync" / "ht-synthcase-1.gts"
    assert state.stat().st_mode & 0o777 == 0o400
    assert len(sb.operating_spaces()) == 1
    assert sb.calls("ssh-copy-id") == []
    assert sb.uid() not in served.stdout + served.stderr
    assert htbs_sandbox.SEED_ADDRESS_TEST not in served.stdout + served.stderr
    assert HTBS_ROOT.is_dir()
