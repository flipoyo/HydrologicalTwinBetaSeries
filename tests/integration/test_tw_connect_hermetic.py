"""The hermetic tier of TwConnectIntegration: the real ``htbs tw-connect synthcase`` as three users.

The real htbs, genkey, git-crypt and ComplexGitSync's ``GtsDocument`` run in a sandbox (a random
user with its own ``HOME``); the GATE, the remote of the twin and ``cgitsync bootstrap`` are the
shims of the harness, and ``ssh-copy-id``, which htbs never runs, is a tripwire. Cases C1 to C15 of the ticket
``TwConnectIntegration`` section 3 (C16, the teardown, is ``test_sandbox.py``). Nothing here
reaches the network, MOLO1 or gitlab.com.
"""

from __future__ import annotations

import getpass
import hashlib
import re
import socket
import tomllib
from pathlib import Path

import pytest
from htbs_sandbox import (
    FAKE_MASTER,
    FAKE_PASSPHRASE,
    SEED_ADDRESS_TEST,
    Run,
    Sandbox,
)

pytestmark = pytest.mark.integration

NAME = "synthcase"
TWIN = "ht-synthcase"
PRIV = (
    "Private twin only, you must present a ukey.\n"
    "ukey: present, so ukey passwd: genkey asks your master password.\n"
)
NO_UKEY = (
    "Private twin only, you must present a ukey.\n"
    "ukey: none on this machine, so ukey create:\n"
    "# htbs tw-connect synthcase: no UniversalKey on this machine (genkey where).\n"
)
NO_UKEY_HINT = "# Run htbs tw-connect synthcase again in a terminal: it makes your key for you.\n"
HEX64 = re.compile(r"[0-9a-f]{64}")
SPACE_ENTRIES = {".", ".config", ".cgitsync", "env.toml", "name.cgs"}
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
ASK = ("-o", "ConnectTimeout=15", "MOLO1", "tw-connect", NAME)
CLONE = ("clone", "https://gitlab.com/htas1/ht-synthcase.git")


# -- helpers --------------------------------------------------------------------------------------


def tw(sb: Sandbox, *extra: str, email: bool = True, password: str | None = FAKE_MASTER) -> Run:
    """``htbs tw-connect synthcase [--email E] EXTRA`` with the master password on the input."""
    args = ["tw-connect", NAME]
    if email:
        args += ["--email", sb.email]
    args += list(extra)
    return sb.run(*args, secrets=[] if password is None else [password])


def request(sb: Sandbox, line: str) -> str:
    """The request I1 exactly as htbs prints it."""
    return (
        "# htbs tw-connect synthcase: registration request for the ORX of MOLO1.\n"
        "# Send this block as it is. ORX runs asys register, and installs the repository of "
        "ht-synthcase on the GATE in its current state if it is not there yet; then run htbs "
        "tw-connect synthcase again.\n"
        'kind = "tw-connect"\n'
        'name = "synthcase"\n'
        'gate = "MOLO1"\n'
        f'login = "{sb.login}"\n'
        "public_keys = [\n"
        f'    "{line}",\n'
        "]\n"
    )


def served(sb: Sandbox, *, priv: bool, dev: bool = False) -> str:
    """The summary of a served run, from the sandbox's own folders and the GATE's Merkle root."""
    [space] = sb.local_spaces()
    [opspace] = sb.operating_spaces()
    task = "htas-dev" if dev else "htas"
    text = (PRIV if priv else "") + (
        "served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)\n"
        f"state: {space}/.cgitsync/ht-synthcase-1.gts, merkle root {sb.gate.merkle_root()}\n"
        f"local space: {space}\n"
        "twin: MOLO1:/home/synthcase-1\n"
        "open it: code --remote ssh-remote+MOLO1 /home/synthcase-1\n"
        f"operating space: {opspace}\n"
        f"go there: cd {opspace} && pixi run {task}\n"
    )
    if dev:
        text += "choose a state: cgitsync release load RELEASE, from the Operating Space\n"
    return text


def clean(sb: Sandbox, *runs: Run) -> None:
    """No output holds the seed address, the uid, a 64-hex digit string (the Merkle root of a served
    summary excepted) or, on stdout, the account's real login."""
    root = None
    try:
        root = sb.gate.merkle_root()
    except Exception:  # noqa: BLE001 - no answer was ever made: there is no root to except
        pass
    uid = sb.uid()
    for run in runs:
        for stream in (run.stdout, run.stderr):
            assert SEED_ADDRESS_TEST not in stream and "141.95.64.239" not in stream, stream
            if uid:
                assert uid not in stream, stream
            text = stream.replace(root, "") if root else stream
            text = text.replace("0" * 64, "").replace("1" * 64, "")  # the root a bad answer names
            assert not HEX64.search(text), stream
        assert getpass.getuser() not in run.stdout


def written(sb: Sandbox, before: dict[str, str]) -> dict[str, str]:
    """What the run added under HOME, and the check that nothing before was changed or removed."""
    after = sb.tree()
    for path, digest in before.items():
        assert after.get(path) == digest, f"{path} changed or gone"
    return {p: d for p, d in after.items() if p not in before}


def only_the_space(sb: Sandbox, new: dict[str, str]) -> None:
    """``new`` is the local space with its four entries, empty, and nothing else."""
    [space] = sb.local_spaces()
    base = f".cgs/{space.name}"
    new = {p: d for p, d in new.items() if p != ".cgs"}  # a HOME with no .cgs yet gains it too
    assert new == {
        base: "dir",
        f"{base}/.config": "dir",
        f"{base}/.cgitsync": "dir",
        f"{base}/env.toml": EMPTY_SHA,
        f"{base}/name.cgs": EMPTY_SHA,
    }
    assert not (sb.home / ".cgs" / TWIN).exists() and sb.operating_spaces() == []


def prog_names(sb: Sandbox) -> list[str]:
    return [c.prog for c in sb.calls()]


def make_registered(sb: Sandbox, **answer) -> str:
    """The ORX step: register the user's key and give the GATE an answer."""
    line = sb.public_line()
    sb.gate.register(line)
    sb.gate.answer(**answer)
    return line


# -- C1, C2, C3: no ukey --------------------------------------------------------------------------


def test_c1_no_ukey_private_twin_prints_ukey_create(usr_noukey):
    sb = usr_noukey
    before = sb.tree()
    run = tw(sb, email=False, password=None)
    assert run.code == 3, (run.stdout, run.stderr)
    assert run.stdout == NO_UKEY + NO_UKEY_HINT
    assert "genkey create" not in run.stdout and "--address" not in run.stdout
    only_the_space(sb, written(sb, before))
    assert [c.prog for c in sb.calls()] == ["git"]
    assert sb.calls("git")[0].argv[:2] == CLONE
    assert sb.calls("ssh") == [] and sb.calls("ssh-copy-id") == []
    clean(sb, run)


def test_c1_with_an_email_no_command_is_printed_either(usr_noukey):
    sb = usr_noukey
    run = tw(sb, password=None)
    assert run.code == 3, (run.stdout, run.stderr)
    assert run.stdout == NO_UKEY + NO_UKEY_HINT
    assert sb.email not in run.stdout and sb.calls("ssh") == []
    clean(sb, run)


def test_c2_no_ukey_public_twin_is_cloned_and_exits_4(usr_noukey):
    sb = usr_noukey
    sb.twin_public(True)
    before = sb.tree()
    target = sb.home / ".cgs" / TWIN
    run = tw(sb, email=False, password=None)
    assert run.code == 4, (run.stdout, run.stderr)
    expected = (
        "# htbs tw-connect synthcase: KYC: no UniversalKey on this machine, so no GATE is asked.\n"
        "# The twin is sent to its public repository:\n"
        "twin: gitlab:htas1/ht-synthcase\n"
        f"cloned into: {target}\n"
    )
    assert run.stdout == expected
    assert (target / ".git").is_dir()
    new = written(sb, before)
    assert any(p.startswith(".cgs/ht-synthcase/.git/") for p in new)
    assert sb.operating_spaces() == [] and len(sb.local_spaces()) == 1
    assert [c.prog for c in sb.calls()] == ["git"] and sb.calls("ssh") == []
    again = tw(sb, email=False, password=None)
    assert again.code == 4 and again.stdout == expected
    assert [c.prog for c in sb.calls()] == ["git"]  # the second run made no git call
    clean(sb, run, again)


def test_c3_the_key_made_the_way_htbs_makes_it_gives_the_host_block_its_address(usr_noukey):
    sb = usr_noukey
    first = tw(sb, password=None)
    assert first.code == 3
    host = socket.gethostname().split(".")[0]
    # what the interactive htbs runs in its own process: genkey create with the seed address and the login
    made = sb.genkey(
        "create", "--universal", "--email", sb.email, "--server", "MOLO1",
        "--address", SEED_ADDRESS_TEST, "--user", sb.login, "--host", host,
        secrets=[FAKE_MASTER, FAKE_MASTER, FAKE_PASSPHRASE, FAKE_PASSPHRASE],
    )
    assert made.code == 0, made.stderr
    assert sb.uid() is not None
    block = sb.ssh_config.read_text().split("Host MOLO1", 1)[1].split("# <<< genkey <<<")[0]
    assert f"User {sb.login}" in block
    assert re.search(rf"^\s*HostName {re.escape(SEED_ADDRESS_TEST)}\s*$", block, re.M)
    before = sb.tree()
    second = tw(sb)
    assert second.code == 3, (second.stdout, second.stderr)
    assert second.stdout == PRIV + request(sb, sb.public_line())
    assert "Could not resolve" not in second.stderr
    assert written(sb, before) == {}
    clean(sb, first, second)


# -- C4, C5, C6, C7: a ukey -----------------------------------------------------------------------


def test_c4_a_ukey_without_email_exits_2_and_never_runs_genkey_list(usr_ukey):
    sb = usr_ukey
    before = sb.tree()
    run = tw(sb, email=False, password=None)
    assert run.code == 2, (run.stdout, run.stderr)
    assert run.stdout == PRIV
    assert "--email" in run.stderr and "give --email EMAIL" in run.stderr
    assert "public line(s)" not in run.stderr and "genkey list failed" not in run.stderr
    assert "ssh: asking" not in run.stderr and sb.calls("ssh") == []
    new = written(sb, before)
    assert not any(p.endswith(".gts") for p in new)
    clean(sb, run)


def test_c5_a_ukey_not_registered_prints_the_request(usr_ukey):
    sb = usr_ukey
    line = sb.public_line()
    before = sb.tree()
    run = tw(sb)
    assert run.code == 3, (run.stdout, run.stderr)
    assert run.stdout == PRIV + request(sb, line)
    assert "unknown-key" in run.stderr and "Permission denied (publickey)" in run.stderr
    assert [c.prog for c in sb.calls()] == ["git", "ssh"]
    assert sb.calls("git")[0].argv[:2] == CLONE and sb.calls("git")[0].env["GIT_TERMINAL_PROMPT"] == "0"
    assert sb.calls("ssh")[0].argv == ASK
    only_the_space(sb, written(sb, before))
    clean(sb, run)


def test_c6_a_registered_ukey_is_served_as_a_usrx(usr_ukey):
    sb = usr_ukey
    first = tw(sb)
    assert first.code == 3
    make_registered(sb)
    # the served run fills the empty env.toml and name.cgs of the local space: they may change
    before = {p: d for p, d in sb.tree().items() if not p.startswith(".cgs/htbs-")}
    run = tw(sb)
    assert run.code == 0, (run.stdout, run.stderr)
    assert run.stdout == served(sb, priv=True)
    [space] = sb.local_spaces()
    [opspace] = sb.operating_spaces()
    state = space / ".cgitsync" / "ht-synthcase-1.gts"
    assert state.stat().st_mode & 0o777 == 0o400
    assert tomllib.loads(state.read_text())["tree_integrity"]["merkle_root"] == sb.gate.merkle_root()
    assert (space / ".config" / "synthcase.cgs").is_file()
    assert (space / "name.cgs").stat().st_size > 0 and (space / "env.toml").stat().st_size > 0
    assert not (space / ".config" / "synthcase-dev-beta.cgs").exists()
    new = written(sb, before)
    base = f".cgs/{space.name}"
    assert {f"{base}/.cgitsync/ht-synthcase-1.gts", f"{base}/.config/synthcase.cgs"} <= set(new)
    assert not any(p.startswith(".ssh") or ".ukey" in p for p in new)
    boots = sb.calls("cgitsync")
    assert [c.argv for c in boots] == [("bootstrap", f"{space}/.config/synthcase.cgs", TWIN)]
    pixi = tomllib.loads((opspace / "pixi.toml").read_text())
    assert pixi["tasks"] == {"htas": "pixi shell"}
    assert sb.calls("ssh-copy-id") == []
    assert [c.argv for c in sb.calls("ssh")] == [ASK, ASK]
    clean(sb, first, run)


def test_c7_a_devx_gets_the_dev_config_and_the_extra_line(usr_ukey):
    sb = usr_ukey
    make_registered(sb, role="devx")
    run = tw(sb)
    assert run.code == 0, (run.stdout, run.stderr)
    assert run.stdout == served(sb, priv=True, dev=True)
    [space] = sb.local_spaces()
    [opspace] = sb.operating_spaces()
    dev = space / ".config" / "synthcase-dev-beta.cgs"
    assert dev.is_file() and not (space / ".config" / "synthcase.cgs").exists()
    assert 'default_branch = "HT-BETA"' in dev.read_text()
    assert [c.argv for c in sb.calls("cgitsync")] == [("bootstrap", str(dev), TWIN)]
    assert tomllib.loads((opspace / "pixi.toml").read_text())["tasks"] == {"htas-dev": "pixi shell -e dev"}
    assert sb.calls("ssh-copy-id") == []
    clean(sb, run)


# -- C8, C9: the owner-like profile and --gate ----------------------------------------------------


def tree_of(base: Path) -> dict[str, str]:
    """Every file under ``base`` as relative path -> sha256, links not followed."""
    out: dict[str, str] = {}
    for path in sorted(base.rglob("*")):
        rel = str(path.relative_to(base))
        if path.is_symlink():
            out[rel] = "link"
        elif path.is_dir():
            out[rel] = "dir"
        else:
            out[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def test_c8_the_owner_like_profile_asks_the_gate_at_once_and_never_opens_the_registry(orx_like, fakes):
    sb = orx_like
    registry = sb.home / ".cgs" / "FAKE-adminSys-secrets"
    assert tree_of(registry) == tree_of(fakes.registry)
    locked = tree_of(registry)
    line = sb.public_line(email=fakes.email, password=fakes.master)
    before = sb.tree()
    run = tw(sb, password=fakes.master)
    assert run.code == 3, (run.stdout, run.stderr)
    assert run.stdout == request(sb, line)
    assert "PRIV" not in run.stdout and "Private twin" not in run.stdout
    assert sb.calls("git") == []
    assert [c.argv for c in sb.calls("ssh")] == [ASK]
    assert "adminSys-secrets key: yes" in run.stderr
    only_the_space(sb, written(sb, before))
    sb.gate.register(line)
    sb.gate.answer()
    done = tw(sb, password=fakes.master)
    assert done.code == 0, (done.stdout, done.stderr)
    assert done.stdout == served(sb, priv=False)
    assert sb.calls("git") == []
    # byte for byte what .fakes holds, still locked, and htbs never opened it
    assert tree_of(registry) == locked == tree_of(fakes.registry)
    assert (registry / "hosts.toml").read_bytes().startswith(b"\0GITCRYPT\0")
    assert (registry / "hosts" / "MOLO1.toml").read_bytes().startswith(b"\0GITCRYPT\0")
    assert "hosts.toml" not in run.stderr + done.stderr and "192.0.2.10" not in done.stdout + done.stderr
    assert sb.uid() == fakes.uid
    clean(sb, run, done)


def test_c9_gate_given_skips_the_clone(usr_ukey):
    sb = usr_ukey
    line = sb.public_line()
    before = sb.tree()
    run = tw(sb, "--gate", "MOLO1")
    assert run.code == 3, (run.stdout, run.stderr)
    assert run.stdout == request(sb, line)
    assert sb.calls("git") == []
    assert [c.argv for c in sb.calls("ssh")] == [ASK]
    only_the_space(sb, written(sb, before))
    clean(sb, run)


# -- C10, C11: a wrong master password, a lower-case Host -----------------------------------------


def test_c10_a_wrong_master_password_exits_2_without_the_uid(usr_ukey):
    sb = usr_ukey
    uid = sb.uid()
    before = sb.tree()
    run = tw(sb, password="FAKE-wrong-master-password-0001")
    assert run.code == 2, (run.stdout, run.stderr)
    assert run.stdout == PRIV
    assert "genkey list failed (exit 1)" in run.stderr and "<uid>.ukey" in run.stderr
    assert uid not in run.stdout + run.stderr
    assert sb.calls("ssh") == []
    new = written(sb, before)
    assert not any(p.endswith(".gts") for p in new)
    clean(sb, run)


def test_c11_a_lower_case_host_block_is_named(usr_ukey):
    sb = usr_ukey
    sb.rewrite_host_block()
    run = tw(sb)
    assert run.code == 5, (run.stdout, run.stderr)
    assert run.stdout == (
        PRIV
        + "# Your ~/.ssh/config names the GATE molo1: GATE names are in capitals.\n"
        "# Write its block as  Host MOLO1  and run htbs tw-connect synthcase again.\n"
    )
    assert "unreachable" in run.stderr and "Could not resolve hostname MOLO1" in run.stderr
    assert [c.argv for c in sb.calls("ssh")] == [ASK]
    clean(sb, run)


# -- C12: a bad answer ----------------------------------------------------------------------------


def test_c12_a_bad_state_or_a_bad_pixi_writes_nothing(usr_ukey):
    sb = usr_ukey
    line = sb.public_line()
    sb.gate.register(line)
    sb.gate.answer(merkle_ok=False)
    before = sb.tree()
    bad_state = tw(sb)
    assert bad_state.code == 5, (bad_state.stdout, bad_state.stderr)
    assert bad_state.stdout == PRIV
    assert "bad STATE, nothing written" in bad_state.stderr
    only_the_space(sb, written(sb, before))
    assert not list(sb.home.rglob("*.gts"))
    assert sb.calls("cgitsync") == []
    sb.gate.answer(pixi='[tasks]\nother = "pixi shell"\n')
    before = sb.tree()
    bad_pixi = tw(sb)
    assert bad_pixi.code == 5, (bad_pixi.stdout, bad_pixi.stderr)
    assert bad_pixi.stdout == PRIV
    assert "bad answer" in bad_pixi.stderr
    assert written(sb, before) == {}
    only_the_space(sb, {p: d for p, d in sb.tree().items() if p.startswith(f".cgs/{sb.local_spaces()[0].name}")})
    assert not list(sb.home.rglob("*.gts"))
    assert sb.calls("cgitsync") == []
    clean(sb, bad_state, bad_pixi)


# -- C13: the dry run -----------------------------------------------------------------------------


def test_c13_the_dry_run_prints_the_script_and_touches_nothing(usr_noukey):
    sb = usr_noukey
    run = sb.run("tw-connect", NAME, "--dry-run")
    assert run.code == 0, run.stderr
    assert run.stdout.startswith("#!/usr/bin/env bash\n# htbs tw-connect synthcase --dry-run: each step as plain bash")
    for line in (
        'LOCAL="$HOME/.cgs/htbs-$TS"',
        "genkey where",
        "genkey list --public --email EMAIL",
        "ssh -o ConnectTimeout=15 GATE tw-connect synthcase",
        'cgitsync bootstrap "$LOCAL/.config/synthcase.cgs" ht-synthcase',
    ):
        assert line in run.stdout.splitlines()
    assert run.stdout.endswith("\n") and "--address" not in run.stdout
    assert sb.calls() == []
    assert sb.tree() == {}
    clean(sb, run)


# -- C14: cgitsync fails --------------------------------------------------------------------------


def test_c14_a_failing_bootstrap_leaves_the_local_space_and_says_how_to_finish(usr_ukey):
    sb = usr_ukey
    make_registered(sb)
    sb.cgitsync_fails()
    run = tw(sb)
    assert run.code == 2, (run.stdout, run.stderr)
    [space] = sb.local_spaces()
    assert run.stdout == (
        PRIV
        + "served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)\n"
        f"state: {space}/.cgitsync/ht-synthcase-1.gts, merkle root {sb.gate.merkle_root()}\n"
        f"local space: {space}\n"
        "twin: MOLO1:/home/synthcase-1\n"
        "open it: code --remote ssh-remote+MOLO1 /home/synthcase-1\n"
        f"bootstrap it by hand: cgitsync bootstrap {space}/.config/synthcase.cgs ht-synthcase\n"
    )
    assert "cgitsync bootstrap failed" in run.stderr
    assert (space / ".cgitsync" / "ht-synthcase-1.gts").stat().st_mode & 0o777 == 0o400
    assert (space / ".config" / "synthcase.cgs").is_file()
    assert sb.operating_spaces() == []
    assert len(sb.calls("cgitsync")) == 1
    clean(sb, run)


# -- C15: the GATE is unreachable or refuses ------------------------------------------------------


def test_c15_an_unreachable_gate_then_a_refusal_exit_5(usr_ukey):
    sb = usr_ukey
    sb.gate.register(sb.public_line())
    before = sb.tree()
    sb.gate.unreachable()
    down = tw(sb)
    assert down.code == 5, (down.stdout, down.stderr)
    assert down.stdout == PRIV
    assert "unreachable" in down.stderr and "Connection timed out" in down.stderr
    only_the_space(sb, written(sb, before))
    before = sb.tree()
    sb.gate.refuse("asys: no such twin")
    refused = tw(sb)
    assert refused.code == 5, (refused.stdout, refused.stderr)
    assert refused.stdout == PRIV
    assert "refused: asys: no such twin" in refused.stderr
    assert written(sb, before) == {}
    only_the_space(sb, {p: d for p, d in sb.tree().items() if p.startswith(f".cgs/{sb.local_spaces()[0].name}")})
    assert [c.argv for c in sb.calls("ssh")] == [ASK, ASK] and sb.calls("cgitsync") == []
    clean(sb, down, refused)
