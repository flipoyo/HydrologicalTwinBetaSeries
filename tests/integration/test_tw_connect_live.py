"""The live tier of ``htbs tw-connect synthcase``: the real gitlab.com and, for C5, the real MOLO1.

Opt-in. ``HTBS_LIVE=1`` runs C1 and C13 (the real ``git`` reaches the private twin
``gitlab:htas1/ht-synthcase``); C5 opens an ssh session to MOLO1, which ends at
``Permission denied (publickey)``, so it also needs ``HTBS_LIVE_GATE=1`` (a failed login each run
could trip a ban list: only the owner switches it on). The user is new each run (``htbs-it-<random>``,
never registered) and has no real key of anybody: the sandbox is the only thing written, the real
network the only thing touched. Cases of ticket TwConnectIntegration section 3.
"""

from __future__ import annotations

import getpass
import json
import re

import pytest
from htbs_sandbox import CLONE_URL, FAKE_MASTER, SEED_ADDRESS_LIVE, TWIN, Run, Sandbox

LIVE = pytest.mark.live

PRIV = "Private twin only, you must present a ukey.\n"
PASSWD = "ukey: present, so ukey passwd: genkey asks your master password.\n"
UID = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
LOCAL_SPACE_ENTRIES = {".cgitsync", ".config", "env.toml", "name.cgs"}


def assert_clean(sb: Sandbox, *runs: Run) -> None:
    """No output holds the seed address, a 64-digit uid, the sandbox's uid or the account's login."""
    real = getpass.getuser()
    for run in runs:
        for text in (run.stdout, run.stderr):
            assert SEED_ADDRESS_LIVE not in text
            assert not UID.search(text)
            uid = sb.uid()
            if uid:
                assert uid not in text
            assert not re.search(rf"(?<![\w-]){re.escape(real)}(?![\w-])", text)
    assert sb.calls() == []  # no shim at the live tier: nothing but the real network


def assert_local_space_empty(sb: Sandbox) -> None:
    """The local space holds only its four empty entries, and no twin was cloned."""
    spaces = sb.local_spaces()
    assert len(spaces) == 1
    assert {p.name for p in spaces[0].iterdir()} == LOCAL_SPACE_ENTRIES
    assert not (sb.home / ".cgs" / "ht-synthcase").exists()
    assert sb.operating_spaces() == []


@LIVE
def test_c1_live_no_ukey_private_twin_prints_the_genkey_command(live_noukey):
    sb = live_noukey
    assert CLONE_URL == "https://gitlab.com/htas1/ht-synthcase.git"
    run = sb.run("tw-connect", TWIN)
    assert run.code == 3, run
    assert run.stdout == (
        PRIV
        + "ukey: none on this machine, so ukey create:\n"
        + f"# htbs tw-connect {TWIN}: no UniversalKey on this machine (genkey where).\n"
        + f"# Run htbs tw-connect {TWIN} again in a terminal: it makes your key for you.\n"
    ), run
    assert "genkey create" not in run.stdout and "--address" not in run.stdout
    assert_local_space_empty(sb)
    assert sb.uid() is None
    assert_clean(sb, run)


@LIVE
@pytest.mark.live_gate
def test_c5_live_unregistered_ukey_reaches_molo1_and_prints_the_request(live_ukey):
    sb = live_ukey
    public = sb.public_line()
    run = sb.run("tw-connect", TWIN, "--email", sb.email, secrets=[FAKE_MASTER])
    assert run.code == 3, run
    assert run.stdout == (
        PRIV
        + PASSWD
        + f"# htbs tw-connect {TWIN}: registration request for the ORX of MOLO1.\n"
        + "# Send this block as it is. ORX runs asys register, and installs the repository "
        + "of ht-synthcase on the GATE in its current state if it is not there yet; "
        + f"then run htbs tw-connect {TWIN} again.\n"
        + 'kind = "tw-connect"\n'
        + f'name = "{TWIN}"\n'
        + 'gate = "MOLO1"\n'
        + f"login = {json.dumps(sb.login)}\n"
        + f"public_keys = [\n    {json.dumps(public)},\n]\n"
    ), run
    # ssh reached MOLO1 and was refused: the key is unknown, the GATE never unreachable
    assert "unknown-key" in run.stderr, run.stderr
    assert "unreachable" not in run.stderr
    assert "Could not resolve" not in run.stderr
    assert not (sb.home / ".cgs" / "ht-synthcase").exists()
    assert sb.operating_spaces() == []
    assert_clean(sb, run)


@LIVE
def test_c13_live_dry_run_prints_the_script_and_touches_nothing(live_noukey):
    sb = live_noukey
    before = sb.tree()
    run = sb.run("tw-connect", TWIN, "--dry-run")
    assert run.code == 0, run
    lines = run.stdout.splitlines()
    assert lines[0] == "#!/usr/bin/env bash"
    assert lines[1] == f"# htbs tw-connect {TWIN} --dry-run: each step as plain bash; htbs ran none of it."
    assert f"ssh -o ConnectTimeout=15 GATE tw-connect {TWIN}" in lines
    assert f"transfer to gitlab:htas1/ht-{TWIN} (exit 4)" in run.stdout
    assert "genkey list --public --email EMAIL" in lines
    assert run.stdout.endswith("\n")
    assert sb.tree() == before  # HOME is empty before and after
    assert sb.local_spaces() == []
    assert_clean(sb, run)
