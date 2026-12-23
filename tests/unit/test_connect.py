"""Acceptance rows 5 to 7 of TwConnect: htbs tw-connect NAME, genkey and ssh faked through the runner.

Row 5: no ukey prints the genkey command (exit 3); a key the GATE does not know prints the request
I1 (exit 3); refused, unreachable or timed out exits 5. Row 6: served, htbs sends exactly
GateSession.argv, reads I2, checks the Merkle root of STATE, and writes .cgitsync/<STATE> (0400),
name.cgs and env.toml; a bad I2 or a bad Merkle root exits 5 and writes nothing. Row 7: --dry-run
prints the bash of every step, runs nothing, writes nothing, and bash -n accepts it.

Every test uses a temporary HOME: never the real ~/.cgs or ~/.ssh, never genkey or ssh.
"""

import ast
import dataclasses
import io
import json
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from HydrologicalTwinBetaSeries import connect
from HydrologicalTwinBetaSeries.connect import (
    BOOTSTRAP_TIMEOUT,
    CLONE_TIMEOUT,
    CONNECT_TIMEOUT,
    COPY_ID_TIMEOUT,
    EXIT_GATE,
    EXIT_REGISTER,
    EXIT_SERVED,
    EXIT_TRANSFER,
    EXIT_USAGE,
    GATE_ALIAS_PATTERN,
    PRIVATE_TWIN,
    SSH_TIMEOUT,
    Answer,
    AnswerError,
    GateSession,
    Refused,
    RegistrationRequest,
    TwConnect,
    check_pixi,
    check_state,
    config_name,
)
from HydrologicalTwinBetaSeries.local import CgsParts, LocalSpace
from HydrologicalTwinBetaSeries.names import PipelineRecord, TwinName, TwinNameError
from HydrologicalTwinBetaSeries.whois import WHERE_TIMEOUT

RECORD = PipelineRecord(
    name="HydrologicalTwinBetaSeries",
    alias="htbs",
    prefix="ht",
    owner="flipoyo@github",
    state="",
    default_branch="HT-BETA",
    fallback_branch="main",
    gate="MOLO1",
    transfer="gitlab:htas1",
    secrets="github:flipoyo/adminSys-secrets",
    gate_address="141.95.64.239",
)
TWIN = TwinName(RECORD, "synthcase")
NOW = datetime(2026, 12, 23, 10, 15, 0, tzinfo=timezone.utc)
TS = "htbs-20261223101500"
GATE = "MOLO1"
HOST = "laptop"
EMAIL = "me@example.org"
PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOs0bzF1cGs1c2Vjb25kbGluZXRlc3Q me@laptop"
SSH_ARGV = ["ssh", "-o", "ConnectTimeout=15", "MOLO1", "tw-connect", "synthcase"]
FAKE_ROOT = "a" * 64
FAKE_GTS = '[tree_integrity]\nmerkle_root = "' + FAKE_ROOT + '"\n'

# genkey 2.6.0 (sshKeyGen HT-BETA), as in test_whois.py
WHERE_NONE = (
    "store: ~/.cgs/.ukey\n"
    "none yet: no sealed file here. Make the first with: genkey create --email EMAIL --universal\n"
)
WHERE_ONE = (
    "store: ~/.cgs/.ukey\n"
    "UniversalKeys: 1\n"
    "KIND\tFILE\tSIZE\tMODE\tCHANGED\n"
    "ukey\t0f3a.ukey\t4096\t0600\t2026-12-23 10:15\n"
)
WHERE_CRYPT = WHERE_ONE + "crypt\t0f3a.crypt.ukey\t2048\t0600\t2026-12-23 10:15\n"

# The KYC transfers (no GATE asked)
CLONE_URL = "https://gitlab.com/htas1/ht-synthcase.git"


def transfer_text(home, reason="no UniversalKey on this machine"):
    return (
        f"# htbs tw-connect synthcase: KYC: {reason}, so no GATE is asked.\n"
        "# The twin is sent to its public repository:\n"
        "twin: gitlab:htas1/ht-synthcase\n"
        f"cloned into: {home / '.cgs' / 'ht-synthcase'}\n"
    )



# TwConnect §5.3, exactly
GENKEY_COMMAND = """\
# htbs tw-connect synthcase: no UniversalKey on this machine (genkey where).
# Make one, then run htbs tw-connect synthcase again:
genkey create --universal --email EMAIL --server MOLO1 --host laptop
"""
GENKEY_COMMAND_RUN = GENKEY_COMMAND.replace("--server MOLO1 ", "--server MOLO1 --user me ")
I1 = """\
# htbs tw-connect synthcase: registration request for the ORX of MOLO1.
# Send this block as it is. ORX runs asys register, and installs the repository of ht-synthcase on the GATE in its current state if it is not there yet; then run htbs tw-connect synthcase again.
kind = "tw-connect"
name = "synthcase"
gate = "MOLO1"
public_keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... me@laptop",
]
"""

# TwConnect §5.4, exactly
DRY_RUN = """\
#!/usr/bin/env bash
# htbs tw-connect synthcase --dry-run: each step as plain bash; htbs ran none of it.
# Run it from the HTBS clone, inside pixi shell.
set -euo pipefail
# 1. the local space
TS=$(date -u +%Y%m%d%H%M%S)
LOCAL="$HOME/.cgs/htbs-$TS"
install -d -m 0700 "$LOCAL" "$LOCAL/.config" "$LOCAL/.cgitsync"
install -m 0600 /dev/null "$LOCAL/env.toml"
install -m 0600 /dev/null "$LOCAL/name.cgs"
# 2. KYC: genkey where lists the ukey and crypt files; no ukey: no GATE, transfer to gitlab:htas1/ht-synthcase (exit 4)
genkey where
genkey list --public --email EMAIL
# 3. the GATE: --gate, else env.toml, else MOLO1 with an adminSys-secrets key (crypt), else transfer (exit 4)
# 4. no public line, or a key the GATE refuses: send the registration request to ORX (exit 3)
# 5. served: the GATE answers I2, one TOML document on stdout
ssh -o ConnectTimeout=15 MOLO1 tw-connect synthcase
# 6. check the Merkle root of STATE, then write .cgitsync/STATE (0400), name.cgs and env.toml in "$LOCAL"
# 7. the Operating Space, in $HOME/.cgs; a DEVX bootstraps synthcase-dev-beta.cgs instead
cgitsync bootstrap "$LOCAL/.config/synthcase.cgs" ht-synthcase
"""

_DROP = object()


# -- the fakes ---------------------------------------------------------------------------------


def completed(argv, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(list(argv), returncode, stdout, stderr)


class FakeRunner:
    """A Runner faking genkey and ssh; it records (argv, timeout) and refuses any other program."""

    def __init__(self, *, where=WHERE_ONE, listed=PUBLIC + "\n", ssh=None, bootstrap=0, clone=0, clone_error="fatal: no route", copy_id=0):
        self.home = None  # set by tw_connect: the HOME in which git and cgitsync make their folders
        self.bootstrap = bootstrap
        self.clone = clone
        self.copy_id = copy_id
        self.clone_error = clone_error
        self.where = where
        self.listed = listed
        self.ssh = ssh
        self.calls: list[tuple[list[str], float | None]] = []

    def __call__(self, argv, timeout):
        argv = list(argv)
        self.calls.append((argv, timeout))
        if argv[:2] == ["genkey", "where"]:
            where = self.where.pop(0) if isinstance(self.where, list) and len(self.where) > 1 else self.where
            return completed(argv, 0, where[0] if isinstance(where, list) else where)
        if argv[:2] == ["genkey", "list"]:
            return completed(argv, 0, self.listed)
        if argv[0] == "ssh-copy-id":
            return completed(argv, self.copy_id, "", "" if self.copy_id == 0 else "Permission denied")
        if argv[0] == "ssh":
            if isinstance(self.ssh, BaseException):
                raise self.ssh
            if isinstance(self.ssh, list):
                return self.ssh.pop(0) if len(self.ssh) > 1 else self.ssh[0]
            return self.ssh
        if argv[:4] == ["env", "GIT_TERMINAL_PROMPT=0", "git", "clone"]:
            assert argv[4] == CLONE_URL and argv[5] == str(self.home / ".cgs" / "ht-synthcase")
            if self.clone == 0:
                Path(argv[5]).mkdir(parents=True)
            return completed(argv, self.clone, "", "" if self.clone == 0 else self.clone_error)
        if argv[:2] == ["cgitsync", "bootstrap"]:
            if self.bootstrap == 0:
                self.made = len(list((self.home / ".cgs").glob("ht-synthcase-2*"))) + 1
                (self.home / ".cgs" / f"ht-synthcase-2026122310160{self.made}").mkdir(parents=True)
            return completed(argv, self.bootstrap, "", "" if self.bootstrap == 0 else "boom")
        raise AssertionError(f"htbs ran a program it must never run: {argv}")


class Checker:
    """A fake STATE check: records its calls, and raises ``error`` when given one."""

    def __init__(self, error=None):
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def __call__(self, gts, merkle_root):
        self.calls.append((gts, merkle_root))
        if self.error is not None:
            raise self.error


def answer_dict(**changes):
    """The answer I2 of the POC, with ``changes``; a change to ``_DROP`` removes the key."""
    data = {
        "tw": "ht-synthcase",
        "twx": "synthcase-1",
        "i": 1,
        "branch": "HT-BETA",
        "pipeline": "gitlab:htas1/ht-synthcase-pipeline",
        "local": "MOLO1:htbs-20261223101500/ht-synthcase",
        "cgs": "gitlab:htas1/ht-synthcase",
        "home": "/home/synthcase-1",
        "host_ts": TS,
        "state": "ht-synthcase-1.gts",
        "merkle_root": FAKE_ROOT,
        "gts": FAKE_GTS,
    }
    data.update(changes)
    return {key: value for key, value in data.items() if value is not _DROP}


def toml_value(key, value):
    if key in ("gts", "pixi") and isinstance(value, str) and value and "'''" not in value:
        return "'''\n" + value + "'''"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def i2_text(data):
    """I2 as asys writes it: one TOML document, the STATE in a multi-line literal string."""
    return "".join(f"{key} = {toml_value(key, value)}\n" for key, value in data.items())


def served(data=None):
    return completed(SSH_ARGV, 0, i2_text(answer_dict() if data is None else data))


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A temporary HOME, so that nothing reaches the real ~/.cgs or ~/.ssh."""
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setenv("HOME", str(path))
    return path


def tw_connect(home, runner, out, **changes):
    values = dict(
        name="synthcase",
        gate=GATE,
        email=EMAIL,
        home=home,
        record=RECORD,
        runner=runner,
        checker=Checker(),
        now=lambda: NOW,
        host=HOST,
        out=out,
        login="me",
        identity=lambda gate: None,  # never the real ~/.ssh/config of the machine
        lower_host=lambda gate: False,
    )
    values.update(changes)
    runner.home = home
    return TwConnect(**values)


def ssh_call(runner):
    """The one ssh call of the runner: (argv, timeout)."""
    (call,) = [c for c in runner.calls if c[0][0] == "ssh"]
    return call


def space_root(home):
    return home / ".cgs" / TS


def assert_nothing_written(home):
    """The local space made by step 3 is still empty: no STATE, empty name.cgs and env.toml."""
    root = space_root(home)
    assert sorted(p.name for p in root.iterdir()) == [".cgitsync", ".config", "env.toml", "name.cgs"]
    assert list((root / ".cgitsync").iterdir()) == []
    assert (root / "env.toml").read_bytes() == b""
    assert (root / "name.cgs").read_bytes() == b""


# -- the module ----------------------------------------------------------------------------------


def test_public_names_are_the_frozen_ones():
    assert connect.__all__ == [
        "Answer", "AnswerError", "CONNECT_TIMEOUT", "COPY_ID_TIMEOUT", "EXIT_GATE", "EXIT_REGISTER", "EXIT_SERVED",
        "EXIT_TRANSFER", "EXIT_USAGE", "GATE_ALIAS_PATTERN", "PRIVATE_TWIN", "ROLES", "ROLE_TASK", "GateSession", "Refused",
        "RegistrationRequest", "SSH_TIMEOUT", "TwConnect", "check_pixi", "check_state", "config_name",
    ]
    assert (EXIT_SERVED, EXIT_USAGE, EXIT_REGISTER, EXIT_TRANSFER, EXIT_GATE) == (0, 2, 3, 4, 5)
    assert (SSH_TIMEOUT, CONNECT_TIMEOUT) == (300.0, 15)
    assert issubclass(AnswerError, ValueError)


def test_complexgitsync_is_imported_inside_check_state_only():
    tree = ast.parse(Path(connect.__file__).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            assert node.module != "ComplexGitSync"
        if isinstance(node, ast.Import):
            assert all(alias.name != "ComplexGitSync" for alias in node.names)
    inner = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "ComplexGitSync"
    ]
    assert len(inner) == 1


@pytest.mark.parametrize("alias", ["MOLO1", "MOLO1", "gate_2", "x"])
def test_gate_alias_pattern_takes_a_bare_ssh_host(alias):
    assert GATE_ALIAS_PATTERN.fullmatch(alias)


@pytest.mark.parametrize(
    "alias", ["MOLO1.example.org", "me@MOLO1", "MOLO1:22", "-oProxyCommand=x", "", "10.0.0.1", "a b"]
)
def test_gate_session_refuses_what_is_not_a_bare_alias(alias):
    with pytest.raises(ValueError):
        GateSession(alias)


def test_gate_session_argv_sends_nothing_but_tw_connect_name():
    assert GateSession(GATE).argv(TWIN) == SSH_ARGV
    assert GateSession(GATE).timeout == SSH_TIMEOUT


# -- row 5: registration needed, refused, timed out, unreachable --------------------------------


@pytest.mark.parametrize("gate", [GATE, None])
def test_no_ukey_transfers_and_exits_4_with_no_password_and_no_ssh(home, gate):
    runner, out = FakeRunner(where=WHERE_NONE, ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=gate, email=None).run() == EXIT_TRANSFER
    assert out.getvalue() == transfer_text(home)
    assert [c[0][0] for c in runner.calls] == ["genkey", "env"]
    assert_nothing_written(home)


def test_a_ukey_with_no_secrets_key_and_no_gate_transfers_and_exits_4(home):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_TRANSFER
    assert out.getvalue() == transfer_text(home, "no adminSys-secrets key and no --gate")
    assert [c[0][0] for c in runner.calls] == ["genkey", "env"]
    assert_nothing_written(home)


def test_a_secrets_key_and_no_gate_asks_the_default_gate_of_the_record(home):
    runner, out = FakeRunner(where=WHERE_CRYPT, ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_SERVED
    assert ssh_call(runner)[0] == SSH_ARGV
    space = LocalSpace.find(home)
    assert space.read_env()["gate"] == "MOLO1"


def test_a_given_gate_wins_over_the_default_gate(home):
    ssh = completed(["ssh", "-o", "ConnectTimeout=15", "HTB1", "tw-connect", "synthcase"], 255, "", "x")
    runner = FakeRunner(where=WHERE_CRYPT, ssh=ssh)
    assert tw_connect(home, runner, io.StringIO(), gate="HTB1").run() == EXIT_GATE
    assert ssh_call(runner)[0][3] == "HTB1"


def test_a_ukey_with_no_public_line_prints_the_genkey_command(home):
    runner, out = FakeRunner(listed=""), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_REGISTER
    assert out.getvalue() == GENKEY_COMMAND_RUN.replace("EMAIL", EMAIL)
    assert [argv[0] for argv, _ in runner.calls] == ["genkey", "genkey"]


def test_genkey_command_quotes_the_email():
    request = RegistrationRequest(TWIN, GATE, HOST, email="it's me@example.org")
    assert request.render().splitlines()[-1] == (
        "genkey create --universal --email 'it'\"'\"'s me@example.org' "
        "--server MOLO1 --host laptop"
    )
    assert RegistrationRequest(TWIN, GATE, HOST).render() == GENKEY_COMMAND


def test_registration_request_i1_is_the_frozen_text():
    keys = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... me@laptop",)
    assert RegistrationRequest(TWIN, GATE, HOST, EMAIL, keys).render() == I1


def test_registration_request_i1_has_one_line_per_public_line_and_parses():
    keys = (PUBLIC, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7== me@laptop")
    text = RegistrationRequest(TWIN, GATE, HOST, EMAIL, keys).render()
    assert tomllib.loads(text) == {
        "kind": "tw-connect", "name": "synthcase", "gate": "MOLO1", "public_keys": list(keys),
    }
    assert EMAIL not in text


@pytest.mark.parametrize(
    "changes",
    [{"gate": "MOLO1.example.org"}, {"host": ""}, {"host": "a b"}, {"public_keys": ["x"]},
     {"public_keys": ("a\nb",)}, {"twin": "synthcase"}],
)
def test_registration_request_refuses_bad_fields(changes):
    values = dict(twin=TWIN, gate=GATE, host=HOST, email=None, public_keys=())
    values.update(changes)
    with pytest.raises(ValueError):
        RegistrationRequest(**values)


def test_a_key_the_gate_refuses_prints_i1_and_exits_3(home):
    denied = completed(SSH_ARGV, 255, "", "as-usrx@MOLO1: Permission denied (publickey).\n")
    runner, out = FakeRunner(ssh=denied), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_REGISTER
    assert out.getvalue() == I1.replace("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... me@laptop", PUBLIC).replace(
        'gate = "MOLO1"\n', 'gate = "MOLO1"\nlogin = "me"\n'
    )
    assert ssh_call(runner) == (SSH_ARGV, SSH_TIMEOUT)
    assert_nothing_written(home)


@pytest.mark.parametrize(
    ("ssh", "reason"),
    [
        (subprocess.TimeoutExpired(SSH_ARGV, SSH_TIMEOUT), "timeout"),
        (FileNotFoundError("ssh"), "unreachable"),
        (PermissionError("ssh"), "unreachable"),
        (completed(SSH_ARGV, 255, "", "ssh: Could not resolve hostname MOLO1\n"), "unreachable"),
        (completed(SSH_ARGV, 255, "", "ssh: connect to host MOLO1 port 22: Connection timed out\n"),
         "unreachable"),
        (completed(SSH_ARGV, 1, "", "asys: tw-connect synthcase: no such twin\n"), "refused"),
        (completed(SSH_ARGV, 2, "", ""), "refused"),
    ],
)
def test_refused_timed_out_or_unreachable_exits_5_and_writes_nothing(home, ssh, reason):
    runner, out = FakeRunner(ssh=ssh), io.StringIO()
    session = GateSession(GATE, runner)
    result = session.tw_connect(TWIN)
    assert isinstance(result, Refused) and result.reason == reason
    assert result.exit_code == EXIT_GATE
    runner.calls.clear()
    assert tw_connect(home, runner, out).run() == EXIT_GATE
    assert out.getvalue() == ""
    assert ssh_call(runner) == (SSH_ARGV, SSH_TIMEOUT)
    assert_nothing_written(home)


def test_refused_maps_its_reason_to_its_exit_code():
    assert Refused("unknown-key", "Permission denied").exit_code == EXIT_REGISTER
    for reason in ("refused", "timeout", "unreachable"):
        assert Refused(reason, "").exit_code == EXIT_GATE
    with pytest.raises(ValueError):
        Refused("lost", "")


@pytest.mark.parametrize(
    "failure", [completed(["genkey", "where"], 1, "", "genkey: broken store\n"), FileNotFoundError("genkey")]
)
def test_genkey_failing_or_missing_exits_2_with_no_ssh(home, failure):
    calls = []

    def failing(argv, timeout):
        calls.append(list(argv))
        if isinstance(failure, BaseException):
            raise failure
        return failure

    out = io.StringIO()
    assert tw_connect(home, failing, out).run() == EXIT_USAGE
    assert calls == [["genkey", "where"]]
    assert out.getvalue() == ""


def test_a_ukey_and_no_email_exits_2_with_no_ssh(home):
    runner = FakeRunner()
    assert tw_connect(home, runner, io.StringIO(), email=None).run() == EXIT_USAGE
    assert [argv for argv, _ in runner.calls] == [["genkey", "where"]]


# -- row 6: served --------------------------------------------------------------------------------


def test_served_sends_the_argv_checks_state_writes_the_answer_and_prints_the_summary(home):
    runner, out, checker = FakeRunner(ssh=served()), io.StringIO(), Checker()
    assert tw_connect(home, runner, out, checker=checker).run() == EXIT_SERVED

    assert runner.calls == [
        (["genkey", "where"], WHERE_TIMEOUT),
        (["genkey", "list", "--public", "--email", EMAIL], None),
        (GateSession(GATE).argv(TWIN), SSH_TIMEOUT),
        (["cgitsync", "bootstrap", str(space_root(home) / ".config" / "synthcase.cgs"), "ht-synthcase"], BOOTSTRAP_TIMEOUT),
    ]
    assert ssh_call(runner)[0] == SSH_ARGV
    assert checker.calls == [(FAKE_GTS, FAKE_ROOT)]

    root = space_root(home)
    state = root / ".cgitsync" / "ht-synthcase-1.gts"
    assert state.read_text(encoding="utf-8") == FAKE_GTS
    assert stat.S_IMODE(state.stat().st_mode) == 0o400

    cgs_text = (root / "name.cgs").read_text(encoding="utf-8")
    assert cgs_text == LocalSpace.render_cgs(
        CgsParts(
            pipeline="gitlab:htas1/ht-synthcase-pipeline",
            local="MOLO1:htbs-20261223101500/ht-synthcase",
            cgs="gitlab:htas1/ht-synthcase",
        ),
        project="ht-synthcase",
        branch="HT-BETA",
        fallback_branch="main",
    )
    cgs = tomllib.loads(cgs_text)
    assert cgs["project"] == {"name": "ht-synthcase", "default_branch": "HT-BETA"}
    assert [(r["repository"], r.get("relative_path")) for r in cgs["repos"]] == [
        ("gitlab:htas1/ht-synthcase", None),
        ("gitlab:htas1/ht-synthcase-pipeline", ".pipeline"),
        ("MOLO1:htbs-20261223101500/ht-synthcase", ".local"),
    ]

    env_text = (root / "env.toml").read_text(encoding="utf-8")
    env = tomllib.loads(env_text)
    assert list(env) == [
        "gate", "tw", "twx", "i", "branch", "state", "merkle_root", "home", "host_ts", "pipeline",
    ]
    assert env["gate"] == GATE
    assert (env["tw"], env["twx"], env["i"], env["branch"]) == ("ht-synthcase", "synthcase-1", 1, "HT-BETA")
    assert (env["state"], env["merkle_root"]) == ("ht-synthcase-1.gts", FAKE_ROOT)
    assert (env["home"], env["host_ts"]) == ("/home/synthcase-1", TS)
    assert env["pipeline"] == RECORD.to_dict()
    assert stat.S_IMODE((root / "env.toml").stat().st_mode) == 0o600

    for path in root.rglob("*"):
        if path.is_file():
            assert EMAIL not in path.read_text(encoding="utf-8")
            assert not path.name.endswith(".tmp")

    assert out.getvalue() == (
        "served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)\n"
        f"state: {root}/.cgitsync/ht-synthcase-1.gts, merkle root {FAKE_ROOT}\n"
        f"local space: {root}\n"
        "twin: MOLO1:/home/synthcase-1\n"
        "open it: code --remote ssh-remote+MOLO1 /home/synthcase-1\n"
        f"operating space: {home / '.cgs' / 'ht-synthcase-20261223101601'}\n"
        f"go there: cd {home / '.cgs' / 'ht-synthcase-20261223101601'}\n"
    )


def test_the_gate_is_read_back_from_env_toml_on_the_second_run(home):
    assert tw_connect(home, FakeRunner(ssh=served()), io.StringIO()).run() == EXIT_SERVED
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_SERVED
    assert ssh_call(runner) == (SSH_ARGV, SSH_TIMEOUT)
    assert "twin: MOLO1:/home/synthcase-1\n" in out.getvalue()
    state = space_root(home) / ".cgitsync" / "ht-synthcase-1.gts"
    assert state.read_text(encoding="utf-8") == FAKE_GTS


def test_gate_option_wins_over_the_kept_one(home):
    assert tw_connect(home, FakeRunner(ssh=served()), io.StringIO()).run() == EXIT_SERVED
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO(), gate="MOLO2").run() == EXIT_SERVED
    assert ssh_call(runner)[0] == ["ssh", "-o", "ConnectTimeout=15", "MOLO2", "tw-connect", "synthcase"]
    assert tomllib.loads((space_root(home) / "env.toml").read_text())["gate"] == "MOLO2"


def test_a_next_state_adds_its_state_file_and_keeps_the_first(home):
    assert tw_connect(home, FakeRunner(ssh=served()), io.StringIO()).run() == EXIT_SERVED
    second = answer_dict(i=2, twx="synthcase-2", state="ht-synthcase-2.gts", home="/home/synthcase-2",
                         gts=FAKE_GTS + "# two\n")
    assert tw_connect(home, FakeRunner(ssh=served(second)), io.StringIO()).run() == EXIT_SERVED
    states = space_root(home) / ".cgitsync"
    assert sorted(p.name for p in states.iterdir()) == ["ht-synthcase-1.gts", "ht-synthcase-2.gts"]
    assert tomllib.loads((space_root(home) / "env.toml").read_text())["i"] == 2


def test_a_state_that_would_change_exits_2_and_keeps_the_first(home):
    assert tw_connect(home, FakeRunner(ssh=served()), io.StringIO()).run() == EXIT_SERVED
    root = space_root(home)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    other = answer_dict(gts=FAKE_GTS + "# other bytes\n")
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(ssh=served(other)), out).run() == EXIT_USAGE
    assert out.getvalue() == ""
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


BAD_ANSWERS = [
    ("not TOML", "tw = ht-synthcase\n"),
    ("empty", ""),
    ("missing tw", answer_dict(tw=_DROP)),
    ("missing gts", answer_dict(gts=_DROP)),
    ("missing merkle_root", answer_dict(merkle_root=_DROP)),
    ("tw of another twin", answer_dict(tw="ht-other")),
    ("tw not a string", answer_dict(tw=1)),
    ("i a bool", answer_dict(i=True)),
    ("i zero", answer_dict(i=0)),
    ("i negative", answer_dict(i=-1)),
    ("i a string", answer_dict(i="1")),
    ("twx wrong", answer_dict(twx="synthcase-2")),
    ("state wrong", answer_dict(state="synthcase-1.gts")),
    ("state of another i", answer_dict(state="ht-synthcase-2.gts")),
    ("branch unknown", answer_dict(branch="feature")),
    ("pipeline bad", answer_dict(pipeline="htas1/ht-synthcase-pipeline")),
    ("local bad", answer_dict(local="MOLO1")),
    ("cgs bad", answer_dict(cgs="gitlab:ht-synthcase")),
    ("home wrong", answer_dict(home="/data/synthcase-1")),
    ("host_ts bad", answer_dict(host_ts="htbs-2026")),
    ("merkle_root upper case", answer_dict(merkle_root="A" * 64)),
    ("merkle_root short", answer_dict(merkle_root="a" * 63)),
    ("merkle_root not a string", answer_dict(merkle_root=1)),
    ("gts empty", answer_dict(gts="")),
    ("gts not a string", answer_dict(gts=1)),
]


@pytest.mark.parametrize(("label", "answer"), BAD_ANSWERS, ids=[label for label, _ in BAD_ANSWERS])
def test_a_bad_i2_exits_5_and_writes_nothing(home, label, answer):
    text = answer if isinstance(answer, str) else i2_text(answer)
    with pytest.raises(AnswerError):
        Answer.parse(text, TWIN)
    checker, out = Checker(), io.StringIO()
    runner = FakeRunner(ssh=completed(SSH_ARGV, 0, text))
    assert tw_connect(home, runner, out, checker=checker).run() == EXIT_GATE
    assert checker.calls == []
    assert out.getvalue() == ""
    assert_nothing_written(home)


def test_a_bad_merkle_root_exits_5_and_writes_nothing(home):
    checker, out = Checker(AnswerError("the STATE has another Merkle root")), io.StringIO()
    assert tw_connect(home, FakeRunner(ssh=served()), out, checker=checker).run() == EXIT_GATE
    assert checker.calls == [(FAKE_GTS, FAKE_ROOT)]
    assert out.getvalue() == ""
    assert_nothing_written(home)


def test_answer_parse_reads_i2_and_ignores_an_unknown_key():
    answer = Answer.parse(i2_text(answer_dict(asys_version="0.8.0")), TWIN)
    assert answer.to_dict() == answer_dict()
    assert list(answer.to_dict()) == [
        "tw", "twx", "i", "branch", "pipeline", "local", "cgs", "home", "host_ts", "state",
        "merkle_root", "gts",
    ]
    assert answer.twin_state == TWIN.state(1)
    assert answer.parts == CgsParts(
        pipeline="gitlab:htas1/ht-synthcase-pipeline",
        local="MOLO1:htbs-20261223101500/ht-synthcase",
        cgs="gitlab:htas1/ht-synthcase",
    )
    assert Answer.from_dict(answer.to_dict(), TWIN) == answer


def test_answer_parse_takes_the_fallback_branch_and_a_basic_string_state():
    text = i2_text(answer_dict(branch="main", gts=_DROP)) + f"gts = {json.dumps(FAKE_GTS)}\n"
    answer = Answer.parse(text, TWIN)
    assert (answer.branch, answer.gts) == ("main", FAKE_GTS)


def test_answer_checks_in_the_frozen_order():
    with pytest.raises(AnswerError, match="tw = 'ht-other'"):
        Answer.parse(i2_text(answer_dict(tw="ht-other", i=0, gts="")), TWIN)
    with pytest.raises(AnswerError, match="i "):
        Answer.parse(i2_text(answer_dict(i=0, twx="x", gts="")), TWIN)
    with pytest.raises(AnswerError, match="twx"):
        Answer.parse(i2_text(answer_dict(twx="x", state="y", gts="")), TWIN)
    with pytest.raises(AnswerError, match="home"):
        Answer.parse(i2_text(answer_dict(home="/x", host_ts="y", merkle_root="z")), TWIN)
    with pytest.raises(AnswerError, match="misses the key"):
        Answer.parse(i2_text(answer_dict(tw="ht-other", gts=_DROP)), TWIN)


def test_answer_construction_owns_its_checks():
    good = Answer.parse(i2_text(answer_dict()), TWIN)
    with pytest.raises(AnswerError):
        dataclasses.replace(good, i=2)
    with pytest.raises(AnswerError):
        dataclasses.replace(good, twin_state="synthcase-1")


# -- row 2 of the run: bad NAME, bad option, the local space ------------------------------------


@pytest.mark.parametrize("name", ["Synthcase", "synth-case", "1synthcase", "", "synth case"])
def test_a_bad_name_exits_2_and_runs_and_makes_nothing(home, name):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, name=name).run() == EXIT_USAGE
    assert tw_connect(home, runner, out, name=name, dry_run=True).run() == EXIT_USAGE
    assert runner.calls == []
    assert out.getvalue() == ""
    assert not (home / ".cgs").exists()


def test_no_gate_runs_only_the_kyc_and_asks_no_password(home):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_TRANSFER
    assert runner.calls[0] == (["genkey", "where"], WHERE_TIMEOUT)
    assert_nothing_written(home)


@pytest.mark.parametrize("gate", ["MOLO1.example.org", "me@MOLO1", "-oProxyCommand=sh"])
def test_a_gate_that_is_not_a_bare_alias_exits_2(home, gate):
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO(), gate=gate).run() == EXIT_USAGE
    assert tw_connect(home, runner, io.StringIO(), gate=gate, dry_run=True).run() == EXIT_USAGE
    assert runner.calls == []


def test_a_bad_gate_kept_in_env_toml_exits_2(home):
    root = LocalSpace.find_or_make(home, NOW).root
    (root / "env.toml").write_text('gate = "MOLO1.example.org"\n', encoding="utf-8")
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO(), gate=None).run() == EXIT_USAGE
    assert runner.calls == []


def test_several_local_spaces_exit_2(home):
    for ts in ("htbs-20261223101500", "htbs-20261224101500"):
        (home / ".cgs" / ts).mkdir(parents=True, mode=0o700)
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_USAGE
    assert tw_connect(home, runner, out, dry_run=True).run() == EXIT_USAGE
    assert runner.calls == []
    assert out.getvalue() == ""


def test_a_local_space_not_0700_exits_2(home):
    (home / ".cgs" / TS).mkdir(parents=True, mode=0o700)
    (home / ".cgs" / TS).chmod(0o755)
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO()).run() == EXIT_USAGE
    assert runner.calls == []


def test_a_bad_pipeline_record_exits_2(home, tmp_path, monkeypatch):
    bad = tmp_path / "pipeline.toml"
    bad.write_text('name = "HTBS"\n', encoding="utf-8")
    monkeypatch.setattr(PipelineRecord, "load", classmethod(lambda cls, path=None: cls.from_toml(bad)))
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO(), record=None).run() == EXIT_USAGE
    assert runner.calls == []


def test_the_record_defaults_to_htbs_pipeline_toml(home):
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(), out, record=None, dry_run=True).run() == EXIT_SERVED
    assert out.getvalue().startswith("#!/usr/bin/env bash\n")


def test_out_defaults_to_stdout_read_at_run_time(home, capsys):
    assert tw_connect(home, FakeRunner(), None, dry_run=True, email=None).run() == EXIT_SERVED
    assert capsys.readouterr().out == DRY_RUN


# -- row 7: --dry-run -------------------------------------------------------------------------------


def bash_accepts(text):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("no bash on this machine")
    done = subprocess.run([bash, "-n"], input=text, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_dry_run_prints_the_frozen_script_and_runs_and_writes_nothing(home):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, email=None, dry_run=True).run() == EXIT_SERVED
    assert out.getvalue() == DRY_RUN
    assert runner.calls == []
    assert not (home / ".cgs").exists()
    bash_accepts(out.getvalue())


def test_dry_run_with_a_local_space_names_it_and_writes_nothing(tmp_path, monkeypatch):
    home = tmp_path / "my home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    root = LocalSpace.find_or_make(home, NOW).root
    before = sorted(p.relative_to(home) for p in home.rglob("*"))
    runner, out = FakeRunner(), io.StringIO()
    assert tw_connect(home, runner, out, dry_run=True, email="it's me@example.org").run() == EXIT_SERVED
    lines = out.getvalue().splitlines()
    assert lines[4:6] == ["# 1. the local space", f"LOCAL={shlex.quote(str(root))}"]
    assert lines[6].startswith("# 2. KYC: genkey where lists the ukey and crypt files")
    assert "genkey list --public --email 'it'\"'\"'s me@example.org'" in lines
    assert len(lines) == len(DRY_RUN.splitlines()) - 4
    assert runner.calls == []
    assert sorted(p.relative_to(home) for p in home.rglob("*")) == before
    bash_accepts(out.getvalue())


def test_dry_run_with_no_gate_writes_gate(home):
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(), out, gate=None, email=None, dry_run=True).run() == EXIT_SERVED
    assert out.getvalue() == DRY_RUN.replace("=15 MOLO1 tw-connect", "=15 GATE tw-connect")
    bash_accepts(out.getvalue())


def test_dry_run_reads_the_gate_kept_in_env_toml(home):
    assert tw_connect(home, FakeRunner(ssh=served()), io.StringIO()).run() == EXIT_SERVED
    root = space_root(home)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(), out, gate=None, dry_run=True).run() == EXIT_SERVED
    assert "ssh -o ConnectTimeout=15 MOLO1 tw-connect synthcase\n" in out.getvalue()
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


def test_script_refuses_a_bad_name_or_gate():
    with pytest.raises(TwinNameError):
        TwConnect(name="Bad").script(None, GATE)
    with pytest.raises(ValueError):
        TwConnect(name="synthcase").script(None, "MOLO1;rm")
    assert TwConnect(name="synthcase").script(None, GATE) == DRY_RUN


# -- the STATE check: ComplexGitSync's GtsDocument ---------------------------------------------------


def test_check_state_without_complexgitsync_is_an_answer_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "ComplexGitSync", None)
    with pytest.raises(AnswerError, match="ComplexGitSync is missing"):
        check_state(FAKE_GTS, FAKE_ROOT)


def test_served_without_complexgitsync_exits_5_and_writes_nothing(home, monkeypatch):
    monkeypatch.setitem(sys.modules, "ComplexGitSync", None)
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(ssh=served()), out, checker=check_state).run() == EXIT_GATE
    assert out.getvalue() == ""
    assert_nothing_written(home)


@pytest.fixture
def real_state(tmp_path):
    """A STATE made with GtsDocument by the recipe of TwConnect §5.2: (its text, its Merkle root)."""
    cgs = pytest.importorskip("ComplexGitSync")
    data = {
        "document": {
            "CGS_VERSION": cgs.__version__,
            "generated_at": "2026-12-23T10:15:00Z",
            "command_origin": "cgitsync commit",
        },
        "project": {
            "name": "ht-synthcase",
            "root_absolute_path": "/var/.cgs/htbs-20261223101500/ht-synthcase",
        },
        "tree_state": {"lifecycle_state": "READY", "is_ready": True, "registry_complete": True},
        "repo_state": [
            {
                "name": "ht-synthcase",
                "node_type": "root",
                "absolute_path": "$CGSTREE",
                "relative_path": ".",
                "repo_lifecycle_state": "READY",
                "sync_state": "SYNCED",
                "commit_sha": "0123456789abcdef0123456789abcdef01234567",
                "worktree_state": "CLEAN",
                "project_owner_name": "htas1",
                "project_name": "ht-synthcase",
                "repo_name": "ht-synthcase",
                "gitprovider": "gitlab",
                "access_protocol": "ssh",
                "ref": "branch:HT-BETA",
            }
        ],
    }
    document = cgs.GtsDocument.from_dict(data)
    document.ensure_snapshot_hash()
    path = tmp_path / "made" / "ht-synthcase-1.gts"
    path.parent.mkdir()
    document.to_toml(path)
    text = path.read_text(encoding="utf-8")
    root = tomllib.loads(text)["tree_integrity"]["merkle_root"]
    assert cgs.GtsDocument.from_dict(tomllib.loads(text)).integrity_mismatches() == []
    assert "'''" not in text
    return text, root


def test_check_state_accepts_a_real_state(real_state):
    text, root = real_state
    assert check_state(text, root) is None


def test_check_state_refuses_a_tampered_commit_sha(real_state):
    text, root = real_state
    tampered = text.replace("0123456789abcdef0123456789abcdef01234567", "f" * 40)
    assert tampered != text
    with pytest.raises(AnswerError):
        check_state(tampered, root)


def test_check_state_refuses_a_wrong_merkle_root(real_state):
    text, root = real_state
    with pytest.raises(AnswerError, match="Merkle root"):
        check_state(text, "0" * 64 if root != "0" * 64 else "1" * 64)


def test_check_state_refuses_bad_toml(real_state):
    text, root = real_state
    with pytest.raises(AnswerError, match="not TOML"):
        check_state(text + "\n[[[ broken\n", root)
    with pytest.raises(AnswerError):
        check_state("", root)


def test_check_state_refuses_a_state_complexgitsync_does_not_read(real_state):
    _, root = real_state
    with pytest.raises(AnswerError):
        check_state('[document]\nCGS_VERSION = "9.6.0"\n', root)


def test_served_with_the_real_check_writes_the_state_as_received(home, real_state):
    text, root = real_state
    out = io.StringIO()
    answer = served(answer_dict(gts=text, merkle_root=root))
    assert tw_connect(home, FakeRunner(ssh=answer), out, checker=check_state).run() == EXIT_SERVED
    state = space_root(home) / ".cgitsync" / "ht-synthcase-1.gts"
    assert state.read_text(encoding="utf-8") == text
    assert stat.S_IMODE(state.stat().st_mode) == 0o400
    assert tomllib.loads((space_root(home) / "env.toml").read_text())["merkle_root"] == root
    assert f"merkle root {root}\n" in out.getvalue()


@pytest.mark.parametrize("bad", ["root", "commit_sha"])
def test_served_with_the_real_check_refuses_a_bad_state(home, real_state, bad):
    text, root = real_state
    if bad == "root":
        data = answer_dict(gts=text, merkle_root="0" * 64 if root != "0" * 64 else "1" * 64)
    else:
        data = answer_dict(
            gts=text.replace("0123456789abcdef0123456789abcdef01234567", "f" * 40), merkle_root=root
        )
    out = io.StringIO()
    assert tw_connect(home, FakeRunner(ssh=served(data)), out, checker=check_state).run() == EXIT_GATE
    assert out.getvalue() == ""
    assert_nothing_written(home)


# -- the interactive KYC: what X left out is asked, the UniversalKey is made in this process ---------


def ask_connect(home, runner, answers, *, made=None, **changes):
    from HydrologicalTwinBetaSeries.interactive import Prompter

    queue, asked = list(answers), []

    def ask(question):
        asked.append(question)
        return queue.pop(0)

    def maker(email, gate, host, address=None, user=None):
        made.append((email, gate, host, address, user))
        return 0

    out = io.StringIO()
    changes.setdefault("gate", None)
    changes.setdefault("email", None)
    run = tw_connect(home, runner, out, prompter=Prompter(ask, io.StringIO()), ukey_maker=maker, **changes)
    return run, out, asked


def test_interactive_with_a_ukey_asks_only_the_email_and_serves_with_the_default_gate(home):
    runner = FakeRunner(ssh=served())
    run, out, asked = ask_connect(home, runner, [EMAIL])
    assert run.run() == EXIT_SERVED
    assert asked == ["Enter your email: "]
    assert runner.calls[1][0] == ["genkey", "list", "--public", "--email", EMAIL]


def test_interactive_asks_nothing_when_the_email_is_given(home):
    run, _, asked = ask_connect(home, FakeRunner(ssh=served()), [], email=EMAIL)
    assert run.run() == EXIT_SERVED
    assert asked == []


def test_interactive_with_no_ukey_tries_the_public_twin_first_and_asks_nothing(home):
    made = []
    runner = FakeRunner(where=WHERE_NONE)
    run, out, asked = ask_connect(home, runner, [], made=made)
    assert run.run() == EXIT_TRANSFER
    assert asked == [] and made == []
    assert out.getvalue() == transfer_text(home)


def test_interactive_private_twin_asks_only_the_email_and_makes_the_ukey(home):
    made = []
    runner = FakeRunner(where=[WHERE_NONE, WHERE_ONE], clone=128, clone_error=PRIVATE_ERROR, ssh=served())
    run, out, asked = ask_connect(home, runner, [EMAIL], made=made)
    assert run.run() == EXIT_SERVED
    assert asked == ["Enter your email: "]
    assert made == [(EMAIL, "MOLO1", HOST, "141.95.64.239", "me")]
    assert out.getvalue().startswith(PRIVATE_TWIN)
    assert "genkey create" not in out.getvalue()  # htbs makes the key itself: no command to copy


def test_interactive_private_twin_with_no_email_exits_3_and_makes_nothing(home):
    made = []
    runner = FakeRunner(where=WHERE_NONE, clone=128, clone_error=PRIVATE_ERROR)
    run, out, _ = ask_connect(home, runner, [""], made=made)
    assert run.run() == EXIT_REGISTER
    assert made == []
    assert out.getvalue() == PRIVATE_TWIN


def test_interactive_private_twin_uses_the_gate_given(home):
    made = []
    runner = FakeRunner(where=[WHERE_NONE, WHERE_ONE], clone=128, clone_error=PRIVATE_ERROR, ssh=served())
    run, _, _ = ask_connect(home, runner, [], made=made, gate="HTB1", email=EMAIL)
    run.run()
    assert made == [(EMAIL, "HTB1", HOST, "141.95.64.239", "me")]


# -- the public twin is cloned over https; the Operating Space is bootstrapped from .config/ -----------


def test_the_clone_has_its_timeout_and_lands_in_dot_cgs(home):
    runner, out = FakeRunner(where=WHERE_NONE), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_TRANSFER
    assert runner.calls[1] == (["env", "GIT_TERMINAL_PROMPT=0", "git", "clone", CLONE_URL, str(home / ".cgs" / "ht-synthcase")], CLONE_TIMEOUT)
    assert (home / ".cgs" / "ht-synthcase").is_dir()


def test_a_failed_clone_exits_2_and_prints_the_command_by_hand(home):
    runner, out = FakeRunner(where=WHERE_NONE, clone=128), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_USAGE
    assert out.getvalue().splitlines()[-1] == f"get it: git clone {CLONE_URL}"


def test_a_folder_already_there_is_never_overwritten(home):
    (home / ".cgs" / "ht-synthcase").mkdir(parents=True)
    runner, out = FakeRunner(where=WHERE_NONE), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_TRANSFER
    assert [c[0][0] for c in runner.calls] == ["genkey"]
    assert out.getvalue() == transfer_text(home)


def test_served_writes_name_dot_cgs_in_config_bootstraps_and_goes_to_the_operating_space(home):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_SERVED
    root = space_root(home)
    assert (root / ".config" / "synthcase.cgs").read_text() == (root / "name.cgs").read_text()
    opened = home / ".cgs" / "ht-synthcase-20261223101601"
    assert out.getvalue().splitlines()[-2:] == [f"operating space: {opened}", f"go there: cd {opened}"]


def test_a_devx_is_bootstrapped_from_name_dev_beta_on_the_default_branch(home):
    runner, out = FakeRunner(ssh=served(answer_dict(role="devx", branch="main"))), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_SERVED
    root = space_root(home)
    cgs = tomllib.loads((root / ".config" / "synthcase-dev-beta.cgs").read_text())
    assert cgs["project"] == {"name": "ht-synthcase", "default_branch": "HT-BETA"}
    assert not (root / ".config" / "synthcase.cgs").exists()
    assert runner.calls[-1][0][2] == str(root / ".config" / "synthcase-dev-beta.cgs")


def test_a_failed_bootstrap_exits_2_and_prints_the_command_by_hand(home):
    runner, out = FakeRunner(ssh=served(), bootstrap=1), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_USAGE
    assert "bootstrap it by hand: cgitsync bootstrap " in out.getvalue()
    assert (space_root(home) / ".cgitsync" / "ht-synthcase-1.gts").is_file()


def test_the_role_is_optional_and_only_usrx_or_devx(home):
    assert Answer.parse(i2_text(answer_dict()), TWIN).role == "usrx"
    assert Answer.parse(i2_text(answer_dict(role="devx")), TWIN).to_dict()["role"] == "devx"
    with pytest.raises(AnswerError, match="role"):
        Answer.parse(i2_text(answer_dict(role="admin")), TWIN)


def test_config_name_follows_the_role_and_the_default_branch():
    assert config_name("synthcase", "usrx", RECORD) == "synthcase.cgs"
    assert config_name("synthcase", "devx", RECORD) == "synthcase-dev-beta.cgs"


# -- the pixi.toml the GATE transmits: the one task of the role -----------------------------------------

PIXI_USRX = '[workspace]\nname = "synthcase"\n\n[tasks]\nhtas = "pixi shell"\n'
PIXI_DEVX = '[workspace]\nname = "synthcase"\n\n[tasks]\nhtas-dev = "pixi shell -e dev"\n'


def operating_space(home):
    (found,) = (home / ".cgs").glob("ht-synthcase-2*")
    return found


def test_a_usrx_gets_the_pixi_toml_of_the_gate_and_its_task(home):
    runner, out = FakeRunner(ssh=served(answer_dict(pixi=PIXI_USRX))), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_SERVED
    opened = operating_space(home)
    assert (opened / "pixi.toml").read_text() == PIXI_USRX
    assert out.getvalue().splitlines()[-1] == f"go there: cd {opened} && pixi run htas"


def test_a_devx_gets_htas_dev(home):
    data = answer_dict(role="devx", pixi=PIXI_DEVX)
    runner, out = FakeRunner(ssh=served(data)), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_SERVED
    assert (operating_space(home) / "pixi.toml").read_text() == PIXI_DEVX
    assert out.getvalue().splitlines()[-2].endswith("&& pixi run htas-dev")
    assert out.getvalue().splitlines()[-1] == "choose a state: cgitsync release load RELEASE, from the Operating Space"


def test_with_no_pixi_toml_from_the_gate_none_is_placed(home):
    runner, out = FakeRunner(ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_SERVED
    assert not (operating_space(home) / "pixi.toml").exists()


@pytest.mark.parametrize(
    "role, text",
    [
        ("usrx", PIXI_DEVX),
        ("devx", PIXI_USRX),
        ("usrx", PIXI_USRX + 'test = "pytest"\n'),
        ("usrx", '[workspace]\nname = "x"\n'),
        ("usrx", "not = [toml"),
    ],
)
def test_a_pixi_toml_with_another_task_is_refused_and_nothing_is_written(home, role, text):
    runner, out = FakeRunner(ssh=served(answer_dict(role=role, pixi=text))), io.StringIO()
    assert tw_connect(home, runner, out).run() == EXIT_GATE
    assert [c[0][0] for c in runner.calls] == ["genkey", "genkey", "ssh"]
    assert_nothing_written(home)
    with pytest.raises(AnswerError):
        Answer.parse(i2_text(answer_dict(role=role, pixi=text)), TWIN)


def test_check_pixi_accepts_the_task_of_the_role_only():
    check_pixi(PIXI_USRX, "usrx")
    check_pixi(PIXI_DEVX, "devx")
    with pytest.raises(AnswerError, match="htas-dev"):
        check_pixi(PIXI_USRX, "devx")


def test_a_pixi_toml_already_there_is_kept_or_refused_never_overwritten(home):
    runner, out = FakeRunner(ssh=served(answer_dict(pixi=PIXI_USRX))), io.StringIO()
    # bootstrap's own folder already holds another pixi.toml (the twin's repository has one)
    original = FakeRunner.__call__

    def with_existing(self, argv, timeout):
        done = original(self, argv, timeout)
        if list(argv)[:2] == ["cgitsync", "bootstrap"]:
            (self.home / ".cgs" / f"ht-synthcase-2026122310160{self.made}" / "pixi.toml").write_text("[tasks]\nother = 'x'\n")
        return done

    FakeRunner.__call__ = with_existing
    try:
        assert tw_connect(home, runner, out).run() == EXIT_USAGE
    finally:
        FakeRunner.__call__ = original
    assert (home / ".cgs" / "ht-synthcase-20261223101601" / "pixi.toml").read_text() == "[tasks]\nother = 'x'\n"


# -- a private twin: git asks a password, htbs asks for a ukey (ukey create, or ukey passwd) -------------

PRIVATE_ERROR = "fatal: could not read Username for 'https://gitlab.com': terminal prompts disabled"


def test_a_private_twin_with_no_ukey_says_so_and_prints_ukey_create(home):
    runner, out = FakeRunner(where=WHERE_NONE, clone=128, clone_error=PRIVATE_ERROR), io.StringIO()
    assert tw_connect(home, runner, out, gate=None, email=None).run() == EXIT_REGISTER
    text = out.getvalue()
    assert text.startswith(PRIVATE_TWIN)
    assert "ukey: none on this machine, so ukey create:" in text
    assert text.splitlines()[-1].startswith("genkey create --universal --email EMAIL --server MOLO1")
    assert [c[0][0] for c in runner.calls] == ["genkey", "env"]


def test_a_private_twin_with_a_ukey_goes_on_to_ukey_passwd_and_the_default_gate(home):
    runner, out = FakeRunner(clone=128, clone_error=PRIVATE_ERROR, ssh=served()), io.StringIO()
    assert tw_connect(home, runner, out, gate=None).run() == EXIT_SERVED
    text = out.getvalue()
    assert text.startswith(PRIVATE_TWIN)
    assert "ukey passwd: genkey asks your master password." in text
    assert [c[0][0] for c in runner.calls] == ["genkey", "env", "genkey", "ssh", "cgitsync"]
    assert ssh_call(runner)[0] == SSH_ARGV


def test_the_clone_never_asks_a_password_on_the_terminal(home):
    runner = FakeRunner(where=WHERE_NONE)
    tw_connect(home, runner, io.StringIO(), gate=None).run()
    assert runner.calls[1][0][:2] == ["env", "GIT_TERMINAL_PROMPT=0"]


def test_the_gate_is_given_in_capitals_and_used_as_its_lower_case_alias(home):
    runner = FakeRunner(ssh=served())
    assert tw_connect(home, runner, io.StringIO(), gate="MOLO1").run() == EXIT_SERVED
    assert ssh_call(runner)[0] == SSH_ARGV


# -- ssh-copy-id: the key goes to the GATE when it is created, or when the GATE refuses a ukey -----------

PUB = Path("/keys/id_ed25519_MOLO1_laptop.pub")
COPY_ID_ARGV = ["ssh-copy-id", "-o", "PubkeyAuthentication=no", "-i", str(PUB), "MOLO1"]
DENIED = completed(SSH_ARGV, 255, "", "me@MOLO1: Permission denied (publickey).\n")


def with_identity(run, public=PUB):
    return dataclasses.replace(run, identity=lambda gate: public)


def test_a_new_ukey_is_copied_to_the_gate_with_ssh_copy_id(home):
    made = []
    runner = FakeRunner(where=[WHERE_NONE, WHERE_ONE], clone=128, clone_error=PRIVATE_ERROR, ssh=served())
    run, _, _ = ask_connect(home, runner, [EMAIL], made=made)
    assert with_identity(run).run() == EXIT_SERVED
    assert [c[0][0] for c in runner.calls] == [
        "genkey", "env", "genkey", "ssh-copy-id", "genkey", "ssh", "cgitsync"
    ]
    assert runner.calls[3] == (COPY_ID_ARGV, COPY_ID_TIMEOUT)


def test_a_ukey_the_gate_refuses_is_copied_then_the_gate_is_asked_again(home):
    runner = FakeRunner(ssh=[DENIED, served()])
    run, out, _ = ask_connect(home, runner, [EMAIL])
    assert with_identity(run).run() == EXIT_SERVED
    assert [c[0][0] for c in runner.calls[:6]] == ["genkey", "genkey", "ssh", "ssh-copy-id", "ssh", "cgitsync"]
    assert runner.calls[3][0] == COPY_ID_ARGV


def test_a_refusal_after_the_copy_prints_i1_and_the_gate_is_asked_twice_at_most(home):
    runner = FakeRunner(ssh=DENIED)
    run, out, _ = ask_connect(home, runner, [EMAIL])
    assert with_identity(run).run() == EXIT_REGISTER
    assert [c[0][0] for c in runner.calls].count("ssh") == 2
    assert [c[0][0] for c in runner.calls].count("ssh-copy-id") == 1
    assert 'kind = "tw-connect"' in out.getvalue()


def test_a_failed_copy_prints_i1_and_the_gate_is_asked_once(home):
    runner = FakeRunner(ssh=DENIED, copy_id=1)
    run, out, _ = ask_connect(home, runner, [EMAIL])
    assert with_identity(run).run() == EXIT_REGISTER
    assert [c[0][0] for c in runner.calls].count("ssh") == 1
    assert 'kind = "tw-connect"' in out.getvalue()


def test_with_no_terminal_nothing_is_copied(home):
    runner = FakeRunner(ssh=DENIED)
    assert with_identity(tw_connect(home, runner, io.StringIO())).run() == EXIT_REGISTER
    assert "ssh-copy-id" not in [c[0][0] for c in runner.calls]


def test_with_no_public_key_in_the_ssh_config_nothing_is_copied(home):
    runner = FakeRunner(ssh=DENIED)
    run, _, _ = ask_connect(home, runner, [EMAIL])
    assert with_identity(run, None).run() == EXIT_REGISTER
    assert "ssh-copy-id" not in [c[0][0] for c in runner.calls]


# -- htbs never reveals an address or a uid; a lower-case Host block is named ----------------------------

UNRESOLVED = completed(SSH_ARGV, 255, "", "ssh: Could not resolve hostname molo1: Name or service not known\n")


def test_htbs_never_prints_the_address_of_the_gate(home, capsys):
    for runner in (FakeRunner(listed=""), FakeRunner(ssh=DENIED), FakeRunner(where=WHERE_NONE, clone=128, clone_error=PRIVATE_ERROR)):
        out = io.StringIO()
        tw_connect(home, runner, out, gate=None).run()
        assert "141.95.64.239" not in out.getvalue() + capsys.readouterr().err


def test_an_unreachable_gate_with_a_lower_case_host_block_says_how_to_fix_it(home):
    runner, out = FakeRunner(ssh=UNRESOLVED), io.StringIO()
    run = dataclasses.replace(tw_connect(home, runner, out), lower_host=lambda gate: True)
    assert run.run() == EXIT_GATE
    assert out.getvalue() == (
        "# Your ~/.ssh/config names the GATE molo1: GATE names are in capitals.\n"
        "# Write its block as  Host MOLO1  and run htbs tw-connect synthcase again.\n"
    )


def test_an_unreachable_gate_with_no_lower_case_block_prints_nothing(home):
    runner, out = FakeRunner(ssh=UNRESOLVED), io.StringIO()
    run = dataclasses.replace(tw_connect(home, runner, out), lower_host=lambda gate: False)
    assert run.run() == EXIT_GATE
    assert out.getvalue() == ""


def test_the_ssh_detail_never_reveals_an_address(home, caplog):
    refused = completed(SSH_ARGV, 255, "", "ssh: connect to host 141.95.64.239 port 22: Connection refused\n")
    tw_connect(home, FakeRunner(ssh=refused), io.StringIO()).run()
    assert "141.95.64.239" not in caplog.text
    assert "<address>" in caplog.text
