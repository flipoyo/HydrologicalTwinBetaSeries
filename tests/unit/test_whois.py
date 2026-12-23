"""Acceptance row 4 of TwConnect: whois(X) asks genkey through the runner, and never reads ~/.cgs/.ukey."""

import ast
import dataclasses
import subprocess
import sys
from pathlib import Path

import pytest

from HydrologicalTwinBetaSeries import whois
from HydrologicalTwinBetaSeries.whois import (
    GENKEY,
    PUBLIC_KEY_PATTERN,
    WHERE_TIMEOUT,
    Whois,
    WhoisError,
    redact,
    run,
)

EMAIL = "me@example.org"
ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOs0bzF1cGs1c2Vjb25kbGluZXRlc3Q me@example.org"
RSA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7== me@example.org"

# genkey 2.6.0 / 2.7.0 (sshKeyGen HT-BETA), cli.py _where
WHERE_NONE = (
    "store: ~/.cgs/.ukey\n"
    "none yet: no sealed file here. Make the first with: genkey create --email EMAIL --universal\n"
)
WHERE_ONE = (
    "store: ~/.cgs/.ukey\n"
    "UniversalKeys: 1\n"
    "KIND\tFILE\tSIZE\tMODE\tCHANGED\n"
    "ukey\t0f3a.ukey\t4096\t0600\t2026-12-23 10:15\n"
    "copy to your wallet: all\n"
    "  0f3a.ukey\n"
)
WHERE_CRYPT_ONLY = (
    "store: ~/.cgs/.ukey\n"
    "UniversalKeys: 0\n"
    "KIND\tFILE\tSIZE\tMODE\tCHANGED\n"
    "crypt\t0f3a.crypt\t512\t0600\t2026-12-23 10:15\n"
)


class FakeRunner:
    """A Runner that answers each call from a script and records (argv, timeout)."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls: list[tuple[list[str], float | None]] = []

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def done(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["genkey"], returncode, stdout=stdout, stderr=stderr)


WHERE_CALL = ([GENKEY, "where"], WHERE_TIMEOUT)
LIST_CALL = ([GENKEY, "list", "--public", "--email", EMAIL], None)


# --- Whois.ask: step 1, genkey where ---


@pytest.mark.parametrize("email", [None, EMAIL])
def test_no_sealed_file_means_no_ukey_and_nothing_else_runs(email):
    runner = FakeRunner(done(WHERE_NONE))
    who = Whois.ask(email, runner)
    assert who == Whois(False)
    assert who.has_ukey is False and who.public_keys == () and who.public_key is None
    assert runner.calls == [WHERE_CALL]


def test_universal_keys_zero_means_no_ukey():
    runner = FakeRunner(done(WHERE_CRYPT_ONLY))
    assert Whois.ask(EMAIL, runner) == Whois(False, (), True)
    assert runner.calls == [WHERE_CALL]


def test_where_output_with_neither_line_counts_zero(caplog):
    runner = FakeRunner(done("store: ~/.cgs/.ukey\n"))
    assert Whois.ask(EMAIL, runner) == Whois(False)
    assert runner.calls == [WHERE_CALL]
    assert "counted as 0" in caplog.text


def test_where_non_zero_is_whois_error_with_stderr():
    runner = FakeRunner(done("", returncode=1, stderr="genkey: error: the store is broken\n"))
    with pytest.raises(WhoisError, match="genkey where failed.*the store is broken"):
        Whois.ask(EMAIL, runner)
    assert runner.calls == [WHERE_CALL]


def test_where_non_zero_without_stderr_names_the_exit():
    with pytest.raises(WhoisError, match="exit 7"):
        Whois.ask(EMAIL, FakeRunner(done("", returncode=7)))


def test_genkey_missing_is_whois_error():
    runner = FakeRunner(FileNotFoundError(2, "No such file or directory", "genkey"))
    with pytest.raises(WhoisError, match="genkey not found"):
        Whois.ask(EMAIL, runner)
    assert runner.calls == [WHERE_CALL]


def test_genkey_not_runnable_is_whois_error():
    with pytest.raises(WhoisError, match="could not run"):
        Whois.ask(EMAIL, FakeRunner(PermissionError(13, "Permission denied", "genkey")))


def test_where_timeout_is_whois_error():
    runner = FakeRunner(subprocess.TimeoutExpired(["genkey", "where"], WHERE_TIMEOUT))
    with pytest.raises(WhoisError, match="timed out"):
        Whois.ask(EMAIL, runner)


# --- step 2: a UniversalKey and no e-mail ---


def test_ukey_and_no_email_is_whois_error_and_list_does_not_run():
    runner = FakeRunner(done(WHERE_ONE))
    with pytest.raises(WhoisError, match="a UniversalKey exists: give --email EMAIL"):
        Whois.ask(None, runner)
    assert runner.calls == [WHERE_CALL]


# --- step 3: genkey list --public --email EMAIL ---


def test_ukey_and_email_gives_the_public_lines():
    runner = FakeRunner(done(WHERE_ONE), done(f"{ED25519}\n\n   \n  {RSA}  \n"))
    who = Whois.ask(EMAIL, runner)
    assert who == Whois(True, (ED25519, RSA))
    assert who.public_key == ED25519
    assert runner.calls == [WHERE_CALL, LIST_CALL]
    assert runner.calls[1][1] is None  # no timeout: X types the master password into genkey


def test_several_universal_keys_still_lists():
    where = WHERE_ONE.replace("UniversalKeys: 1", "UniversalKeys: 2")
    runner = FakeRunner(done(where), done(ED25519 + "\n"))
    assert Whois.ask(EMAIL, runner).public_keys == (ED25519,)


def test_ukey_with_no_key_yet_gives_an_empty_tuple():
    runner = FakeRunner(done(WHERE_ONE), done(""))
    who = Whois.ask(EMAIL, runner)
    assert who == Whois(True, ())
    assert who.public_key is None


def test_list_non_zero_is_whois_error_with_stderr():
    stderr = "genkey: no UniversalKey for this e-mail and master password\n"
    runner = FakeRunner(done(WHERE_ONE), done("", returncode=1, stderr=stderr))
    with pytest.raises(WhoisError, match="genkey list failed.*no UniversalKey for this e-mail"):
        Whois.ask(EMAIL, runner)
    assert runner.calls == [WHERE_CALL, LIST_CALL]


def test_list_bad_public_line_is_whois_error():
    runner = FakeRunner(done(WHERE_ONE), done(f"{ED25519}\nid_ed25519\tSHA256:abc\tssh\t-\t-\n"))
    with pytest.raises(WhoisError, match="not an ssh public key"):
        Whois.ask(EMAIL, runner)


def test_list_missing_is_whois_error():
    runner = FakeRunner(done(WHERE_ONE), FileNotFoundError(2, "No such file or directory", "genkey"))
    with pytest.raises(WhoisError, match="genkey not found"):
        Whois.ask(EMAIL, runner)


def test_logs_never_carry_the_email(caplog):
    caplog.set_level("DEBUG")
    Whois.ask(EMAIL, FakeRunner(done(WHERE_ONE), done(ED25519 + "\n")))
    messages = [record.getMessage() for record in caplog.records]
    assert any("genkey where" in m for m in messages)
    assert any("genkey list --public" in m for m in messages)
    assert not any(EMAIL in m for m in messages)


# --- the Whois value ---


@pytest.mark.parametrize("line", [
    ED25519,
    RSA,
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOs0",
    "ecdsa-sha2-nistp256 AAAAE2VjZHNh= x",
    "ecdsa-sha2-nistp384 AAAAE2VjZHNh x@y",
    "ecdsa-sha2-nistp521 AAAAE2VjZHNh x",
    "sk-ssh-ed25519@openssh.com AAAAGnNr me",
    "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNr me laptop",
])
def test_good_public_lines(line):
    assert PUBLIC_KEY_PATTERN.fullmatch(line)
    assert Whois(True, (line,)).public_key == line


@pytest.mark.parametrize("line", [
    "",
    "ssh-ed25519",
    "ssh-ed25519 ",
    "ssh-dss AAAAB3NzaC1kc3M me",
    "ssh-ed25519  AAAAC3Nz me",
    "ssh-ed25519 AAAA$Nz me",
    "ssh-ed25519 AAAA==== me",
    " ssh-ed25519 AAAAC3Nz me",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "ecdsa-sha2-nistp224 AAAAE2VjZHNh x",
    "ssh-ed25519 AAAAC3Nz me\nssh-rsa AAAAB3 me",
])
def test_bad_public_line_is_whois_error(line):
    assert not PUBLIC_KEY_PATTERN.fullmatch(line)
    with pytest.raises(WhoisError, match="not an ssh public key"):
        Whois(True, (line,))


def test_no_ukey_with_keys_is_whois_error():
    with pytest.raises(WhoisError, match="no UniversalKey"):
        Whois(False, (ED25519,))


@pytest.mark.parametrize("kwargs", [
    {"has_ukey": 1},
    {"has_ukey": True, "public_keys": [ED25519]},
    {"has_ukey": True, "public_keys": (b"ssh-ed25519 AAAA me",)},
])
def test_bad_types_are_whois_error(kwargs):
    with pytest.raises(WhoisError):
        Whois(**kwargs)


def test_whois_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        Whois(False).has_ukey = True


def test_public_key_is_the_first_line():
    assert Whois(True, (RSA, ED25519)).public_key == RSA
    assert Whois(True).public_key is None


# --- run: no shell ---


def test_run_a_real_harmless_command():
    result = run([sys.executable, "-c", "print(1)"])
    assert result.returncode == 0
    assert result.stdout == "1\n"
    assert result.stderr == ""


def test_run_uses_no_shell():
    text = "$HOME; echo injected `id` | cat"
    result = run([sys.executable, "-c", "import sys; print(sys.argv[1])", text], timeout=30)
    assert result.stdout == text + "\n"


def test_run_returns_a_non_zero_exit():
    result = run([sys.executable, "-c", "import sys; sys.stderr.write('bad'); sys.exit(3)"])
    assert result.returncode == 3
    assert result.stderr == "bad"


def test_run_passes_the_frozen_arguments(monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"], seen["kwargs"] = args, kwargs
        return done("ok")

    monkeypatch.setattr(whois.subprocess, "run", fake_run)
    run(("genkey", "where"), 12.5)
    assert seen["args"] == ["genkey", "where"]
    assert seen["kwargs"] == {"capture_output": True, "text": True, "timeout": 12.5, "check": False}


def test_run_refuses_a_shell_line_and_an_empty_argv():
    with pytest.raises(TypeError):
        run("genkey where")
    with pytest.raises(ValueError):
        run([])


def test_run_lets_file_not_found_and_timeout_propagate():
    with pytest.raises(FileNotFoundError):
        run(["htbs-no-such-program-for-the-whois-test"])
    with pytest.raises(subprocess.TimeoutExpired):
        run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)


# --- htbs never reads ~/.cgs/.ukey itself ---

_WATCH: list[str] = []
_SEEN: list[str] = []


def _audit(event, args):
    if _WATCH and event in {"open", "os.listdir", "os.scandir", "os.stat"} and args:
        path = str(args[0])
        if ".ukey" in path:
            _SEEN.append(f"{event} {path}")


sys.addaudithook(_audit)


def test_ask_never_opens_the_ukey_store(tmp_path, monkeypatch):
    store = tmp_path / ".cgs" / ".ukey"
    store.mkdir(parents=True)
    (store / "0f3a.ukey").write_bytes(b"sealed")
    monkeypatch.setenv("HOME", str(tmp_path))
    _SEEN.clear()
    _WATCH.append("on")
    try:
        assert Whois.ask(EMAIL, FakeRunner(done(WHERE_ONE), done(ED25519 + "\n"))).has_ukey
        assert Whois.ask(None, FakeRunner(done(WHERE_NONE))) == Whois(False)
    finally:
        _WATCH.clear()
    assert _SEEN == []


def test_whois_imports_no_other_htbs_module_and_no_file_api():
    source = Path(whois.__file__).read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "whois.py imports no sibling module"
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "logging", "re", "subprocess", "collections", "dataclasses", "typing"}
    assert "open(" not in source


def test_all_is_the_frozen_interface():
    assert sorted(whois.__all__) == sorted(
        ["GENKEY", "PUBLIC_KEY_PATTERN", "Runner", "WHERE_TIMEOUT", "Whois", "WhoisError", "redact", "run"])
    for name in whois.__all__:
        assert getattr(whois, name) is not None
    assert GENKEY == "genkey" and WHERE_TIMEOUT == 30.0


# --- the KYC: a crypt row is the adminSys-secrets key; kyc asks no password ---

WHERE_UKEY_AND_CRYPT = WHERE_ONE + "crypt\t0f3a.crypt.ukey\t2048\t0600\t2026-12-23 10:15\n"


def test_kyc_runs_only_genkey_where_and_finds_the_crypt_key():
    runner = FakeRunner(done(WHERE_UKEY_AND_CRYPT))
    assert Whois.kyc(runner) == Whois(True, (), True)
    assert runner.calls == [WHERE_CALL]


def test_kyc_with_no_crypt_row_has_no_secrets_key():
    runner = FakeRunner(done(WHERE_ONE))
    assert Whois.kyc(runner) == Whois(True, (), False)
    assert runner.calls == [WHERE_CALL]


def test_a_wallet_line_naming_a_crypt_file_is_not_a_crypt_row():
    runner = FakeRunner(done(WHERE_ONE + "  0f3a.crypt.ukey\n"))
    assert Whois.kyc(runner).has_crypt is False


def test_keys_refuses_with_no_ukey_and_runs_nothing():
    runner = FakeRunner()
    with pytest.raises(WhoisError, match="no UniversalKey"):
        Whois(False).keys(EMAIL, runner)
    assert runner.calls == []


def test_has_crypt_must_be_a_bool():
    with pytest.raises(WhoisError, match="has_crypt"):
        Whois(True, (), "yes")


# --- what htbs never reveals: a uid, an address ---

UID = "6d9afabf9285507daa7520f55475b4b4f24355afb101792548d00c1095f331f4"


def test_redact_hides_a_uid_and_an_ipv4_address():
    text = f"genkey: no UniversalKey: /home/x/.cgs/.ukey/{UID}.ukey does not exist; host 141.95.64.239"
    assert redact(text) == "genkey: no UniversalKey: /home/x/.cgs/.ukey/<uid>.ukey does not exist; host <address>"


def test_a_failed_genkey_never_reveals_the_uid():
    stderr = f"genkey: no UniversalKey for this e-mail and master password: ~/.cgs/.ukey/{UID}.ukey does not exist"
    runner = FakeRunner(done(WHERE_ONE), done("", 1, stderr))
    with pytest.raises(WhoisError) as info:
        Whois.ask(EMAIL, runner)
    assert UID not in str(info.value)
    assert "<uid>.ukey" in str(info.value)
