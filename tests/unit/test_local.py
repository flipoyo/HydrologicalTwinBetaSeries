"""The local space: made once with its four entries, found again, one per machine, served all or nothing."""

import os
import stat
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from HydrologicalTwinBetaSeries import local
from HydrologicalTwinBetaSeries.local import (
    LOCAL_PATTERN,
    REPO_ID_PATTERN,
    STATE_PATTERN,
    CgsParts,
    LocalSpace,
    LocalSpaceError,
)

NOW = datetime(2026, 12, 23, 10, 15, 0, tzinfo=timezone.utc)
TS = "htbs-20261223101500"
PARTS = CgsParts(
    pipeline="gitlab:htas1/ht-synthcase-pipeline",
    local="molo1:htbs-20261223101500/ht-synthcase",
    cgs="gitlab:htas1/ht-synthcase",
)
STATE = "ht-synthcase-1.gts"
GTS = '[tree_integrity]\nmerkle_root = "' + "a" * 64 + '"\n'

CGS_TEXT = """\
# name.cgs of ht-synthcase, written by htbs tw-connect from the answer of the GATE; do not edit.
# .cgs the project, .pipeline private/distant (read-only), .local private/local (writable).
project = { name = "ht-synthcase", default_branch = "HT-BETA" }

repos = [
    { repository = "gitlab:htas1/ht-synthcase", fallback_branch = "main" },
    { repository = "gitlab:htas1/ht-synthcase-pipeline", relative_path = ".pipeline", fallback_branch = "main", private = true },
    { repository = "molo1:htbs-20261223101500/ht-synthcase", relative_path = ".local", fallback_branch = "main", private = true, writable = true },
]
"""

PIPELINE = {
    "name": "HydrologicalTwinBetaSeries",
    "alias": "htbs",
    "prefix": "ht",
    "owner": "flipoyo@github",
    "state": "",
    "default_branch": "HT-BETA",
    "fallback_branch": "main",
}
ENV_VALUES = {
    "gate": "molo1",
    "tw": "ht-synthcase",
    "twx": "synthcase-1",
    "i": 1,
    "branch": "HT-BETA",
    "state": STATE,
    "merkle_root": "a" * 64,
    "home": "/home/synthcase-1",
    "host_ts": "htbs-20261223090000",
    "pipeline": PIPELINE,
}


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.fixture
def space(home: Path) -> LocalSpace:
    return LocalSpace.find_or_make(home, NOW)


def _render_env() -> str:
    return LocalSpace.render_env(ENV_VALUES)


def _serve(space: LocalSpace, gts: str = GTS) -> None:
    space.write_served(state=STATE, gts=gts, cgs=LocalSpace.render_cgs(
        PARTS, project="ht-synthcase", branch="HT-BETA", fallback_branch="main"), env=_render_env())


def _tmps(space: LocalSpace) -> list[Path]:
    return sorted(p for p in space.root.rglob("*.tmp"))


# -- the patterns --------------------------------------------------------------------------------


def test_patterns_match_the_poc_names():
    assert LOCAL_PATTERN.fullmatch(TS)
    assert not LOCAL_PATTERN.fullmatch("htbs-2026122310150")
    assert not LOCAL_PATTERN.fullmatch("htbs-20261223101500x")
    assert STATE_PATTERN.fullmatch(STATE)
    for bad in ("ht-synthcase-0.gts", "ht-synthcase-1.toml", "HT-synthcase-1.gts", "synthcase-1.gts"):
        assert not STATE_PATTERN.fullmatch(bad), bad
    for repo in (PARTS.pipeline, PARTS.local, PARTS.cgs):
        assert REPO_ID_PATTERN.fullmatch(repo), repo


# -- find and find_or_make -----------------------------------------------------------------------


def test_find_or_make_makes_the_space_with_its_four_entries_and_modes(home: Path):
    space = LocalSpace.find_or_make(home, NOW)
    assert space.root == home / ".cgs" / TS
    assert space.ts == TS
    assert space.config_dir == space.root / ".config"
    assert space.cgitsync_dir == space.root / ".cgitsync"
    assert space.env_path == space.root / "env.toml"
    assert space.cgs_path == space.root / "name.cgs"
    assert sorted(p.name for p in space.root.iterdir()) == [".cgitsync", ".config", "env.toml", "name.cgs"]
    for path in (home / ".cgs", space.root, space.config_dir, space.cgitsync_dir):
        assert path.is_dir() and _mode(path) == 0o700, path
    for path in (space.env_path, space.cgs_path):
        assert path.is_file() and _mode(path) == 0o600, path
        assert path.read_bytes() == b""


def test_find_or_make_uses_utc_whatever_the_zone_of_now(home: Path):
    paris = NOW.astimezone(timezone(timedelta(hours=1)))
    assert LocalSpace.find_or_make(home, paris).ts == TS


def test_find_or_make_takes_a_naive_now_as_utc(home: Path):
    assert LocalSpace.find_or_make(home, NOW.replace(tzinfo=None)).ts == TS


def test_find_or_make_makes_the_space_ignoring_the_umask(home: Path):
    old = os.umask(0o077 ^ 0o777)
    try:
        space = LocalSpace.find_or_make(home, NOW)
    finally:
        os.umask(old)
    assert _mode(space.root) == 0o700
    assert _mode(space.env_path) == 0o600


def test_find_or_make_finds_the_same_space_again(home: Path):
    first = LocalSpace.find_or_make(home, NOW)
    first.env_path.write_text('gate = "molo1"\n')
    again = LocalSpace.find_or_make(home, NOW + timedelta(days=1))
    assert again == first
    assert [p.name for p in (home / ".cgs").iterdir()] == [TS]
    assert first.read_env() == {"gate": "molo1"}


def test_find_or_make_remakes_missing_entries_and_never_chmods_what_exists(home: Path):
    space = LocalSpace.find_or_make(home, NOW)
    space.config_dir.rmdir()
    space.cgs_path.unlink()
    space.env_path.chmod(0o644)
    LocalSpace.find_or_make(home, NOW)
    assert _mode(space.config_dir) == 0o700
    assert _mode(space.cgs_path) == 0o600
    assert _mode(space.env_path) == 0o644


def test_find_or_make_keeps_an_existing_cgs_folder_mode(home: Path):
    (home / ".cgs").mkdir(mode=0o755)
    (home / ".cgs").chmod(0o755)
    LocalSpace.find_or_make(home, NOW)
    assert _mode(home / ".cgs") == 0o755


def test_find_or_make_refuses_a_folder_not_0700(home: Path):
    root = home / ".cgs" / TS
    root.mkdir(parents=True)
    root.chmod(0o755)
    with pytest.raises(LocalSpaceError, match="0755, not 0700"):
        LocalSpace.find_or_make(home, NOW)
    assert list(root.iterdir()) == []
    assert _mode(root) == 0o755


def test_find_or_make_refuses_an_entry_of_the_wrong_kind(home: Path):
    root = home / ".cgs" / TS
    root.mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    (root / ".cgitsync").write_text("")
    with pytest.raises(LocalSpaceError, match="not a directory"):
        LocalSpace.find_or_make(home, NOW)


def test_several_local_spaces_are_refused_and_each_is_named_sorted(home: Path):
    names = ["htbs-20261224000000", "htbs-20261223101500", "htbs-20251231235959"]
    for name in names:
        (home / ".cgs" / name).mkdir(parents=True, mode=0o700)
    with pytest.raises(LocalSpaceError) as info:
        LocalSpace.find(home)
    message = str(info.value)
    paths = [str(home / ".cgs" / n) for n in sorted(names)]
    assert all(p in message for p in paths)
    assert [message.index(p) for p in paths] == sorted(message.index(p) for p in paths)
    with pytest.raises(LocalSpaceError):
        LocalSpace.find_or_make(home, NOW)
    assert sorted(p.name for p in (home / ".cgs").iterdir()) == sorted(names)


def test_find_ignores_what_is_not_a_local_space_folder(home: Path):
    base = home / ".cgs"
    base.mkdir()
    (base / "htbs-2026").mkdir()
    (base / "htbs-20261223101500.old").mkdir()
    (base / "htbs-20261224000000").write_text("a file")
    (base / ".ukey").mkdir()
    assert LocalSpace.find(home) is None


def test_find_makes_nothing(home: Path):
    assert LocalSpace.find(home) is None
    assert list(home.iterdir()) == []
    (home / ".cgs").mkdir()
    assert LocalSpace.find(home) is None
    assert list((home / ".cgs").iterdir()) == []


def test_find_finds_the_one_space(space: LocalSpace, home: Path):
    assert LocalSpace.find(home) == space


# -- read_env ------------------------------------------------------------------------------------


def test_read_env_is_empty_for_a_new_space(space: LocalSpace):
    assert space.read_env() == {}


def test_read_env_refuses_bad_toml(space: LocalSpace):
    space.env_path.write_text("gate = \n")
    with pytest.raises(LocalSpaceError, match="not TOML"):
        space.read_env()


def test_read_env_refuses_a_missing_file(space: LocalSpace):
    space.env_path.unlink()
    with pytest.raises(LocalSpaceError, match="cannot read"):
        space.read_env()


# -- CgsParts ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["", "gitlab", "gitlab:htas1", "gitlab:/ht-synthcase", "1lab:htas1/x", "gitlab:htas1/ht synthcase",
     "gitlab:htas1/x\n", "gitlab:htas1/a:b", None, 3],
)
@pytest.mark.parametrize("field", ["pipeline", "local", "cgs"])
def test_cgs_parts_refuse_a_bad_repository_id(field: str, bad: object):
    values = {"pipeline": PARTS.pipeline, "local": PARTS.local, "cgs": PARTS.cgs, field: bad}
    with pytest.raises(LocalSpaceError, match=field):
        CgsParts(**values)


# -- render_cgs ----------------------------------------------------------------------------------


def test_render_cgs_gives_the_frozen_text_for_the_poc():
    text = LocalSpace.render_cgs(PARTS, project="ht-synthcase", branch="HT-BETA", fallback_branch="main")
    assert text == CGS_TEXT


def test_render_cgs_parses_with_tomllib():
    data = tomllib.loads(
        LocalSpace.render_cgs(PARTS, project="ht-synthcase", branch="HT-BETA", fallback_branch="main")
    )
    assert data["project"] == {"name": "ht-synthcase", "default_branch": "HT-BETA"}
    assert data["repos"] == [
        {"repository": PARTS.cgs, "fallback_branch": "main"},
        {"repository": PARTS.pipeline, "relative_path": ".pipeline", "fallback_branch": "main",
         "private": True},
        {"repository": PARTS.local, "relative_path": ".local", "fallback_branch": "main",
         "private": True, "writable": True},
    ]


@pytest.mark.parametrize("label", ["project", "branch", "fallback_branch"])
@pytest.mark.parametrize("bad", ["", "two words", "x\ny", 7])
def test_render_cgs_refuses_a_name_that_is_not_bare(label: str, bad: object):
    kwargs = {"project": "ht-synthcase", "branch": "HT-BETA", "fallback_branch": "main", label: bad}
    with pytest.raises(LocalSpaceError, match=label):
        LocalSpace.render_cgs(PARTS, **kwargs)


def test_render_cgs_refuses_parts_that_are_not_cgs_parts():
    with pytest.raises(LocalSpaceError, match="CgsParts"):
        LocalSpace.render_cgs(("a", "b", "c"), project="ht-synthcase", branch="HT-BETA", fallback_branch="main")


# -- render_env ----------------------------------------------------------------------------------


def test_render_env_writes_the_header_scalars_in_order_then_the_tables():
    text = _render_env()
    lines = text.splitlines()
    assert lines[0] == "# env.toml of the htbs local space, written by htbs tw-connect; no secret, no e-mail."
    assert lines[1:11] == [
        'gate = "molo1"',
        'tw = "ht-synthcase"',
        'twx = "synthcase-1"',
        "i = 1",
        'branch = "HT-BETA"',
        f'state = "{STATE}"',
        f'merkle_root = "{"a" * 64}"',
        'home = "/home/synthcase-1"',
        'host_ts = "htbs-20261223090000"',
        "",
    ]
    assert lines[11] == "[pipeline]"
    assert lines[12:] == [f'{k} = "{v}"' for k, v in PIPELINE.items()]
    assert text.endswith('fallback_branch = "main"\n')


def test_render_env_parses_with_tomllib():
    assert tomllib.loads(_render_env()) == ENV_VALUES


def test_render_env_puts_the_tables_after_every_scalar_and_escapes_strings():
    text = LocalSpace.render_env({"a": {"x": 1}, "b": 'quote " and \\ and é', "c": {"y": "z"}, "d": 2})
    assert text.splitlines()[1:] == [
        'b = "quote \\" and \\\\ and \\u00e9"', "d = 2", "", "[a]", "x = 1", "", "[c]", 'y = "z"',
    ]
    assert tomllib.loads(text) == {"a": {"x": 1}, "b": 'quote " and \\ and é', "c": {"y": "z"}, "d": 2}


def test_render_env_of_nothing_is_the_header():
    assert tomllib.loads(LocalSpace.render_env({})) == {}


@pytest.mark.parametrize(
    "values",
    [{"ok": True}, {"ok": False}, {"t": {"ok": True}}, {"x": 1.5}, {"x": None}, {"x": [1]},
     {"t": {"u": {"v": 1}}}, {"x": b"bytes"}],
)
def test_render_env_refuses_a_bool_or_another_type(values: dict):
    with pytest.raises(LocalSpaceError):
        LocalSpace.render_env(values)


@pytest.mark.parametrize("key", ["", "Gate", "1gate", "gate-alias", "gate alias", "gaté", 1])
def test_render_env_refuses_a_bad_key(key: object):
    with pytest.raises(LocalSpaceError, match="does not match"):
        LocalSpace.render_env({key: "x"})
    with pytest.raises(LocalSpaceError, match="does not match"):
        LocalSpace.render_env({"pipeline": {key: "x"}})


# -- write_served --------------------------------------------------------------------------------


def test_write_served_writes_state_0400_name_cgs_and_env_toml(space: LocalSpace):
    _serve(space)
    state = space.cgitsync_dir / STATE
    assert state.read_text() == GTS
    assert _mode(state) == 0o400
    assert space.cgs_path.read_text() == CGS_TEXT
    assert _mode(space.cgs_path) == 0o600
    assert space.env_path.read_text() == _render_env()
    assert _mode(space.env_path) == 0o600
    assert space.read_env() == ENV_VALUES
    assert _tmps(space) == []


def test_write_served_keeps_a_state_with_the_same_bytes(space: LocalSpace):
    _serve(space)
    state = space.cgitsync_dir / STATE
    inode = state.stat().st_ino
    space.write_served(state=STATE, gts=GTS, cgs="# again\n", env=LocalSpace.render_env({"gate": "molo2"}))
    assert state.stat().st_ino == inode
    assert _mode(state) == 0o400
    assert space.cgs_path.read_text() == "# again\n"
    assert space.read_env() == {"gate": "molo2"}


def test_write_served_refuses_a_state_with_other_bytes_before_any_write(space: LocalSpace):
    _serve(space)
    before = {p: p.read_bytes() for p in (space.cgs_path, space.env_path, space.cgitsync_dir / STATE)}
    with pytest.raises(LocalSpaceError, match="never rewritten"):
        space.write_served(state=STATE, gts=GTS + "# other\n", cgs="# new\n", env="# new\n")
    assert {p: p.read_bytes() for p in before} == before
    assert _tmps(space) == []


@pytest.mark.parametrize("state", ["", "ht-synthcase-0.gts", "../ht-synthcase-1.gts", "ht-synthcase-1", None])
def test_write_served_refuses_a_bad_state_name(space: LocalSpace, state: object):
    with pytest.raises(LocalSpaceError, match="PREFIX-NAME-i.gts"):
        space.write_served(state=state, gts=GTS, cgs="", env="")
    assert list(space.cgitsync_dir.iterdir()) == []


def test_write_served_refuses_a_text_that_is_not_a_string(space: LocalSpace):
    with pytest.raises(LocalSpaceError, match="env"):
        space.write_served(state=STATE, gts=GTS, cgs="", env=b"")
    assert list(space.cgitsync_dir.iterdir()) == []


def test_write_served_writes_nothing_when_a_tmp_write_fails(space: LocalSpace, monkeypatch: pytest.MonkeyPatch):
    real_open = os.open

    def failing_open(path, flags, mode=0o777):
        if str(path).endswith("env.toml.tmp"):
            raise OSError("disk full")
        return real_open(path, flags, mode)

    monkeypatch.setattr(local.os, "open", failing_open)
    with pytest.raises(LocalSpaceError, match="disk full"):
        _serve(space)
    assert list(space.cgitsync_dir.iterdir()) == []
    assert space.cgs_path.read_bytes() == b""
    assert space.env_path.read_bytes() == b""
    assert _tmps(space) == []


@pytest.mark.parametrize("fail_at", [1, 2, 3])
def test_write_served_undoes_a_half_done_serve(space: LocalSpace, monkeypatch: pytest.MonkeyPatch, fail_at: int):
    space.cgs_path.write_text("# old cgs\n")
    space.env_path.write_text('gate = "old"\n')
    real_replace = os.replace
    calls = []

    def failing_replace(src, dst):
        calls.append(dst)
        if len(calls) == fail_at:
            raise OSError("replace failed")
        return real_replace(src, dst)

    monkeypatch.setattr(local.os, "replace", failing_replace)
    with pytest.raises(LocalSpaceError, match="replace failed"):
        _serve(space)
    monkeypatch.undo()
    assert [Path(p).name for p in calls[:fail_at]] == [STATE, "name.cgs", "env.toml"][:fail_at]
    assert list(space.cgitsync_dir.iterdir()) == []
    assert space.cgs_path.read_text() == "# old cgs\n"
    assert space.env_path.read_text() == 'gate = "old"\n'
    assert _tmps(space) == []


def test_write_served_removes_a_stale_tmp(space: LocalSpace):
    stale = space.cgitsync_dir / (STATE + ".tmp")
    stale.write_text("stale")
    stale.chmod(0o400)
    _serve(space)
    assert _tmps(space) == []
    assert (space.cgitsync_dir / STATE).read_text() == GTS
