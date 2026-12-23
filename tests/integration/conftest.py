"""Fixtures of the integration tests: three personas, a live tier, and the check that no test left a relic.

Markers (registered in pyproject.toml):

* ``integration``: every test of this folder (added here to each item, no decorator needed);
* ``live``: needs the network (gitlab.com); skipped, with the reason "set HTBS_LIVE=1", unless
  ``HTBS_LIVE=1``;
* ``live_gate``: also opens an ssh session to MOLO1; skipped unless ``HTBS_LIVE=1`` and
  ``HTBS_LIVE_GATE=1``. It carries ``live`` too, so ``-m "integration and not live"`` leaves it out.

The tasks: ``pixi run test`` is ``pytest tests/unit``, ``pixi run test-integration`` is
``pytest tests/integration -m "integration and not live"``, ``pixi run test-live`` is
``HTBS_LIVE=1 pytest tests/integration -m live``.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
from htbs_sandbox import (
    Sandbox,
    destroy_all,
    new_sandbox,
    remove_stale_roots,
    world_diff,
    world_snapshot,
)
from make_fakes import FAKE_HOST, Fakes, ensure

HERE = Path(__file__).resolve().parent


def pytest_collection_modifyitems(config, items):
    live = os.environ.get("HTBS_LIVE") == "1"
    gate = live and os.environ.get("HTBS_LIVE_GATE") == "1"
    for item in items:
        if HERE not in Path(str(item.fspath)).resolve().parents:
            continue
        item.add_marker(pytest.mark.integration)
        if item.get_closest_marker("live_gate"):
            item.add_marker(pytest.mark.live)
            if not gate:
                item.add_marker(pytest.mark.skip(reason="set HTBS_LIVE=1 and HTBS_LIVE_GATE=1"))
        elif item.get_closest_marker("live") and not live:
            item.add_marker(pytest.mark.skip(reason="set HTBS_LIVE=1"))


@pytest.fixture(scope="session", autouse=True)
def no_relic():
    """Before the first test and after the last: the real ``~/.ssh``, ``~/.cgs``, ``~/.gitconfig``, the
    ssh agent, the temporary folder and the processes are the same."""
    remove_stale_roots()
    before = world_snapshot()
    try:
        yield
    finally:
        destroy_all()
    problems = world_diff(before, world_snapshot())
    assert not problems, "a test left a relic:\n" + "\n".join(problems)


@pytest.fixture(scope="session")
def fakes() -> Fakes:
    """``make_fakes.ensure()``: the FAKE ukey, crypt key and encrypted registry, made once. Errors
    (never skips) when git-crypt 0.7+ or genkey is missing."""
    return ensure()


@pytest.fixture
def usr_noukey():
    """A hermetic sandbox with no ukey, a fake GATE, a private twin; destroyed in a ``finally``."""
    with new_sandbox() as sandbox:
        yield sandbox


@pytest.fixture
def usr_ukey(usr_noukey: Sandbox):
    """The same sandbox, ``make_ukey()`` done; ``gate`` does not know its key yet."""
    usr_noukey.make_ukey()
    yield usr_noukey


@pytest.fixture
def orx_like(fakes: Fakes):
    """A sandbox that holds the owner's ORX profile, all FAKE: ``home/.cgs/.ukey`` is a copy of
    ``fakes.store`` (a ukey and its ``<uid>.crypt.ukey``), ``home/.cgs/FAKE-adminSys-secrets`` a copy
    of ``fakes.registry`` (locked), ``email`` is ``fakes.email``, ``~/.ssh`` was written by ``genkey
    deploy``. ``public_line(email=fakes.email, password=fakes.master)`` is its key."""
    with new_sandbox() as sandbox:
        cgs = sandbox.home / ".cgs"
        cgs.mkdir(parents=True)
        shutil.copytree(fakes.store, cgs / ".ukey")
        shutil.copytree(fakes.registry, cgs / "FAKE-adminSys-secrets", symlinks=True)
        sandbox.email = fakes.email
        done = sandbox.genkey(
            "deploy", "--email", fakes.email, "--host", FAKE_HOST, "--password-fd", "0",
            "--ssh-dir", str(sandbox.home / ".ssh"), secrets=[fakes.master],
        )
        assert done.code == 0, f"genkey deploy failed, exit {done.code}: {done.stderr}"
        yield sandbox


@pytest.fixture
def live_noukey():
    """A live sandbox with no ukey (skipped unless HTBS_LIVE=1)."""
    if os.environ.get("HTBS_LIVE") != "1":
        pytest.skip("set HTBS_LIVE=1")
    with new_sandbox(tier="live") as sandbox:
        yield sandbox


@pytest.fixture
def live_ukey(live_noukey: Sandbox):
    """``make_ukey()`` with the seed address of the pipeline record (skipped unless HTBS_LIVE=1 and
    HTBS_LIVE_GATE=1): a new ``htbs-it-<random>`` login, never registered."""
    if os.environ.get("HTBS_LIVE_GATE") != "1":
        pytest.skip("set HTBS_LIVE=1 and HTBS_LIVE_GATE=1")
    live_noukey.make_ukey()
    yield live_noukey
