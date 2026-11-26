"""The version is written once in pixi.toml; every other copy must equal it."""

import re
import tomllib
from pathlib import Path

import HydrologicalTwinBetaSeries

ROOT = Path(__file__).resolve().parents[2]


def _pixi_version() -> str:
    return tomllib.loads((ROOT / "pixi.toml").read_text())["workspace"]["version"]


def test_pyproject_matches_pixi():
    assert tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"] == _pixi_version()


def test_package_matches_pixi():
    assert HydrologicalTwinBetaSeries.__version__ == _pixi_version()


def test_readme_title_matches_pixi():
    title = (ROOT / "README.md").read_text().splitlines()[0]
    assert re.fullmatch(rf"# HydrologicalTwinBetaSeries v{re.escape(_pixi_version())}", title)
