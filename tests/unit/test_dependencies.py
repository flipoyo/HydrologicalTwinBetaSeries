"""Dependencies are pinned: HTAS by rev, the tools by branch HT-BETA (TwConnect D5); no .cgs mounts htas, a tool or cawaqs."""

import tomllib
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CGS = sorted((ROOT / ".config").glob("*.cgs"))
HTAS_REV = "705888aa39560afe12b741810938e7ea83887284"
TOOL_BRANCH = "HT-BETA"
DEFAULT_TOOLS = {"complexgitsync", "sshkeygen"}
DEV_TOOLS = {"adminsys"}


def _pixi() -> dict:
    return tomllib.loads((ROOT / "pixi.toml").read_text())


def _git_dependencies() -> dict:
    pixi = _pixi()
    tables = [pixi.get("pypi-dependencies", {})]
    tables += [f.get("pypi-dependencies", {}) for f in pixi.get("feature", {}).values()]
    return {n: d for t in tables for n, d in t.items() if isinstance(d, dict) and "git" in d}


def _repos(path: Path) -> list[dict]:
    return tomllib.loads(path.read_text())["repos"]


def test_htas_imports_at_pinned_version():
    import HydrologicalTwinAlphaSeries  # noqa: F401

    assert version("HydrologicalTwinAlphaSeries") == "1.2.5"


def test_htas_is_pinned_by_rev_in_the_default_environment():
    assert _pixi()["pypi-dependencies"]["HydrologicalTwinAlphaSeries"]["rev"] == HTAS_REV


def test_every_git_dependency_is_htas_by_rev_or_a_tool_by_branch():
    deps = _git_dependencies()
    assert deps.keys() == {"HydrologicalTwinAlphaSeries"} | DEFAULT_TOOLS | DEV_TOOLS
    htas = deps["HydrologicalTwinAlphaSeries"]
    assert "rev" in htas and not {"tag", "branch"} & htas.keys()
    for name in DEFAULT_TOOLS | DEV_TOOLS:
        assert deps[name]["branch"] == TOOL_BRANCH, name
        assert not {"rev", "tag"} & deps[name].keys(), name


def test_the_local_client_tools_are_default_and_asys_is_dev():
    pixi = _pixi()
    assert DEFAULT_TOOLS <= pixi["pypi-dependencies"].keys()
    assert {"htbs", "cgitsync"} <= pixi["tasks"].keys()
    assert "genkey" not in pixi["tasks"]
    dev = pixi["feature"]["dev"]
    assert dev["pypi-dependencies"].keys() == DEV_TOOLS
    assert dev["tasks"] == {"asys": "asys"}


def test_htbs_is_the_script_of_the_package():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert pyproject["project"]["scripts"]["htbs"] == "HydrologicalTwinBetaSeries.cli:main"


def test_no_cgs_mounts_htas_the_tool_or_cawaqs():
    assert CGS
    for path in CGS:
        for repo in _repos(path):
            name = repo["repository"].rsplit("/", 1)[-1]
            assert name not in {"HydrologicalTwinAlphaSeries", "ComplexGitSync", "sshKeyGen", "adminSys", "cawaqs"}, (path.name, name)


def test_pixi_toml_names_no_cawaqs():
    assert "cawaqs" not in (ROOT / "pixi.toml").read_text().lower()
