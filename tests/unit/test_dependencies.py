"""Dependencies are pinned: pixi by rev or tag, cawaqs by its release tag; no .cgs mounts htas or the tool."""

import re
import tomllib
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CGS = sorted((ROOT / ".config").glob("*.cgs"))
HTAS_REV = "705888aa39560afe12b741810938e7ea83887284"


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


def test_every_git_dependency_is_pinned_and_never_by_branch():
    deps = _git_dependencies()
    assert {"HydrologicalTwinAlphaSeries", "complexgitsync"} <= deps.keys()
    for name, dep in deps.items():
        assert ("rev" in dep) != ("tag" in dep), name
        assert "branch" not in dep, name


def test_no_cgs_mounts_htas_or_the_tool():
    assert CGS
    for path in CGS:
        for repo in _repos(path):
            name = repo["repository"].rsplit("/", 1)[-1]
            assert name not in {"HydrologicalTwinAlphaSeries", "ComplexGitSync"}, (path.name, name)


def test_cawaqs_is_pinned_by_its_release_tag():
    for path in CGS:
        (cawaqs,) = [r for r in _repos(path) if r["repository"].endswith("cawaqs/cawaqs")]
        assert cawaqs["tag"] == "cawaqs-4.4.3", path.name
        assert not {"default_branch", "fallback_branch"} & cawaqs.keys(), path.name
        assert re.fullmatch(r"cawaqs-\d+\.\d+\.\d+", cawaqs["tag"])
