"""The fake GATE of the hermetic tier: what the ``ssh`` shim reads from ``<root>/ctl/gate.json``."""

from __future__ import annotations

import json
import tempfile
import tomllib
from pathlib import Path

PIXI_USRX = '[workspace]\nname = "synthcase"\n\n[tasks]\nhtas = "pixi shell"\n'
PIXI_DEVX = '[workspace]\nname = "synthcase"\n\n[tasks]\nhtas-dev = "pixi shell -e dev"\n'
_TS = "htbs-20261223101500"


def _toml_value(key: str, value: object) -> str:
    if key in ("gts", "pixi") and isinstance(value, str) and "'''" not in value:
        return "'''\n" + value + "'''"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def _state_text() -> tuple[str, str]:
    """A STATE made with ``GtsDocument`` (the recipe of ``real_state`` of the unit tests): its text and
    its Merkle root."""
    import ComplexGitSync as cgs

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
    with tempfile.TemporaryDirectory(prefix="htbs-it-state-") as folder:
        path = Path(folder) / "ht-synthcase-1.gts"
        document.to_toml(path)
        text = path.read_text(encoding="utf-8")
    root = tomllib.loads(text)["tree_integrity"]["merkle_root"]
    assert cgs.GtsDocument.from_dict(tomllib.loads(text)).integrity_mismatches() == []
    return text, root


class FakeGate:
    """Plays asys, and ORX's ``asys register``. Reached as ``sandbox.gate``; its default is a GATE
    that knows no key and serves nothing (``Permission denied (publickey)``)."""

    def __init__(self, ctl: Path) -> None:
        self._path = Path(ctl) / "gate.json"
        self._write({"mode": "default", "text": "", "keys": [], "i2": None, "root": ""})

    def _read(self) -> dict:
        return json.loads(self._path.read_text(encoding="utf-8"))

    def _write(self, state: dict) -> None:
        self._path.write_text(json.dumps(state), encoding="utf-8")

    def register(self, public_line: str) -> None:
        """Accept this public key (the first two fields of the line): the registration ORX does."""
        fields = public_line.split()
        assert len(fields) >= 2, f"not a public line: {public_line!r}"
        state = self._read()
        key = f"{fields[0]} {fields[1]}"
        if key not in state["keys"]:
            state["keys"].append(key)
        self._write(state)

    def answer(
        self, *, role: str = "usrx", pixi: str | None = None, merkle_ok: bool = True, i: int = 1,
    ) -> None:
        """Serve I2 to a registered key: the twelve keys of the answer, ``role`` (omitted for
        ``usrx``), and ``pixi`` (None: the one task of the role; a string: sent as it is; ``""``:
        none). The STATE is a real ``.gts`` made with ``ComplexGitSync.GtsDocument``;
        ``merkle_ok=False`` names another Merkle root than the one it recomputes."""
        text, root = _state_text()
        named = root if merkle_ok else ("0" * 64 if root != "0" * 64 else "1" * 64)
        data: dict[str, object] = {
            "tw": "ht-synthcase",
            "twx": f"synthcase-{i}",
            "i": i,
            "branch": "HT-BETA",
            "pipeline": "gitlab:htas1/ht-synthcase-pipeline",
            "local": f"MOLO1:{_TS}/ht-synthcase",
            "cgs": "gitlab:htas1/ht-synthcase",
            "home": f"/home/synthcase-{i}",
            "host_ts": _TS,
            "state": f"ht-synthcase-{i}.gts",
            "merkle_root": named,
            "gts": text,
        }
        if role != "usrx":
            data["role"] = role
        if pixi is None:
            pixi = PIXI_DEVX if role == "devx" else PIXI_USRX
        if pixi:
            data["pixi"] = pixi
        i2 = "".join(f"{key} = {_toml_value(key, value)}\n" for key, value in data.items())
        tomllib.loads(i2)
        state = self._read()
        state.update(mode="default", i2=i2, root=root)
        self._write(state)

    def unreachable(self) -> None:
        """Every ssh fails with ``ssh: connect to host ... Connection timed out``, exit 255."""
        state = self._read()
        state["mode"] = "unreachable"
        self._write(state)

    def refuse(self, text: str) -> None:
        """Every ssh prints ``text`` on stderr and exits 1: asys refused."""
        state = self._read()
        state.update(mode="refuse", text=text)
        self._write(state)

    def merkle_root(self) -> str:
        """The Merkle root of the STATE ``answer`` last wrote (the one a good I2 names)."""
        return self._read()["root"]
