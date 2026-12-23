"""What the four shims share: the control folder ``$HTBS_IT_CTL`` and the record of every call."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def ctl() -> Path:
    """The control folder of the sandbox, or exit 98 when the shim runs outside one."""
    value = os.environ.get("HTBS_IT_CTL")
    if not value:
        sys.stderr.write("shim: HTBS_IT_CTL is not set: this program belongs to a test sandbox\n")
        raise SystemExit(98)
    return Path(value)


def record(prog: str, argv: list[str]) -> None:
    """Append this call to ``calls.jsonl``."""
    line = {
        "prog": prog,
        "argv": list(argv),
        "env": {k: os.environ[k] for k in ("GIT_TERMINAL_PROMPT", "HOME") if k in os.environ},
        "cwd": os.getcwd(),
    }
    with open(ctl() / "calls.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(line) + "\n")


def load(name: str, default: dict | None = None) -> dict:
    """A JSON file of the control folder, or ``default`` when it is absent."""
    try:
        return json.loads((ctl() / name).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {} if default is None else default


def real(name: str) -> str:
    """The absolute path of the real ``ssh`` or ``git``, written by the sandbox."""
    return load("real.json")[name]
