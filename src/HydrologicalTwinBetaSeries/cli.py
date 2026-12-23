"""The command htbs, the local client of the HTBS pipeline: ``pixi run htbs tw-connect NAME``.

``build_parser`` builds the parser and ``main`` runs it. The work itself is
``connect.TwConnect``'s, imported inside ``main`` only, so that ``htbs --help``
needs neither ComplexGitSync nor genkey.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from . import __version__

__all__ = ["build_parser", "main"]

_log = logging.getLogger(__name__)

_TW_CONNECT_EPILOG = """\
examples:
  pixi run htbs tw-connect synthcase --email me@example.org
  pixi run htbs tw-connect synthcase --gate MOLO1 --email me@example.org
  pixi run htbs tw-connect synthcase --dry-run

exit codes: 0 served; 2 a problem on this machine (NAME, an option, the local space, genkey);
3 registration needed; 4 no GATE for this machine (KYC), the twin is sent to its public
repository; 5 the GATE refused, timed out or answered badly.
"""

_LOG_FORMAT = "htbs: %(message)s"


def build_parser() -> argparse.ArgumentParser:
    """Return the parser of ``htbs``: ``--version`` and one command, ``tw-connect``.

    ``tw-connect`` takes ``NAME`` and the options ``--gate ALIAS``,
    ``--email EMAIL`` and ``--dry-run``; its help ends with the examples and the
    exit codes.
    """
    parser = argparse.ArgumentParser(
        prog="htbs",
        description="The local client of the HydrologicalTwinBetaSeries pipeline.",
    )
    parser.add_argument("--version", action="version", version=f"htbs {__version__}")
    commands = parser.add_subparsers(dest="command", title="commands", metavar="COMMAND")

    tw_connect = commands.add_parser(
        "tw-connect",
        help="ask a GATE for the twin NAME and keep its answer in the local space",
        description=(
            "Ask the GATE for the twin NAME: genkey says who this machine is, ssh asks\n"
            "the GATE, and the answer is checked and written in $HOME/.cgs/htbs-<TS>/."
        ),
        epilog=_TW_CONNECT_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    tw_connect.add_argument("name", metavar="NAME", help="the name of the twin, such as synthcase")
    tw_connect.add_argument(
        "--gate",
        metavar="ALIAS",
        help=(
            "the GATE, a bare Host of ~/.ssh/config; default: the gate kept in env.toml, else "
            "the pipeline record's gate (MOLO1) when this machine holds an adminSys-secrets key"
        ),
    )
    tw_connect.add_argument(
        "--email",
        metavar="EMAIL",
        help="the e-mail of this machine's UniversalKey, passed to genkey and never stored",
    )
    tw_connect.add_argument(
        "--dry-run",
        action="store_true",
        help="print each step as plain bash; run nothing, write nothing",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``htbs`` on ``argv`` (``sys.argv[1:]`` when None) and return its exit code.

    With no command, print the help to stderr and return 2. ``--help``,
    ``--version`` and usage errors raise ``SystemExit`` (0, 0 and 2), as
    argparse does. Otherwise return the code of ``TwConnect.run()``.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format=_LOG_FORMAT, stream=sys.stderr)
    from .connect import TwConnect
    from .interactive import Prompter, is_interactive

    prompter = Prompter() if not args.dry_run and is_interactive() else None
    return TwConnect(
        name=args.name, gate=args.gate, email=args.email, dry_run=args.dry_run, prompter=prompter
    ).run()
