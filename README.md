# HydrologicalTwinBetaSeries v0.7.0

## HydrologicalTwin's Beta series: a twin that recomputes its own data

HydrologicalTwin is a systemic framework for the study of socio-hydrological
systems, which favours consistency across scales between interconnected
social and hydrological compartments. Its first implementation,
[HydrologicalTwinAlphaSeries](https://github.com/flipoyo/HydrologicalTwinAlphaSeries)
(HTAS), is the scientific backend of CaWaQS: it structures the outputs of a
simulation and computes on them.

HydrologicalTwinBetaSeries (HTBS) adds the orchestration of hydrological
models. It couples, in one Operating Space managed by
[ComplexGitSync](https://github.com/flipoyo/ComplexGitSync):

- **HTAS**, which holds the hypercubes of state variables;
- **a forward-model pipeline**, CaWaQS for the proof of concept, which turns
  invariant data into output data;
- **invariant data**: the boundary conditions and parameters a run needs.

## Status

HTBS is **ALPHA**. It becomes **ALIVE** when its first twin,
`ht-synthcase-1`, is resimulated bit for bit from its invariant data and the
compiled forward model.

## Operating Spaces

Each Operating Space is described by one flat `.cgs` file in
[.config/](.config):

| File | What it installs |
|---|---|
| [htbs.cgs](.config/htbs.cgs) | HTBS alone. HTAS and `cgitsync` are not mounted: Pixi installs them, pinned in `pixi.toml`. CaWaQS is not part of the tree on `HT-BETA` |
| [htbs-dev-beta.cgs](.config/htbs-dev-beta.cgs) | The same, plus the memory, the `.omniscience` ledger and the development and agentic repositories |

## Installation

HTBS requires [Git](https://git-scm.com) and [Pixi](https://pixi.sh).
Clone it and install its client, `htbs`, with the tools it needs (genkey
for your ssh keys, `cgitsync` for the Operating Spaces):

```bash
git clone https://github.com/flipoyo/HydrologicalTwinBetaSeries.git
cd HydrologicalTwinBetaSeries
pixi install
```

That is all `htbs` needs. To recompose the Operating Space as well:

```bash
pixi run cgitsync bootstrap .config/htbs.cgs HydrologicalTwinBetaSeries
export CGSHOME=...   # the exact line is printed by bootstrap
pixi run cgitsync status
```

`status` ends with `errors=0` once every repository is in place.

## Usage

A twin lives on a GATE, a host you reach by ssh. You ask it for a twin by
its name, from the HTBS clone:

```bash
pixi run htbs tw-connect NAME [--gate ALIAS] [--email EMAIL]
```

`ALIAS` is the `Host` name of the GATE in your own `~/.ssh/config`, never
an address. Without `--gate`, htbs asks `MOLO1`, the default GATE of the
demo, if your machine holds a key to adminSys-secrets. `--email` is the e-mail of your UniversalKey, the store where
genkey keeps your ssh keys; htbs passes it to genkey and never stores it.
Add `--dry-run` to see each step as plain bash, with nothing run and
nothing written:

```bash
pixi run htbs tw-connect synthcase --gate MOLO1 --dry-run
```

htbs first checks who you are (KYC), through genkey and with no password.
You get one of four answers:

- **Transferred (exit 4).** With no UniversalKey, or with no GATE known
  for your machine, htbs asks no GATE and clones the twin's public
  repository, `gitlab:htas1/ht-NAME`, over https into `$HOME/.cgs/ht-NAME`.
- **Registration needed (exit 3).** With a UniversalKey that holds no key,
  htbs asks you to run it again in a terminal, where it makes your key. With a key the GATE does not know yet, it
  prints a registration request: send it, as it is, to ORX, the operator
  of the GATE, then run the same command again.
- **Refused (exit 5).** The GATE refused, did not answer in time, or sent
  an answer that failed htbs's checks. Nothing of it is written.
- **Served (exit 0).** htbs keeps the answer in your local space and builds
  your Operating Space in `$HOME/.cgs` with `cgitsync bootstrap`, from
  `.config/NAME.cgs`, or `NAME-dev-beta.cgs` for a developer (DEVX). It keeps the answer in your local space,
  `$HOME/.cgs/htbs-<TS>/`, one folder per machine. It holds the twin's
  STATE, `ht-NAME-i.gts`: the GitTree State of the twin in its state `i`,
  which htbs accepts only once its Merkle root checks out. htbs then
  prints where the twin is on the GATE and how to open it.

Exit 2 means a problem on your own machine; the last line starting with
`htbs:` says which.

Read [TUTOS/Tw-connect.md](TUTOS/Tw-connect.md) to be walked through your
first connection, and [docs/tw-connect.md](docs/tw-connect.md) for the
reference.

## Development

```bash
pixi run test               # the unit tests, tests/unit
pixi run test-integration  # the real htbs in a sandbox, no network
pixi run lint
pixi run -e dev test
```

`pixi run -e dev test` runs the unit tests in the `dev` environment, which adds
`asys`, the tool of the GATE; `htbs` never runs it. `pixi run test-live` is
the owner's: it needs `HTBS_LIVE=1` and reaches gitlab.com.

The version follows [SemVer](https://semver.org), and `pixi.toml` is the
reference.

## License

[EPL-2.0](LICENSE.md).
