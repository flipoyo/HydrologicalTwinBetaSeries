# HydrologicalTwinBetaSeries v0.3.0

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
| [htbs.cgs](.config/htbs.cgs) | HTBS, with CaWaQS (tag `cawaqs-4.4.3`, with its libraries), read-only. HTAS and `cgitsync` are not mounted: Pixi installs them, pinned in `pixi.toml` |
| [htbs-dev-beta.cgs](.config/htbs-dev-beta.cgs) | The same, plus the memory and the development and agentic repositories |

## Installation

HTBS requires [Git](https://git-scm.com) and [Pixi](https://pixi.sh). The
Operating Space is recomposed with `cgitsync`, which Pixi installs:

```bash
git clone https://github.com/flipoyo/HydrologicalTwinBetaSeries.git
cd HydrologicalTwinBetaSeries
pixi install -e dev
pixi run cgitsync bootstrap .config/htbs.cgs HydrologicalTwinBetaSeries
export CGSHOME=...   # the exact line is printed by bootstrap
pixi run cgitsync status
```

`status` ends with `errors=0` once every repository is in place. Some of
the mounted repositories are private: installing them needs access to them.

## Development

```bash
pixi run test
pixi run lint
```

The version follows [SemVer](https://semver.org), and `pixi.toml` is the
reference.

## License

[EPL-2.0](LICENSE.md).
