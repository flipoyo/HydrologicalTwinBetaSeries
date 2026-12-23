# `htbs tw-connect` — the reference

*Created: 2026-12-23*

## Abstract — read this first

**What this document is.** The reference of `pixi run htbs tw-connect NAME`,
the command a person X runs on their own machine to ask a GATE for a twin.
It says what the command reads, what it runs, what it writes and what each
exit code means.

**Why it exists.** A twin is served by a machine X does not control, the
GATE. X needs to know exactly what htbs does on X's machine, what it sends
the GATE, what it accepts back, and how to do each step by hand.

**What you will find.** The names (TW, TWX, `i`, STATE), the local space,
the exit codes, the registration request I1, the answer I2, the Merkle
check, the dry run, the by-hand path, and what htbs never does.

**Who it is for.** Anyone who runs `htbs tw-connect` and wants the details,
and anyone who operates a GATE. To be walked through it step by step, read
the tutorial [TUTOS/Tw-connect.md](../TUTOS/Tw-connect.md) first.

**What you need to do with it.** Nothing, unless a step fails: then find
its exit code below.

```mermaid
graph LR
    X["X's machine<br/>pixi run htbs tw-connect NAME"] -->|"genkey where<br/>genkey list --public"| G["genkey<br/>who X is"]
    X -->|"ssh ALIAS tw-connect NAME"| GATE["the GATE<br/>asys serves TWX"]
    GATE -->|"the answer I2, with STATE"| C["the Merkle check"]
    C -->|"served"| L["the local space<br/>$HOME/.cgs/htbs-TS/"]
    R["this reference<br/>YOU ARE HERE"] -.->|"describes"| X

    classDef here fill:#1565C0,color:#fff,stroke:#111,stroke-width:2px;
    class R here;
```

---

## 1. The words

| Word | Means |
|---|---|
| X | the person who runs htbs, and their machine |
| GATE | the host that serves twins, reached by ssh (MOLO1 in the proof of concept) |
| ORX | the operator of the GATE, who registers the keys of X |
| asys | adminSys's command on the GATE: it reads NAME and serves the twin. htbs never runs it |
| UniversalKey (ukey) | X's ssh keys, kept by genkey under a master password |
| NAME | the short name of a twin, `^[a-z][a-z0-9]*$`, such as `synthcase` |
| TW | the twin, `PREFIX-NAME`: `ht-synthcase` |
| `i` | the state counter of the twin: an integer from 1 that only grows |
| TWX | the twin in its state `i`, `NAME-i`: `synthcase-1` |
| STATE | the file `PREFIX-NAME-i.gts` (`ht-synthcase-1.gts`): the GitTree State of the twin, identified by its Merkle root |

`PREFIX` comes from the pipeline record of HTBS,
[.config/pipeline.toml](../.config/pipeline.toml): `prefix = "ht"`. The
record also gives the branches the GATE may serve (`default_branch`
`HT-BETA`, else `fallback_branch` `main`). Its field `state` is the release
tag of a Merkle root, written by `cgitsync release freeze`, and it leads
straight to a GitTree State. It is empty (`""`) until the first release.
Its field `gate` (`MOLO1`) is the GATE asked by default, named as
adminSys-secrets names its hosts, always in capitals. It is also the ssh alias
(`Host MOLO1`).
Its field `transfer` (`gitlab:htas1`) is where a twin goes when htbs asks no
GATE: `transfer/PREFIX-NAME`, `gitlab:htas1/ht-synthcase`. Its field `secrets`
(`github:flipoyo/adminSys-secrets`) names the repository that holds the GATE ids,
which is encrypted: its `gate_address` field is the seed of the default GATE
(its IP address), which genkey writes as the `HostName` of the `Host MOLO1`
block, since an USRX cannot read the real one.

**`i` only grows.** It counts every `.gts` emitted for the twin, whatever
the branch. The GATE keeps it. htbs reads `i` from the answer and never
makes, sets or lowers it.

## 2. The command

```bash
pixi run htbs tw-connect NAME [--gate ALIAS] [--email EMAIL] [--dry-run]
```

| Option | Means |
|---|---|
| `NAME` | the twin, such as `synthcase` |
| `--gate ALIAS` | the GATE, a bare `Host` of `~/.ssh/config` (letters, digits, `_` and `-`; no dot, `@` or colon). Without it, htbs uses the `gate` kept in `env.toml` after a served run |
| `--email EMAIL` | the e-mail of X's UniversalKey. It is passed to genkey and never stored. It is required as soon as X has a UniversalKey |
| `--dry-run` | print each step as plain bash; run nothing, write nothing |

Run it from the HTBS clone. What htbs produces (the dry-run script, the
line to a terminal, the request I1, the served summary) goes to stdout. What
happens along the way is logged on stderr, each line starting with
`htbs:`. `pixi run htbs --help` and `pixi run htbs tw-connect --help` give
the help; `htbs` alone prints the help and exits 2.

## 3. What it does, in order

1. **The twin.** Read the pipeline record, and check NAME.
2. **`--dry-run`** stops here: print the script (§9), exit 0.
3. **The local space.** Find `$HOME/.cgs/htbs-<TS>/`, or make it (§5).
4. **The GATE given.** `--gate`, else the `gate` of `env.toml`. A bad one
   exits 2 before anything runs.
5. **The KYC (Know Your Consumer).** Run `genkey where`, which asks no
   password. Its `ukey` rows are UniversalKeys, its `crypt` rows
   (`<uid>.crypt.ukey`) the key to adminSys-secrets, the repository that
   knows the GATEs.
   - No UniversalKey: no GATE is asked. htbs clones the twin's public
     repository over https into `$HOME/.cgs/PREFIX-NAME` (never over an
     existing folder), prints the transfer (§6) and exits 4.
   - No GATE given: with a `crypt` key, htbs asks the record's GATE,
     `MOLO1`; without one, it prints the transfer and exits 4.
6. **Who X is.** Run `genkey list --public --email EMAIL`: X types the
   master password into genkey, never into htbs. No public line prints the
   line that sends you to a terminal (§6) and exits 3.
7. **Ask the GATE.** Run `ssh -o ConnectTimeout=15 ALIAS tw-connect NAME`
   and wait at most 300 seconds. A key the GATE does not know prints the
   request I1 (§6) and exits 3.
8. **Check the answer** I2 (§7), then the Merkle root of its STATE (§8).
   Any failure exits 5 and writes nothing of the answer.
9. **Write the answer**, all or nothing, and print the summary (§8). Besides
   `name.cgs`, the same text goes to `.config/NAME.cgs` (a USRX) or
   `.config/NAME-dev-SUFFIX.cgs` (a DEVX; `SUFFIX` is the last part of the
   record's `default_branch` in lower case, `beta` for `HT-BETA`). A DEVX's
   branch is the record's `default_branch`.
10. **The Operating Space.** Run `cgitsync bootstrap .config/FILE PREFIX-NAME`,
   which makes a fresh `$HOME/.cgs/PREFIX-NAME-<timestamp>/`, place the
   GATE's `pixi.toml` at its root (§7), and print its path and
   `cd PATH && pixi run htas` (`htas-dev` for a DEVX, who also gets `choose a state:
   cgitsync release load RELEASE`: a DEVX picks the state, a `.gts`, to load). A failure prints the command to run by hand and
   exits 2; the local space stays written.

## 4. Exit codes

| Code | Means | Cases |
|---|---|---|
| 0 | served | the answer is written; or `--dry-run` printed its script |
| 2 | a problem on X | a failed `git clone` or `cgitsync bootstrap` (the command to run by hand is printed);  a bad NAME or option; the pipeline record cannot be read; no GATE alias, or one that is not a bare alias; several local spaces, a local space not 0700, an `env.toml` that is not TOML; genkey missing, failing or timing out (`genkey where`: 30 s); a UniversalKey and no `--email`; a STATE already in the local space with other bytes; a failed write |
| 3 | registration needed | a UniversalKey with no key: the line that sends you to a terminal is printed. A key the GATE does not know (ssh exits 255 with `Permission denied`): the request I1 is printed |
| 4 | transferred | no GATE for X: no UniversalKey, or no adminSys-secrets key and no GATE given. The public repository of the twin is cloned over https into `$HOME/.cgs/PREFIX-NAME` and printed. The local space is not written |
| 5 | the GATE did not serve | asys refused (ssh exits non-zero, not 255); the GATE is unreachable or ssh is missing; no answer in 300 s; a bad answer I2; a STATE that fails the Merkle check |

## 5. The places

### On X: the local space

One folder per machine: `$HOME/.cgs/htbs-<TS>/`, where `<TS>` is the UTC
time it was made, `YYYYMMDDhhmmss`. With several `htbs-<TS>` folders, htbs
refuses, names them, and exits 2: keep one.

| Entry | Mode | Holds |
|---|---|---|
| `htbs-<TS>/` | 0700 | the local space; htbs refuses it with another mode |
| `.config/` | 0700 | nothing yet |
| `.cgitsync/` | 0700 | one STATE file per state served, `ht-synthcase-1.gts`, mode 0400 |
| `env.toml` | 0600 | what the last served answer said, and the GATE alias |
| `name.cgs` | 0600 | the three parts of the twin and its branch |

Its life has three steps:

- **absent**, until the first `tw-connect` that is not a dry run;
- **made**: the four entries, `env.toml` and `name.cgs` empty. A refused
  run (exit 2 after the space is made, 3 or 5) writes nothing more;
- **served**: each served run adds `.cgitsync/<STATE>`, then rewrites
  `name.cgs` and `env.toml`. When one write fails, htbs undoes the others.

**A STATE file is never rewritten.** The same STATE again, with the same
bytes, is kept. The same name with other bytes is refused (exit 2). The
local space holds no secret and no e-mail.

`name.cgs`, for `synthcase`, served on `HT-BETA`:

```toml
# name.cgs of ht-synthcase, written by htbs tw-connect from the answer of the GATE; do not edit.
# .cgs the project, .pipeline private/distant (read-only), .local private/local (writable).
project = { name = "ht-synthcase", default_branch = "HT-BETA" }

repos = [
    { repository = "gitlab:htas1/ht-synthcase", fallback_branch = "main" },
    { repository = "gitlab:htas1/ht-synthcase-pipeline", relative_path = ".pipeline", fallback_branch = "main", private = true },
    { repository = "MOLO1:htbs-20261223101500/ht-synthcase", relative_path = ".local", fallback_branch = "main", private = true, writable = true },
]
```

The three parts are the project (the root of the tree), `.pipeline`
(private, read-only on X, written on the GATE) and `.local` (private,
writable). `env.toml`, after the same run:

```toml
# env.toml of the htbs local space, written by htbs tw-connect; no secret, no e-mail.
gate = "MOLO1"
tw = "ht-synthcase"
twx = "synthcase-1"
i = 1
branch = "HT-BETA"
state = "ht-synthcase-1.gts"
merkle_root = "<64 hexadecimal digits>"
home = "/home/synthcase-1"
host_ts = "htbs-20261223101500"

[pipeline]
name = "HydrologicalTwinBetaSeries"
alias = "htbs"
prefix = "ht"
owner = "flipoyo@github"
state = ""
default_branch = "HT-BETA"
fallback_branch = "main"
```

### On the GATE: what the answer names

htbs writes nothing on the GATE. The answer names two places there:

- `home`, `/home/TWX` (`/home/synthcase-1`): where the twin is delivered to
  X;
- `host_ts`, `htbs-<TS>` (`htbs-20261223101500`): the GATE's own HTBS
  space, which the `.local` part names (`MOLO1:htbs-20261223101500/ht-synthcase`).

**Your login on the GATE** is not your e-mail. On the GATE, `as-usrx` and
`as-devx` are the profile groups; a person has a personal unix login, in one
of them, that matches `^[a-z_][a-z0-9_-]{0,31}$`. htbs proposes the name of your
user on this machine, made to fit, as the `User` of the `Host` block
(`genkey create --user`) and as `login` in the request I1, so that ORX
registers that login. Your e-mail only names your UniversalKey and comments
your key.

**The key goes to the GATE with `ssh-copy-id`** (on a terminal only): right after
htbs made your key, and when the GATE refuses a key your ukey already holds,
htbs runs `ssh-copy-id -o PubkeyAuthentication=no -i KEY.pub MOLO1`, where
`KEY.pub` is the identity of the `Host MOLO1` block. You type the password of your
account on the GATE; then htbs asks the GATE again, once. If the copy fails, or
the GATE still refuses, htbs prints the request I1 (exit 3). With no terminal
nothing is copied.

**GATE names are in capitals, in your `~/.ssh/config` too.** ssh matches a
`Host` pattern with the case it is written in: `ssh MOLO1` uses a `Host MOLO1`
block and never a `Host molo1` one, and then fails with `Could not resolve
hostname molo1`. When that happens and your config holds a `Host molo1` block,
htbs says so and asks you to write it `Host MOLO1`.

**On a terminal** (stdin and stdout, not `--dry-run`), htbs asks one thing,
`Enter your email`, the e-mail of your UniversalKey, when you gave no `--email`
and a key is needed. The GATE is never asked: it is `--gate`, the one kept in
`env.toml`, or the record's `MOLO1`. When a private twin and no UniversalKey
call for one, htbs makes it itself, with `genkey create --universal` in its own
process; genkey asks the master password itself. Without a terminal, nothing is
asked and the behaviour is the one above.

## 6. The transfer, the registration request I1, and the way to a terminal

**The transfer**, with exit 4. htbs asks no GATE. It clones the twin's
public repository, `transfer/PREFIX-NAME` of the pipeline record, over https
into `$HOME/.cgs/PREFIX-NAME`, and prints where:

```bash
# htbs tw-connect synthcase: KYC: no UniversalKey on this machine, so no GATE is asked.
# The twin is sent to its public repository:
twin: gitlab:htas1/ht-synthcase
cloned into: /home/you/.cgs/ht-synthcase
```

A folder already there is never overwritten. git is never allowed to ask a
password on the terminal (`GIT_TERMINAL_PROMPT=0`): a repository that asks one
is **private**. htbs then answers `Private twin only, you must present a ukey.`
and follows the navigation tree of the ukey:

| Your ukey | htbs does |
|---|---|
| none (`genkey where` lists no UniversalKey) | `ukey create`. On a terminal htbs asks `Enter your email`, then runs genkey itself (`interactive.create_ukey`, in its process, with the seed address and your login); no e-mail: exit 3. With no terminal it prints the two lines of §6, exit 3, and no command |
| present | `ukey passwd`: goes on with the default GATE, and genkey asks your master password |

When the clone fails for another reason (exit 2),
the last line reads `get it: git clone https://gitlab.com/htas1/ht-synthcase.git`.

With a UniversalKey, no adminSys-secrets key and no GATE given, the first
line reads `no adminSys-secrets key and no --gate`.

The two others are printed with exit 3.

**A UniversalKey with no key.** htbs prints no genkey command: one run without a
terminal could not give the `Host` block its address, which htbs never reveals
(genkey would write the alias itself as `HostName`). It prints two lines, and
you run `htbs tw-connect NAME` again in a terminal, where htbs makes the key
with the address:

```bash
# htbs tw-connect synthcase: no UniversalKey on this machine (genkey where).
# Run htbs tw-connect synthcase again in a terminal: it makes your key for you.
```

**A key the GATE does not know.** htbs prints the request I1, one TOML
block that X sends to ORX as it is. It holds one line per public line of
`genkey list --public`, since a UniversalKey may hold several keys:

```toml
# htbs tw-connect synthcase: registration request for the ORX of MOLO1.
# Send this block as it is. ORX runs asys register, and installs the repository of ht-synthcase on the GATE in its current state if it is not there yet; then run htbs tw-connect synthcase again.
kind = "tw-connect"
name = "synthcase"
gate = "MOLO1"
public_keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... you@laptop",
]
```

The request carries public lines only: no secret, no e-mail.

## 7. The answer I2

When it serves, the GATE prints one TOML document on the stdout of
`ssh ALIAS tw-connect NAME` and exits 0. It has twelve keys, all required, and one optional,
`role` (`"usrx"`, the default, or `"devx"`), the profile of X on the GATE, and
`pixi`, the text of the `pixi.toml` of that profile.
An unknown key is ignored. htbs checks them in this order:

| Key | Type | Check | Example |
|---|---|---|---|
| `tw` | string | equals the TW asked for | `"ht-synthcase"` |
| `i` | integer, not a boolean | at least 1 | `1` |
| `twx` | string | equals `NAME-i` | `"synthcase-1"` |
| `state` | string | equals `PREFIX-NAME-i.gts` | `"ht-synthcase-1.gts"` |
| `branch` | string | the record's `default_branch` or `fallback_branch` | `"HT-BETA"` |
| `pipeline` | string | a repository id `provider:owner/repository` | `"gitlab:htas1/ht-synthcase-pipeline"` |
| `local` | string | a repository id | `"MOLO1:htbs-20261223101500/ht-synthcase"` |
| `cgs` | string | a repository id | `"gitlab:htas1/ht-synthcase"` |
| `home` | string | equals `/home/TWX` | `"/home/synthcase-1"` |
| `host_ts` | string | `htbs-` and 14 digits | `"htbs-20261223101500"` |
| `merkle_root` | string | 64 lower-case hexadecimal digits | the STATE's `[tree_integrity] merkle_root` |
| `gts` | string | not empty | the text of the STATE |

**`pixi`** is the `pixi.toml` of the Operating Space, the GATE's own for the
profile of X. Its `[tasks]` table holds one task and no other: `htas` for a
USRX, `htas-dev` for a DEVX, which opens a shell with HTAS (and, for a DEVX,
the development tools). Any other task, or no `tasks`, exits 5 and writes
nothing. htbs writes it at the root of the Operating Space, never over a
`pixi.toml` with other bytes there (exit 2); without `pixi`, none is placed.

The STATE travels inside the answer, in `gts`, as a multi-line TOML
string, so one ssh call carries both. A missing key, a wrong type or a
failed check exits 5, and htbs names every missing key at once.

## 8. The Merkle check, and the served summary

htbs checks the STATE with ComplexGitSync, used as a library: its
`GtsDocument` reads the `gts` text and must recompute every hash stored in
it, and its `gittree_root` must equal the answer's `merkle_root`. A STATE
that fails exits 5 and nothing of the answer is written. ComplexGitSync
comes with `pixi install`; without it, the check fails and htbs exits 5.

Once written, htbs prints on stdout:

```text
served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)
state: /home/you/.cgs/htbs-20261223101500/.cgitsync/ht-synthcase-1.gts, merkle root <64 hexadecimal digits>
local space: /home/you/.cgs/htbs-20261223101500
twin: MOLO1:/home/synthcase-1
open it: code --remote ssh-remote+MOLO1 /home/synthcase-1
```

## 9. The dry run

`--dry-run` reads the pipeline record and looks for the local space. It
runs nothing and writes nothing, not even the local space. It prints, on
stdout, each step as plain bash:

```bash
pixi run htbs tw-connect synthcase --gate MOLO1 --dry-run
```

```bash
#!/usr/bin/env bash
# htbs tw-connect synthcase --dry-run: each step as plain bash; htbs ran none of it.
# Run it from the HTBS clone, inside pixi shell.
set -euo pipefail
# 1. the local space
TS=$(date -u +%Y%m%d%H%M%S)
LOCAL="$HOME/.cgs/htbs-$TS"
install -d -m 0700 "$LOCAL" "$LOCAL/.config" "$LOCAL/.cgitsync"
install -m 0600 /dev/null "$LOCAL/env.toml"
install -m 0600 /dev/null "$LOCAL/name.cgs"
# 2. KYC: genkey where lists the ukey and crypt files; no ukey: no GATE, transfer to gitlab:htas1/ht-synthcase (exit 4)
genkey where
genkey list --public --email EMAIL
# 3. the GATE: --gate, else env.toml, else MOLO1 with an adminSys-secrets key (crypt), else transfer (exit 4)
# 4. no public line, or a key the GATE refuses: send the registration request to ORX (exit 3)
# 5. served: the GATE answers I2, one TOML document on stdout
ssh -o ConnectTimeout=15 MOLO1 tw-connect synthcase
# 6. check the Merkle root of STATE, then write .cgitsync/STATE (0400), name.cgs and env.toml in "$LOCAL"
```

When a local space exists, the five lines under `# 1.` become one,
`LOCAL=` and its path. With `--email`, the e-mail replaces `EMAIL`. With
no gate (no `--gate` and no `gate` in `env.toml`), `GATE` stands for it.

## 10. By hand

Every step htbs takes can be done by hand, in a `pixi shell` opened in the
HTBS clone:

```bash
# 1. the local space, once per machine
TS=$(date -u +%Y%m%d%H%M%S)
LOCAL="$HOME/.cgs/htbs-$TS"
install -d -m 0700 "$LOCAL" "$LOCAL/.config" "$LOCAL/.cgitsync"
install -m 0600 /dev/null "$LOCAL/env.toml"
install -m 0600 /dev/null "$LOCAL/name.cgs"
# 2. who you are: "none yet" or "UniversalKeys: 0" means no UniversalKey
genkey where
genkey list --public --email you@example.org
# 3a. no UniversalKey: make one
genkey create --universal --email you@example.org --server MOLO1 --address ADDRESS --host laptop
# 3b. ssh says Permission denied: send ORX a request I1 (section 6) holding the lines of genkey list --public
# 4. ask the GATE: its answer I2 is one TOML document
ssh -o ConnectTimeout=15 MOLO1 tw-connect synthcase
```

Step 6 has no bash line: the dry run leaves it as a comment. By hand, it
means checking the answer against §7, checking the Merkle root of its
`gts` as §8 says, then writing the `gts` text to `$LOCAL/.cgitsync/<state>`
with mode 0400, and `name.cgs` and `env.toml` as §5 shows them.

## 11. What htbs never does

- It never runs asys, and never runs cgitsync on the GATE. On X it runs
  genkey, ssh, `git clone` (https, the public twin) and, once served,
  `cgitsync bootstrap`, never through a shell.
- It never reveals an address or a uid. What genkey, ssh, git or cgitsync print
  reaches you with every uid (the name of a sealed file `<uid>.ukey`) shown as
  `<uid>`, and every IPv4 address as `<address>`; htbs
  prints no genkey command, so none carries an address.
- It never asks the master password: genkey does, even when htbs runs genkey
  in its own process.
- It never opens `~/.cgs/.ukey/` and never reads a secret. The KYC, X's
  public lines and the adminSys-secrets key all come through genkey, and the
  master password is typed into genkey. htbs never reads adminSys-secrets.
- It never stores the e-mail.
- It sends the GATE nothing but `tw-connect NAME`, and the GATE is a bare
  ssh alias, never an address.
- It never makes, sets or lowers `i`, and never rewrites a STATE file.
- It writes nothing of a bad answer.

*Ran on:* not yet on a GATE. The tests run every step with genkey and ssh
faked; the first real run, on MOLO1 with `synthcase`, is still to come.
