# Tutorial — connect to a twin with `pixi run htbs tw-connect NAME`

*Created: 2026-12-23*

## Abstract — read this first

**What this document is.** A step-by-step tutorial: from a fresh clone of
HydrologicalTwinBetaSeries (HTBS) to your own Operating Space for a twin.

**Why it exists.** A twin lives on a GATE, a host machine. To work on it
you need an Operating Space in `$HOME/.cgs`, and the GATE must know you.
One command does it, and it is the only one you type:

```bash
pixi run htbs tw-connect NAME
```

**What you will find.** Four steps, each with what you should see, then a
table of what to do when something fails. The examples use the twin
`synthcase` and the default GATE, `MOLO1`.

**Who it is for.** A person X who wants to work on a twin, with no
background in HTBS. You need Git, [Pixi](https://pixi.sh) and an e-mail
address. The operator of the GATE is called ORX below.

**What you need to do with it.** Follow the steps in order. Step 3 may
ask you to send a request to ORX and wait for the answer.

```mermaid
graph LR
    R["README.md"] --> T["this tutorial<br/>YOU ARE HERE"]
    T --> K{"htbs knows you?<br/>the KYC"}
    K -->|"no key"| C["git clone https<br/>ht-NAME"]
    K -->|"a key"| G["GATE MOLO1"]
    G -->|"unknown: the request"| O["ORX registers<br/>your key"]
    O --> G
    G -->|"served"| B["cgitsync bootstrap<br/>your Operating Space"]
    T -.->|"the details"| D["docs/tw-connect.md"]

    classDef here fill:#1565C0,color:#fff,stroke:#111,stroke-width:2px;
    class T here;
```

---

## Step 1. Clone HTBS and install it

```bash
git clone https://github.com/flipoyo/HydrologicalTwinBetaSeries.git
cd HydrologicalTwinBetaSeries
pixi install
```

`pixi install` installs `htbs`, with what it needs: your ssh key tool and
ComplexGitSync, which checks what the GATE sends and builds your Operating
Space. Run the next command from this folder.

## Step 2. Run tw-connect

```bash
pixi run htbs tw-connect synthcase
```

On a terminal, htbs asks one thing: `Enter your email`. The GATE is `MOLO1`
(host names are always in capitals). If you have no key yet, htbs first tries
the public twin (3a), and asks for your e-mail only if the twin is private. You
never type a command for the key: htbs does it.

htbs first checks who you are (the KYC, Know Your Consumer), with no
password. Then one of three things happens.

## Step 3. What happens

### 3a. You have no key: the public twin (exit 4)

htbs asks no GATE. It clones the twin's public repository, over https, and
you land on it:

```text
# htbs tw-connect synthcase: KYC: no UniversalKey on this machine, so no GATE is asked.
# The twin is sent to its public repository:
twin: gitlab:htas1/ht-synthcase
cloned into: /home/you/.cgs/ht-synthcase
```

It never overwrites a folder that is already there.

If the twin's repository is **private**, git would ask a password. htbs
never lets it, and answers instead:

```text
Private twin only, you must present a ukey.
```

With no ukey, htbs asks `Enter your email` on a terminal, and nothing else. It
then makes the key for you, and genkey asks you to choose a master password.
You type no command. An empty answer stops htbs (exit 3). Without a terminal,
htbs prints no command: it asks you to run it again in a terminal. With a ukey, htbs goes on with `MOLO1` and
genkey asks your master password. A twin you can clone is
public: no key is needed.

### 3b. The GATE does not know your key yet (exit 3)

On a terminal, htbs first puts your key on the GATE itself. It runs
`ssh-copy-id`, for the key of the `Host MOLO1` block of your `~/.ssh/config`:

```text
ssh-copy-id -o PubkeyAuthentication=no -i ~/.ssh/id_ed25519_MOLO1_laptop.pub MOLO1
```

You type the password of your account on the GATE, once. This happens
at two moments, and you type no command either time:

- right after htbs made your key (step 3a, a private twin), before it asks
  the GATE;
- when the GATE refuses a key your ukey already holds.

Then htbs asks the GATE again, once. If it answers, you are served: go to 3c.

Your login on the GATE is not your e-mail. htbs proposes the name of your user on
this machine as the `User` of the `Host` block, and ORX registers that login.

If the copy fails (no account or no password on the GATE, a wrong
password), or the GATE still refuses, htbs prints a registration request,
one block that holds only your public key lines and your proposed login: no
secret, no e-mail. Without a terminal, htbs never runs `ssh-copy-id` and
prints the request directly. To keep it in a file:

```bash
pixi run htbs tw-connect synthcase > request-synthcase.toml
```

Send the block to ORX of `MOLO1` as it is, by e-mail or any channel you
share. ORX registers you on the GATE and, if the twin's repository is not
there yet, installs it in its current state. ORX tells you when it is done.
If the repository is already on the GATE, you are simply put on it.

### 3c. Served: your Operating Space (exit 0)

Once your key is on the GATE (3b), or ORX says you are registered, run step 2 again. htbs asks the GATE and
checks the answer, above all the twin's STATE, `ht-synthcase-1.gts`: the
GitTree State of the twin in its state 1, identified by its Merkle root.
It refuses a STATE whose Merkle root is not the one the GATE announced.
Served, htbs prints:

```text
served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)
state: /home/you/.cgs/htbs-20261223101500/.cgitsync/ht-synthcase-1.gts, merkle root <64 hexadecimal digits>
local space: /home/you/.cgs/htbs-20261223101500
twin: MOLO1:/home/synthcase-1
open it: code --remote ssh-remote+MOLO1 /home/synthcase-1
operating space: /home/you/.cgs/ht-synthcase-20261223101601
go there: cd /home/you/.cgs/ht-synthcase-20261223101601 && pixi run htas
```

htbs has built your Operating Space with `cgitsync bootstrap`, from a file
it wrote in `.config/` of your local space. The file depends on your
profile on the GATE, which the GATE tells htbs:

| You are | The file | The branch |
|---|---|---|
| USRX, a user | `.config/synthcase.cgs` | the one the GATE served |
| DEVX, a developer | `.config/synthcase-dev-beta.cgs` | the project's `default_branch`, `HT-BETA` |

## Step 4. Go to your Operating Space

```bash
cd /home/you/.cgs/ht-synthcase-20261223101601
pixi run htas
```

That is the last line htbs printed. The GATE sent htbs the `pixi.toml` of
your profile, and htbs placed it here. Its only task is `htas`, which
opens a shell with HTAS. A DEVX has `htas-dev`, with the development tools
in addition. No other task is there.

A DEVX can then choose the state of the twin, a `.gts`, and load it with
`cgitsync release load RELEASE` from the Operating Space. The twin itself stays on the GATE, in
`/home/synthcase-1`: open it with the `code --remote` line above.

Each new state of the twin comes with a higher number `i`, such as
`synthcase-2` and `ht-synthcase-2.gts`. The older STATE files stay.

Your local space, `$HOME/.cgs/htbs-<TS>/`, is readable by you alone:

| Entry | Holds |
|---|---|
| `.cgitsync/ht-synthcase-1.gts` | the STATE, read-only, never rewritten |
| `name.cgs` | the twin's three repositories and its branch |
| `.config/synthcase.cgs` | the same text, the file `cgitsync bootstrap` reads |
| `env.toml` | what the GATE answered, and the GATE kept for next time |

## When something fails

Read the lines starting with `htbs:`: the last one says why htbs stopped.

| Exit | Means | What to do |
|---|---|---|
| 2 | a problem on your machine | Check NAME (lower-case letters and digits). If htbs names several `$HOME/.cgs/htbs-<TS>` folders, keep one. If the clone or `cgitsync bootstrap` failed, htbs prints the command to run by hand. If it names genkey, run `pixi install` again |
| 3 | registration needed | Step 3b: the copy of your key failed or the GATE still refuses it; send ORX the request |
| 4 | the public twin | Step 3a. To be served, answer `Y` to the key |
| 5 | the GATE did not serve | If htbs says your `~/.ssh/config` names the GATE `molo1`, write that block `Host MOLO1`: GATE names are in capitals. Otherwise check that `MOLO1` is reachable. A refused or bad answer is the GATE's: send ORX the `htbs:` lines |

The full list of cases is in the reference,
[docs/tw-connect.md](../docs/tw-connect.md) §4.
