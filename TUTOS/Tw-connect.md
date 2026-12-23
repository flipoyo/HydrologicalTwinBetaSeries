# Tutorial — connect to a twin with `htbs tw-connect`

*Created: 2026-12-23*

## Abstract — read this first

**What this document is.** A step-by-step tutorial: from a fresh clone of
HydrologicalTwinBetaSeries (HTBS) to a twin served on your machine.

**Why it exists.** A twin lives on a GATE, a host machine you reach by ssh.
To be served, the GATE must know your ssh key, and your machine must keep
what the GATE sends. `htbs tw-connect` does both sides on your machine.
This tutorial walks you through it once, including the registration of
your key.

**What you will find.** Seven steps, each with the command to type and
what you should see, then a table of what to do when something fails.
The examples use the GATE `molo1` and the twin `synthcase`.

**Who it is for.** A person X who wants to work on a twin. You need no
background in HTBS. You need Git, [Pixi](https://pixi.sh), an e-mail
address, and the address and login of the GATE, which its operator gives
you. That operator is called ORX below.

**What you need to do with it.** Follow the steps in order. Step 4 asks
you to send a request to ORX and wait for the answer.

```mermaid
graph LR
    R["README.md"] --> T["this tutorial<br/>YOU ARE HERE"]
    T --> F["first tw-connect<br/>exit 4 or 3"]
    F -->|"the request I1"| O["ORX registers<br/>your key"]
    O --> S["second tw-connect<br/>served, exit 0"]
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

`pixi install` installs `htbs`, the command of this tutorial, with the two
tools it needs: genkey, which manages your ssh keys, and ComplexGitSync,
which checks what the GATE sends. Run every command below from this
folder. Check it works:

```bash
pixi run htbs tw-connect --help
```

The help ends with two examples and the exit codes.

## Step 2. Give the GATE an ssh alias

htbs reaches the GATE through an ssh alias: a short name in your own
`~/.ssh/config`. It never takes an address. Add a block like this one,
with the address and login ORX gave you:

```text
Host molo1
    HostName gate.example.org
    User your-login
```

Keep the address in `~/.ssh/config` only. Never write it in a file that
Git tracks, such as one in your HTBS clone. htbs refuses an address given
as `--gate` (exit 2).

## Step 3. Try a dry run

```bash
pixi run htbs tw-connect synthcase --gate molo1 --dry-run
```

This runs nothing and writes nothing. It prints, as plain bash, each step
the real command will take: make the local space
`$HOME/.cgs/htbs-<TS>/`, ask genkey who you are (`genkey where`), and ask
the GATE (`ssh -o ConnectTimeout=15 molo1 tw-connect synthcase`). It exits
0. If it exits 2, read the line starting with `htbs:` and see
[When something fails](#when-something-fails).

## Step 4. The first tw-connect: registration

```bash
pixi run htbs tw-connect synthcase --gate molo1 --email you@example.org
```

Use the e-mail of your UniversalKey, the store where genkey keeps your
ssh keys under a master password. htbs passes the e-mail to genkey and
never stores it. This first run makes your local space, then gives one
of two answers.

htbs first runs a KYC (Know Your Consumer): `genkey where`, with no
password, says whether you have a UniversalKey and a key to
adminSys-secrets, the repository that knows the GATEs. Without `--gate`,
htbs asks `molo1`, the default GATE of the demo, only if you hold that key.

On a terminal, htbs asks for what you left out (the GATE, your e-mail) and,
with no UniversalKey, offers to make one: answer `Y`, and genkey asks you
to choose a master password. Without a terminal, or if you answer `n`:

### 4a. You have no UniversalKey yet (exit 4)

htbs asks no GATE and sends you to the twin's public repository:

```bash
# htbs tw-connect synthcase: KYC: no UniversalKey on this machine, so no GATE is asked.
# The twin is sent to its public repository:
twin: github:htas1/ht-synthcase
get it: git clone https://github.com/htas1/ht-synthcase.git
```

Clone it to work on the public twin. To be served by `molo1`, make a
UniversalKey, with your machine's short name in place of `laptop`:

```bash
pixi run genkey create --universal --email you@example.org --server molo1 --host laptop
```

genkey asks you to choose a master password,
makes an ssh key for `molo1`, and keeps it in your UniversalKey.

genkey never changes a `Host` block you wrote, so your block of step 2
does not know the new key yet. Point it at the key, using the key name
genkey printed (such as `id_ed25519_molo1_laptop`):

```bash
pixi run genkey use --name id_ed25519_molo1_laptop --host molo1 --no-test
```

`--no-test` skips genkey's ssh test: the GATE answers `tw-connect` only.
Then run the command of step 4 again. You now get 4b.

### 4b. The GATE does not know your key yet (exit 3)

genkey asks your master password, then htbs prints the registration
request, I1. To keep it in a file, run the same command again with `>`;
only the request goes into the file:

```bash
pixi run htbs tw-connect synthcase --gate molo1 --email you@example.org > request-synthcase.toml
```

The file holds one block, like this one:

```toml
# htbs tw-connect synthcase: registration request for the ORX of molo1.
# Send this block as it is; once ORX has run asys register, run htbs tw-connect synthcase again.
kind = "tw-connect"
name = "synthcase"
gate = "molo1"
public_keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... you@laptop",
]
```

Send this block to ORX as it is, by e-mail or any channel you share. It
holds only your public key lines: no secret, no e-mail. ORX registers you
on the GATE with `asys register` and tells you when it is done.

## Step 5. The second tw-connect: served

Once ORX says you are registered, run the same command again:

```bash
pixi run htbs tw-connect synthcase --gate molo1 --email you@example.org
```

genkey asks your master password, ssh asks the GATE, and htbs checks the
answer. It checks above all the twin's STATE, `ht-synthcase-1.gts`: the
GitTree State of the twin in its state 1, identified by its Merkle root.
htbs recomputes the hashes of the STATE and refuses one whose Merkle root
is not the one the GATE announced.
Served, it exits 0 and prints:

```text
served: synthcase-1 (ht-synthcase, i = 1, branch HT-BETA)
state: /home/you/.cgs/htbs-20261223101500/.cgitsync/ht-synthcase-1.gts, merkle root <64 hexadecimal digits>
local space: /home/you/.cgs/htbs-20261223101500
twin: molo1:/home/synthcase-1
open it: code --remote ssh-remote+molo1 /home/synthcase-1
```

htbs now keeps `molo1` in the local space, so the next time you may leave
out `--gate`:

```bash
pixi run htbs tw-connect synthcase --email you@example.org
```

Each new state of the twin comes with a higher number `i`, such as
`synthcase-2` and `ht-synthcase-2.gts`. The older STATE files stay.

## Step 6. Find the result and open the twin

Everything htbs wrote is in your local space, the one folder
`$HOME/.cgs/htbs-<TS>/`, readable by you alone:

| Entry | Holds |
|---|---|
| `.cgitsync/ht-synthcase-1.gts` | the STATE, read-only, never rewritten |
| `name.cgs` | the twin's three repositories and its branch |
| `env.toml` | what the GATE answered, and the alias `molo1` |
| `.config/` | nothing yet |

The twin itself stays on the GATE, in `/home/synthcase-1`. Open it with the
line htbs printed last, in Visual Studio Code with its remote ssh
extension:

```bash
code --remote ssh-remote+molo1 /home/synthcase-1
```

## When something fails

Read the lines starting with `htbs:`: the last one says why htbs stopped.

| Exit | Means | What to do |
|---|---|---|
| 2 | a problem on your machine | Check NAME (lower-case letters and digits) and `--gate` (a bare alias, step 2). If a UniversalKey exists, give `--email`. If htbs names several `$HOME/.cgs/htbs-<TS>` folders, keep one. If it names genkey, run `pixi install` again |
| 3 | registration needed | Follow step 4b |
| 4 | no GATE for your machine | No UniversalKey: step 4a. Without `--gate`, the default GATE needs a key to adminSys-secrets: give `--gate molo1`, or ask the owner for that key |
| 5 | the GATE did not serve | Check that `molo1` is reachable. A refused or bad answer is the GATE's: send ORX the `htbs:` lines |

The full list of cases is in the reference,
[docs/tw-connect.md](../docs/tw-connect.md) §4.
