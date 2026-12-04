# spray-marshal

A lockout-safe credential-spray manager that **drives NetExec (`nxc`) directly**
for authorized engagements. You hand it a pile of harvested credentials
(passwords, NTLM hashes, known `user:pass` pairs) and a set of targets; it
confirms which credentials work where, across every protocol `nxc` supports,
**without locking domain accounts out** and **without colliding engagements in
one shared database**. It confirms and reports — it does **not** auto-loot.

It orchestrates `nxc` as subprocess argument lists (never a shell string, never
secrets on the command line) and reuses `nxc`'s own per-workspace SQLite
database so results persist where `nxc` already keeps them.

## Install

```bash
pipx install git+https://github.com/imhasin/spray-marshal
# or, from a checkout:
pipx install .
```

Requires Python >= 3.9 and a working NetExec install (`nxc` or `netexec` on
`PATH`, or pass `--nxc-path`). `pipx upgrade spray-marshal` picks up new commits
because the version is derived from git, same as the other tools here.

## What it does

- **Drives `nxc` for all its protocols** — smb, winrm, ldap, mssql, ssh, ftp,
  rdp, wmi, vnc, nfs — but only sprays a protocol against a host that actually
  exposes it.
- **Per-engagement isolation** — every run is scoped to its own `nxc` workspace
  so CTFs/engagements never collide in the `default` database.
- **Lockout safety** — the domain pass reads the password policy, sprays one
  password across all users at a time, and paces itself under the lockout
  threshold. The local-auth pass is kept strictly separate.
- **A clear result matrix** — credential × host × protocol, classified as
  fail / domain-valid / local-valid / local-admin / host-admin / DA, exportable as table,
  CSV, JSON or markdown, with a "golden credentials" summary.

## Two problems it solves

### 1. Local-auth can't lock out domain accounts

The danger with "just try everything locally" is that firing a *domain*
username at a machine with a wrong password increments that account's
**domain** lockout counter. spray-marshal avoids this structurally:

- The **domain pass** authenticates against a single chosen domain target
  (the DC, or one domain member). It reads the policy first
  (`nxc smb <dc> --pass-pol`), then **password-sprays**: one password across all
  users per round, never many passwords at one account, staying under the
  threshold with a per-account cap and a wait that respects the observation
  window. Spraying unknown passwords at *one* target keeps each account to one
  bad-password increment per round.
- A credential, once **confirmed valid**, is expanded across every host and
  protocol it can reach. This is safe: successful authentication does not touch
  the lockout counter, so mapping a known-good cred everywhere never locks
  anyone out.
- The **local pass** (`--local-auth`) authenticates against each machine's
  local SAM. That never contacts the DC, so it **cannot** increment domain
  lockout counters — a domain user tried with `--local-auth` just fails locally.
  By default it targets the local `Administrator` plus any local users you
  supply, rather than blasting every domain username locally. It still keeps a
  conservative per-account cap because recent Windows can enable *local*
  Administrator lockout.

**Fail closed:** if the policy can't be read, the domain pass drops to one
attempt per account and a long inter-round wait. You opt into anything riskier
explicitly (`--assume-no-lockout`, `--lockout-threshold`, `--margin`, …).

### 2. One `nxc` install, many engagements — no collisions

`nxc` has no per-run workspace flag; the active workspace lives in
`~/.nxc/nxc.conf` and each workspace's SQLite DBs live under
`~/.nxc/workspaces/<name>/`. spray-marshal takes a required **engagement name**
and, for the duration of a run, points `nxc` at that engagement's workspace
(creating it if missing), then restores your previous default. Hosts, creds and
results per engagement stay isolated, and the result matrix is per-engagement.

```bash
spray-marshal workspace list              # list nxc workspaces (active marked)
spray-marshal workspace current           # show the active workspace
spray-marshal workspace create lab-acme   # pre-create one
spray-marshal workspace wipe lab-acme --yes
```

## Usage

```bash
# Targets file: "<host-or-cidr> [protocols|ports] [dc]"
cat targets.txt
# 10.10.10.1  smb,ldap  dc
# 10.10.10.0/24
# 10.10.10.50 445,5985

# Domain pass only, reading the policy from the DC (needs one known-good pair):
spray-marshal run -e lab-acme \
  --targets targets.txt --probe \
  --users users.txt --passwords passwords.txt \
  --pairs known.txt \
  --format table

# Add a separate, independent local-auth pass:
spray-marshal run -e lab-acme --targets targets.txt \
  --users users.txt --passwords passwords.txt --local-auth \
  --local-users local_users.txt

# Import nmap instead of a hand-written targets file:
spray-marshal run -e lab-acme --nmap scan.gnmap \
  --users users.txt --hashes ntlm.txt --format markdown --output results.md

# See exactly what would run, contacting nothing:
spray-marshal run -e lab-acme --targets targets.txt \
  --users users.txt --passwords passwords.txt --dry-run
```

### How it detects open protocols

A protocol is only sprayed against a host that exposes it. Detection, in order
of preference:

1. **Explicit** per-host protocols/ports in the targets file
   (`10.10.10.1 smb,ldap` or `10.10.10.1 445,389`).
2. **nmap import** (`--nmap`): greppable `.gnmap` or `.xml`; open TCP ports map
   to protocols.
3. **Built-in TCP probe** (`--probe`): a lightweight connect check of `nxc`'s
   protocol ports for hosts whose protocols are still unknown.

Ports 88/389/636 also flag a host as a likely **Domain Controller**, which
selects it as the domain spray target and promotes a `Pwn3d!` there to **DA**.

### Credential inputs

- `--users` usernames, one per line (spray subjects).
- `--passwords` passwords / `--hashes` NTLM or `LM:NT` hashes (spray material).
- `--pairs` known `user:secret`, tested 1:1 (also used to read `--pass-pol`).
- `--creds` a single mixed file, auto-classified into the above.

Secrets are written to owner-only (`0600`) temp files and passed to `nxc`'s file
inputs — they never appear on a command line (so they can't leak via the process
table) and are cleaned up after the run.

## Output

The result matrix classifies every confirmed credential against every
host+protocol:

```
Engagement: lab-acme

Legend: D=DA  H=host-admin(domain cred)  A=local-admin  V=domain-valid  v=local-valid  .=fail  ?=error

CRED (user) | SECRET      | BEST         | 10.10.10.1 | 10.10.10.50
---------------------------------------------------------------------
svc_admin   | Spring2026! | DA           | D          | V
jdoe        | Welcome1!   | domain-valid | V          | V
Administrator | Hunter2   | local-admin  | .          | A
```

Exports: `--format table|csv|json|markdown`, optionally to a `0600` file with
`--output`. `--redact` replaces secrets with a non-reversible token for sharing.
A "golden credentials" summary highlights which creds work widely and where you
reached admin / DA.

## Safety & scope

For authorized testing only (CTF labs, engagements you are permitted to test).
It confirms credentials and reports where they work — it performs no
post-exploitation, no dumping, and no credential feedback loop. Defaults favour
account safety over speed; you opt into anything more aggressive.

## License

MIT — see [LICENSE](LICENSE).
