# spray-marshal

A lockout-safe credential-spray manager that **drives NetExec (`nxc`) directly**
for authorized engagements. You hand it a pile of harvested credentials
(passwords, NTLM hashes, known `user:pass` pairs) and a set of targets; it
confirms which credentials work where, across every protocol `nxc` supports,
**without locking domain accounts out** and **without colliding engagements in
one shared database**. It confirms and reports - it does **not** auto-loot.

It replaces the error-prone manual loop of hand-driving `nxc` once per
protocol, remembering which host is the DC, eyeballing the password policy
before every spray, and juggling one shared `nxc` database across several
engagements. spray-marshal orchestrates `nxc` as subprocess argument lists
(never a shell string, never secrets on the command line) and reuses `nxc`'s
own per-workspace SQLite database so results persist where `nxc` already keeps
them.

## Install

```bash
pipx install git+https://github.com/imhasin/spray-marshal
# or, from a checkout:
pipx install .
```

Requires Python >= 3.9 and a working NetExec install (`nxc` or `netexec` on
`PATH`, or pass `--nxc-path`). `pipx upgrade spray-marshal` picks up new commits
because the version is derived from git (every commit is a new version), same
as the other tools here.

## What it does

- **Drives `nxc` for all its protocols** - smb, winrm, ldap, mssql, ssh, ftp,
  rdp, wmi, vnc, nfs - but only sprays a protocol against a host that actually
  exposes it.
- **Per-engagement isolation** - every run is scoped to its own `nxc` workspace
  so CTFs/engagements never collide in the `default` database, and the previous
  default is restored afterward.
- **Lockout safety** - the domain pass reads the password policy, sprays one
  password across all users at a time, and paces itself under the lockout
  threshold. The local-auth pass is kept strictly separate and never touches
  domain lockout counters.
- **A clear result matrix** - credential x host x protocol, classified as
  fail / domain-valid / local-valid / local-admin / host-admin / DA, exportable
  as table, CSV, JSON or markdown, with a "golden credentials" summary.

## Where to go next

- [Manual](manual.md): every command, every flag, the targets-file format and
  credential inputs.
- [How it works](how-it-works.md): the two passes, protocol detection, workspace
  isolation, the result matrix and output formats, and exit codes.
- [Lockout safety](lockout-safety.md): how the domain pass stays under the
  threshold, what fail-closed means, and the knobs that loosen it.
- [Scope and limits](scope.md): what it will and won't do, and known limitations.
- [Development](development.md): running the test suite.
- [Changelog](https://github.com/imhasin/spray-marshal/blob/main/CHANGELOG.md):
  every release and what changed.

## Safety & scope

For authorized testing only (CTF labs, engagements you are permitted to test).
It confirms credentials and reports where they work - it performs no
post-exploitation, no dumping, and no credential feedback loop. Defaults favour
account safety over speed; you opt into anything more aggressive explicitly.
