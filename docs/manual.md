# Manual

spray-marshal has two commands: `run` (spray an engagement) and `workspace`
(manage the underlying `nxc` workspaces).

```bash
spray-marshal --version
spray-marshal run -e <engagement> [targets] [credentials] [options]
spray-marshal workspace {list|current|create <name>|wipe <name> --yes}
```

## Examples

```bash
# Domain pass only, reading the policy from the DC (needs one known-good pair
# to authenticate the --pass-pol read):
spray-marshal run -e lab-acme \
  --targets targets.txt --probe \
  --users users.txt --passwords passwords.txt \
  --pairs known.txt \
  --format table

# Add a separate, independent local-auth pass (local SAM, never the DC):
spray-marshal run -e lab-acme --targets targets.txt \
  --users users.txt --passwords passwords.txt --local-auth \
  --local-users local_users.txt

# Import nmap instead of a hand-written targets file, write markdown out:
spray-marshal run -e lab-acme --nmap scan.gnmap \
  --users users.txt --hashes ntlm.txt --format markdown --output results.md

# Pass-the-hash spray (NTLM or LM:NT), domain pass:
spray-marshal run -e lab-acme --targets targets.txt \
  --users users.txt --hashes ntlm.txt

# See exactly what would run, contacting nothing:
spray-marshal run -e lab-acme --targets targets.txt \
  --users users.txt --passwords passwords.txt --dry-run

# A single mixed credentials file, auto-classified; usernames still via --users:
spray-marshal run -e lab-acme --targets targets.txt \
  --creds loot.txt --users users.txt
```

## The targets file

Each non-comment line is `<host-or-cidr> [protocols|ports] [dc]`:

```
# host            protocols/ports   dc?
10.10.10.1        smb,ldap          dc
10.10.10.0/24
10.10.10.50       445,5985
dc01.corp.local   smb,ldap,winrm    dc
```

- **Host** is an IP, a CIDR (expanded to its hosts; `/16` is the largest
  accepted), or a hostname. A host token may never begin with `-`, contain
  whitespace or shell metacharacters - those lines are rejected rather than
  passed to `nxc`.
- **Protocols/ports** is an optional comma- or space-separated list. Named
  protocols (`smb`, `winrm`, `ldap`, `mssql`, `ssh`, `ftp`, `rdp`, `wmi`,
  `vnc`, `nfs`) are used directly; bare port numbers are mapped to their
  protocol (`445`/`139` -> smb, `5985`/`5986` -> winrm, `389`/`636`/`3268`/`3269`
  -> ldap, `1433` -> mssql, `22` -> ssh, `21` -> ftp, `3389` -> rdp, `135`
  -> wmi, `5900-5902` -> vnc, `2049`/`111` -> nfs).
- **`dc`** (case-insensitive) marks the host a Domain Controller. Ports
  `88`/`389`/`636` also flag a host as a likely DC. The DC is chosen as the
  domain spray target and a `Pwn3d!` there is promoted to **DA**.
- A line with only a host leaves protocol detection to `--nmap` or `--probe`.

Lines for the same host merge (protocols union, DC flag sticky). Files are
bounded (16 MiB, 500k lines) and treated as hostile input.

## `run` flags

### Targets

| Flag | Default | What it does |
|---|---|---|
| `-e`, `--engagement NAME` | *(required)* | Engagement/CTF name. Scopes the run to its own `nxc` workspace (1-64 chars of letters, digits, `.`, `_`, `-`). |
| `--targets FILE` | - | Targets file (format above). Provide this and/or `--nmap`. |
| `--nmap FILE` | - | nmap import: greppable `.gnmap` or `.xml`. Open TCP ports map to protocols. |
| `--probe` | off | TCP-connect probe of `nxc`'s protocol ports for hosts whose protocols are still unknown. No payload is sent. |
| `--probe-timeout SECONDS` | `1.5` | Per-port connect timeout for `--probe`. |
| `--protocols LIST` | all | Restrict the protocol universe to this comma list (e.g. `smb,ldap`). Unknown tokens are rejected. |

### Credentials

| Flag | Default | What it does |
|---|---|---|
| `--users FILE` | - | Usernames, one per line (spray subjects). Rejected if any contains whitespace, `:` or `\`. |
| `--passwords FILE` | - | Passwords - spray material tried across the user list. |
| `--hashes FILE` | - | NTLM (32 hex) or `LM:NT` hashes - spray material (pass-the-hash). |
| `--pairs FILE` | - | Known `user:secret`, tested 1:1. Also the only source that can authenticate the `--pass-pol` read (secret auto-typed as password or hash). |
| `--creds FILE` | - | A single mixed file, auto-classified: `user:secret` lines become pairs, 32-hex/`LM:NT` become spray hashes, everything else a spray password. Combine with `--users` to supply spray usernames. |

At least one credential source is required. `#` comments and blank lines are
skipped; duplicates are de-duplicated. Files are bounded (16 MiB, 500k lines,
4096 chars/line).

### Auth mode

| Flag | Default | What it does |
|---|---|---|
| `--local-auth` | off | Also run a separate local-auth pass against each host's local SAM, after the domain pass. |
| `--local-only` | off | Run the local-auth pass only; skip the domain pass entirely. |
| `--domain-only` | off | Run the domain pass only; skip the local pass even if `--local-auth` is set. |
| `--domain NAME` | - | Domain passed to `nxc -d` for the domain pass. Validated as a NetBIOS name or FQDN. |

### Lockout safety (domain pass)

See [Lockout safety](lockout-safety.md) for the full model. These control the
domain pass only:

| Flag | Default | What it does |
|---|---|---|
| `--margin N` | `2` | Stay this many attempts below the lockout threshold. |
| `--per-account-cap N` | *(policy-derived)* | Hard cap of attempts per account per window. |
| `--inter-attempt-delay SECONDS` | `0.0` | Delay between individual spray rounds. |
| `--inter-round-wait SECONDS` | *(policy window)* | Seconds to wait between spray batches. Defaults to the observation window + 1 min; 30 min when the policy is unknown. |
| `--lockout-threshold N` | - | Supply the threshold instead of reading `--pass-pol`. |
| `--lockout-window N` | - | Supply the observation window (minutes) alongside `--lockout-threshold`. |
| `--assume-no-lockout` | off | Assert the domain has no lockout policy and spray freely. Use only when you know it. |
| `--no-stop-on-lockout` | off | Do not stop the domain spray if a lockout is observed. **Not recommended.** |

### Local pass

| Flag | Default | What it does |
|---|---|---|
| `--local-users FILE` | - | Extra local usernames to try (on top of the built-in local `Administrator`). |
| `--local-all-users` | off | Also fire the full `--users` list locally (noisier; each is still capped). |
| `--local-cap N` | `5` | Max secrets tried per local account per host. |

### Execution

| Flag | Default | What it does |
|---|---|---|
| `--nxc-path PATH` | *(auto)* | Path to the `nxc`/`netexec` binary. Must be an executable file. |
| `--threads N` | `1` | `nxc -t` threads per invocation (must be >= 1). |
| `--jitter SPEC` | - | `nxc --jitter` value, e.g. `3` or `1-5`. |
| `--timeout SECONDS` | `600.0` | Per-`nxc`-invocation timeout. |

### Output

| Flag | Default | What it does |
|---|---|---|
| `--format {table,csv,json,markdown,md}` | `table` | Report format. `md` is an alias of `markdown`. |
| `--output FILE` | *(stdout)* | Write the report to this file, created with owner-only (`0600`) permissions. |
| `--redact` | off | Replace secrets with a non-reversible token (`pw[len=N]` / `hash:ab..cd`) for sharing. |
| `--dry-run` | off | Resolve targets/protocols/creds and print the plan, then stop. Contacts no host and needs no `nxc`. |
| `-q`, `--quiet` | off | Suppress the `[*]` progress narration on stderr. |

## `workspace` subcommands

`nxc` has no per-run workspace flag; spray-marshal manages them directly. All
take an optional `--nxc-path`.

```bash
spray-marshal workspace list              # list nxc workspaces (active marked ==>)
spray-marshal workspace current           # print the active workspace
spray-marshal workspace create lab-acme   # pre-create one
spray-marshal workspace wipe lab-acme --yes   # delete a workspace and its DBs
```

`wipe` requires `--yes`; it refuses to wipe the `default` workspace and refuses
any path that resolves outside `~/.nxc/workspaces/`.

## Environment variables

spray-marshal reads **no** environment variables for credentials. Secrets are
only ever read from the files you pass (`--passwords`/`--hashes`/`--pairs`/`--creds`)
and are never placed on a command line or in the environment, so they cannot
leak via the process table. The only external state it reads is `nxc`'s own
config and workspaces under `~/.nxc/` (see [How it works](how-it-works.md#config-and-state)).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Run completed (including `--dry-run`). |
| `2` | Usage error: bad argument, no credentials supplied, no sprayable target, an invalid `--jitter`/`--threads`, a bad targets/credentials/workspace value, or `workspace wipe` without `--yes`. |
| `3` | `nxc`/`netexec` was not found and no usable `--nxc-path` was given. |
| `130` | Interrupted (Ctrl-C). |
