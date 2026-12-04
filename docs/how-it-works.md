# How it works

A run has two independent passes - a **domain pass** and an optional
**local-auth pass** - both scoped to one `nxc` workspace, both feeding a single
result matrix. The order is: domain pass (unless `--local-only`), then local
pass (only if `--local-auth`/`--local-only` and not `--domain-only`).

## Protocol detection

A protocol is only sprayed against a host that exposes it. Detection, in order
of preference:

1. **Explicit** per-host protocols/ports in the targets file
   (`10.10.10.1 smb,ldap` or `10.10.10.1 445,389`).
2. **nmap import** (`--nmap`): greppable `.gnmap` or `.xml`; open TCP ports map
   to protocols. nmap XML is hardened - any `<!ENTITY` declaration is rejected
   (billion-laughs / entity-expansion defence), and Python's stdlib parser
   fetches no external DTDs.
3. **Built-in TCP probe** (`--probe`): a lightweight connect check of `nxc`'s
   protocol ports, only for hosts whose protocols are still unknown. No payload
   is sent.

`--protocols` intersects all of the above with an allow-list, so you can scope a
run to, say, `smb,ldap` regardless of what else a host exposes.

Ports `88`/`389`/`636` (or an explicit `dc` token) flag a host as a likely
**Domain Controller**. The DC is used to pick the single domain spray target and
to promote a `Pwn3d!` there to **DA**.

## The domain pass

The only operations that can lock a *domain* account are *failed* domain
authentications, so the domain pass is built around minimising those.

1. **Pick one target.** The domain spray fires at a single host - a DC if known,
   else a host exposing LDAP, else SMB. Spraying unknown passwords at one target
   keeps each account to one bad-password increment per round, instead of one
   per host.
2. **Read the policy.** With a known-good `--pairs` credential it runs
   `nxc smb <dc> --pass-pol`, parses the lockout threshold and observation
   window, and derives a pacing plan. If the policy can't be read it **fails
   closed** (see [Lockout safety](lockout-safety.md)).
3. **Spray.** Known pairs are tested 1:1 first, then spray material one secret
   across all users per round, pacing under the threshold and waiting the
   observation window between batches. A `STATUS_ACCOUNT_LOCKED_OUT` anywhere
   stops the spray unless `--no-stop-on-lockout` is set.
4. **Expand valid creds (safe).** Once a domain credential is confirmed valid,
   it is mapped across every host and protocol it can reach. Successful auth
   does not touch the lockout counter, so this never locks anyone out.

## The local-auth pass

`--local-auth` authenticates against each machine's local SAM (`nxc --local-auth`),
which never contacts the DC and so **cannot** increment domain lockout counters -
a domain user tried locally just fails locally. By default it targets the local
`Administrator` plus any `--local-users` you supply, rather than blasting every
domain username locally; `--local-all-users` opts into the full `--users` list.
Each local account is still held to `--local-cap` secrets per host, because
recent Windows can enable *local* Administrator lockout.

## nxc invocation

`nxc` is always invoked as an argument list with `shell=False`:

```
nxc <proto> <host> -u <users-file> -p <passwords-file> [--local-auth] [-d DOMAIN]
    [--continue-on-success] [--no-bruteforce] [-t N] [--jitter SPEC]
```

- **No value ever reaches a shell**, and **no username/password/hash is ever on
  argv** - only paths to owner-only (`0600`) temp files spray-marshal created,
  which are unlinked when the run ends. Secrets therefore cannot leak via the
  process table.
- Targets are validated upstream and can never begin with `-`, so `nxc` can't
  read a target as a flag.
- Expansion and local 1:1 tests use `--no-bruteforce` so users and secrets align
  line-for-line; the domain spray uses `--continue-on-success` so one round
  covers every user.

## The result matrix

Every confirmed credential is classified against every host+protocol it reached.
The matrix keeps the strongest result per cell:

| Label | Glyph | Meaning |
|---|---|---|
| `DA` | `D` | `Pwn3d!` via a domain credential on a Domain Controller. |
| `host-admin` | `H` | `Pwn3d!` via a domain credential on a non-DC host (lateral admin). |
| `local-admin` | `A` | `Pwn3d!` via `--local-auth` (admin on that box's local SAM). |
| `domain-valid` | `V` | Valid via domain auth, no admin. |
| `local-valid` | `v` | Valid via `--local-auth`, no admin. |
| `fail` | `.` | Authentication failed. |
| `error` | `?` | Connection/protocol error, not an auth decision. |

A **golden credentials** summary highlights which creds work most widely and
where admin/DA was reached.

## Output formats

`--format` selects the rendering; `--output FILE` writes it `0600` (reports can
contain plaintext secrets), and `--redact` swaps secrets for a non-reversible
token first.

- **`table`** - the glyph matrix above, plus a legend, one row per credential.
- **`csv`** - one row per `username,secret,host,protocol,result,best_for_cred`.
- **`json`** - engagement, the golden summary, and per-credential `reach`.
- **`markdown` / `md`** - a write-up with golden credentials, admin access, and
  the full matrix as tables.

## Config and state

spray-marshal reuses `nxc`'s own state under `~/.nxc/`:

- `~/.nxc/nxc.conf` - the active workspace lives in `[nxc] workspace`. For the
  duration of a run spray-marshal points that key at the engagement's workspace
  (creating `~/.nxc/workspaces/<name>/` if missing), then restores your previous
  default on exit. The config file is rewritten key-by-key with `configparser`
  (other sections preserved, `%` not interpolated) and written `0600`.
- `[nxc] pwn3d_label` - if set, it's used as the admin marker instead of the
  default `Pwn3d!`.
- `~/.nxc/workspaces/<name>/` - per-workspace SQLite DBs, where `nxc` already
  persists hosts/creds/results. `nxc` initialises the schema lazily on first use.

Nothing is read from the environment; see the [Manual](manual.md#environment-variables).
