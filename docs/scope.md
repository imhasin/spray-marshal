# Scope and limits

## What it does, and deliberately does not

spray-marshal **confirms** credentials and **reports** where they work. That's
the whole job. It performs:

- no post-exploitation,
- no credential or secret dumping,
- no credential feedback loop (found secrets are never fed back in as new spray
  material automatically),
- no auto-loot of any kind.

It is for **authorized testing only** - CTF labs and engagements you are
permitted to test. Defaults favour account safety over speed; anything more
aggressive is an explicit opt-in.

## Limitations

- **Domain policy needs a known-good credential.** Reading `--pass-pol` requires
  authentication, so without a `--pairs` credential the domain pass fails closed
  (1 attempt/account, long wait) unless you supply `--lockout-threshold` or
  `--assume-no-lockout`. This is intentional.
- **One domain spray target.** Discovery sprays a single host (DC/LDAP/SMB).
  That's the lockout-safe design, not a limitation to work around.
- **Protocol detection is port-based.** A protocol is inferred from an open
  port (explicit, nmap, or probe); spray-marshal does not service-fingerprint
  beyond that. A service on a non-standard port is only sprayed if you name the
  protocol/port explicitly in the targets file.
- **CIDR expansion is bounded.** A targets-file CIDR larger than `/16` is
  rejected rather than expanded.
- **Classification follows `nxc`'s output.** Valid/admin decisions come from
  parsing `nxc`'s `[+]`/`[-]` lines and the `Pwn3d!` label (or your configured
  `pwn3d_label`); a protocol `nxc` reports unusually may be recorded as an
  `error` cell rather than a valid/fail decision.
- **Local-auth username scope.** By default the local pass tries only the local
  `Administrator` plus `--local-users`; firing the full user list locally is an
  opt-in (`--local-all-users`).
