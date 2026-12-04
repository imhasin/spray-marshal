# Lockout safety

The domain pass must never lock accounts out. This is enforced structurally,
not as an afterthought.

## Why the structure is safe

A *domain* account's lockout counter only increments on a **failed domain
authentication**. spray-marshal exploits that:

- **Discovery is the only risky part**, and it's confined to one target.
  Unknown passwords/hashes are sprayed at a single domain host (the DC, or one
  domain member), one password across all users per round. One wrong guess is
  one bad-password increment per account per round - not one per host.
- **Expansion is free.** A credential that's been *confirmed valid* is mapped
  everywhere it reaches. Successful auth doesn't touch the counter, so this can
  never lock anyone out.
- **The local pass is isolated.** `--local-auth` hits each host's local SAM, not
  the DC, so it cannot touch domain lockout counters at all.

## Deriving the pacing plan

With a known-good `--pairs` credential, the domain pass runs `nxc smb <dc>
--pass-pol`, parses the **lockout threshold** and **observation window**, and
plans:

- Attempts per account per window = `threshold - margin` (`--margin`, default
  `2`), further bounded by a hard cap of **3** per window unless you raise it
  with `--per-account-cap`.
- Between batches it waits the **observation window + 1 minute** so the
  bad-password counter resets before the next round.

Examples:

- Threshold `5`, window `30` min, default margin `2` -> **3 attempts/account**
  per 30-minute window (`5 - 2`, capped at 3), ~31 min between batches.
- Policy reports lockout **disabled** (threshold `0`) -> sprays freely.

## Fail closed

If the policy **cannot be read** - no known-good pair to authenticate the
`--pass-pol` query, an unparseable response, or an unreadable policy - the
domain pass drops to **1 attempt per account** and a **30-minute** inter-round
wait, and tells you so. You then opt into anything riskier explicitly:

- `--lockout-threshold N` (and `--lockout-window N`) to supply the policy
  yourself instead of reading it.
- `--assume-no-lockout` to assert there is no lockout policy and spray freely.
- `--margin`, `--per-account-cap`, `--inter-round-wait`, `--inter-attempt-delay`
  to tune the pacing.

## Stop on lockout

If a `STATUS_ACCOUNT_LOCKED_OUT` is seen during the spray, the domain pass stops
immediately (fail-safe) and the run warns that a lockout was observed. Override
this only with `--no-stop-on-lockout`, which is not recommended.

## Local Administrator lockout

Recent Windows can enable lockout on the *local* Administrator too, so even the
local pass keeps a conservative per-account cap (`--local-cap`, default `5`
secrets per account per host) rather than exhausting every secret locally.
