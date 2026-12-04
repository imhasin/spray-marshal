# Changelog

All notable changes to spray-marshal are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The installed version is derived
from git tags.

## [Unreleased]

## [0.1.0] - 2026-12-04

### Added
- Initial release: lockout-safe credential-spray manager that drives NetExec
  (`nxc`) directly for authorized engagements.
- Per-engagement nxc workspace isolation (create/list/current/wipe) so multiple
  CTFs/engagements never collide in the `default` database. The active
  workspace is selected for the duration of a run and the user's previous
  default is restored afterward.
- Protocol detection so a protocol is only sprayed against a host that exposes
  it: explicit targets-file protocols/ports, nmap import (`.gnmap`/`.xml`), and
  an opt-in built-in TCP probe.
- Domain pass: reads `--pass-pol`, password-sprays one password across all
  users at a time against a single domain target, paces under the lockout
  threshold, and fails closed when the policy can't be read.
- Valid-cred expansion: confirmed domain creds are mapped across all
  hosts/protocols (safe, since successful auth doesn't touch lockout counters).
- Separate, independent `--local-auth` pass against each host's local SAM,
  targeting the local Administrator plus supplied local users by default.
- Result matrix (credential x host x protocol) classified as
  fail/domain-valid/local-valid/local-admin/DA, exportable as table, CSV, JSON
  or markdown, with a golden-credentials summary. Confirmation only; no
  auto-loot.
- Security: nxc is driven via subprocess argument lists (no shell, no
  `shell=True`); secrets are written to owner-only temp files and never placed
  on a command line; reports are written `0600` with an optional `--redact`;
  nmap XML parsing rejects DOCTYPE/ENTITY; file inputs are size/line bounded;
  host/domain/workspace values are validated against argument injection.
