# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately — through GitHub's private
vulnerability reporting for this repository if enabled, or directly to the
owner — rather than a public issue. Include the input that triggers the problem
and the spray-marshal version (`spray-marshal --version`).

spray-marshal shells out to NetExec and parses untrusted credential/target/nmap
files, so the following are in scope:

- command or argument injection into the `nxc` subprocess
- secrets (passwords/hashes) leaking onto a command line or into world-readable
  files
- path traversal / unsafe file handling when reading inputs or writing reports
- XML entity-expansion (XXE) or unsafe deserialization in input parsing
- the lockout-safety logic failing open (spraying more aggressively than the
  policy allows) instead of failing closed

## Supported versions

Only the latest release on `main` receives fixes.
