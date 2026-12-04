#!/usr/bin/env python3
"""A fake `nxc` for tests. Emits realistic NetExec-style output so the whole
pipeline can be exercised without a live binary or network.

It reads a JSON spec from the FAKE_NXC_SPEC env var:
  {
    "valid":   [["proto","host","user","secret", "admin"(opt)], ...],
    "lockout": [["host","user"], ...],          # emit LOCKED_OUT for these
    "pass_pol": "....text...."                   # emitted for --pass-pol
  }
Matching is exact on (proto, host, user, secret); admin -> append (Pwn3d!).
"""
import argparse
import json
import os
import sys


def _read_lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [ln.rstrip("\n") for ln in fh if ln.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("protocol")
    ap.add_argument("target")
    ap.add_argument("-u", dest="users")
    ap.add_argument("-p", dest="passwords")
    ap.add_argument("-H", dest="hashes")
    ap.add_argument("-d", dest="domain")
    ap.add_argument("-t", dest="threads")
    ap.add_argument("--jitter")
    ap.add_argument("--local-auth", action="store_true")
    ap.add_argument("--pass-pol", action="store_true")
    ap.add_argument("--continue-on-success", action="store_true")
    ap.add_argument("--no-bruteforce", action="store_true")
    args, _unknown = ap.parse_known_args()

    spec = {}
    spec_path = os.environ.get("FAKE_NXC_SPEC")
    if spec_path and os.path.isfile(spec_path):
        with open(spec_path, encoding="utf-8") as fh:
            spec = json.load(fh)

    proto = args.protocol.upper()
    name = "HOST01"

    if args.pass_pol:
        sys.stdout.write(f"{proto}  {args.target}  445  {name}  [*] policy\n")
        sys.stdout.write(spec.get("pass_pol", "") + "\n")
        return 0

    users = _read_lines(args.users) or ([args.users] if args.users else [])
    secrets = _read_lines(args.passwords or args.hashes) or (
        [args.passwords or args.hashes] if (args.passwords or args.hashes) else [])

    if args.no_bruteforce:
        combos = list(zip(users, secrets))
    else:
        combos = [(u, s) for s in secrets for u in users]

    valid = {(v[0].lower(), v[1], v[2], v[3]): (len(v) > 4 and v[4])
             for v in spec.get("valid", [])}
    lockout = {(l[0], l[1]) for l in spec.get("lockout", [])}
    scope = args.target if args.local_auth else (args.domain or "CORP")

    for user, secret in combos:
        if (args.target, user) in lockout:
            sys.stdout.write(
                f"{proto}  {args.target}  445  {name}  [-] {scope}\\{user}:"
                f"{secret} STATUS_ACCOUNT_LOCKED_OUT\n")
            continue
        admin = valid.get((proto.lower(), args.target, user, secret))
        if admin is not None:
            suffix = " (Pwn3d!)" if admin else ""
            sys.stdout.write(
                f"{proto}  {args.target}  445  {name}  [+] {scope}\\{user}:"
                f"{secret}{suffix}\n")
        else:
            sys.stdout.write(
                f"{proto}  {args.target}  445  {name}  [-] {scope}\\{user}:"
                f"{secret} STATUS_LOGON_FAILURE\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
