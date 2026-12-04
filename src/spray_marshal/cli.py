"""spray-marshal command-line interface."""

from __future__ import annotations

import argparse
import re
import sys
from typing import Optional

from . import __version__
from .creds import CredError, CredSet, load_hashes, load_mixed, load_pairs, \
    load_passwords, load_users
from .models import ALL_PROTOCOLS
from .nxcconfig import NxcEnv, NxcError, validate_workspace_name
from .report import RENDERERS, golden_summary, write_report
from .spray import SprayManager, SprayOptions
from .targets import (
    TargetError,
    choose_domain_target,
    detect_protocols,
    parse_nmap,
    parse_targets_file,
    validate_domain,
)

_JITTER_RE = re.compile(r"^\d+(-\d+)?$")


def _eprint(msg: str) -> None:
    print(msg, file=sys.stderr)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="spray-marshal",
        description="Lockout-safe credential-spray manager that drives NetExec "
                    "(nxc). Confirmation only - no auto-loot.",
    )
    p.add_argument("--version", action="version", version=f"spray-marshal {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # run ------------------------------------------------------------------
    r = sub.add_parser("run", help="Run a spray against an engagement.")
    r.add_argument("-e", "--engagement", required=True,
                   help="Engagement/CTF name; scopes its own nxc workspace.")

    tgt = r.add_argument_group("targets")
    tgt.add_argument("--targets", help="Targets file (host [protos|ports] [dc]).")
    tgt.add_argument("--nmap", help="nmap import (.gnmap greppable or .xml).")
    tgt.add_argument("--probe", action="store_true",
                     help="TCP-probe each host's protocol ports when unknown.")
    tgt.add_argument("--probe-timeout", type=float, default=1.5)
    tgt.add_argument("--protocols",
                     help=f"Restrict to these (comma list of: {','.join(ALL_PROTOCOLS)}).")

    cr = r.add_argument_group("credentials")
    cr.add_argument("--users", help="Usernames file (one per line).")
    cr.add_argument("--passwords", help="Passwords file (spray material).")
    cr.add_argument("--hashes", help="NTLM/LM:NT hashes file (spray material).")
    cr.add_argument("--pairs", help="Known user:secret file (tested 1:1).")
    cr.add_argument("--creds", help="Mixed credentials file (auto-classified).")

    au = r.add_argument_group("auth mode")
    au.add_argument("--local-auth", action="store_true",
                    help="Also run a separate --local-auth pass (local SAM).")
    au.add_argument("--domain-only", action="store_true",
                    help="Domain pass only (skip local pass even if requested).")
    au.add_argument("--local-only", action="store_true",
                    help="Local-auth pass only (skip the domain pass entirely).")
    au.add_argument("--domain", help="Domain for domain auth (passed to nxc -d).")

    lk = r.add_argument_group("lockout safety (domain pass)")
    lk.add_argument("--margin", type=int, default=2,
                    help="Stay this many attempts below the lockout threshold.")
    lk.add_argument("--per-account-cap", type=int,
                    help="Hard cap of attempts/account/window.")
    lk.add_argument("--inter-attempt-delay", type=float, default=0.0)
    lk.add_argument("--inter-round-wait", type=float,
                    help="Seconds between spray batches (default: policy window).")
    lk.add_argument("--assume-no-lockout", action="store_true",
                    help="Assert the domain has no lockout policy; spray freely.")
    lk.add_argument("--lockout-threshold", type=int,
                    help="Supply the threshold instead of reading --pass-pol.")
    lk.add_argument("--lockout-window", type=int,
                    help="Supply the observation window (minutes).")
    lk.add_argument("--no-stop-on-lockout", action="store_true",
                    help="Do not stop the domain spray if a lockout is seen "
                         "(NOT recommended).")

    lo = r.add_argument_group("local pass")
    lo.add_argument("--local-users", help="Extra local usernames file.")
    lo.add_argument("--local-all-users", action="store_true",
                    help="Also fire the full --users list locally (noisier).")
    lo.add_argument("--local-cap", type=int, default=5,
                    help="Max secrets per local account per host.")

    ex = r.add_argument_group("execution")
    ex.add_argument("--nxc-path", help="Path to the nxc/netexec binary.")
    ex.add_argument("--threads", type=int, default=1)
    ex.add_argument("--jitter", help="nxc --jitter value, e.g. 1-3.")
    ex.add_argument("--timeout", type=float, default=600.0,
                    help="Per-nxc-invocation timeout (seconds).")

    ou = r.add_argument_group("output")
    ou.add_argument("--format", choices=sorted(RENDERERS), default="table")
    ou.add_argument("--output", help="Write the report to this file (0600).")
    ou.add_argument("--redact", action="store_true",
                    help="Redact secrets in the report.")
    ou.add_argument("--dry-run", action="store_true",
                    help="Resolve targets/protocols/creds and print the plan; "
                         "do not contact any host.")
    ou.add_argument("-q", "--quiet", action="store_true")

    # workspace ------------------------------------------------------------
    w = sub.add_parser("workspace", help="Manage nxc workspaces.")
    w.add_argument("--nxc-path")
    wsub = w.add_subparsers(dest="ws_command", required=True)
    wsub.add_parser("list", help="List nxc workspaces.")
    wsub.add_parser("current", help="Show the active workspace.")
    wc = wsub.add_parser("create", help="Create a workspace.")
    wc.add_argument("name")
    ww = wsub.add_parser("wipe", help="Delete a workspace and its DBs.")
    ww.add_argument("name")
    ww.add_argument("--yes", action="store_true", help="Confirm deletion.")

    return p


def _load_creds(args) -> CredSet:
    if args.creds:
        cs = load_mixed(args.creds)
        # allow a separate --users to supply spray usernames alongside --creds
        if args.users:
            cs.users = load_users(args.users)
        return cs
    return CredSet(
        users=load_users(args.users),
        passwords=load_passwords(args.passwords),
        hashes=load_hashes(args.hashes),
        pairs=load_pairs(args.pairs),
    )


def _resolve_targets(args) -> dict:
    if not args.targets and not args.nmap:
        raise TargetError("Provide --targets and/or --nmap.")
    targets: dict = {}
    if args.nmap:
        targets.update(parse_nmap(args.nmap))
    if args.targets:
        for host, t in parse_targets_file(args.targets).items():
            if host in targets:
                merged = targets[host].protocols | t.protocols
                targets[host] = t.with_protocols(frozenset(merged),
                                                  t.is_dc or targets[host].is_dc)
            else:
                targets[host] = t
    restrict: Optional[set[str]] = None
    if args.protocols:
        restrict = set()
        for tok in args.protocols.split(","):
            tok = tok.strip().lower()
            if tok and tok not in ALL_PROTOCOLS:
                raise TargetError(f"Unknown protocol {tok!r}.")
            if tok:
                restrict.add(tok)
    return detect_protocols(targets, do_probe=args.probe,
                            probe_timeout=args.probe_timeout, restrict=restrict)


def _cmd_run(args) -> int:
    def log(msg: str) -> None:
        if not args.quiet:
            _eprint(f"[*] {msg}")

    validate_workspace_name(args.engagement)
    if args.domain:
        validate_domain(args.domain)
    if args.jitter and not _JITTER_RE.match(args.jitter):
        _eprint("[!] --jitter must look like '3' or '1-5'.")
        return 2
    if args.threads < 1:
        _eprint("[!] --threads must be >= 1.")
        return 2
    creds = _load_creds(args)
    if creds.is_empty():
        _eprint("[!] No credentials supplied (need --users+--passwords/--hashes, "
                "--pairs, or --creds).")
        return 2
    targets = _resolve_targets(args)
    hosts_with_proto = {h: t for h, t in targets.items() if t.protocols}
    if not hosts_with_proto and not args.local_only:
        _eprint("[!] No host has a known/detected protocol to spray. "
                "Add protocols/ports in --targets, import --nmap, or use --probe.")
        return 2

    restrict = None
    if args.protocols:
        restrict = {t.strip().lower() for t in args.protocols.split(",") if t.strip()}

    opts = SprayOptions(
        engagement=args.engagement,
        local_auth=args.local_auth,
        domain_only=args.domain_only,
        local_only=args.local_only,
        domain=args.domain,
        protocols=restrict,
        margin=args.margin,
        per_account_cap=args.per_account_cap,
        inter_attempt_delay=args.inter_attempt_delay,
        inter_round_wait=args.inter_round_wait,
        assume_no_lockout=args.assume_no_lockout,
        override_threshold=args.lockout_threshold,
        override_window_min=args.lockout_window,
        local_users=load_users(args.local_users) if args.local_users else [],
        local_all_users=args.local_all_users,
        local_cap=args.local_cap,
        per_run_timeout=args.timeout,
        threads=args.threads,
        jitter=args.jitter,
        stop_on_lockout=not args.no_stop_on_lockout,
    )

    if args.dry_run:
        return _dry_run(targets, creds, opts)

    env = NxcEnv(nxc_path=args.nxc_path)
    if not env.available:
        _eprint("[!] nxc/netexec not found. Install NetExec or pass --nxc-path.")
        return 3

    mgr = SprayManager(env, targets, creds, opts, log=log)
    matrix = mgr.run()

    renderer = RENDERERS[args.format]
    content = renderer(matrix, redact=args.redact)
    if args.output:
        write_report(args.output, content)
        log(f"Report written to {args.output} (0600).")
    else:
        print(content)

    summary = golden_summary(matrix)
    if not args.quiet:
        _eprint(f"[*] Confirmed {summary['total_creds_confirmed']} cred(s); "
                f"admin footholds: {len(summary['admin_access'])}; "
                f"DA: {len(summary['domain_admin'])}.")
    if mgr.lockout_tripped:
        _eprint("[!] A lockout status was observed during the run - review before "
                "continuing.")
    return 0


def _dry_run(targets, creds: CredSet, opts: SprayOptions) -> int:
    dc = choose_domain_target(targets)
    print(f"Engagement workspace : {opts.engagement}")
    print(f"Hosts                : {len(targets)}")
    for h, t in sorted(targets.items()):
        tag = " [DC]" if t.is_dc else ""
        print(f"  {h}{tag}: {','.join(sorted(t.protocols)) or '(no protocol)'}")
    print(f"Domain spray target  : {dc or '(none)'}")
    print(f"Users                : {len(creds.users)}")
    print(f"Spray passwords      : {len(creds.passwords)}")
    print(f"Spray hashes         : {len(creds.hashes)}")
    print(f"Known pairs          : {len(creds.pairs)}")
    print(f"Local pass           : {'yes' if (opts.local_auth or opts.local_only) else 'no'}")
    if opts.assume_no_lockout:
        print("Lockout posture      : user asserts NO lockout policy")
    elif opts.override_threshold is not None:
        print(f"Lockout posture      : threshold={opts.override_threshold}, "
              f"window={opts.override_window_min}")
    else:
        print("Lockout posture      : read --pass-pol at runtime; fail closed if "
              "unreadable")
    print("\n(dry run - no hosts contacted)")
    return 0


def _cmd_workspace(args) -> int:
    env = NxcEnv(nxc_path=getattr(args, "nxc_path", None))
    if args.ws_command == "list":
        current = env.current_workspace()
        for name in env.list_workspaces() or []:
            marker = "==> " if name == current else "    "
            print(f"{marker}{name}")
        if not env.list_workspaces():
            print("(no workspaces yet)")
        return 0
    if args.ws_command == "current":
        print(env.current_workspace())
        return 0
    if args.ws_command == "create":
        env.ensure_workspace(args.name)
        print(f"Workspace {args.name!r} ready.")
        return 0
    if args.ws_command == "wipe":
        if not args.yes:
            _eprint(f"[!] This will delete workspace {args.name!r} and its DBs. "
                    "Re-run with --yes to confirm.")
            return 2
        env.wipe_workspace(args.name)
        print(f"Workspace {args.name!r} wiped.")
        return 0
    return 2


def main(argv: Optional[list] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "workspace":
            return _cmd_workspace(args)
    except (CredError, TargetError, NxcError) as exc:
        _eprint(f"[!] {exc}")
        return 2
    except KeyboardInterrupt:
        _eprint("\n[!] Interrupted.")
        return 130
    return 2


if __name__ == "__main__":
    sys.exit(main())
