"""Subprocess orchestration of nxc and parsing of its output.

Security-critical invariants:
  * nxc is always invoked as an argument list (shell=False). No value ever
    reaches a shell. No usernames/passwords/hashes on argv - only file paths
    we created ourselves.
  * Target values are validated upstream (targets.validate_host) and can never
    begin with '-', so they cannot be read by nxc as flags.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Optional

from .models import AttemptResult, AuthMode, ResultKind
from .nxcconfig import NxcEnv

# nxc prints one result line per attempt, tab- or space-separated columns:
#   PROTO  HOST  PORT  NAME  [sigil] domain\user:secret (extra)
# We match the sigil and the domain\user portion; the trailing secret is never
# needed (and we avoid logging it).
_LINE_RE = re.compile(
    r"^(?P<proto>[A-Z0-9]+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<port>\d+)\s+"
    r"(?P<name>\S+)\s+"
    r"(?P<body>.*)$"
)
# Within the body, the auth result marker.
_SUCCESS_RE = re.compile(r"\[\+\]\s+(?P<who>\S+)")
_FAIL_RE = re.compile(r"\[-\]\s+(?P<who>\S+)")
_STATUS_RE = re.compile(r"(STATUS_[A-Z0-9_]+)")


@dataclass
class RunSpec:
    protocol: str
    target: str  # a single validated host (positional)
    users_file: Optional[str] = None
    passwords_file: Optional[str] = None
    hashes_file: Optional[str] = None
    local_auth: bool = False
    domain: Optional[str] = None
    continue_on_success: bool = True
    no_bruteforce: bool = False
    threads: Optional[int] = None
    jitter: Optional[str] = None  # e.g. "1-3"
    pass_pol: bool = False
    extra_args: tuple[str, ...] = ()


def build_argv(env: NxcEnv, spec: RunSpec) -> list[str]:
    argv: list[str] = [env.nxc_path, spec.protocol, spec.target]
    if spec.users_file:
        argv += ["-u", spec.users_file]
    if spec.passwords_file:
        argv += ["-p", spec.passwords_file]
    if spec.hashes_file:
        argv += ["-H", spec.hashes_file]
    if spec.local_auth:
        argv.append("--local-auth")
    if spec.domain:
        # Only used for domain auth; validated by caller.
        argv += ["-d", spec.domain]
    if spec.pass_pol:
        argv.append("--pass-pol")
    if spec.continue_on_success and not spec.pass_pol:
        argv.append("--continue-on-success")
    if spec.no_bruteforce:
        argv.append("--no-bruteforce")
    if spec.threads is not None:
        argv += ["-t", str(int(spec.threads))]
    if spec.jitter:
        argv += ["--jitter", spec.jitter]
    argv += list(spec.extra_args)
    return argv


@dataclass
class RunOutput:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_nxc(env: NxcEnv, spec: RunSpec, *, timeout: float = 600.0,
            _runner=subprocess.run) -> RunOutput:
    argv = build_argv(env, spec)
    try:
        proc = _runner(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return RunOutput(argv=argv, returncode=124,
                         stdout=exc.stdout or "", stderr=exc.stderr or "",
                         timed_out=True)
    return RunOutput(argv=argv, returncode=proc.returncode,
                     stdout=proc.stdout or "", stderr=proc.stderr or "")


def _split_identity(who: str) -> tuple[str, str]:
    """Split ``DOMAIN\\user:secret`` -> (scope, user), dropping the secret.

    nxc prints ``domain\\user:password`` for both success and failure lines; we
    only ever keep the scope and username and discard the secret entirely.
    """
    if "\\" in who:
        scope, rest = who.split("\\", 1)
    else:
        scope, rest = "", who
    user = rest.split(":", 1)[0]
    return scope, user


def parse_attempts(output: str, *, protocol: str, host: str,
                   auth_mode: AuthMode, pwn3d_label: str,
                   host_is_dc: bool) -> list[AttemptResult]:
    """Turn nxc stdout into AttemptResult records.

    Classification:
      * ``[+]`` with the pwn3d label -> LOCAL_ADMIN (local pass) or
        DOMAIN_ADMIN if the host is a DC (domain pass); else *_VALID.
      * ``[-]`` -> FAIL (ERROR flagged when a connection status is present).
      * STATUS_ACCOUNT_LOCKED_OUT anywhere -> locked_out True.
    """
    results: list[AttemptResult] = []
    pwn_needle = pwn3d_label.lower()
    for raw in output.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        m = _LINE_RE.match(line.strip())
        if not m:
            continue
        body = m.group("body")
        line_host = m.group("host")
        status = None
        sm = _STATUS_RE.search(body)
        if sm:
            status = sm.group(1)
        locked = status == "STATUS_ACCOUNT_LOCKED_OUT"

        succ = _SUCCESS_RE.search(body)
        fail = _FAIL_RE.search(body)
        if succ:
            scope, user = _split_identity(succ.group("who"))
            is_pwn = pwn_needle in body.lower()
            if auth_mode is AuthMode.LOCAL:
                kind = ResultKind.LOCAL_ADMIN if is_pwn else ResultKind.LOCAL_VALID
            else:
                if is_pwn:
                    # Admin via a domain credential. On a DC that is DA-level;
                    # on a member server it is admin on that host (lateral).
                    kind = ResultKind.DOMAIN_ADMIN if host_is_dc else ResultKind.HOST_ADMIN
                else:
                    kind = ResultKind.DOMAIN_VALID
            results.append(AttemptResult(
                host=host, protocol=protocol.lower(), username=user,
                cred_display="", kind=kind, auth_mode=auth_mode,
                detail=("admin" if is_pwn else ""), locked_out=locked))
        elif fail:
            scope, user = _split_identity(fail.group("who"))
            results.append(AttemptResult(
                host=host, protocol=protocol.lower(), username=user,
                cred_display="", kind=ResultKind.FAIL, auth_mode=auth_mode,
                detail=status or "", locked_out=locked))
        elif locked:
            # A lockout reported without a clear user still matters.
            results.append(AttemptResult(
                host=host, protocol=protocol.lower(), username="",
                cred_display="", kind=ResultKind.FAIL, auth_mode=auth_mode,
                detail=status or "", locked_out=True))
    return results


def detect_lockout(output: str) -> bool:
    return "STATUS_ACCOUNT_LOCKED_OUT" in output
