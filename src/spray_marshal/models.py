"""Data models shared across spray-marshal.

Nothing here touches the network or the filesystem; these are plain records so
the orchestration, parsing and reporting layers can stay decoupled and easy to
test.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Protocols
# ---------------------------------------------------------------------------

# The full set of protocols NetExec drives. Keep this aligned with nxc's own
# protocol list. Each maps to the TCP ports that indicate the protocol is
# exposed, used for "only spray a protocol a host actually runs" detection.
PROTOCOL_PORTS: dict[str, tuple[int, ...]] = {
    "smb": (445, 139),
    "winrm": (5985, 5986),
    "ldap": (389, 636, 3268, 3269),
    "mssql": (1433,),
    "ssh": (22,),
    "ftp": (21,),
    "rdp": (3389,),
    "wmi": (135,),
    "vnc": (5900, 5901, 5902),
    "nfs": (2049, 111),
}

ALL_PROTOCOLS: tuple[str, ...] = tuple(PROTOCOL_PORTS.keys())

# Ports that, when open, strongly suggest the host is a Domain Controller.
DC_HINT_PORTS: tuple[int, ...] = (88, 389, 636)


class ResultKind(enum.Enum):
    """Outcome of a single credential against a host+protocol.

    Ordered by "interestingness" so the matrix can keep the strongest result
    when the same cell is reached more than once.
    """

    FAIL = 0
    ERROR = 1  # connection/protocol error, not an auth decision
    DOMAIN_VALID = 2  # valid via domain auth, no admin
    LOCAL_VALID = 3  # valid via --local-auth, no admin
    LOCAL_ADMIN = 4  # Pwn3d! via --local-auth (admin on that box's local SAM)
    HOST_ADMIN = 5  # Pwn3d! via domain auth on a non-DC host (admin via domain cred)
    DOMAIN_ADMIN = 6  # Pwn3d! via domain auth on a Domain Controller (DA-level)

    @property
    def is_valid(self) -> bool:
        return self.value >= ResultKind.DOMAIN_VALID.value

    @property
    def is_admin(self) -> bool:
        return self in (ResultKind.LOCAL_ADMIN, ResultKind.HOST_ADMIN,
                        ResultKind.DOMAIN_ADMIN)

    @property
    def label(self) -> str:
        return {
            ResultKind.FAIL: "fail",
            ResultKind.ERROR: "error",
            ResultKind.DOMAIN_VALID: "domain-valid",
            ResultKind.LOCAL_VALID: "local-valid",
            ResultKind.LOCAL_ADMIN: "local-admin",
            ResultKind.HOST_ADMIN: "host-admin",
            ResultKind.DOMAIN_ADMIN: "DA",
        }[self]


class AuthMode(enum.Enum):
    DOMAIN = "domain"
    LOCAL = "local"


class CredKind(enum.Enum):
    PASSWORD = "password"
    HASH = "hash"  # NTLM (32 hex) or LM:NT


@dataclass(frozen=True)
class Target:
    """A host and the protocols it is known/detected to expose."""

    host: str
    protocols: frozenset[str] = frozenset()
    is_dc: bool = False
    label: str = ""  # hostname/netbios if known, for display

    def with_protocols(self, protos: frozenset[str], is_dc: bool) -> "Target":
        return Target(host=self.host, protocols=protos, is_dc=is_dc or self.is_dc,
                      label=self.label)


@dataclass(frozen=True)
class Credential:
    """A single secret to test.

    For a known pair, ``username`` is set and ``paired`` is True (tested 1:1).
    For spray material, ``username`` is empty and the secret is tried against
    the supplied user list.
    """

    secret: str
    kind: CredKind
    username: str = ""
    paired: bool = False

    @property
    def is_hash(self) -> bool:
        return self.kind is CredKind.HASH

    def redacted(self) -> str:
        """A non-reversible display token; never prints the secret itself."""
        if self.is_hash:
            # hashes are not "secret" in the password sense but still avoid
            # dumping them wholesale into logs
            s = self.secret
            return f"hash:{s[:4]}..{s[-4:]}" if len(s) > 12 else "hash:***"
        return f"pw[len={len(self.secret)}]"


@dataclass
class PasswordPolicy:
    """Parsed domain password policy (from ``nxc smb <dc> --pass-pol``)."""

    lockout_threshold: Optional[int] = None  # None == unknown, 0 == disabled
    observation_window_min: Optional[int] = None  # reset counter after (minutes)
    lockout_duration_min: Optional[int] = None
    min_pwd_length: Optional[int] = None
    raw: str = ""
    parsed_ok: bool = False

    @property
    def lockout_disabled(self) -> bool:
        return self.lockout_threshold == 0


@dataclass
class AttemptResult:
    """Outcome of one nxc attempt line."""

    host: str
    protocol: str
    username: str
    cred_display: str
    kind: ResultKind
    auth_mode: AuthMode
    detail: str = ""  # e.g. STATUS_... string
    locked_out: bool = False


@dataclass
class SprayPlan:
    """Lockout-safe pacing derived from the policy (domain pass)."""

    attempts_per_window: int
    inter_attempt_delay: float
    inter_round_wait: float
    reason: str
    fail_closed: bool = False


@dataclass
class MatrixCell:
    kind: ResultKind = ResultKind.FAIL
    detail: str = ""

    def merge(self, kind: ResultKind, detail: str) -> None:
        if kind.value > self.kind.value:
            self.kind = kind
            self.detail = detail


@dataclass
class ResultMatrix:
    """credential -> host -> protocol -> cell, plus bookkeeping."""

    engagement: str
    cells: dict[str, dict[str, dict[str, MatrixCell]]] = field(default_factory=dict)
    cred_meta: dict[str, dict] = field(default_factory=dict)

    def record(self, cred_key: str, result: AttemptResult) -> None:
        by_host = self.cells.setdefault(cred_key, {})
        by_proto = by_host.setdefault(result.host, {})
        cell = by_proto.setdefault(result.protocol, MatrixCell())
        cell.merge(result.kind, result.detail)
