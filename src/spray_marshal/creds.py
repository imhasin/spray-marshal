"""Credential and user-list parsing, plus secure materialisation to files.

Design rules (security-critical):
  * Credential file contents are treated as hostile input.
  * Secrets are NEVER placed on an nxc command line (they would leak to other
    local users via the process table). They are written to owner-only temp
    files and passed to nxc's file inputs (-u/-p/-H).
  * Parsing is line-based, bounded, and never evaluates input.
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .models import CredKind, Credential

# Bound the amount of hostile input we will read.
MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_LINES = 500_000
MAX_LINE_LEN = 4096

# NTLM/LM hash shapes: 32 hex (NT), or LM:NT (two 32-hex joined by a colon).
_NT_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_LMNT_RE = re.compile(r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$")
# Username charset we are willing to materialise. Deliberately permissive for
# real-world sAMAccountNames / UPNs but excludes control chars and newlines.
_USERNAME_RE = re.compile(r"^[^\s:\\/][^\s]{0,255}$")


class CredError(ValueError):
    pass


@dataclass
class CredSet:
    users: list[str]
    passwords: list[str]
    hashes: list[str]
    pairs: list[Credential]  # paired user:secret (1:1)

    def is_empty(self) -> bool:
        return not (self.users or self.passwords or self.hashes or self.pairs)

    def spray_secret_count(self) -> int:
        return len(self.passwords) + len(self.hashes)


def _read_lines(path: str) -> list[str]:
    p = Path(os.path.expanduser(path))
    if not p.is_file():
        raise CredError(f"File not found: {path}")
    size = p.stat().st_size
    if size > MAX_FILE_BYTES:
        raise CredError(f"File too large ({size} bytes > {MAX_FILE_BYTES}): {path}")
    out: list[str] = []
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for i, raw in enumerate(fh):
            if i >= MAX_LINES:
                raise CredError(f"File has too many lines (> {MAX_LINES}): {path}")
            line = raw.rstrip("\r\n")
            if len(line) > MAX_LINE_LEN:
                raise CredError(f"Line {i + 1} too long in {path}")
            out.append(line)
    return out


def _clean(lines: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s not in seen:
            seen.add(s)
            result.append(s)
    return result


def classify_secret(token: str) -> CredKind:
    if _NT_RE.match(token) or _LMNT_RE.match(token):
        return CredKind.HASH
    return CredKind.PASSWORD


def _valid_username(u: str) -> bool:
    return bool(_USERNAME_RE.match(u))


def load_users(path: Optional[str]) -> list[str]:
    if not path:
        return []
    users = _clean(_read_lines(path))
    bad = [u for u in users if not _valid_username(u)]
    if bad:
        raise CredError(
            f"{len(bad)} username(s) contain whitespace/backslash/colon or are "
            f"otherwise unusable, e.g. {bad[0]!r}. Clean the users file."
        )
    return users


def load_passwords(path: Optional[str]) -> list[str]:
    if not path:
        return []
    # Passwords are kept verbatim: no stripping (surrounding spaces may be part
    # of the password) and no '#'-comment handling (a password may start with
    # '#'). We only drop fully-empty lines and de-duplicate, preserving order -
    # de-duping matters for lockout safety (no redundant failed attempts).
    seen: set[str] = set()
    out: list[str] = []
    for line in _read_lines(path):
        if line == "":
            continue
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out


def load_hashes(path: Optional[str]) -> list[str]:
    if not path:
        return []
    out: list[str] = []
    for tok in _clean(_read_lines(path)):
        if not (_NT_RE.match(tok) or _LMNT_RE.match(tok)):
            raise CredError(
                f"Not a valid NTLM/LM:NT hash: {tok!r}. Expect 32 hex chars, "
                "optionally LM:NT."
            )
        # nxc expects the NT hash; if given LM:NT keep as-is (nxc accepts it).
        out.append(tok)
    return out


def load_pairs(path: Optional[str]) -> list[Credential]:
    """Parse ``user:secret`` lines into 1:1 credentials.

    Only the first ':' splits user from secret, so passwords may contain ':'.
    """
    if not path:
        return []
    out: list[Credential] = []
    for line in _clean(_read_lines(path)):
        if ":" not in line:
            raise CredError(f"Pair line without ':' separator: {line!r}")
        user, secret = line.split(":", 1)
        user = user.strip()
        if not _valid_username(user):
            raise CredError(f"Invalid username in pair: {user!r}")
        if not secret:
            raise CredError(f"Empty secret in pair for user {user!r}")
        out.append(Credential(secret=secret, kind=classify_secret(secret),
                              username=user, paired=True))
    return out


def load_mixed(path: str) -> CredSet:
    """Auto-classify a single mixed credentials file.

    Lines are classified as:
      * ``user:secret``  -> a paired credential (secret auto-typed)
      * 32-hex / LM:NT   -> a spray hash
      * anything else    -> a spray password
    Usernames for spraying should be provided separately via --users.
    """
    users: list[str] = []
    passwords: list[str] = []
    hashes: list[str] = []
    pairs: list[Credential] = []
    for line in _clean(_read_lines(path)):
        if _NT_RE.match(line) or _LMNT_RE.match(line):
            hashes.append(line)
        elif ":" in line and _looks_like_pair(line):
            user, secret = line.split(":", 1)
            pairs.append(Credential(secret=secret,
                                    kind=classify_secret(secret),
                                    username=user.strip(), paired=True))
        else:
            passwords.append(line)
    return CredSet(users=users, passwords=passwords, hashes=hashes, pairs=pairs)


def _looks_like_pair(line: str) -> bool:
    user = line.split(":", 1)[0].strip()
    # Avoid misreading an "LM:NT" hash (handled earlier) or a password that
    # merely contains a colon: only treat as a pair when the left side is a
    # plausible username.
    return bool(user) and _valid_username(user)


# ---------------------------------------------------------------------------
# Secure temp-file materialisation
# ---------------------------------------------------------------------------

class SecretStore:
    """Creates owner-only temp files for nxc inputs and cleans them up.

    Use as a context manager; all files are unlinked on exit.
    """

    def __init__(self) -> None:
        self._dir = tempfile.mkdtemp(prefix="spray-marshal-")
        os.chmod(self._dir, 0o700)
        self._files: list[str] = []

    def write_lines(self, lines: Iterable[str], label: str) -> str:
        fd, path = tempfile.mkstemp(prefix=f"{label}-", dir=self._dir)
        self._files.append(path)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line)
                fh.write("\n")
        os.chmod(path, 0o600)
        return path

    def write_one(self, value: str, label: str) -> str:
        return self.write_lines([value], label)

    def close(self) -> None:
        for path in self._files:
            try:
                os.remove(path)
            except OSError:
                pass
        self._files.clear()
        try:
            os.rmdir(self._dir)
        except OSError:
            pass

    def __enter__(self) -> "SecretStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
