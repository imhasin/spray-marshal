"""Result-matrix rendering and export (table / CSV / JSON / markdown).

Reports can contain plaintext secrets (that is their purpose for the operator),
so files are written owner-only (0600). ``--redact`` replaces secrets with a
non-reversible token for sharing.
"""

from __future__ import annotations

import csv
import io
import json
import os
from dataclasses import dataclass
from typing import Optional

from .models import CredKind, ResultKind, ResultMatrix


def _secret_display(meta: dict, redact: bool) -> str:
    kind = CredKind(meta["kind"])
    secret = meta["secret"]
    if redact:
        if kind is CredKind.HASH:
            return f"hash:{secret[:4]}..{secret[-4:]}" if len(secret) > 12 else "hash:***"
        return f"pw[len={len(secret)}]"
    if kind is CredKind.HASH:
        return f"{secret} (hash)"
    return secret


@dataclass
class CredRow:
    cid: str
    username: str
    secret_display: str
    best: ResultKind
    reach: list[tuple[str, str, ResultKind]]  # (host, proto, kind) valid only


def _best_kind(matrix: ResultMatrix, cid: str) -> ResultKind:
    best = ResultKind.FAIL
    for host in matrix.cells.get(cid, {}).values():
        for cell in host.values():
            if cell.kind.value > best.value:
                best = cell.kind
    return best


def build_rows(matrix: ResultMatrix, redact: bool = False) -> list[CredRow]:
    rows: list[CredRow] = []
    for cid, meta in matrix.cred_meta.items():
        reach: list[tuple[str, str, ResultKind]] = []
        for host, protos in matrix.cells.get(cid, {}).items():
            for proto, cell in protos.items():
                if cell.kind.is_valid:
                    reach.append((host, proto, cell.kind))
        reach.sort(key=lambda r: (-r[2].value, r[0], r[1]))
        rows.append(CredRow(
            cid=cid,
            username=meta["username"],
            secret_display=_secret_display(meta, redact),
            best=_best_kind(matrix, cid),
            reach=reach,
        ))
    rows.sort(key=lambda r: (-r.best.value, r.username))
    return rows


def golden_summary(matrix: ResultMatrix) -> dict:
    """Which creds work widely, and where admin/DA was obtained."""
    rows = build_rows(matrix)
    golden = []
    for r in rows:
        valid_hosts = {h for (h, _p, _k) in r.reach}
        if valid_hosts:
            golden.append({
                "cred": f"{r.username}",
                "host_count": len(valid_hosts),
                "best": r.best.label,
            })
    golden.sort(key=lambda g: (-g["host_count"]))
    admin = [
        {"username": r.username, "host": h, "proto": p, "kind": k.label}
        for r in rows for (h, p, k) in r.reach if k.is_admin
    ]
    da = [a for a in admin if a["kind"] == "DA"]
    return {
        "engagement": matrix.engagement,
        "total_creds_confirmed": len([r for r in rows if r.best.is_valid]),
        "golden": golden[:10],
        "admin_access": admin,
        "domain_admin": da,
    }


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

_GLYPH = {
    ResultKind.FAIL: ".",
    ResultKind.ERROR: "?",
    ResultKind.DOMAIN_VALID: "V",
    ResultKind.LOCAL_VALID: "v",
    ResultKind.LOCAL_ADMIN: "A",
    ResultKind.HOST_ADMIN: "H",
    ResultKind.DOMAIN_ADMIN: "D",
}


def render_table(matrix: ResultMatrix, redact: bool = False) -> str:
    rows = build_rows(matrix, redact)
    if not rows:
        return "(no credentials confirmed)"
    hosts = sorted({h for cid in matrix.cells.values() for h in cid})
    out = io.StringIO()
    out.write(f"Engagement: {matrix.engagement}\n\n")
    out.write("Legend: D=DA  H=host-admin(domain cred)  A=local-admin  "
              "V=domain-valid  v=local-valid  .=fail  ?=error\n\n")
    header = ["CRED (user)", "SECRET", "BEST"] + hosts
    out.write(" | ".join(header) + "\n")
    out.write("-" * (len(" | ".join(header))) + "\n")
    for r in rows:
        cells = []
        for h in hosts:
            protos = matrix.cells.get(r.cid, {}).get(h, {})
            if not protos:
                cells.append(".")
                continue
            best = max((c.kind for c in protos.values()),
                       key=lambda k: k.value)
            cells.append(_GLYPH[best])
        out.write(" | ".join([r.username, r.secret_display, r.best.label] + cells)
                  + "\n")
    return out.getvalue()


def render_json(matrix: ResultMatrix, redact: bool = False) -> str:
    rows = build_rows(matrix, redact)
    data = {
        "engagement": matrix.engagement,
        "summary": golden_summary(matrix),
        "credentials": [
            {
                "id": r.cid,
                "username": r.username,
                "secret": r.secret_display,
                "best": r.best.label,
                "reach": [
                    {"host": h, "protocol": p, "result": k.label}
                    for (h, p, k) in r.reach
                ],
            }
            for r in rows
        ],
    }
    return json.dumps(data, indent=2, sort_keys=False)


def render_csv(matrix: ResultMatrix, redact: bool = False) -> str:
    rows = build_rows(matrix, redact)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["username", "secret", "host", "protocol", "result", "best_for_cred"])
    for r in rows:
        if not r.reach:
            w.writerow([r.username, r.secret_display, "", "", "fail", r.best.label])
        for (h, p, k) in r.reach:
            w.writerow([r.username, r.secret_display, h, p, k.label, r.best.label])
    return out.getvalue()


def render_markdown(matrix: ResultMatrix, redact: bool = False) -> str:
    rows = build_rows(matrix, redact)
    summary = golden_summary(matrix)
    out = io.StringIO()
    out.write(f"# Spray results - {matrix.engagement}\n\n")
    out.write(f"- Confirmed credentials: **{summary['total_creds_confirmed']}**\n")
    out.write(f"- Admin footholds: **{len(summary['admin_access'])}** "
              f"(DA: **{len(summary['domain_admin'])}**)\n\n")
    if summary["golden"]:
        out.write("## Golden credentials (work widely)\n\n")
        out.write("| User | Hosts | Best |\n|---|---|---|\n")
        for g in summary["golden"]:
            out.write(f"| {g['cred']} | {g['host_count']} | {g['best']} |\n")
        out.write("\n")
    if summary["admin_access"]:
        out.write("## Admin access\n\n")
        out.write("| User | Host | Protocol | Level |\n|---|---|---|---|\n")
        for a in summary["admin_access"]:
            out.write(f"| {a['username']} | {a['host']} | {a['proto']} | {a['kind']} |\n")
        out.write("\n")
    out.write("## Full matrix\n\n")
    out.write("| User | Secret | Best | Reach |\n|---|---|---|---|\n")
    for r in rows:
        reach = ", ".join(f"{h}/{p}={k.label}" for (h, p, k) in r.reach) or "-"
        out.write(f"| {r.username} | {r.secret_display} | {r.best.label} | {reach} |\n")
    return out.getvalue()


RENDERERS = {
    "table": render_table,
    "json": render_json,
    "csv": render_csv,
    "markdown": render_markdown,
    "md": render_markdown,
}


def write_report(path: str, content: str) -> None:
    """Write a report with owner-only permissions (may contain secrets)."""
    path = os.path.expanduser(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(content)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
