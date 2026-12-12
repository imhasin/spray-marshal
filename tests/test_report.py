import json

from spray_marshal.models import (
    AttemptResult,
    AuthMode,
    CredKind,
    ResultKind,
    ResultMatrix,
)
from spray_marshal.report import (
    build_rows,
    golden_summary,
    render_csv,
    render_json,
    render_markdown,
    render_table,
)


def _matrix():
    m = ResultMatrix(engagement="ctf1")
    m.cred_meta["C1"] = {"username": "alice", "secret": "Summer2026!",
                         "kind": CredKind.PASSWORD.value}
    m.cred_meta["C2"] = {"username": "admin", "secret": "P@ss",
                         "kind": CredKind.PASSWORD.value}
    m.record("C1", AttemptResult("10.0.0.1", "smb", "alice", "", ResultKind.DOMAIN_VALID, AuthMode.DOMAIN))
    m.record("C1", AttemptResult("10.0.0.2", "smb", "alice", "", ResultKind.DOMAIN_VALID, AuthMode.DOMAIN))
    m.record("C2", AttemptResult("10.0.0.1", "smb", "admin", "", ResultKind.DOMAIN_ADMIN, AuthMode.DOMAIN))
    return m


def test_build_rows_sorted_best_first():
    rows = build_rows(_matrix())
    assert rows[0].username == "admin"  # DA ranks above domain-valid
    assert rows[0].best is ResultKind.DOMAIN_ADMIN


def test_golden_summary():
    s = golden_summary(_matrix())
    assert s["total_creds_confirmed"] == 2
    assert s["domain_admin"][0]["username"] == "admin"
    # alice works on 2 hosts -> appears golden
    assert any(g["cred"] == "alice" and g["host_count"] == 2 for g in s["golden"])


def test_render_json_roundtrips():
    data = json.loads(render_json(_matrix()))
    assert data["engagement"] == "ctf1"
    assert len(data["credentials"]) == 2


def test_render_csv_has_rows():
    out = render_csv(_matrix())
    assert "username,secret,host,protocol,result,best_for_cred" in out
    assert "alice" in out and "DA" in out


def test_render_table_and_md():
    assert "Engagement: ctf1" in render_table(_matrix())
    assert "# Spray results" in render_markdown(_matrix())


def test_redaction_hides_secret():
    out = render_json(_matrix(), redact=True)
    assert "Summer2026!" not in out
    assert "pw[len=" in out
