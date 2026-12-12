import json
import os
import stat

import pytest

from spray_marshal.cli import main

FAKE = os.path.join(os.path.dirname(__file__), "fake_nxc.py")


@pytest.fixture(autouse=True)
def _nxc_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    os.makedirs(tmp_path / "home", exist_ok=True)
    os.chmod(FAKE, os.stat(FAKE).st_mode | stat.S_IEXEC)


def _files(tmp_path):
    (tmp_path / "targets.txt").write_text("10.0.0.1 smb,ldap dc\n10.0.0.2 smb\n")
    (tmp_path / "users.txt").write_text("alice\nbob\n")
    (tmp_path / "pass.txt").write_text("Summer2026!\n")
    (tmp_path / "pairs.txt").write_text("svc:Pass123\n")
    return tmp_path


def test_dry_run_contacts_nothing(tmp_path, capsys):
    _files(tmp_path)
    rc = main(["run", "-e", "ctf", "--targets", str(tmp_path / "targets.txt"),
               "--users", str(tmp_path / "users.txt"),
               "--passwords", str(tmp_path / "pass.txt"), "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "dry run - no hosts contacted" in out
    assert "Domain spray target  : 10.0.0.1" in out


def test_run_end_to_end_json(tmp_path, capsys, monkeypatch):
    _files(tmp_path)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({
        "pass_pol": "Account Lockout Threshold: 5\nReset Account Lockout Counter: 30 minutes\n",
        "valid": [["smb", "10.0.0.1", "alice", "Summer2026!"],
                  ["smb", "10.0.0.2", "alice", "Summer2026!"]],
    }))
    monkeypatch.setenv("FAKE_NXC_SPEC", str(spec))
    rc = main(["run", "-e", "ctf", "--nxc-path", FAKE,
               "--targets", str(tmp_path / "targets.txt"),
               "--users", str(tmp_path / "users.txt"),
               "--passwords", str(tmp_path / "pass.txt"),
               "--pairs", str(tmp_path / "pairs.txt"),
               "--format", "json", "-q"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    users = {c["username"] for c in data["credentials"]}
    assert "alice" in users


def test_run_report_file_is_owner_only(tmp_path, monkeypatch):
    _files(tmp_path)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"pass_pol": "Account Lockout Threshold: 0\n",
                                "valid": []}))
    monkeypatch.setenv("FAKE_NXC_SPEC", str(spec))
    outfile = tmp_path / "report.md"
    rc = main(["run", "-e", "ctf", "--nxc-path", FAKE,
               "--targets", str(tmp_path / "targets.txt"),
               "--users", str(tmp_path / "users.txt"),
               "--passwords", str(tmp_path / "pass.txt"),
               "--pairs", str(tmp_path / "pairs.txt"),
               "--assume-no-lockout",
               "--format", "markdown", "--output", str(outfile), "-q"])
    assert rc == 0
    assert (os.stat(outfile).st_mode & 0o777) == 0o600


def test_workspace_list_and_create(tmp_path, capsys):
    main(["workspace", "create", "demo"])
    rc = main(["workspace", "list"])
    assert rc == 0
    assert "demo" in capsys.readouterr().out


def test_no_creds_errors(tmp_path):
    _files(tmp_path)
    rc = main(["run", "-e", "ctf", "--targets", str(tmp_path / "targets.txt")])
    assert rc == 2


def test_workspace_wipe_needs_confirm(tmp_path, capsys):
    main(["workspace", "create", "zap"])
    rc = main(["workspace", "wipe", "zap"])
    assert rc == 2  # needs --yes
    rc = main(["workspace", "wipe", "zap", "--yes"])
    assert rc == 0
