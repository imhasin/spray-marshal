import json
import os
import stat

import pytest

from spray_marshal.creds import CredSet
from spray_marshal.models import Credential, CredKind, ResultKind, Target
from spray_marshal.nxcconfig import NxcEnv
from spray_marshal.spray import SprayManager, SprayOptions

FAKE = os.path.join(os.path.dirname(__file__), "fake_nxc.py")


@pytest.fixture
def fake_env(tmp_path):
    os.chmod(FAKE, os.stat(FAKE).st_mode | stat.S_IEXEC | stat.S_IXGRP)
    return NxcEnv(nxc_path=FAKE, home=tmp_path / ".nxc")


def _spec(tmp_path, data):
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    os.environ["FAKE_NXC_SPEC"] = str(p)
    return str(p)


def _targets():
    return {
        "10.0.0.1": Target("10.0.0.1", frozenset({"smb", "ldap"}), is_dc=True),
        "10.0.0.2": Target("10.0.0.2", frozenset({"smb", "winrm"})),
    }


def test_domain_pass_classifies_and_expands(tmp_path, fake_env, monkeypatch):
    _spec(tmp_path, {
        "pass_pol": "Account Lockout Threshold: 5\nReset Account Lockout Counter: 30 minutes\n",
        "valid": [
            ["smb", "10.0.0.1", "alice", "Summer2026!"],      # domain-valid on DC
            ["smb", "10.0.0.1", "admin", "Summer2026!", True],  # DA on DC
            ["smb", "10.0.0.2", "alice", "Summer2026!"],      # expansion
            ["winrm", "10.0.0.2", "alice", "Summer2026!"],    # expansion
        ],
    })
    creds = CredSet(users=["alice", "bob", "admin"],
                    passwords=["Summer2026!", "Winter2026!"],
                    hashes=[],
                    pairs=[Credential("Pass123", CredKind.PASSWORD, "svc", True)])
    sleeps = []
    opts = SprayOptions(engagement="ctf1", threads=1)
    mgr = SprayManager(fake_env, _targets(), creds, opts,
                       sleep=lambda s: sleeps.append(s))
    matrix = mgr.run()

    # alice recognised as domain-valid and expanded across hosts/protocols
    alice = next(cid for cid, m in matrix.cred_meta.items()
                 if m["username"] == "alice" and m["secret"] == "Summer2026!")
    reach = {(h, p): c.kind for h, ps in matrix.cells[alice].items()
             for p, c in ps.items()}
    assert reach[("10.0.0.1", "smb")] is ResultKind.DOMAIN_VALID
    assert reach[("10.0.0.2", "winrm")] is ResultKind.DOMAIN_VALID

    # admin flagged DA on the DC
    admin = next(cid for cid, m in matrix.cred_meta.items()
                 if m["username"] == "admin")
    assert matrix.cells[admin]["10.0.0.1"]["smb"].kind is ResultKind.DOMAIN_ADMIN


def test_lockout_safe_pacing_waits_between_batches(tmp_path, fake_env):
    _spec(tmp_path, {"pass_pol": "Account Lockout Threshold: 3\n"
                     "Reset Account Lockout Counter: 15 minutes\n", "valid": []})
    creds = CredSet(users=["alice"], passwords=["p1", "p2", "p3", "p4"], hashes=[],
                    pairs=[Credential("x", CredKind.PASSWORD, "svc", True)])
    sleeps = []
    opts = SprayOptions(engagement="ctf2")
    mgr = SprayManager(fake_env, _targets(), creds, opts,
                       sleep=lambda s: sleeps.append(s))
    mgr.run()
    # threshold 3 - margin 2 = 1 attempt/window -> a wait before each extra pw
    assert mgr.plan.attempts_per_window == 1
    assert len(sleeps) >= 1
    assert all(s == 15 * 60 + 60 for s in sleeps)


def test_fail_closed_without_known_pair(tmp_path, fake_env):
    _spec(tmp_path, {"valid": []})
    creds = CredSet(users=["alice"], passwords=["p1", "p2"], hashes=[], pairs=[])
    opts = SprayOptions(engagement="ctf3")
    mgr = SprayManager(fake_env, _targets(), creds, opts, sleep=lambda s: None)
    mgr.run()
    assert mgr.plan.fail_closed
    assert mgr.plan.attempts_per_window == 1


def test_stop_on_lockout(tmp_path, fake_env):
    _spec(tmp_path, {
        "pass_pol": "Account Lockout Threshold: 5\n",
        "lockout": [["10.0.0.1", "alice"]],
        "valid": [],
    })
    creds = CredSet(users=["alice"], passwords=["p1", "p2", "p3"], hashes=[],
                    pairs=[Credential("x", CredKind.PASSWORD, "svc", True)])
    opts = SprayOptions(engagement="ctf4", assume_no_lockout=False)
    mgr = SprayManager(fake_env, _targets(), creds, opts, sleep=lambda s: None)
    mgr.run()
    assert mgr.lockout_tripped


def test_local_pass_independent(tmp_path, fake_env):
    _spec(tmp_path, {
        "valid": [["smb", "10.0.0.2", "Administrator", "Winter2026!", True]],
    })
    creds = CredSet(users=["alice"], passwords=["Winter2026!"], hashes=[], pairs=[])
    opts = SprayOptions(engagement="ctf5", local_only=True, local_auth=True)
    mgr = SprayManager(fake_env, _targets(), creds, opts, sleep=lambda s: None)
    matrix = mgr.run()
    admin = next(cid for cid, m in matrix.cred_meta.items()
                 if m["username"] == "Administrator")
    assert matrix.cells[admin]["10.0.0.2"]["smb"].kind is ResultKind.LOCAL_ADMIN


def test_workspace_restored_after_run(tmp_path, fake_env):
    _spec(tmp_path, {"valid": []})
    fake_env.home.mkdir(parents=True)
    fake_env.config_path.write_text("[nxc]\nworkspace = base\n", encoding="utf-8")
    creds = CredSet(users=["a"], passwords=["p"], hashes=[],
                    pairs=[Credential("x", CredKind.PASSWORD, "svc", True)])
    mgr = SprayManager(fake_env, _targets(),
                       creds, SprayOptions(engagement="ctf6"),
                       sleep=lambda s: None)
    mgr.run()
    assert fake_env.current_workspace() == "base"
