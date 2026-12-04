from spray_marshal.models import AuthMode, ResultKind
from spray_marshal.nxcconfig import NxcEnv
from spray_marshal.runner import RunSpec, build_argv, parse_attempts


class _Env(NxcEnv):
    def __init__(self):
        self._nxc_path = "/usr/bin/nxc"

    @property
    def nxc_path(self):
        return self._nxc_path


def test_build_argv_is_arglist_with_files_only():
    env = _Env()
    spec = RunSpec(protocol="smb", target="10.0.0.1", users_file="/t/u",
                   passwords_file="/t/p", local_auth=True, no_bruteforce=True,
                   threads=1)
    argv = build_argv(env, spec)
    assert argv[0:3] == ["/usr/bin/nxc", "smb", "10.0.0.1"]
    assert "-u" in argv and "/t/u" in argv
    assert "-p" in argv and "/t/p" in argv
    assert "--local-auth" in argv
    assert "--no-bruteforce" in argv
    # no secret value ever appears on argv (only file paths)
    assert all(not a.startswith("$") for a in argv)


def test_parse_domain_valid_and_da():
    out = (
        "SMB  10.0.0.1  445  DC01  [-] CORP\\bob:pw STATUS_LOGON_FAILURE\n"
        "SMB  10.0.0.1  445  DC01  [+] CORP\\alice:pw\n"
        "SMB  10.0.0.1  445  DC01  [+] CORP\\admin:pw (Pwn3d!)\n"
    )
    res = parse_attempts(out, protocol="smb", host="10.0.0.1",
                         auth_mode=AuthMode.DOMAIN, pwn3d_label="Pwn3d!",
                         host_is_dc=True)
    by_user = {r.username: r.kind for r in res}
    assert by_user["bob"] is ResultKind.FAIL
    assert by_user["alice"] is ResultKind.DOMAIN_VALID
    assert by_user["admin"] is ResultKind.DOMAIN_ADMIN


def test_parse_local_admin():
    out = "SMB  10.0.0.2  445  WS01  [+] WS01\\Administrator:pw (Pwn3d!)\n"
    res = parse_attempts(out, protocol="smb", host="10.0.0.2",
                         auth_mode=AuthMode.LOCAL, pwn3d_label="Pwn3d!",
                         host_is_dc=False)
    assert res[0].kind is ResultKind.LOCAL_ADMIN


def test_parse_pwn_on_non_dc_domain_is_host_admin():
    out = "SMB  10.0.0.3  445  WS02  [+] CORP\\alice:pw (Pwn3d!)\n"
    res = parse_attempts(out, protocol="smb", host="10.0.0.3",
                         auth_mode=AuthMode.DOMAIN, pwn3d_label="Pwn3d!",
                         host_is_dc=False)
    # admin on a member server via a domain cred: host-admin (lateral), not DA
    assert res[0].kind is ResultKind.HOST_ADMIN
    assert res[0].kind.is_admin


def test_parse_lockout_flag():
    out = "SMB  10.0.0.1  445  DC01  [-] CORP\\carol:pw STATUS_ACCOUNT_LOCKED_OUT\n"
    res = parse_attempts(out, protocol="smb", host="10.0.0.1",
                         auth_mode=AuthMode.DOMAIN, pwn3d_label="Pwn3d!",
                         host_is_dc=True)
    assert res[0].locked_out


def test_custom_pwn3d_label():
    out = "SMB  10.0.0.2  445  WS01  [+] WS01\\Administrator:pw CUSTOMPWN\n"
    res = parse_attempts(out, protocol="smb", host="10.0.0.2",
                         auth_mode=AuthMode.LOCAL, pwn3d_label="CUSTOMPWN",
                         host_is_dc=False)
    assert res[0].kind is ResultKind.LOCAL_ADMIN
