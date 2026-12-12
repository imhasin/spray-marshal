import os

import pytest

from spray_marshal.nxcconfig import NxcEnv, NxcError, validate_workspace_name


def _env(tmp_path):
    return NxcEnv(nxc_path=None, home=tmp_path / ".nxc")


def test_validate_workspace_name():
    assert validate_workspace_name("ctf-01") == "ctf-01"
    for bad in ("", "..", "../etc", "a/b", "a b", "a;b", "x" * 65):
        with pytest.raises(NxcError):
            validate_workspace_name(bad)


def test_use_workspace_sets_and_restores(tmp_path):
    env = _env(tmp_path)
    # seed an existing config with a chosen default
    env.home.mkdir(parents=True)
    env.config_path.write_text("[nxc]\nworkspace = mydefault\n", encoding="utf-8")
    assert env.current_workspace() == "mydefault"
    with env.use_workspace("engage1") as ws:
        assert ws == "engage1"
        assert env.current_workspace() == "engage1"
        assert (env.workspaces_dir / "engage1").is_dir()
    # restored
    assert env.current_workspace() == "mydefault"


def test_config_written_owner_only(tmp_path):
    env = _env(tmp_path)
    with env.use_workspace("e2"):
        pass
    mode = os.stat(env.config_path).st_mode & 0o777
    assert mode == 0o600


def test_pwn3d_label_default_and_custom(tmp_path):
    env = _env(tmp_path)
    assert env.pwn3d_label() == "Pwn3d!"
    env.home.mkdir(parents=True)
    env.config_path.write_text("[nxc]\npwn3d_label = OWNED\n", encoding="utf-8")
    assert env.pwn3d_label() == "OWNED"


def test_wipe_guards(tmp_path):
    env = _env(tmp_path)
    env.ensure_workspace("tozap")
    assert env.workspace_exists("tozap")
    with pytest.raises(NxcError):
        env.wipe_workspace("default")
    env.wipe_workspace("tozap")
    assert not env.workspace_exists("tozap")


def test_list_workspaces(tmp_path):
    env = _env(tmp_path)
    env.ensure_workspace("a")
    env.ensure_workspace("b")
    assert env.list_workspaces() == ["a", "b"]
