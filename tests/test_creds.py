import os

import pytest

from spray_marshal.creds import (
    CredError,
    SecretStore,
    classify_secret,
    load_hashes,
    load_mixed,
    load_pairs,
    load_passwords,
    load_users,
)
from spray_marshal.models import CredKind


def _w(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_classify_secret():
    assert classify_secret("a" * 32) is CredKind.HASH
    assert classify_secret("a" * 32 + ":" + "b" * 32) is CredKind.HASH
    assert classify_secret("Summer2026!") is CredKind.PASSWORD


def test_load_users_rejects_bad(tmp_path):
    good = _w(tmp_path, "u.txt", "alice\nbob\n# comment\nalice\n")
    assert load_users(good) == ["alice", "bob"]
    bad = _w(tmp_path, "b.txt", "has space\n")
    with pytest.raises(CredError):
        load_users(bad)


def test_load_hashes_validates(tmp_path):
    ok = _w(tmp_path, "h.txt", "a" * 32 + "\n")
    assert load_hashes(ok) == ["a" * 32]
    bad = _w(tmp_path, "h2.txt", "nothex\n")
    with pytest.raises(CredError):
        load_hashes(bad)


def test_load_pairs_splits_once(tmp_path):
    p = _w(tmp_path, "p.txt", "alice:p@ss:word\nbob:" + "a" * 32 + "\n")
    pairs = load_pairs(p)
    assert pairs[0].username == "alice"
    assert pairs[0].secret == "p@ss:word"
    assert pairs[0].kind is CredKind.PASSWORD
    assert pairs[1].kind is CredKind.HASH


def test_load_mixed(tmp_path):
    text = "Summer2026!\n" + "a" * 32 + "\nalice:Winter2026\n"
    cs = load_mixed(_w(tmp_path, "m.txt", text))
    assert cs.passwords == ["Summer2026!"]
    assert cs.hashes == ["a" * 32]
    assert cs.pairs[0].username == "alice"


def test_file_size_bound(tmp_path, monkeypatch):
    import spray_marshal.creds as c
    monkeypatch.setattr(c, "MAX_FILE_BYTES", 4)
    big = _w(tmp_path, "big.txt", "abcdefghij\n")
    with pytest.raises(CredError):
        load_passwords(big)


def test_secret_store_perms(tmp_path):
    with SecretStore() as store:
        path = store.write_lines(["alice", "bob"], "u")
        assert os.path.isfile(path)
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600
        dmode = os.stat(os.path.dirname(path)).st_mode & 0o777
        assert dmode == 0o700
    assert not os.path.exists(path)
