import base64
import sqlite3
from contextlib import closing

import pytest

from github_app.store import Store, StoreError, load_master_key

KEY = bytes(range(32))
NEW_KEY = bytes(range(32, 64))
PEM = b"-----BEGIN TEST KEY-----\nnot a real key\n"


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "server.db"


@pytest.fixture
def store(db_path):
    with closing(Store(db_path, KEY)) as opened:
        opened.db.execute("INSERT INTO users (github_id, login, created_at) VALUES (1, 'o', 0)")
        yield opened


def _add_bot(store, private_key=PEM, owner_id=1):
    return store.add_bot(
        owner_id=owner_id, app_id="42", slug="demo", private_key=private_key, policy={}
    )


def _sealed(store, bot_id):
    return store.db.execute("SELECT private_key FROM bots WHERE id = ?", (bot_id,)).fetchone()[0]


def _overwrite(store, bot_id, column, value):
    store.db.execute(f"UPDATE bots SET {column} = ? WHERE id = ?", (value, bot_id))


def test_private_key_is_encrypted_and_survives_reopening(store, db_path):
    bot_id = _add_bot(store)
    assert PEM not in _sealed(store, bot_id)
    with closing(Store(db_path, KEY)) as reopened:
        assert reopened.bot_private_key(bot_id) == PEM


def test_equal_keys_get_different_ciphertexts(store):
    first, second = _add_bot(store), _add_bot(store)
    assert _sealed(store, first) != _sealed(store, second)


@pytest.mark.parametrize("damage", [lambda s: s[:-1] + bytes([s[-1] ^ 1]), lambda s: s[:5]])
def test_tampered_ciphertext_fails(store, damage):
    bot_id = _add_bot(store)
    _overwrite(store, bot_id, "private_key", damage(_sealed(store, bot_id)))
    with pytest.raises(StoreError, match="cannot decrypt"):
        store.bot_private_key(bot_id)


def test_swapped_ciphertexts_fail(store):
    first, second = _add_bot(store, b"first"), _add_bot(store, b"second")
    one, two = _sealed(store, first), _sealed(store, second)
    _overwrite(store, first, "private_key", two)
    _overwrite(store, second, "private_key", one)
    for bot_id in (first, second):
        with pytest.raises(StoreError, match="cannot decrypt"):
            store.bot_private_key(bot_id)


def test_relabeled_key_version_fails(store):
    bot_id = _add_bot(store)
    _overwrite(store, bot_id, "key_version", 2)
    with pytest.raises(StoreError, match="cannot decrypt"):
        store.bot_private_key(bot_id)


def test_wrong_key_cannot_open_the_database(store, db_path):
    _add_bot(store)
    with pytest.raises(StoreError, match="does not match"):
        Store(db_path, NEW_KEY)


def test_rotation_reencrypts_every_bot(store, db_path):
    bots = {_add_bot(store, b"first"): b"first", _add_bot(store, b"second"): b"second"}
    before = {bot_id: _sealed(store, bot_id) for bot_id in bots}

    store.rotate_key(NEW_KEY)

    later = _add_bot(store, b"later")
    with pytest.raises(StoreError, match="does not match"):
        Store(db_path, KEY)
    with closing(Store(db_path, NEW_KEY)) as reopened:
        for bot_id, plaintext in {**bots, later: b"later"}.items():
            assert reopened.bot_private_key(bot_id) == plaintext
    assert all(_sealed(store, bot_id) != before[bot_id] for bot_id in bots)


def test_failed_rotation_changes_nothing(store):
    good, bad = _add_bot(store), _add_bot(store)
    _overwrite(store, bad, "private_key", b"garbage")
    before = _sealed(store, good)

    with pytest.raises(StoreError, match="cannot decrypt"):
        store.rotate_key(NEW_KEY)

    assert _sealed(store, good) == before
    assert store.bot_private_key(good) == PEM


def test_stale_key_cannot_write_after_rotation(store, db_path):
    with closing(Store(db_path, KEY)) as other:
        other.rotate_key(NEW_KEY)
    with pytest.raises(StoreError, match="does not match"):
        _add_bot(store)
    assert store.db.execute("SELECT COUNT(*) FROM bots").fetchone()[0] == 0


def test_unknown_bot_and_owner_are_rejected(store):
    with pytest.raises(StoreError, match="unknown bot"):
        store.bot_private_key(99)
    with pytest.raises(sqlite3.IntegrityError):
        _add_bot(store, owner_id=99)


def test_short_keys_are_rejected(store, db_path):
    with pytest.raises(StoreError, match="32 bytes"):
        Store(db_path, b"short")
    with pytest.raises(StoreError, match="32 bytes"):
        store.rotate_key(b"short")


def test_load_master_key(tmp_path):
    path = tmp_path / "master.key"
    path.write_bytes(base64.b64encode(KEY) + b"\n")
    assert load_master_key(path) == KEY


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "cannot read"),
        (b"not base64!", "not valid Base64"),
        (base64.b64encode(b"short"), "32 bytes"),
    ],
)
def test_load_master_key_rejects_bad_files(tmp_path, content, message):
    path = tmp_path / "master.key"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(StoreError, match=message):
        load_master_key(path)
