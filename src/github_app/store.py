"""SQLite storage for server mode, with bot private keys encrypted at rest.

Keys are sealed with AES-256-GCM. The associated data binds each ciphertext to its
table, row, and key version, so it cannot be moved or relabeled.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_BYTES = 32
_NONCE_BYTES = 12
SESSION_SECONDS = 12 * 3600
INVITATION_SECONDS = 7 * 24 * 3600

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    key_version INTEGER NOT NULL,
    key_check BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    github_id INTEGER NOT NULL UNIQUE,
    login TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    github_id INTEGER NOT NULL,
    login TEXT NOT NULL,
    is_admin INTEGER NOT NULL,
    inviter_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS bots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users,
    app_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    installation_id TEXT,
    git_name TEXT,
    git_email TEXT,
    policy TEXT NOT NULL,
    private_key BLOB NOT NULL,
    key_version INTEGER NOT NULL,
    agreed_by INTEGER REFERENCES users,
    agreed_at INTEGER,
    agreement_version TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS shares (
    user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    bot_id INTEGER NOT NULL REFERENCES bots ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('manage', 'use')),
    repositories TEXT NOT NULL,
    agreed_at INTEGER,
    agreement_version TEXT,
    PRIMARY KEY (user_id, bot_id)
) STRICT;
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    bot_id INTEGER NOT NULL REFERENCES bots ON DELETE CASCADE,
    label TEXT NOT NULL,
    repositories TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER
) STRICT;
CREATE TABLE IF NOT EXISTS registrations (
    state_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    manifest TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user_id INTEGER,
    token_label TEXT,
    action TEXT NOT NULL,
    bot TEXT,
    repository TEXT,
    refs TEXT,
    outcome TEXT NOT NULL
) STRICT;
"""


class StoreError(Exception):
    """The store could not be opened, read, or written."""


def load_master_key(path: str | os.PathLike[str]) -> bytes:
    """Read the master key file: 32 random bytes in Base64."""
    try:
        key = base64.b64decode(Path(path).read_bytes().strip(), validate=True)
    except OSError as exc:
        raise StoreError(f"github-app: cannot read master key file ({exc.strerror})") from exc
    except binascii.Error as exc:
        raise StoreError("github-app: master key file is not valid Base64") from exc
    _check_key_length(key)
    return key


def _check_key_length(key: bytes) -> None:
    if len(key) != _KEY_BYTES:
        raise StoreError(f"github-app: master key must be {_KEY_BYTES} bytes")


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _associated_data(table: str, row_id: int, version: int) -> bytes:
    return f"{table}:{row_id}:{version}".encode("ascii")


def _seal(key: bytes, plaintext: bytes, table: str, row_id: int, version: int) -> bytes:
    nonce = os.urandom(_NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, _associated_data(table, row_id, version))


def _open(key: bytes, sealed: bytes, table: str, row_id: int, version: int) -> bytes:
    nonce, ciphertext = sealed[:_NONCE_BYTES], sealed[_NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _associated_data(table, row_id, version))
    except (InvalidTag, ValueError) as exc:
        raise StoreError(f"github-app: cannot decrypt {table} row {row_id}") from exc


class Store:
    """One SQLite database, opened with the master key that seals it."""

    def __init__(self, path: str | os.PathLike[str], master_key: bytes) -> None:
        _check_key_length(master_key)
        self._key = master_key
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys = ON")
            self.db.executescript(_SCHEMA)
            with self.transaction():
                if self.db.execute("SELECT 1 FROM meta").fetchone() is None:
                    check = _seal(master_key, b"", "meta", 1, 1)
                    self.db.execute("INSERT INTO meta VALUES (1, 1, ?)", (check,))
                self._key_version()
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Hold the write lock, then commit, or roll back on any error."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _key_version(self) -> int:
        """Return the current key version, refusing a key the database no longer uses."""
        version, check = self.db.execute("SELECT key_version, key_check FROM meta").fetchone()
        try:
            _open(self._key, check, "meta", 1, version)
        except StoreError as exc:
            raise StoreError("github-app: master key does not match this database") from exc
        return version

    def add_bot(
        self,
        *,
        owner_id: int,
        app_id: str,
        slug: str,
        private_key: bytes,
        policy: Mapping[str, Any],
    ) -> int:
        """Store a new, inactive bot and return its ID."""
        with self.transaction():
            version = self._key_version()
            # The row ID is part of the associated data, so it must exist before sealing.
            row_id = self.db.execute(
                "INSERT INTO bots (owner_id, app_id, slug, policy, private_key, key_version)"
                " VALUES (?, ?, ?, ?, x'', ?)",
                (owner_id, app_id, slug, json.dumps(dict(policy)), version),
            ).lastrowid
            self.db.execute(
                "UPDATE bots SET private_key = ? WHERE id = ?",
                (_seal(self._key, private_key, "bots", row_id, version), row_id),
            )
        return row_id

    def bot_private_key(self, bot_id: int) -> bytes:
        row = self.db.execute(
            "SELECT private_key, key_version FROM bots WHERE id = ?", (bot_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"github-app: unknown bot {bot_id}")
        return _open(self._key, row[0], "bots", bot_id, row[1])

    def rotate_key(self, new_key: bytes) -> None:
        """Re-encrypt every private key with `new_key`, all rows or none."""
        _check_key_length(new_key)
        with self.transaction():
            version = self._key_version() + 1
            rows = self.db.execute("SELECT id, private_key, key_version FROM bots").fetchall()
            for row_id, sealed, old_version in rows:
                plaintext = _open(self._key, sealed, "bots", row_id, old_version)
                self.db.execute(
                    "UPDATE bots SET private_key = ?, key_version = ? WHERE id = ?",
                    (_seal(new_key, plaintext, "bots", row_id, version), version, row_id),
                )
            self.db.execute(
                "UPDATE meta SET key_version = ?, key_check = ?",
                (version, _seal(new_key, b"", "meta", 1, version)),
            )
        self._key = new_key

    def has_admin(self) -> bool:
        return self.db.execute("SELECT 1 FROM users WHERE is_admin").fetchone() is not None

    def add_user(self, github_id: int, login: str, *, is_admin: bool = False) -> int:
        """Add a user, or re-enable and update the one with this GitHub ID."""
        return self.db.execute(
            "INSERT INTO users (github_id, login, is_admin, created_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT (github_id) DO UPDATE"
            " SET login = excluded.login, is_admin = excluded.is_admin, disabled = 0"
            " RETURNING id",
            (github_id, login, is_admin, int(time.time())),
        ).fetchone()[0]

    def user_by_github_id(self, github_id: int) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM users WHERE github_id = ?", (github_id,)).fetchone()

    def disable_user(self, user_id: int) -> None:
        with self.transaction():
            self.db.execute("UPDATE users SET disabled = 1 WHERE id = ?", (user_id,))
            self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def create_session(self, user_id: int) -> str:
        """Return a new session token. Only its hash is stored."""
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        self.db.execute(
            "INSERT INTO sessions VALUES (?, ?, ?)",
            (_digest(token), user_id, now + SESSION_SECONDS),
        )
        return token

    def session_user(self, token: str) -> sqlite3.Row | None:
        """Return the enabled user of a live session."""
        return self.db.execute(
            "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id"
            " WHERE id_hash = ? AND expires_at > ? AND NOT disabled",
            (_digest(token), int(time.time())),
        ).fetchone()

    def delete_session(self, token: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE id_hash = ?", (_digest(token),))

    def create_invitation(
        self, *, github_id: int, login: str, is_admin: bool, inviter_id: int
    ) -> str:
        """Replace any invitation for this account and return the new link code."""
        code = secrets.token_urlsafe(32)
        with self.transaction():
            self.db.execute("DELETE FROM invitations WHERE github_id = ?", (github_id,))
            self.db.execute(
                "INSERT INTO invitations"
                " (github_id, login, is_admin, inviter_id, code_hash, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    github_id,
                    login,
                    is_admin,
                    inviter_id,
                    _digest(code),
                    int(time.time()) + INVITATION_SECONDS,
                ),
            )
        return code

    def invitation(self, code: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM invitations WHERE code_hash = ? AND expires_at > ?",
            (_digest(code), int(time.time())),
        ).fetchone()

    def accept_invitation(self, code: str, github_id: int, login: str) -> int | None:
        """Turn a live invitation into a user, only for the invited account. Single use."""
        with self.transaction():
            invitation = self.invitation(code)
            if invitation is None or invitation["github_id"] != github_id:
                return None
            self.db.execute("DELETE FROM invitations WHERE id = ?", (invitation["id"],))
            return self.add_user(github_id, login, is_admin=bool(invitation["is_admin"]))

    def list_users(self) -> list[sqlite3.Row]:
        """Users, then accounts with a live invitation and no active user."""
        return self.db.execute(
            "SELECT users.id, login, is_admin, COUNT(bots.id) AS bots,"
            " CASE WHEN disabled THEN 'Disabled' ELSE 'Active' END AS status"
            " FROM users LEFT JOIN bots ON bots.owner_id = users.id"
            " WHERE github_id NOT IN"
            " (SELECT github_id FROM invitations WHERE expires_at > :now)"
            " GROUP BY users.id"
            " UNION ALL"
            " SELECT NULL, login, is_admin, 0, 'Invited' FROM invitations WHERE expires_at > :now"
            " ORDER BY login COLLATE NOCASE",
            {"now": int(time.time())},
        ).fetchall()
