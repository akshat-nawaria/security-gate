"""Feature 15: accounts and sessions for the website.

Design: features/15-dashboard-login.md §5.
- Passwords: scrypt (standard library), a random 16-byte salt per user, compared in constant time.
- Sessions: a random 32-byte token in an HttpOnly cookie; only its SHA-256 is stored, so a copy of the database
  can't be used to log in. A new token at every login; logging out deletes it.
- Login and sign-up attempts are limited per client address, and an unknown email costs the same work as a wrong
  password, so the answer time doesn't reveal which emails have accounts.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

SESSION_DAYS = 7
MIN_PASSWORD = 10
MAX_PASSWORD = 200
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
_DUMMY_SALT = b"\x00" * 16


class AuthError(Exception):
    """Shown to the user as is (HTTP 400/401)."""


class TooManyTries(Exception):
    """HTTP 429."""


@dataclass(frozen=True)
class User:
    id: str
    email: str
    created: float


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, maxmem=64 * 2**20, **_SCRYPT)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalise_email(email: str) -> str:
    return email.strip().lower()


class Accounts:
    def __init__(self, path: Path, tries_per_window: int = 10, window: float = 600.0) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, salt BLOB NOT NULL, hash BLOB NOT NULL,
                created REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
        """)
        self._db.commit()
        self.tries_per_window = tries_per_window
        self.window = window
        self._tries: dict[str, deque[float]] = defaultdict(deque)
        self._tries_lock = threading.Lock()

    # ------------------------------------------------------------------ rate limit
    def _count_try(self, ip: str) -> None:
        now = time.monotonic()
        with self._tries_lock:
            q = self._tries[ip]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.tries_per_window:
                wait = int(self.window - (now - q[0])) + 1
                raise TooManyTries(f"Too many attempts from your address: try again in {wait} s.")
            q.append(now)

    # ------------------------------------------------------------------ accounts
    def sign_up(self, ip: str, email: str, password: str) -> User:
        self._count_try(ip)
        email = normalise_email(email)
        if not _EMAIL.match(email) or len(email) > 254:
            raise AuthError("Enter a valid email address.")
        if len(password) < MIN_PASSWORD:
            raise AuthError(f"Use a password of at least {MIN_PASSWORD} characters.")
        if len(password) > MAX_PASSWORD:
            raise AuthError(f"Use a password of at most {MAX_PASSWORD} characters.")
        if password.strip().lower() == email or password.strip().lower() == email.split("@")[0]:
            raise AuthError("Don't use your email address as your password.")
        salt = secrets.token_bytes(16)
        digest = _hash_password(password, salt)
        user = User(uuid.uuid4().hex, email, time.time())
        try:
            with self._lock:
                self._db.execute("INSERT INTO users (id, email, salt, hash, created) VALUES (?,?,?,?,?)",
                                 (user.id, email, salt, digest, user.created))
                self._db.commit()
        except sqlite3.IntegrityError:
            raise AuthError("An account with this email already exists. Log in instead.") from None
        return user

    def check_password(self, ip: str, email: str, password: str) -> User:
        self._count_try(ip)
        email = normalise_email(email)
        with self._lock:
            row = self._db.execute("SELECT id, email, salt, hash, created FROM users WHERE email=?",
                                   (email,)).fetchone()
        if row is None or len(password) > MAX_PASSWORD:
            _hash_password(password[:MAX_PASSWORD], _DUMMY_SALT)  # same work as a real check
            raise AuthError("Email or password is wrong.")
        uid, mail, salt, digest, created = row
        if not hmac.compare_digest(_hash_password(password, salt), digest):
            raise AuthError("Email or password is wrong.")
        return User(uid, mail, created)

    # ------------------------------------------------------------------ sessions
    def new_session(self, user: User) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE expires < ?", (now,))
            self._db.execute("INSERT INTO sessions (token_hash, user_id, created, expires) VALUES (?,?,?,?)",
                             (_token_hash(token), user.id, now, now + SESSION_DAYS * 86400))
            self._db.commit()
        return token

    def user_for(self, token: str | None) -> User | None:
        if not token or len(token) > 100:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT u.id, u.email, u.created, s.expires FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash=?", (_token_hash(token),)).fetchone()
        if row is None or row[3] < time.time():
            return None
        return User(row[0], row[1], row[2])

    def end_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))
            self._db.commit()
