"""Attempt-limited login logic, independent of Flask.

Two layers are modelled here:

1. Per-account throttle (``AttemptLimiter``): counts consecutive wrong passwords
   for a username, locks the account for an increasing cool-down period, and
   clears everything on a successful login. State lives in SQLite so a restart
   does not hand an attacker a fresh set of attempts.
2. Per-IP throttle (``IpThrottle``): a sliding window that stops one client from
   cycling through many usernames.

Password storage uses PBKDF2-HMAC-SHA256 with a per-user random salt and a
constant-time comparison. Unknown usernames are still hashed against a dummy
hash so the response time does not reveal whether an account exists.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

PBKDF2_ITERATIONS = 200_000


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS, salt: str | None = None) -> str:
    """Return ``pbkdf2_sha256$iterations$salt$digest`` for a password."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check of a password against a stored hash string."""
    try:
        algo, iterations, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        )
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(digest.hex(), expected)


# Verified against for usernames that do not exist, so both paths cost the same.
DUMMY_HASH = hash_password(secrets.token_hex(16))


# --------------------------------------------------------------------------- #
# Policy and results
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Policy:
    max_attempts: int = 5        # wrong passwords before the first lock
    base_lockout: float = 30.0   # seconds locked after the max_attempts-th failure
    max_lockout: float = 900.0   # ceiling for the doubling cool-down


@dataclass(frozen=True)
class Outcome:
    ok: bool
    reason: str                  # "ok" | "invalid_credentials" | "locked"
    attempts_left: int
    retry_after: float           # seconds until the next attempt is allowed
    locked_until: float          # epoch seconds, 0 when not locked
    lock_level: int              # 0 = never locked, 1 = first lock, 2 = ...


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_state (
    username     TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    locked_until REAL    NOT NULL DEFAULT 0,
    lock_level   INTEGER NOT NULL DEFAULT 0,
    last_failure REAL    NOT NULL DEFAULT 0
);
"""


class AttemptLimiter:
    """Per-username failure counter with escalating temporary lockout."""

    def __init__(self, db_path: str = ":memory:", policy: Policy | None = None):
        self.policy = policy or Policy()
        self._lock = threading.Lock()
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._db.commit()

    # -- accounts ---------------------------------------------------------- #
    def add_user(self, username: str, password: str, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._db.execute(
                "INSERT INTO accounts (username, password_hash, created_at) VALUES (?, ?, ?)"
                " ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
                (username.strip().lower(), hash_password(password), now),
            )
            self._db.commit()

    def user_exists(self, username: str) -> bool:
        with self._lock:
            return self._account(username) is not None

    def reset(self, username: str) -> None:
        """Clear failures and the lock for one username."""
        with self._lock:
            self._db.execute("DELETE FROM login_state WHERE username = ?", (username.strip().lower(),))
            self._db.commit()

    def reset_all(self) -> None:
        with self._lock:
            self._db.execute("DELETE FROM login_state")
            self._db.commit()

    # -- login ------------------------------------------------------------- #
    def authenticate(self, username: str, password: str, *, now: float | None = None) -> Outcome:
        now = time.time() if now is None else now
        username = (username or "").strip().lower()
        policy = self.policy

        if not username:
            return Outcome(False, "invalid_credentials", policy.max_attempts, 0.0, 0.0, 0)

        with self._lock:
            state = self._state(username)

            # Still locked: refuse without touching the counter.
            if state["locked_until"] > now:
                return Outcome(
                    False, "locked", 0, state["locked_until"] - now,
                    state["locked_until"], state["lock_level"],
                )

            # Lock just expired: give a fresh set of attempts, keep the level so
            # repeat offenders wait longer next time.
            if state["locked_until"]:
                self._write_state(username, failures=0, locked_until=0.0,
                                  lock_level=state["lock_level"], last_failure=state["last_failure"])
                state = self._state(username)

            account = self._account(username)
            stored = account["password_hash"] if account else DUMMY_HASH
            password_ok = verify_password(password or "", stored) and account is not None

            if password_ok:
                self._write_state(username, failures=0, locked_until=0.0, lock_level=0,
                                  last_failure=state["last_failure"])
                return Outcome(True, "ok", policy.max_attempts, 0.0, 0.0, 0)

            failures = state["failures"] + 1

            if failures >= policy.max_attempts:
                level = state["lock_level"] + 1
                duration = min(policy.base_lockout * (2 ** (level - 1)), policy.max_lockout)
                locked_until = now + duration
                self._write_state(username, failures=policy.max_attempts, locked_until=locked_until,
                                  lock_level=level, last_failure=now)
                return Outcome(False, "locked", 0, duration, locked_until, level)

            self._write_state(username, failures=failures, locked_until=0.0,
                              lock_level=state["lock_level"], last_failure=now)
            return Outcome(False, "invalid_credentials", policy.max_attempts - failures,
                           0.0, 0.0, state["lock_level"])

    def status(self, username: str, *, now: float | None = None) -> dict:
        """Current lock state for one username, without revealing if it exists."""
        now = time.time() if now is None else now
        username = (username or "").strip().lower()
        with self._lock:
            state = self._state(username)
            if state["locked_until"] and state["locked_until"] <= now:
                # Lock served: report a fresh set of attempts, same as authenticate().
                self._write_state(username, failures=0, locked_until=0.0,
                                  lock_level=state["lock_level"], last_failure=state["last_failure"])
                state = self._state(username)
        locked = state["locked_until"] > now
        return {
            "locked": locked,
            "retry_after": round(state["locked_until"] - now, 1) if locked else 0,
            "locked_until": state["locked_until"] if locked else 0,
            "attempts_left": 0 if locked else max(0, self.policy.max_attempts - state["failures"]),
            "failures": state["failures"],
            "lock_level": state["lock_level"],
            "max_attempts": self.policy.max_attempts,
        }

    def snapshot(self, *, now: float | None = None) -> list[dict]:
        """Every username with recorded failures, for the admin view."""
        now = time.time() if now is None else now
        with self._lock:
            rows = self._db.execute(
                "SELECT s.username, s.failures, s.locked_until, s.lock_level, s.last_failure,"
                "       a.username IS NOT NULL AS is_account"
                "  FROM login_state s LEFT JOIN accounts a ON a.username = s.username"
                " ORDER BY s.locked_until DESC, s.username ASC"
            ).fetchall()
        out = []
        for row in rows:
            locked = row["locked_until"] > now
            out.append({
                "username": row["username"],
                "is_account": bool(row["is_account"]),
                "failures": row["failures"],
                "locked": locked,
                "retry_after": round(row["locked_until"] - now, 1) if locked else 0,
                "lock_level": row["lock_level"],
                "last_failure": row["last_failure"],
            })
        return out

    # -- internals --------------------------------------------------------- #
    def _state(self, username: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM login_state WHERE username = ?", (username,)).fetchone()
        if row is None:
            self._db.execute("INSERT INTO login_state (username) VALUES (?)", (username,))
            self._db.commit()
            row = self._db.execute("SELECT * FROM login_state WHERE username = ?", (username,)).fetchone()
        return row

    def _account(self, username: str) -> sqlite3.Row | None:
        return self._db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()

    def _write_state(self, username: str, *, failures: int, locked_until: float,
                     lock_level: int, last_failure: float) -> None:
        self._db.execute(
            "UPDATE login_state SET failures = ?, locked_until = ?, lock_level = ?, last_failure = ?"
            " WHERE username = ?",
            (failures, locked_until, lock_level, last_failure, username),
        )
        self._db.commit()


class IpThrottle:
    """Sliding-window limiter so one client cannot spray many usernames."""

    def __init__(self, max_failures: int = 20, window_seconds: float = 300.0):
        self.max_failures = max_failures
        self.window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, ip: str, now: float) -> deque[float]:
        events = self._events[ip]
        while events and now - events[0] > self.window:
            events.popleft()
        return events

    def blocked_for(self, ip: str, *, now: float | None = None) -> float:
        now = time.time() if now is None else now
        with self._lock:
            events = self._prune(ip, now)
            if len(events) < self.max_failures:
                return 0.0
            return max(0.0, self.window - (now - events[0]))

    def record_failure(self, ip: str, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._prune(ip, now).append(now)

    def reset(self, ip: str | None = None) -> None:
        with self._lock:
            if ip is None:
                self._events.clear()
            else:
                self._events.pop(ip, None)
