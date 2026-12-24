"""Authentication: salted password hashing + user store in SQLite."""
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path

DB_PATH = Path("data/security.db")


def _conn():
    Path("data").mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            salt TEXT NOT NULL,
            pwhash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer'
        )"""
    )
    conn.commit()
    return conn


def _hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000
    ).hex()


def create_user(username: str, password: str, role: str = "viewer") -> bool:
    salt = os.urandom(16).hex()
    pwhash = _hash(password, salt)
    with _conn() as c:
        try:
            c.execute(
                "INSERT INTO users (username, salt, pwhash, role) VALUES (?,?,?,?)",
                (username, salt, pwhash, role),
            )
            return True
        except sqlite3.IntegrityError:
            return False


def verify_user(username: str, password: str) -> tuple:
    """Return (success, role)."""
    with _conn() as c:
        row = c.execute(
            "SELECT salt, pwhash, role FROM users WHERE username=?", (username,)
        ).fetchone()
    if not row:
        return False, ""
    salt, stored, role = row
    computed = _hash(password, salt)
    if hmac.compare_digest(computed, stored):
        return True, role
    return False, ""


def ensure_default_users():
    """Seed demo accounts on first run."""
    with _conn() as c:
        count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        create_user("admin", "Admin@123", role="admin")
        create_user("hrviewer", "Viewer@123", role="viewer")