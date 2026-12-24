"""Audit logging: record logins, exports, page views."""
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path("data/security.db")


def _conn():
    Path("data").mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            username TEXT,
            action TEXT NOT NULL,
            detail TEXT
        )"""
    )
    conn.commit()
    return conn


def log_event(username: str, action: str, detail: str = ""):
    with _conn() as c:
        c.execute(
            "INSERT INTO audit_log (ts, username, action, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), username, action, detail),
        )


def recent_events(limit: int = 50):
    with _conn() as c:
        rows = c.execute(
            "SELECT ts, username, action, detail FROM audit_log "
            "ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return rows


def failed_login_count(username: str) -> int:
    with _conn() as c:
        rows = c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE username=? AND action='LOGIN_FAILED'",
            (username,),
        ).fetchone()
    return rows[0] if rows else 0