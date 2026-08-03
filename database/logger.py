"""
MVP logging: a minimal SQLite logger for WAF verdicts.

This is a deliberately small slice of the full Phase C design (log
schema, review-queue clustering, drift monitoring are all future work).
What it does now: record every verdict from waf_pipeline.process_request()
(and async_review_pass_request()) to a single table, so the MVP can
demonstrate "every decision is auditable" without building the full
logging infrastructure.
"""

import sqlite3
import time
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(__file__).resolve().parent.parent / "waf_logs.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS waf_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    source_ip TEXT,
    request_text TEXT,
    decoded_text TEXT,
    verdict TEXT NOT NULL,
    source TEXT NOT NULL,
    xgb_score REAL,
    policy_used TEXT,
    needs_review INTEGER NOT NULL DEFAULT 0,
    is_async_review INTEGER NOT NULL DEFAULT 0
);
"""


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Create the waf_logs table if it doesn't exist yet. Safe to call
    on every startup -- CREATE TABLE IF NOT EXISTS is a no-op if it's
    already there."""
    with _connect() as conn:
        conn.execute(_SCHEMA)


def log_verdict(raw_text, result, is_async_review=False):
    """Log one process_request()-shaped result dict.

    Args:
        raw_text: the original raw request text (for audit purposes --
            result only carries decoded_text, which may be None for
            ip_blocklist-sourced verdicts).
        result: the dict returned by waf_pipeline.process_request().
        is_async_review: True if this log entry represents an async
            review outcome rather than the initial synchronous verdict
            (helps distinguish the two in queries later).
    """
    with _connect() as conn:
        conn.execute(
            """INSERT INTO waf_logs
               (timestamp, source_ip, request_text, decoded_text, verdict,
                source, xgb_score, policy_used, needs_review, is_async_review)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                time.time(),
                result.get("source_ip"),
                raw_text,
                result.get("decoded_text"),
                result["verdict"],
                result["source"],
                result.get("xgb_score"),
                result.get("policy_used"),
                int(bool(result.get("needs_review"))),
                int(is_async_review),
            ),
        )


def recent_logs(limit=50):
    """Return the most recent N log rows as a list of dicts, newest first."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            "SELECT * FROM waf_logs ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [dict(row) for row in cursor.fetchall()]


def verdict_counts():
    """Return {verdict: count} across all logged requests -- a quick
    summary stat for the demo/dashboard."""
    with _connect() as conn:
        cursor = conn.execute(
            "SELECT verdict, COUNT(*) as count FROM waf_logs GROUP BY verdict"
        )
        return {row[0]: row[1] for row in cursor.fetchall()}


if __name__ == "__main__":
    init_db()
    print(f"Initialized {DB_PATH}")
    print(f"Verdict counts so far: {verdict_counts()}")
    print(f"Most recent 5 entries:")
    for row in recent_logs(5):
        print(f"  {row}")