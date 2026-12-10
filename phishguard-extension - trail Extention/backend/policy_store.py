"""
SQLite-backed Allowlist, Blocklist, and False-Positive Feedback store
for the OminiShield Extension Backend.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_POLICY_DB = os.path.join(BASE_DIR, "extension_policy.db")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_entry(entry: str) -> str:
    raw = (entry or "").strip().lower()
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or raw).lower()
    return raw.split("/")[0].split(":")[0]


class PolicyStore:
    """Persists custom allowlists, blocklists, and false-positive reports."""

    def __init__(self, db_path: str = DEFAULT_POLICY_DB) -> None:
        self.db_path = db_path
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL CHECK (rule_type IN ('allow', 'block')),
                    entry TEXT NOT NULL UNIQUE,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS false_positive_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    url TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    reported_verdict TEXT NOT NULL,
                    user_note TEXT NOT NULL DEFAULT '',
                    allowlisted INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.commit()

    def add_rule(self, rule_type: str, entry: str, note: str = "") -> Dict[str, Any]:
        normalized = _normalize_entry(entry)
        if not normalized:
            raise ValueError("Domain or URL entry cannot be empty")
        now_iso = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_rules (rule_type, entry, note, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(entry) DO UPDATE SET
                    rule_type = excluded.rule_type,
                    note = excluded.note,
                    created_at = excluded.created_at;
                """,
                (rule_type, normalized, note.strip(), now_iso),
            )
            conn.commit()
        return {"rule_type": rule_type, "entry": normalized, "note": note.strip(), "created_at": now_iso}

    def remove_rule(self, rule_type: str, entry: str) -> bool:
        normalized = _normalize_entry(entry)
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM policy_rules WHERE rule_type = ? AND entry = ?;",
                (rule_type, normalized),
            )
            conn.commit()
            return cur.rowcount > 0

    def list_policies(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT rule_type, entry, note, created_at FROM policy_rules ORDER BY created_at DESC;"
            ).fetchall()
            fps = conn.execute(
                "SELECT id, created_at, url, hostname, reported_verdict, user_note, allowlisted FROM false_positive_reports ORDER BY created_at DESC LIMIT 25;"
            ).fetchall()

        allowlist = [dict(r) for r in rows if r["rule_type"] == "allow"]
        blocklist = [dict(r) for r in rows if r["rule_type"] == "block"]
        return {
            "allowlist": allowlist,
            "blocklist": blocklist,
            "false_positive_reports": [dict(r) for r in fps],
        }

    def check_url(self, hostname: str) -> Optional[Dict[str, Any]]:
        host = (hostname or "").lower().strip()
        if not host:
            return None
        with self._connect() as conn:
            rows = conn.execute("SELECT rule_type, entry, note FROM policy_rules;").fetchall()
        matches = []
        for r in rows:
            entry = r["entry"]
            if host == entry or host.endswith(f".{entry}"):
                matches.append({"rule_type": r["rule_type"], "entry": entry, "note": r["note"]})
        if not matches:
            return None
        # Most specific entry first; on equal length, allowlist overrides blocklist
        matches.sort(key=lambda m: (len(m["entry"]), 1 if m["rule_type"] == "allow" else 0), reverse=True)
        return matches[0]

    def report_false_positive(
        self,
        url: str,
        reported_verdict: str = "Malicious",
        user_note: str = "",
        add_to_allowlist: bool = True,
    ) -> Dict[str, Any]:
        hostname = _normalize_entry(url)
        now_iso = _utc_now_iso()
        if add_to_allowlist and hostname:
            self.add_rule("allow", hostname, note="False-positive override")
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO false_positive_reports (created_at, url, hostname, reported_verdict, user_note, allowlisted)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (now_iso, url.strip()[:1000], hostname, reported_verdict, user_note.strip(), int(add_to_allowlist)),
            )
            conn.commit()
            report_id = cur.lastrowid
        return {
            "id": report_id,
            "created_at": now_iso,
            "url": url,
            "hostname": hostname,
            "allowlisted": add_to_allowlist,
        }
