"""
core/findings_store.py

A separate table for storing "findings" (candidate vulnerabilities). It is
separate from TaskStore because one task can produce several findings, and
findings must remain even after tasks are deleted.

Important note: every finding has `verified = False` by default. This means
the system only produces "candidates for manual review", not final reports
ready to submit. Before submitting a report to a bug bounty program,
**always confirm it manually yourself** — false positives are normal in
automated scanners.

Starting with this version, columns for tracking report submission and
bounty (submission_status, bounty_amount, ...) were also added so that
earnings can be tracked from the dashboard.
"""

from __future__ import annotations
import sqlite3
import json
import uuid
import hashlib
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    hunter TEXT NOT NULL,
    target TEXT NOT NULL,
    vuln_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    dedupe_key TEXT
);
"""

# Columns added in later versions - added with automatic migration
# so that older databases can be updated without errors.
EXTRA_COLUMNS = {
    "dedupe_key": "TEXT",
    "submission_status": "TEXT NOT NULL DEFAULT 'not_submitted'",
    "bounty_amount": "REAL",
    "bounty_currency": "TEXT",
    "submitted_at": "TEXT",
    "platform": "TEXT",
    "report_path": "TEXT",
}

ALL_COLUMNS = [
    "id", "hunter", "target", "vuln_type", "severity", "confidence",
    "evidence", "verified", "created_at",
    "dedupe_key", "submission_status", "bounty_amount", "bounty_currency",
    "submitted_at", "platform", "report_path",
]


class FindingsStore:
    # This default used to be a relative string ("findings.db"). Since
    # hunters/base_hunter.py uses this default when findings are not passed
    # explicitly (`findings or FindingsStore()`), and since hunters are
    # called both from the project-root CWD (main.py) and from a different
    # CWD (the dashboard), a relative default could have repeated exactly
    # the same "wrong database file gets created under another directory"
    # bug that was found and fixed in core/scan_runner.py and
    # core/overseer.py. The default is now absolute, rooted at PROJECT_ROOT,
    # not the CWD.
    def __init__(self, db_path: str | Path = None):
        db_path = db_path or str(Path(__file__).resolve().parent.parent / "findings.db")
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._conn.execute(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self):
        existing_cols = {row[1] for row in self._conn.execute("PRAGMA table_info(findings)").fetchall()}
        for col, coltype in EXTRA_COLUMNS.items():
            if col not in existing_cols:
                self._conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {coltype}")
        self._conn.commit()

    def add_finding(
        self,
        hunter: str,
        target: str,
        vuln_type: str,
        severity: str,
        evidence: dict,
        confidence: str = "candidate",
    ) -> str:
        """confidence: 'candidate' (needs manual review) or 'confirmed'
        (e.g. when XSS was actually executed in a headless browser)."""
        evidence = evidence or {}
        sig_material = {
            "hunter": hunter,
            "target": target,
            "vuln_type": vuln_type,
            "param": evidence.get("param"),
            "probe_url": evidence.get("probe_url"),
        }
        dedupe_key = hashlib.sha256(json.dumps(sig_material, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        existing = self._conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = ? LIMIT 1", (dedupe_key,)
        ).fetchone()
        if existing:
            return existing[0]

        finding_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "INSERT INTO findings (id, hunter, target, vuln_type, severity, confidence, "
            "evidence, verified, created_at, dedupe_key) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            (finding_id, hunter, target, vuln_type, severity, confidence, json.dumps(evidence, ensure_ascii=False), now, dedupe_key),
        )
        self._conn.commit()
        return finding_id

    def mark_verified(self, finding_id: str, verified: bool = True):
        self._conn.execute(
            "UPDATE findings SET verified = ? WHERE id = ?", (int(verified), finding_id)
        )
        self._conn.commit()

    def set_report_path(self, finding_id: str, path: str):
        self._conn.execute(
            "UPDATE findings SET report_path = ? WHERE id = ?", (path, finding_id)
        )
        self._conn.commit()

    def update_submission(self, finding_id: str, **fields):
        """Updates submission/bounty status. Allowed fields:
        submission_status, bounty_amount, bounty_currency, submitted_at, platform"""
        allowed = {"submission_status", "bounty_amount", "bounty_currency", "submitted_at", "platform"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [finding_id]
        self._conn.execute(f"UPDATE findings SET {set_clause} WHERE id = ?", values)
        self._conn.commit()

    def all_findings(self) -> list[dict]:
        rows = self._conn.execute(
            f"SELECT {', '.join(ALL_COLUMNS)} FROM findings ORDER BY created_at DESC"
        ).fetchall()
        return [dict(zip(ALL_COLUMNS, r)) for r in rows]

    def get(self, finding_id: str) -> dict | None:
        row = self._conn.execute(
            f"SELECT {', '.join(ALL_COLUMNS)} FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        return dict(zip(ALL_COLUMNS, row)) if row else None

    def summary(self) -> dict:
        findings = self.all_findings()
        by_severity: dict[str, int] = {}
        for f in findings:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        return {
            "total": len(findings),
            "verified": sum(1 for f in findings if f["verified"]),
            "by_severity": by_severity,
        }

    def earnings_summary(self) -> dict:
        """Total received bounties, broken down by currency."""
        rows = self._conn.execute(
            "SELECT COALESCE(bounty_currency, 'Unknown'), SUM(bounty_amount) "
            "FROM findings WHERE bounty_amount IS NOT NULL GROUP BY bounty_currency"
        ).fetchall()
        totals = {currency: amount for currency, amount in rows}
        by_status = {}
        for f in self.all_findings():
            status = f["submission_status"] or "not_submitted"
            by_status[status] = by_status.get(status, 0) + 1
        return {"totals_by_currency": totals, "by_status": by_status}
