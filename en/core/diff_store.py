"""
core/diff_store.py

Foundation of the Incremental/Diff Scan feature. Tracks which assets
(subdomains/URLs/hosts) were seen in previous scans *for this same program*.
The next time you scan, only *new* assets are sent to the vulnerability
hunters (idor/xss/secrets/nuclei/takeover), not everything from scratch.

Why it matters for earnings: in bug bounty, usually the first person who
reports a vulnerability gets paid, not the most thorough one. If you retest
everything from scratch every time, your time is spent on assets you already
checked yesterday; a differential scan lets you get to the things that only
just appeared today faster.

Important limitation: this only detects a "new URL/domain", not "changed
content". If a URL was already checked but its content (e.g. a JS file) has
changed, it will not be sent again. For a deeper periodic scan, you can reset
the history from the dashboard every so often so that a full scan is run.

Tracking is separate per program (program_name), so multi-program
(Programs) support works without interfering with this feature.
"""

from __future__ import annotations
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen_assets (
    asset TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    program_name TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (asset, asset_type, program_name)
);
"""


class DiffStore:
    def __init__(self, db_path: str | Path = "diff.db"):
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._conn.execute(SCHEMA)
        self._conn.commit()

    def filter_new(self, assets: list[str], asset_type: str, program_name: str) -> list[str]:
        """Returns only the assets that have not been seen before for this
        program. All input assets (new or repeated) are recorded/updated as
        seen (last_seen_at is updated).
        
        The whole operation runs in a single atomic transaction so that a
        crash in the middle of the loop cannot leave an inconsistent state."""
        if not assets:
            return []
        now = datetime.now(timezone.utc).isoformat()
        new_ones = []
        try:
            for asset in assets:
                row = self._conn.execute(
                    "SELECT 1 FROM seen_assets WHERE asset = ? AND asset_type = ? AND program_name = ?",
                    (asset, asset_type, program_name),
                ).fetchone()
                if row is None:
                    new_ones.append(asset)
                    self._conn.execute(
                        "INSERT INTO seen_assets (asset, asset_type, program_name, first_seen_at, last_seen_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (asset, asset_type, program_name, now, now),
                    )
                else:
                    self._conn.execute(
                        "UPDATE seen_assets SET last_seen_at = ? WHERE asset = ? AND asset_type = ? AND program_name = ?",
                        (now, asset, asset_type, program_name),
                    )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        return new_ones

    def stats(self, program_name: str) -> dict:
        total = self._conn.execute(
            "SELECT COUNT(*) FROM seen_assets WHERE program_name = ?", (program_name,)
        ).fetchone()[0]
        by_type_rows = self._conn.execute(
            "SELECT asset_type, COUNT(*) FROM seen_assets WHERE program_name = ? GROUP BY asset_type",
            (program_name,),
        ).fetchall()
        return {"total_tracked": total, "by_type": dict(by_type_rows)}

    def reset(self, program_name: str | None = None):
        """Clears the history. If program_name is not given, the history of
        all programs is cleared."""
        if program_name:
            self._conn.execute("DELETE FROM seen_assets WHERE program_name = ?", (program_name,))
        else:
            self._conn.execute("DELETE FROM seen_assets")
        self._conn.commit()
