"""
core/knowledge_store.py

Hunter knowledge base. This is where you store write-ups, training notes, or
new techniques you have read, tagged to a specific hunter (or 'general' for
general things).

These notes are used in two ways:
1) Automatically: they help the Overseer, when it is deciding in
   plan_next_steps "what the next step is", to be aware of the techniques
   you have given it.
2) Manually (with the "Suggest patterns" button in the dashboard): from a
   note, Gemini suggests which new regex/payload/fingerprint could be added
   to the relevant hunter -- but always as a reviewable suggestion, not as
   an automatic change to the code files.

⚠️ This knowledge base does not automatically change the deterministic/
regex-based logic of the hunters -- they always run exactly the existing
hard-coded rules.
"""

from __future__ import annotations
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS knowledge (
    id TEXT PRIMARY KEY,
    hunter TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    source_url TEXT,
    created_at TEXT NOT NULL
);
"""


class KnowledgeStore:
    def __init__(self, db_path: str | Path = "knowledge.db"):
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._conn.execute(SCHEMA)
        self._conn.commit()

    def add(self, hunter: str, title: str, content: str, source_url: str = "") -> str:
        note_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "INSERT INTO knowledge (id, hunter, title, content, source_url, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (note_id, hunter, title, content, source_url, now),
        )
        self._conn.commit()
        return note_id

    def delete(self, note_id: str):
        self._conn.execute("DELETE FROM knowledge WHERE id = ?", (note_id,))
        self._conn.commit()

    def get(self, note_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, hunter, title, content, source_url, created_at FROM knowledge WHERE id = ?",
            (note_id,),
        ).fetchone()
        if not row:
            return None
        cols = ["id", "hunter", "title", "content", "source_url", "created_at"]
        return dict(zip(cols, row))

    def all_notes(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, hunter, title, content, source_url, created_at FROM knowledge ORDER BY created_at DESC"
        ).fetchall()
        cols = ["id", "hunter", "title", "content", "source_url", "created_at"]
        return [dict(zip(cols, r)) for r in rows]

    def for_context(self, limit: int = 10) -> list[dict]:
        """For injection into the planning prompt -- limited to a given number
        so that the prompt does not get too large."""
        rows = self._conn.execute(
            "SELECT id, hunter, title, content, source_url, created_at FROM knowledge "
            "ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        cols = ["id", "hunter", "title", "content", "source_url", "created_at"]
        return [dict(zip(cols, r)) for r in rows]
