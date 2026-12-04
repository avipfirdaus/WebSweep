"""Async SQLite WAL storage with exact deduplication and 4-member batch locking."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import aiosqlite

from websweep.models import CandidateRecord, CandidateStatus, Category

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_key TEXT NOT NULL UNIQUE,
    submit_url TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    depth INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'PENDING',
    category TEXT NOT NULL DEFAULT 'UNKNOWN',
    confidence INTEGER NOT NULL DEFAULT 0,
    heuristic_score INTEGER NOT NULL DEFAULT 0,
    short_note_140 TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    locked_by TEXT,
    locked_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_candidates_status ON candidates(status);
CREATE INDEX IF NOT EXISTS idx_candidates_host ON candidates(host);
CREATE INDEX IF NOT EXISTS idx_candidates_locked ON candidates(locked_by, locked_until);
"""


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Storage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Storage not connected")
        return self._conn

    async def add_candidate(
        self,
        canonical_key: str,
        submit_url: str,
        host: str,
        source: str = "manual",
        depth: int = 0,
    ) -> bool:
        """Insert a candidate if its exact canonical_key does not already exist.

        Returns True if inserted, False if duplicate.
        """
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            """
            INSERT OR IGNORE INTO candidates (
                canonical_key, submit_url, host, source, depth,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                canonical_key,
                submit_url,
                host,
                source,
                depth,
                CandidateStatus.PENDING.value,
                now,
                now,
            ),
        )
        await self.conn.commit()
        return cursor.rowcount > 0

    async def pop_pending_batch(self, limit: int = 10) -> list[CandidateRecord]:
        """Atomically fetch PENDING candidates and transition them to CRAWLING."""
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            """
            SELECT * FROM candidates
            WHERE status = ?
            ORDER BY depth ASC, id ASC
            LIMIT ?
            """,
            (CandidateStatus.PENDING.value, limit),
        )
        rows = await cursor.fetchall()
        if not rows:
            return []
        ids = [row["id"] for row in rows]
        placeholders = ",".join("?" for _ in ids)
        await self.conn.execute(
            f"UPDATE candidates SET status = ?, updated_at = ? WHERE id IN ({placeholders})",
            [CandidateStatus.CRAWLING.value, now, *ids],
        )
        await self.conn.commit()
        return [self._row_to_record(r) for r in rows]

    async def reset_stuck_crawling(self) -> int:
        """Recover CRAWLING items back to PENDING on restart (auto-resume)."""
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            "UPDATE candidates SET status = ?, updated_at = ? WHERE status = ?",
            (CandidateStatus.PENDING.value, now, CandidateStatus.CRAWLING.value),
        )
        await self.conn.commit()
        return cursor.rowcount

    async def update_evaluation(
        self,
        candidate_id: int,
        *,
        status: CandidateStatus,
        category: Category,
        confidence: int,
        heuristic_score: int,
        short_note_140: str,
        title: str,
        evidence: list[str],
    ) -> None:
        now = _utcnow_iso()
        await self.conn.execute(
            """
            UPDATE candidates
            SET status = ?, category = ?, confidence = ?, heuristic_score = ?,
                short_note_140 = ?, title = ?, evidence_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                status.value,
                category.value,
                confidence,
                heuristic_score,
                short_note_140[:140],
                title[:240],
                json.dumps(evidence[:10], ensure_ascii=False),
                now,
                candidate_id,
            ),
        )
        await self.conn.commit()

    async def claim_bulk_batch(
        self,
        member_name: str,
        batch_size: int = 20,
        lock_ttl_minutes: int = 15,
    ) -> list[CandidateRecord]:
        """Atomically lock up to 20 READY_BULK_20 entries for a team member.

        Prevents internal duplicate submissions across the 4 members of Team Hitogiri.
        """
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        lock_until = (now_dt + timedelta(minutes=lock_ttl_minutes)).isoformat()

        # First return any already-active locks held by this member
        cursor = await self.conn.execute(
            """
            SELECT * FROM candidates
            WHERE status = ? AND locked_by = ? AND locked_until > ?
            ORDER BY confidence DESC, id ASC
            LIMIT ?
            """,
            (CandidateStatus.READY_BULK_20.value, member_name, now, batch_size),
        )
        existing = list(await cursor.fetchall())
        remaining = batch_size - len(existing)

        if remaining > 0:
            cursor2 = await self.conn.execute(
                """
                SELECT * FROM candidates
                WHERE status = ?
                  AND (locked_by IS NULL OR locked_until IS NULL OR locked_until <= ?)
                ORDER BY confidence DESC, id ASC
                LIMIT ?
                """,
                (CandidateStatus.READY_BULK_20.value, now, remaining),
            )
            fresh = list(await cursor2.fetchall())
            if fresh:
                ids = [row["id"] for row in fresh]
                placeholders = ",".join("?" for _ in ids)
                await self.conn.execute(
                    f"""
                    UPDATE candidates
                    SET locked_by = ?, locked_until = ?, updated_at = ?
                    WHERE id IN ({placeholders})
                    """,
                    [member_name, lock_until, now, *ids],
                )
                await self.conn.commit()
                existing.extend(fresh)

        return [self._row_to_record(r) for r in existing]

    async def release_member_locks(self, member_name: str) -> int:
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            """
            UPDATE candidates
            SET locked_by = NULL, locked_until = NULL, updated_at = ?
            WHERE locked_by = ? AND status = ?
            """,
            (now, member_name, CandidateStatus.READY_BULK_20.value),
        )
        await self.conn.commit()
        return cursor.rowcount

    async def set_status_many(
        self, candidate_ids: list[int], status: CandidateStatus
    ) -> int:
        if not candidate_ids:
            return 0
        now = _utcnow_iso()
        placeholders = ",".join("?" for _ in candidate_ids)
        cursor = await self.conn.execute(
            f"""
            UPDATE candidates
            SET status = ?, locked_by = NULL, locked_until = NULL, updated_at = ?
            WHERE id IN ({placeholders})
            """,
            [status.value, now, *candidate_ids],
        )
        await self.conn.commit()
        return cursor.rowcount

    async def bulk_approve_review(self, min_confidence: int = 75) -> int:
        """Promote high-confidence NEEDS_HUMAN_REVIEW items straight to READY_BULK_20."""
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            """
            UPDATE candidates
            SET status = ?, updated_at = ?
            WHERE status = ? AND confidence >= ? AND category IN ('JUDOL', 'PINJOL_ILEGAL', 'PHISHING_SCAM')
            """,
            (
                CandidateStatus.READY_BULK_20.value,
                now,
                CandidateStatus.NEEDS_HUMAN_REVIEW.value,
                min_confidence,
            ),
        )
        await self.conn.commit()
        return cursor.rowcount

    async def requeue_review_to_pending(self) -> int:
        """Re-queue NEEDS_HUMAN_REVIEW items back to PENDING (e.g. after adding DeepSeek API key)."""
        now = _utcnow_iso()
        cursor = await self.conn.execute(
            """
            UPDATE candidates
            SET status = ?, updated_at = ?
            WHERE status = ?
            """,
            (
                CandidateStatus.PENDING.value,
                now,
                CandidateStatus.NEEDS_HUMAN_REVIEW.value,
            ),
        )
        await self.conn.commit()
        return cursor.rowcount

    async def list_by_status(
        self, status: CandidateStatus, limit: int = 50
    ) -> list[CandidateRecord]:
        cursor = await self.conn.execute(
            """
            SELECT * FROM candidates
            WHERE status = ?
            ORDER BY confidence DESC, updated_at DESC
            LIMIT ?
            """,
            (status.value, limit),
        )
        rows = await cursor.fetchall()
        return [self._row_to_record(r) for r in rows]

    async def get_stats(self) -> dict[str, int]:
        cursor = await self.conn.execute(
            "SELECT status, COUNT(*) as cnt FROM candidates GROUP BY status"
        )
        rows = await cursor.fetchall()
        stats = {s.value: 0 for s in CandidateStatus}
        total = 0
        for row in rows:
            stats[row["status"]] = row["cnt"]
            total += row["cnt"]
        stats["TOTAL"] = total
        return stats

    async def export_all(
        self, statuses: Optional[list[CandidateStatus]] = None
    ) -> list[dict[str, Any]]:
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            cursor = await self.conn.execute(
                f"SELECT * FROM candidates WHERE status IN ({placeholders}) ORDER BY id ASC",
                [s.value for s in statuses],
            )
        else:
            cursor = await self.conn.execute("SELECT * FROM candidates ORDER BY id ASC")
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _row_to_record(row: aiosqlite.Row) -> CandidateRecord:
        return CandidateRecord(
            id=row["id"],
            canonical_key=row["canonical_key"],
            submit_url=row["submit_url"],
            host=row["host"],
            source=row["source"],
            depth=row["depth"],
            status=CandidateStatus(row["status"]),
            category=Category(row["category"]),
            confidence=row["confidence"],
            heuristic_score=row["heuristic_score"],
            short_note_140=row["short_note_140"],
            title=row["title"],
            evidence_json=row["evidence_json"],
            locked_by=row["locked_by"],
            locked_until=row["locked_until"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
