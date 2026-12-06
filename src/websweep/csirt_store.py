"""Async SQLite WAL storage for Campus CSIRT Threat Intelligence (IOCs, Assets, Audit Log)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import aiosqlite

CSIRT_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS csirt_iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'JUDOL',
    confidence INTEGER NOT NULL DEFAULT 80,
    source_domain TEXT NOT NULL DEFAULT '',
    asn_org TEXT NOT NULL DEFAULT '',
    controls TEXT NOT NULL DEFAULT 'DNS,EMAIL',
    active INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(ioc_type, value)
);

CREATE TABLE IF NOT EXISTS campus_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_url TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'UNKNOWN',
    last_http_status INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    matched_signals_json TEXT NOT NULL DEFAULT '[]',
    last_checked TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS csirt_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_csirt_iocs_type ON csirt_iocs(ioc_type, active);
CREATE INDEX IF NOT EXISTS idx_campus_assets_status ON campus_assets(status);
"""


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CSIRTStorage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(CSIRT_SCHEMA_SQL)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("CSIRTStorage not connected")
        return self._conn

    async def log_event(self, event_type: str, summary: str, actor: str = "system") -> None:
        await self.conn.execute(
            "INSERT INTO csirt_audit_log (event_type, summary, actor, created_at) VALUES (?, ?, ?, ?)",
            (event_type, summary[:400], actor[:60], _utcnow()),
        )
        await self.conn.commit()

    async def upsert_ioc(
        self,
        *,
        ioc_type: str,
        value: str,
        category: str = "JUDOL",
        confidence: int = 85,
        source_domain: str = "",
        asn_org: str = "",
        controls: str = "DNS,EMAIL",
    ) -> bool:
        """Insert or refresh an IOC. Returns True if newly created."""
        val = value.strip()
        if not val:
            return False
        now = _utcnow()
        cursor = await self.conn.execute(
            """
            INSERT INTO csirt_iocs (
                ioc_type, value, category, confidence, source_domain, asn_org, controls,
                active, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(ioc_type, value) DO UPDATE SET
                last_seen = excluded.last_seen,
                confidence = MAX(csirt_iocs.confidence, excluded.confidence),
                asn_org = CASE WHEN excluded.asn_org != '' THEN excluded.asn_org ELSE csirt_iocs.asn_org END
            """,
            (
                ioc_type.upper(),
                val,
                category.upper(),
                confidence,
                source_domain.lower(),
                asn_org[:120],
                controls,
                now,
                now,
            ),
        )
        await self.conn.commit()
        return cursor.rowcount > 0

    async def list_iocs(
        self,
        ioc_type: Optional[str] = None,
        active_only: bool = True,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if active_only:
            clauses.append("active = 1")
        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cursor = await self.conn.execute(
            f"SELECT * FROM csirt_iocs {where} ORDER BY last_seen DESC, id DESC LIMIT ?",
            [*params, limit],
        )
        return [dict(r) for r in await cursor.fetchall()]

    async def set_ioc_active(self, ioc_id: int, active: bool) -> int:
        cursor = await self.conn.execute(
            "UPDATE csirt_iocs SET active = ? WHERE id = ?",
            (1 if active else 0, ioc_id),
        )
        await self.conn.commit()
        return cursor.rowcount

    async def add_campus_asset(self, asset_url: str, host: str, label: str = "") -> bool:
        now = _utcnow()
        cursor = await self.conn.execute(
            """
            INSERT OR IGNORE INTO campus_assets (
                asset_url, host, label, status, created_at
            ) VALUES (?, ?, ?, 'UNKNOWN', ?)
            """,
            (asset_url.strip(), host.lower(), label.strip()[:80], now),
        )
        await self.conn.commit()
        if cursor.rowcount > 0:
            await self.log_event("ASSET_ADDED", f"Aset kampus ditambahkan: {asset_url} ({label or host})")
            return True
        return False

    async def delete_campus_asset(self, asset_id: int) -> int:
        cursor = await self.conn.execute("DELETE FROM campus_assets WHERE id = ?", (asset_id,))
        await self.conn.commit()
        return cursor.rowcount

    async def update_campus_asset_check(
        self,
        asset_id: int,
        *,
        status: str,
        http_status: int,
        title: str,
        matched_signals: list[str],
    ) -> None:
        now = _utcnow()
        await self.conn.execute(
            """
            UPDATE campus_assets
            SET status = ?, last_http_status = ?, title = ?,
                matched_signals_json = ?, last_checked = ?
            WHERE id = ?
            """,
            (
                status,
                http_status,
                title[:220],
                json.dumps(matched_signals[:12], ensure_ascii=False),
                now,
                asset_id,
            ),
        )
        await self.conn.commit()

    async def list_campus_assets(self) -> list[dict[str, Any]]:
        cursor = await self.conn.execute(
            """
            SELECT * FROM campus_assets
            ORDER BY CASE status WHEN 'COMPROMISED' THEN 0 WHEN 'UNREACHABLE' THEN 1 WHEN 'UNKNOWN' THEN 2 ELSE 3 END,
                     id DESC
            """
        )
        rows = [dict(r) for r in await cursor.fetchall()]
        for row in rows:
            try:
                row["matched_signals"] = json.loads(row.get("matched_signals_json") or "[]")
            except json.JSONDecodeError:
                row["matched_signals"] = []
        return rows

    async def get_recent_audit_log(self, limit: int = 40) -> list[dict[str, Any]]:
        cursor = await self.conn.execute(
            "SELECT * FROM csirt_audit_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [dict(r) for r in await cursor.fetchall()]

    async def get_summary_counts(self) -> dict[str, int]:
        counts = {
            "IOC_DOMAIN": 0,
            "IOC_IP": 0,
            "IOC_ASN": 0,
            "IOC_TRACKER": 0,
            "IOC_TOTAL": 0,
            "ASSET_TOTAL": 0,
            "ASSET_CLEAN": 0,
            "ASSET_COMPROMISED": 0,
            "ASSET_UNREACHABLE": 0,
        }
        cur1 = await self.conn.execute(
            "SELECT ioc_type, COUNT(*) as cnt FROM csirt_iocs WHERE active = 1 GROUP BY ioc_type"
        )
        for row in await cur1.fetchall():
            key = f"IOC_{row['ioc_type']}"
            if key in counts:
                counts[key] = row["cnt"]
            counts["IOC_TOTAL"] += row["cnt"]

        cur2 = await self.conn.execute(
            "SELECT status, COUNT(*) as cnt FROM campus_assets GROUP BY status"
        )
        for row in await cur2.fetchall():
            counts["ASSET_TOTAL"] += row["cnt"]
            if row["status"] == "CLEAN":
                counts["ASSET_CLEAN"] = row["cnt"]
            elif row["status"] == "COMPROMISED":
                counts["ASSET_COMPROMISED"] = row["cnt"]
            elif row["status"] == "UNREACHABLE":
                counts["ASSET_UNREACHABLE"] = row["cnt"]

        return counts
