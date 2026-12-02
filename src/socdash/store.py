"""SQLite persistence.

SQLite is the right store here: one file, no server, no dependency, and it is
already in the standard library. The dashboard is a single-node tool by design —
a multi-tenant SOC platform needs Postgres, and pretending otherwise would be a
worse portfolio piece than an honest one.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from socdash.correlate import IncidentDraft
from socdash.models import Event, Incident, Severity, Status

__all__ = ["Store"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL    NOT NULL,
    source     TEXT    NOT NULL,
    event_type TEXT    NOT NULL,
    severity   INTEGER NOT NULL,
    signature  TEXT    NOT NULL DEFAULT '',
    src_ip     TEXT    NOT NULL DEFAULT '',
    dst_ip     TEXT    NOT NULL DEFAULT '',
    user       TEXT    NOT NULL DEFAULT '',
    host       TEXT    NOT NULL DEFAULT '',
    technique  TEXT    NOT NULL DEFAULT '',
    tactic     TEXT    NOT NULL DEFAULT '',
    raw        TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    severity    INTEGER NOT NULL,
    risk        INTEGER NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'new',
    assignee    TEXT    NOT NULL DEFAULT '',
    created_at  REAL    NOT NULL,
    updated_at  REAL    NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    first_seen  REAL    NOT NULL DEFAULT 0,
    last_seen   REAL    NOT NULL DEFAULT 0,
    techniques  TEXT    NOT NULL DEFAULT '[]',
    sources     TEXT    NOT NULL DEFAULT '[]',
    factors     TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id    INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, event_id)
);
"""


class Store:
    """Thread-safe SQLite-backed store."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- events -------------------------------------------------------------

    def add_event(self, event: Event) -> int:
        with self._lock:
            cursor = self._conn.execute(
                """INSERT INTO events
                   (ts, source, event_type, severity, signature, src_ip, dst_ip,
                    user, host, technique, tactic, raw)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    event.ts,
                    event.source,
                    event.event_type,
                    int(event.severity),
                    event.signature,
                    event.src_ip,
                    event.dst_ip,
                    event.user,
                    event.host,
                    event.technique,
                    event.tactic,
                    json.dumps(event.raw),
                ),
            )
            self._conn.commit()
            event.id = int(cursor.lastrowid)
            return event.id

    def add_events(self, events: list[Event]) -> list[int]:
        return [self.add_event(event) for event in events]

    def list_events(self, *, limit: int = 100, min_severity: Severity = Severity.INFO):
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM events WHERE severity >= ?
                   ORDER BY ts DESC, id DESC LIMIT ?""",
                (int(min_severity), limit),
            ).fetchall()
        return [_row_to_event(row) for row in rows]

    def count_events(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    # -- incidents ----------------------------------------------------------

    def add_incident(self, draft: IncidentDraft) -> int:
        now = time.time()
        with self._lock:
            cursor = self._conn.execute(
                """INSERT INTO incidents
                   (key, title, severity, risk, status, created_at, updated_at,
                    event_count, first_seen, last_seen, techniques, sources, factors)
                   VALUES (?,?,?,?,'new',?,?,?,?,?,?,?,?)""",
                (
                    draft.key,
                    draft.title,
                    int(draft.severity),
                    draft.risk,
                    now,
                    now,
                    len(draft.event_ids),
                    draft.first_seen,
                    draft.last_seen,
                    json.dumps(draft.techniques),
                    json.dumps(draft.sources),
                    json.dumps(draft.factors),
                ),
            )
            incident_id = int(cursor.lastrowid)
            self._conn.executemany(
                "INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?,?)",
                [(incident_id, event_id) for event_id in draft.event_ids],
            )
            self._conn.commit()
            return incident_id

    def list_incidents(
        self, *, status: Status | None = None, limit: int = 100
    ) -> list[Incident]:
        query = "SELECT * FROM incidents"
        params: list[Any] = []
        if status is not None:
            query += " WHERE status = ?"
            params.append(status.value)
        query += " ORDER BY risk DESC, last_seen DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [_row_to_incident(row) for row in rows]

    def get_incident(self, incident_id: int) -> Incident | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return _row_to_incident(row) if row else None

    def set_status(
        self, incident_id: int, status: Status, assignee: str | None = None
    ) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ?, assignee = COALESCE(?, assignee)"
                " WHERE id = ?",
                (status.value, time.time(), assignee, incident_id),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def count_incidents(self, status: Status | None = None) -> int:
        with self._lock:
            if status is None:
                return int(self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0])
            return int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM incidents WHERE status = ?", (status.value,)
                ).fetchone()[0]
            )

    def clear(self) -> None:
        with self._lock:
            self._conn.executescript(
                "DELETE FROM incident_events; DELETE FROM incidents; DELETE FROM events;"
            )
            self._conn.commit()


def _row_to_event(row: sqlite3.Row) -> Event:
    return Event(
        id=int(row["id"]),
        ts=float(row["ts"]),
        source=row["source"],
        event_type=row["event_type"],
        severity=Severity(int(row["severity"])),
        signature=row["signature"],
        src_ip=row["src_ip"],
        dst_ip=row["dst_ip"],
        user=row["user"],
        host=row["host"],
        technique=row["technique"],
        tactic=row["tactic"],
        raw=json.loads(row["raw"] or "{}"),
    )


def _row_to_incident(row: sqlite3.Row) -> Incident:
    return Incident(
        id=int(row["id"]),
        key=row["key"],
        title=row["title"],
        severity=Severity(int(row["severity"])),
        risk=int(row["risk"]),
        status=Status.parse(row["status"]),
        assignee=row["assignee"],
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
        event_count=int(row["event_count"]),
        first_seen=float(row["first_seen"]),
        last_seen=float(row["last_seen"]),
        techniques=json.loads(row["techniques"] or "[]"),
        sources=json.loads(row["sources"] or "[]"),
        factors=json.loads(row["factors"] or "[]"),
    )
