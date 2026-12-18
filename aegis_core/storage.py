"""Durable local event storage with an independently verifiable hash chain."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Iterable, Iterator

from .models import Event


class EvidenceStore:
    """SQLite event sink; callers own encryption-at-rest and retention policy."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._connection:
            self._connection.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
              sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
              observed_at TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
              host_id TEXT NOT NULL, payload TEXT NOT NULL, previous_hash TEXT NOT NULL,
              record_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_observed_at ON events(observed_at);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
            """)
        with self._lock:
            row = self._connection.execute(
                "SELECT record_hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        self._chain_tail = row["record_hash"] if row else "0" * 64

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def append_event(self, event: Event) -> None:
        self.append_events((event,))

    def append_events(self, events: Iterable[Event]) -> None:
        """Append a collector batch atomically while retaining the hash chain."""
        with self._transaction() as connection:
            for event in events:
                payload = json.dumps(event.canonical(), sort_keys=True, separators=(",", ":"))
                previous_hash = self._chain_tail
                record_hash = hashlib.sha256((previous_hash + payload).encode("utf-8")).hexdigest()
                cursor = connection.execute(
                    """INSERT OR IGNORE INTO events
                    (event_id, observed_at, kind, source, host_id, payload, previous_hash, record_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event.event_id,
                        event.observed_at.isoformat(),
                        event.kind.value,
                        event.source,
                        event.host_id,
                        payload,
                        previous_hash,
                        record_hash,
                    ),
                )
                if cursor.rowcount:
                    self._chain_tail = record_hash

    def latest_event_time(self) -> str | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT observed_at FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return str(row["observed_at"]) if row else None

    def verify_chain(self) -> bool:
        previous = "0" * 64
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload, previous_hash, record_hash FROM events ORDER BY sequence"
            ).fetchall()
        for row in rows:
            if row["previous_hash"] != previous:
                return False
            expected = hashlib.sha256((previous + row["payload"]).encode("utf-8")).hexdigest()
            if expected != row["record_hash"]:
                return False
            previous = row["record_hash"]
        return True

    def recent_events(self, since: datetime) -> list[dict]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM events WHERE observed_at >= ? ORDER BY sequence",
                (since.isoformat(),),
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def query_events(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
        kinds: list[str] | None = None,
        sources: list[str] | None = None,
        host_ids: list[str] | None = None,
        run_id: str | None = None,
        action: str | None = None,
        pid: int | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict]:
        """Query canonical events in observation order with optional filters."""
        query = "SELECT payload FROM events WHERE 1=1"
        params: list[object] = []

        if since is not None:
            query += " AND observed_at >= ?"
            params.append(since.isoformat())
        if until is not None:
            query += " AND observed_at <= ?"
            params.append(until.isoformat())
        if kinds:
            query += " AND kind IN (" + ",".join("?" * len(kinds)) + ")"
            params.extend(kinds)
        if sources:
            query += " AND source IN (" + ",".join("?" * len(sources)) + ")"
            params.extend(sources)
        if host_ids:
            query += " AND host_id IN (" + ",".join("?" * len(host_ids)) + ")"
            params.extend(host_ids)

        use_json_extract = sqlite3.sqlite_version_info >= (3, 38, 0)
        if use_json_extract:
            if run_id is not None:
                query += " AND json_extract(payload, '$.run_id') = ?"
                params.append(run_id)
            if action is not None:
                query += " AND json_extract(payload, '$.data.action') = ?"
                params.append(action)
            if pid is not None:
                query += " AND CAST(json_extract(payload, '$.data.pid') AS INTEGER) = ?"
                params.append(pid)

        query += " ORDER BY observed_at ASC, sequence ASC"
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend((limit, offset))
        elif offset:
            query += " LIMIT -1 OFFSET ?"
            params.append(offset)

        with self._lock:
            rows = self._connection.execute(query, params).fetchall()
        events = [json.loads(row["payload"]) for row in rows]

        if not use_json_extract and (run_id is not None or action is not None or pid is not None):
            events = [
                event for event in events
                if (run_id is None or event.get("run_id") == run_id)
                and (action is None or event.get("data", {}).get("action") == action)
                and (pid is None or event.get("data", {}).get("pid") == pid)
            ]
        return events

    def count_events(
        self,
        since: datetime | None = None,
        kinds: list[str] | None = None,
        run_id: str | None = None,
    ) -> int:
        """Return the number of events matching the supplied filters."""
        query = "SELECT COUNT(*) AS c FROM events WHERE 1=1"
        params: list[object] = []
        if since is not None:
            query += " AND observed_at >= ?"
            params.append(since.isoformat())
        if kinds:
            query += " AND kind IN (" + ",".join("?" * len(kinds)) + ")"
            params.extend(kinds)
        if run_id is not None and sqlite3.sqlite_version_info >= (3, 38, 0):
            query += " AND json_extract(payload, '$.run_id') = ?"
            params.append(run_id)
        with self._lock:
            row = self._connection.execute(query, params).fetchone()
            result = int(row["c"]) if row else 0
        if run_id is not None and sqlite3.sqlite_version_info < (3, 38, 0):
            return sum(event.get("run_id") == run_id for event in self.query_events(since=since, kinds=kinds))
        return result

    def get_event_by_id(self, event_id: str) -> dict | None:
        """Return a single canonical event by ID, or None."""
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            with self._connection:
                yield self._connection
