from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from aegis_core.engine import MonitoringConfig, MonitoringEngine
from aegis_core.models import Environment, Event, EventKind
from aegis_core.storage import EvidenceStore


class StaticCollector:
    name = "test_collector"

    def collect(self, host_id: str):
        yield Event(
            EventKind.PROCESS,
            self.name,
            {"pid": 42, "action": "start"},
            observed_at=datetime.now(timezone.utc),
            host_id=host_id,
        )


def test_engine_persists_collector_events_without_downstream_analysis(tmp_path: Path) -> None:
    engine = MonitoringEngine(
        MonitoringConfig(Environment.DEVELOPMENT, tmp_path),
        collectors=[StaticCollector()],
    )
    try:
        engine.start()
        assert engine.run_once() is None

        events = engine.store.query_events(kinds=["process"], run_id=engine.config.run_id)
        assert len(events) == 1
        assert events[0]["data"] == {"pid": 42, "action": "start"}
        assert events[0]["host_id"] == engine.config.host_id
        assert engine.store.verify_chain()

        with sqlite3.connect(tmp_path / "evidence.sqlite3") as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                )
            }
        assert tables == {"events"}
    finally:
        engine.stop()


def test_event_store_reopens_with_valid_chain_and_supports_filters(tmp_path: Path) -> None:
    path = tmp_path / "evidence.sqlite3"
    first = Event(
        EventKind.FILE,
        "test",
        {"path": "sample.txt", "action": "modify"},
        host_id="host-a",
        run_id="run-a",
    )
    store = EvidenceStore(path)
    store.append_event(first)
    store.close()

    reopened = EvidenceStore(path)
    try:
        assert reopened.verify_chain()
        assert reopened.count_events(kinds=["file"], run_id="run-a") == 1
        assert reopened.get_event_by_id(first.event_id)["data"]["path"] == "sample.txt"
    finally:
        reopened.close()


def test_duplicate_event_id_is_not_appended_twice(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    event = Event(EventKind.HEALTH, "test", {"status": "ok"})
    try:
        store.append_events([event, event])
        assert store.count_events() == 1
        assert store.verify_chain()
    finally:
        store.close()
