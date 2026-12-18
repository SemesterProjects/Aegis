"""Command-line entry point for the monitoring and event-storage core."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .capabilities import discover_capabilities
from .collectors import (
    AuthEventCollector,
    FileEventCollector,
    NetworkBridgeCollector,
    ProcessLifecycleCollector,
)
from .config import load_local_env
from .engine import MonitoringConfig, MonitoringEngine
from .models import Environment
from .storage import EvidenceStore


def _build_engine(args: argparse.Namespace) -> MonitoringEngine:
    config = MonitoringConfig(
        Environment(args.environment),
        args.data_dir,
        interval_seconds=args.interval_seconds,
    )
    return MonitoringEngine.build_from_capability(
        config=config,
        watch_roots=args.watch,
        enable_auth=not args.no_auth,
    )


def monitor_command(argv: list[str]) -> int:
    """Run continuous monitoring as a foreground process with status/stop files."""
    parser = argparse.ArgumentParser(prog="aegis monitor")
    parser.add_argument("action", choices=("start", "test", "stop", "status"))
    parser.add_argument("--data-dir", type=Path, default=Path("./aegis-data"))
    parser.add_argument("--environment", choices=[item.value for item in Environment], default="production")
    parser.add_argument("--watch", type=Path, action="append", default=[])
    parser.add_argument("--interval-seconds", type=float, default=2.0)
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--no-auth", action="store_true")
    args = parser.parse_args(argv)

    if args.action == "status":
        status = MonitoringEngine.read_runtime_status(args.data_dir)
        if status is None:
            print("Aegis Monitoring: NO STATUS (not started in this data directory)")
            return 1
        print(json_dumps(status))
        return 0
    if args.action == "stop":
        MonitoringEngine.request_stop(args.data_dir)
        print(f"Stop requested: {args.data_dir / 'monitor-stop.request'}")
        return 0

    engine = _build_engine(args)
    try:
        if args.action == "test":
            engine.run_for(args.seconds)
            print(f"Aegis monitoring test complete; events={engine.status()['event_count']}")
        else:
            print(
                "Aegis monitoring started in foreground. Use "
                "`aegis monitor stop --data-dir ...` from another terminal, or Ctrl+C."
            )
            engine.run_forever()
    except KeyboardInterrupt:
        engine.stop()
    return 0


def json_dumps(value: object) -> str:
    import json
    return json.dumps(value, indent=2, sort_keys=True, default=str)


def print_capability_report(watch_roots: list[Path]) -> None:
    """Print detected host capabilities and collector availability."""
    caps = discover_capabilities()
    print("=== AEGIS CORE CAPABILITY REPORT ===")
    print(f"OS:        {caps.os_name} {caps.release} ({caps.machine})")
    print(f"Elevated:  {caps.is_elevated}")
    print(f"Features:  {', '.join(sorted(caps.features)) or 'none'}")
    if caps.limitations:
        print(f"Limits:    {'; '.join(caps.limitations)}")

    print("\nCOLLECTORS:")
    proc_col = ProcessLifecycleCollector()
    print(
        f"  process_lifecycle : {'AVAILABLE' if proc_col.is_available else 'UNAVAILABLE'}"
        f" (mechanism: {proc_col._get_mechanism()})"
    )

    file_col = FileEventCollector(roots=tuple(watch_roots) if watch_roots else (Path("."),))
    file_col.initialize()
    print(
        f"  file_events       : {'AVAILABLE' if file_col.is_available else 'UNAVAILABLE'}"
        f" (mechanism: {file_col._mechanism})"
    )

    net_col = NetworkBridgeCollector()
    net_col.initialize()
    if net_col.is_available:
        print(f"  network_bridge    : AVAILABLE (adapter: {type(net_col._adapter).__name__})")
    else:
        print(f"  network_bridge    : UNAVAILABLE ({net_col._init_error})")
    file_col.close()
    net_col.close()

    auth_col = AuthEventCollector()
    auth_col.initialize()
    if auth_col.is_available:
        print(f"  auth_events       : AVAILABLE (mechanism: {auth_col._mechanism})")
    else:
        print(f"  auth_events       : UNAVAILABLE ({auth_col._status_reason or 'unsupported OS'})")


def main() -> int:
    load_local_env()
    if len(sys.argv) > 1 and sys.argv[1] == "monitor":
        return monitor_command(sys.argv[2:])

    parser = argparse.ArgumentParser(description="Collect and store canonical host telemetry")
    parser.add_argument("--data-dir", type=Path, default=Path("./aegis-data"))
    parser.add_argument(
        "--environment",
        choices=[item.value for item in Environment],
        default="development",
    )
    parser.add_argument("--watch", type=Path, action="append", default=[])
    parser.add_argument("--interval-seconds", type=float, default=10.0)
    parser.add_argument("--run-seconds", type=float)
    parser.add_argument("--no-auth", action="store_true")
    parser.add_argument("--capability-report", action="store_true")
    args = parser.parse_args()

    if args.capability_report:
        print_capability_report(args.watch)
        return 0

    config = MonitoringConfig(
        Environment(args.environment),
        args.data_dir,
        interval_seconds=args.interval_seconds,
    )
    engine = _build_engine(args)
    try:
        if args.run_seconds is not None:
            engine.run_for(args.run_seconds)
            as_store = EvidenceStore(config.data_directory / "evidence.sqlite3")
            try:
                total = as_store.count_events()
                chain_valid = as_store.verify_chain()
            finally:
                as_store.close()
            print(f"bounded run complete; events={total} chain_valid={chain_valid}")
        else:
            engine.start()
            engine.run_once()
            print(
                f"collection complete; events={engine.store.count_events()} "
                f"chain_valid={engine.store.verify_chain()}"
            )
    finally:
        engine.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
