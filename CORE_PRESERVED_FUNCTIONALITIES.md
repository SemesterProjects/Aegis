# Preserved Core Functionalities

This repository now retains Aegis's deterministic monitoring path through
durable storage of canonical host events. Collection and storage do not make
security verdicts or initiate remediation.

## Host discovery and capability reporting

- Detects the operating system, release, machine, host privileges, and
  available telemetry capabilities.
- Selects collectors and network adapters based on detected platform support.
  Unsupported or unavailable collection mechanisms are reported rather than
  represented as successful data collection.

## Telemetry collection

- **Processes:** lifecycle events where supported, with a process snapshot
  fallback.
- **Files:** watches explicitly configured roots using `watchdog`, with a
  polling fallback; symlinks are excluded and cloud-sync roots are skipped.
- **Authentication:** reads supported Linux journal/auth-log or Windows
  security-event sources where available, with a persistent cursor.
- **Network:** bridges the Linux, Windows, and macOS network adapter interfaces
  for available connection, traffic, DNS, and process-attribution telemetry.
- **Health:** records engine lifecycle, collector errors, capability limits,
  and collector status.

Actual sensor coverage depends on the operating system, permissions, optional
system facilities, and the capabilities reported by the host.

## Canonical event handling

- Converts platform-specific observations into the shared `Event` model and
  common process, file, network, authentication, and health event kinds.
- Records source, host ID, run ID, observation and ingestion timestamps, and
  schema version for event provenance.
- Keeps operating-system-specific collection behind the network adapter
  interfaces and shared normalizers.

## Monitoring lifecycle

- Provides a `MonitoringEngine` for one-shot, bounded, or continuous collection.
- Isolates collector failures, applies bounded retry backoff, and records
  health events while other collectors continue.
- Writes runtime status and supports a file-based stop request for a
  foreground monitoring process.

## Event storage

- Persists canonical events in SQLite using atomic collector batches.
- Links event records with a SHA-256 hash chain and can verify chain integrity.
- Supports event lookup, filtered event queries, event counts, and recent-event
  queries.
- Uses local storage only; encryption-at-rest and retention are the caller's
  responsibility.

## Commands and validation

```powershell
python -m pip install -e ".[test]"
python -m pytest -q
python -m aegis_core --capability-report
python -m aegis_core --data-dir .\aegis-data --run-seconds 10
python -m aegis_core monitor start --data-dir .\aegis-data
```

## Removed from this revamp baseline

Deterministic detections, correlation, triage and case creation, timeline and
analysis views, investigation agents, response planning and execution, optional
LLM interpretation, demos, generated reports, and prior operational/document
sets are not part of the retained core.
