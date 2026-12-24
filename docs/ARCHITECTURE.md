# Module interfaces, data model and error handling

Contracts: `spec/interfaces.py`. Schema: `spec/schema.sql`.

## Layers
`ui -> services -> engines (scanner, detection, quarantine, updates, reports) -> ports (Protocols)`.
`windows/` and `database/` implement the ports and are injected at startup. Engines import neither Qt nor pywin32.

| Module | Implements | Threading |
|---|---|---|
| scanner | ScanService, FileWalker | one worker per volume, at most 2 at once, others queued |
| detection | ShortcutParser, Analyzer, Scorer | inside scan worker |
| windows | VolumeProvider, DeviceMonitor, WindowsInspector | monitor on UI thread, callbacks only enqueue |
| quarantine | Quarantine, Recovery | one serialized worker |
| updates | Updater | one worker, exclusive with scans |
| reports | ReportExporter | worker; HTML template, PDF via QPdfWriter (adapter) |

Progress reaches the UI through queued Qt signals, at most 10 per second.

## Relationships
- device 1:N device_events, scans
- scan 1:N scan_errors, detections; scan 1:N child scans (quick to deep escalation)
- detection 1:N detection_signals, quarantine_items
- threat 1:N signatures, detections; signature_update 1:N signatures
- quarantine_item 1:N recovery_log

Deleting a scan removes its detections but keeps quarantine_items (`ON DELETE SET NULL`), so a stored file is never orphaned by history cleanup.

## Database rules
WAL mode, `foreign_keys=ON` on every connection, `busy_timeout=5000`, one writer thread, parameterized SQL only. Migrations run in a transaction after a backup made with the SQLite backup API. On a failed integrity check: rename the damaged file (never delete), restore the newest good backup, tell the user. Quarantine blobs carry their own encrypted header (path, hash, attributes) so records can be rebuilt.

## Error handling
| Class | Examples | Behaviour |
|---|---|---|
| Per item | access denied, locked, path too long, malformed LNK | log to scan_errors, count as skipped, continue |
| Per operation | device removed, disk full, hash changed | stop safely, keep original, show state screen |
| Application | database corrupt, key unavailable | disable the affected feature, show recovery steps |
| Unexpected | uncaught exception | global and thread hooks log it; mark scan `failed`; never report it as clean |

A result with skipped items says how many and never says "No threats found" without that count. Logs rotate (5 files x 2 MB), and user profile names in paths are replaced by `%USERPROFILE%`. Dialogs show a code and plain message, not a stack trace.

## Limits
Hash files up to 512 MB in quick scan (configurable); analyze scripts up to 5 MB; LNK and autorun.inf up to 64 KB. Archives are not unpacked in v1. Larger items are listed as not analyzed.
