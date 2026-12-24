# Workflows

## Quarantine
1. User confirms (path, verdict, reasons shown).
2. Open the file denying write and delete sharing to others; reject reparse points and protected Windows locations.
3. Hash; if different from the detection, abort with `Q_CHANGED`.
4. Insert row `pending`. Encrypt to a temp blob (AES-256-GCM, fresh nonce) with a metadata header; flush.
5. Decrypt the blob in memory and compare SHA-256. Rename to `<uuid>.sgq`; state `stored`.
6. Delete the original through the same handle; state `quarantined`; write recovery_log.
Any failure before step 6 leaves the original untouched.

Startup reconcile: `pending` -> remove temp, `failed`. `stored` with original present -> keep both and ask. `stored` with original gone -> `quarantined`. `restoring` -> check the destination hash, then `restored` or back to `quarantined`.

## Restore
Confirm -> check destination volume by serial -> on conflict ask: Keep both (default, `name (restored).ext`), Replace (second confirmation, existing file is first backed up to quarantine), Cancel -> write temp in destination folder -> verify hash -> atomic rename -> reapply attributes and timestamps -> mark `restored`. Permissions and alternate data streams are not preserved in v1; the dialog says so. The blob is kept 30 days after restore. Permanent delete needs its own confirmation.

## Hidden-file recovery
Preview (read-only) -> user selects -> confirm -> clear HIDDEN only; clear SYSTEM only on USB volumes for selected items -> log previous attributes for undo. Nothing is moved or renamed. `System Volume Information` and `$RECYCLE.BIN` are excluded.

## USB monitoring
1. A hidden top-level window receives `WM_DEVICECHANGE` (volume arrival and removal). A message-only window would not receive these broadcasts.
2. Identify USB storage by bus type (`IOCTL_STORAGE_QUERY_PROPERTY`), so external disks reporting as fixed are included.
3. Debounce 2 s on volume serial; ignore if a job for it is queued or running.
4. Record the device. Apply setting: auto quick scan (default), ask, or off.
5. Quick scan: root, autorun.inf, shortcuts, scripts and executables to depth 3.
6. A `suspicious` or higher result queues a child `usb_deep` scan (setting, default on), with a notification and Cancel.
7. Removal: cancel token `device_removed`, close handles, keep partial findings, mark the result incomplete.
8. At startup, list already connected volumes.
The app never formats a device and writes to it only for a confirmed quarantine, restore or unhide. Safe Eject stops jobs first and reports refusal if Windows denies it.

UI wording: "USB monitoring scans drives when connected. It does not check files as you open them."

## Signed update package
`.sgu` is a ZIP with exactly: `manifest.json`, `manifest.sig` (64-byte Ed25519 over the exact manifest bytes), `payload.jsonl`.

Manifest: `{"format":1,"key_id":"...","sequence":12,"version":"2026.12.24.1","created":"...","payload_sha256":"...","payload_size":0,"record_count":0,"min_app_version":"1.0.0"}`

Payload line: `{"sha256":"...","threat":"...","severity":"high","source":"...","license":"..."}`. A package is a full snapshot.

Order of checks: size caps (64 KB manifest, 200 MB payload) and entry names; known key_id; signature; format and app version; `sequence` greater than installed; payload size and hash; every record valid; count matches. Then back up the database; in one transaction replace signatures and upsert threats by name (threats are never deleted, so history keeps its names); run an integrity check, restore the backup on failure. Keep 3 backups.

Private key: generated and kept offline by the owner, never in the repository or CI logs. Releases may embed a second key for rotation. v1 has manual import only. YARA rule delivery is deferred until a rule set is chosen.
