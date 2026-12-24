-- SELWY GUARD schema v1. UTC ISO-8601 text timestamps. SHA-256 as 64 lowercase hex.
PRAGMA foreign_keys = ON;

CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE devices (
  id INTEGER PRIMARY KEY,
  volume_serial TEXT NOT NULL,
  vendor_id TEXT, product_id TEXT, device_serial TEXT,
  label TEXT, filesystem TEXT, size_bytes INTEGER CHECK (size_bytes >= 0),
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  UNIQUE (volume_serial, size_bytes)
);
CREATE TABLE device_events (
  id INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  event TEXT NOT NULL CHECK (event IN ('arrived','removed','ejected')),
  mount_point TEXT, at TEXT NOT NULL
);
CREATE TABLE scans (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('quick','deep','custom','usb_quick','usb_deep','inspector')),
  status TEXT NOT NULL CHECK (status IN ('queued','running','completed','cancelled','device_removed','failed','interrupted')),
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  parent_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
  targets_json TEXT NOT NULL,
  files_seen INTEGER NOT NULL DEFAULT 0, files_skipped INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL, finished_at TEXT
);
CREATE TABLE scan_errors (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path TEXT NOT NULL, code TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE signature_updates (
  id INTEGER PRIMARY KEY,
  sequence INTEGER NOT NULL UNIQUE CHECK (sequence > 0),
  version TEXT NOT NULL, key_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
  record_count INTEGER NOT NULL, applied_at TEXT NOT NULL
);
CREATE TABLE threats (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL CHECK (severity IN ('test','low','medium','high','critical')),
  description TEXT, source TEXT NOT NULL, source_license TEXT NOT NULL
);
CREATE TABLE signatures (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64 AND sha256 = lower(sha256)),
  threat_id INTEGER NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
  update_id INTEGER NOT NULL REFERENCES signature_updates(id)
) WITHOUT ROWID;
CREATE TABLE detections (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path TEXT NOT NULL, sha256 TEXT, size_bytes INTEGER,
  verdict TEXT NOT NULL CHECK (verdict IN ('info','suspicious','likely_malicious','known_threat','test_file')),
  score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
  confidence TEXT NOT NULL CHECK (confidence IN ('low','medium','high','confirmed')),
  threat_id INTEGER REFERENCES threats(id) ON DELETE SET NULL,
  state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open','ignored','quarantined','restored','deleted','missing')),
  detected_at TEXT NOT NULL
);
CREATE TABLE detection_signals (
  id INTEGER PRIMARY KEY,
  detection_id INTEGER NOT NULL REFERENCES detections(id) ON DELETE CASCADE,
  signal_code TEXT NOT NULL, evidence_group TEXT NOT NULL, weight INTEGER NOT NULL,
  evidence TEXT NOT NULL, rule_author TEXT, rule_reference TEXT
);
CREATE TABLE allowlist (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
  note TEXT, added_at TEXT NOT NULL
);
CREATE TABLE quarantine_items (
  id INTEGER PRIMARY KEY,
  detection_id INTEGER REFERENCES detections(id) ON DELETE SET NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','stored','quarantined','restoring','restored','deleted','failed')),
  original_path TEXT NOT NULL, volume_serial TEXT NOT NULL,
  blob_name TEXT NOT NULL UNIQUE,
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64), size_bytes INTEGER NOT NULL,
  attributes INTEGER NOT NULL, created_at_fs TEXT, modified_at_fs TEXT,
  nonce BLOB NOT NULL, auth_tag BLOB,
  quarantined_at TEXT NOT NULL, resolved_at TEXT
);
CREATE TABLE recovery_log (
  id INTEGER PRIMARY KEY,
  action TEXT NOT NULL CHECK (action IN ('quarantine','restore','delete','unhide')),
  quarantine_item_id INTEGER REFERENCES quarantine_items(id) ON DELETE SET NULL,
  path TEXT NOT NULL, before_json TEXT, after_json TEXT,
  outcome TEXT NOT NULL CHECK (outcome IN ('ok','failed','cancelled')),
  error_code TEXT, at TEXT NOT NULL
);

CREATE INDEX ix_devevents_device ON device_events(device_id, at);
CREATE INDEX ix_scans_started ON scans(started_at DESC);
CREATE INDEX ix_scans_device ON scans(device_id);
CREATE INDEX ix_scans_parent ON scans(parent_scan_id);
CREATE INDEX ix_scanerr_scan ON scan_errors(scan_id);
CREATE INDEX ix_det_scan ON detections(scan_id);
CREATE INDEX ix_det_state ON detections(state, detected_at DESC);
CREATE INDEX ix_det_sha ON detections(sha256);
CREATE INDEX ix_signals_det ON detection_signals(detection_id);
CREATE INDEX ix_sig_threat ON signatures(threat_id);
CREATE INDEX ix_sig_update ON signatures(update_id);
CREATE INDEX ix_det_threat ON detections(threat_id);
CREATE INDEX ix_q_state ON quarantine_items(state, quarantined_at DESC);
CREATE INDEX ix_q_det ON quarantine_items(detection_id);
CREATE INDEX ix_log_item ON recovery_log(quarantine_item_id, at);

INSERT INTO schema_version VALUES (1, strftime('%Y-%m-%dT%H:%M:%SZ','now'));
