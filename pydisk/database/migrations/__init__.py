"""Ordered schema migrations. Each entry is (version, description, SQL script). Never edit shipped entries; append new ones."""
from __future__ import annotations

MIGRATIONS: list[tuple[int, str, str]] = [
    (1, "initial schema", """
CREATE TABLE cases(
    case_id TEXT PRIMARY KEY, name TEXT, investigator TEXT NOT NULL, organization TEXT,
    description TEXT, created_utc TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', notes TEXT);
CREATE TABLE evidence(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL, case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    path TEXT NOT NULL, segments TEXT, description TEXT, format TEXT, size_bytes INTEGER, media_size_bytes INTEGER,
    sector_size INTEGER, acquisition_date TEXT, examination_date TEXT, registered_utc TEXT NOT NULL,
    source_stat TEXT, stored_hashes TEXT, acquisition_notes TEXT,
    UNIQUE(case_id, evidence_id));
CREATE INDEX idx_evidence_case ON evidence(case_id);
CREATE TABLE evidence_hashes(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL, value TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'container',
    phase TEXT NOT NULL, computed_utc TEXT NOT NULL, duration_s REAL, matches_initial INTEGER, note TEXT);
CREATE INDEX idx_hash_ev ON evidence_hashes(evidence_pk, phase);
CREATE TABLE partitions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL, scheme TEXT, start_sector INTEGER, end_sector INTEGER, sector_count INTEGER,
    size_bytes INTEGER, byte_offset INTEGER, type_code TEXT, type_desc TEXT, name TEXT, bootable INTEGER,
    filesystem TEXT, fs_details TEXT, warnings TEXT,
    UNIQUE(evidence_pk, idx));
CREATE TABLE filesystem_entries(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    partition_idx INTEGER NOT NULL, path TEXT NOT NULL, name TEXT, inode TEXT, entry_type TEXT,
    allocated INTEGER, deleted INTEGER, size INTEGER, mode TEXT, uid INTEGER, gid INTEGER, nlink INTEGER,
    crtime TEXT, mtime TEXT, atime TEXT, ctime TEXT, tz_basis TEXT,
    is_hidden INTEGER, is_system INTEGER, is_ads INTEGER, recoverability TEXT, extra TEXT);
CREATE INDEX idx_fse_ev ON filesystem_entries(evidence_pk, partition_idx);
CREATE INDEX idx_fse_path ON filesystem_entries(evidence_pk, path);
CREATE INDEX idx_fse_deleted ON filesystem_entries(evidence_pk, deleted);
CREATE INDEX idx_fse_inode ON filesystem_entries(evidence_pk, partition_idx, inode);
CREATE TABLE recovered_files(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    partition_idx INTEGER, method TEXT NOT NULL, original_path TEXT, inode TEXT, output_path TEXT,
    size INTEGER, expected_size INTEGER, sha256 TEXT, md5 TEXT, sha1 TEXT, status TEXT NOT NULL,
    confidence TEXT, signature TEXT, byte_offset INTEGER, notes TEXT, recovered_utc TEXT NOT NULL);
CREATE INDEX idx_rec_ev ON recovered_files(evidence_pk);
CREATE INDEX idx_rec_sha ON recovered_files(sha256);
CREATE TABLE file_metadata(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    partition_idx INTEGER, path TEXT, inode TEXT, size INTEGER, sha256 TEXT, sha1 TEXT, md5 TEXT,
    mime TEXT, signature_type TEXT, extension_mismatch INTEGER, entropy REAL,
    suspicion_score INTEGER, indicators TEXT, details TEXT, analyzed_utc TEXT NOT NULL);
CREATE INDEX idx_fm_ev ON file_metadata(evidence_pk);
CREATE INDEX idx_fm_sha ON file_metadata(sha256);
CREATE TABLE yara_matches(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    source TEXT NOT NULL, path TEXT, inode TEXT, byte_offset INTEGER, rule TEXT NOT NULL, namespace TEXT,
    tags TEXT, meta TEXT, strings TEXT, ruleset_hash TEXT, scanned_utc TEXT NOT NULL);
CREATE INDEX idx_yara_ev ON yara_matches(evidence_pk, rule);
CREATE TABLE registry_artifacts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    hive TEXT, hive_path TEXT, artifact_type TEXT, key_path TEXT, value_name TEXT, value_data TEXT,
    username TEXT, last_write_utc TEXT, details TEXT);
CREATE INDEX idx_reg_ev ON registry_artifacts(evidence_pk, artifact_type);
CREATE TABLE event_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    log_file TEXT, channel TEXT, event_id INTEGER, record_id INTEGER, timestamp_utc TEXT, computer TEXT,
    provider TEXT, level INTEGER, username TEXT, data TEXT, detection_rule TEXT);
CREATE INDEX idx_evt_ev ON event_logs(evidence_pk, event_id);
CREATE INDEX idx_evt_ts ON event_logs(evidence_pk, timestamp_utc);
CREATE TABLE timeline_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    ts_utc TEXT, ts_original TEXT, tz_basis TEXT NOT NULL, ts_origin TEXT NOT NULL,
    source TEXT, event_type TEXT, macb TEXT, username TEXT, description TEXT, path TEXT, inode TEXT,
    suspicious INTEGER DEFAULT 0, details TEXT);
CREATE INDEX idx_tl_ev ON timeline_events(evidence_pk, ts_utc);
CREATE INDEX idx_tl_type ON timeline_events(evidence_pk, event_type);
CREATE TABLE ioc_matches(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    ioc_type TEXT NOT NULL, ioc_value TEXT NOT NULL, location TEXT, path TEXT, inode TEXT, byte_offset INTEGER,
    context TEXT, matched_utc TEXT NOT NULL);
CREATE INDEX idx_ioc_ev ON ioc_matches(evidence_pk, ioc_type);
CREATE TABLE findings(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL UNIQUE, case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    evidence_pk INTEGER REFERENCES evidence(id) ON DELETE CASCADE,
    rule TEXT NOT NULL, category TEXT, title TEXT, evidence_source TEXT, artifact_path TEXT,
    timestamp_utc TEXT, explanation TEXT, indicators TEXT, confidence TEXT, classification TEXT,
    recommended_action TEXT, created_utc TEXT NOT NULL);
CREATE INDEX idx_find_case ON findings(case_id, category);
CREATE TABLE operation_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, evidence_pk INTEGER, ts_utc TEXT NOT NULL,
    operation TEXT NOT NULL, params TEXT, status TEXT NOT NULL, message TEXT, duration_s REAL,
    tool_versions TEXT, config TEXT);
CREATE INDEX idx_oplog_case ON operation_logs(case_id, ts_utc);
CREATE TABLE chain_of_custody(
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, evidence_pk INTEGER, ts_utc TEXT NOT NULL,
    action TEXT NOT NULL, actor TEXT, details TEXT, prev_hash TEXT, entry_hash TEXT NOT NULL);
CREATE INDEX idx_coc_case ON chain_of_custody(case_id, id);
"""),
    (2, "analysis checkpoints for resumable operations", """
CREATE TABLE checkpoints(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_pk INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    task TEXT NOT NULL, state TEXT NOT NULL, updated_utc TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0,
    UNIQUE(evidence_pk, task));
"""),
]
