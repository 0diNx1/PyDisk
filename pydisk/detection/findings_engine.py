"""Findings persistence: assigns IDs, de-duplicates, and maps rules to recommended actions."""
from __future__ import annotations

import json
from typing import Any, Iterable, Optional

from ..constants import CLS_INDICATOR, CLS_OBSERVATION
from ..database.repository import Repository
from ..utils.formatting import utc_now

ACTIONS = {
    "persistence": "Verify the referenced target exists and review its content/hash; check the registry key/task creation time against the user's activity and the event log timeline; compare with a known-good baseline.",
    "eventlog": "Review the surrounding events (same logon ID / time window) and confirm with the account owner or change records.",
    "correlation": "Validate each linked artifact independently; correlation shows co-occurrence, not causation.",
    "suspicious_file": "Hash, YARA-scan and inspect the file; establish its origin and any execution evidence.",
    "yara": "Manually review the matching strings in context; confirm with a second tool or sandbox analysis (never execute on the analysis host).",
    "ioc": "Review the match context; confirm the IOC is not benign (shared hosting, backups, documentation) before attributing activity.",
}


class FindingsEngine:
    def __init__(self, repo: Repository, case_id: str, evidence_pk: Optional[int]):
        self.repo, self.case_id, self.evidence_pk = repo, case_id, evidence_pk

    def add(self, rule: str, category: str, title: str, artifact_path: str, explanation: str, evidence_source: str = "", timestamp_utc: Optional[str] = None,
            indicators: Optional[list] = None, confidence: str = "low", classification: str = CLS_OBSERVATION, recommended_action: str = "") -> Optional[str]:
        """Insert a finding unless an identical (rule, path, timestamp) one exists for this evidence. Returns the finding ID or None if duplicate."""
        dup = self.repo.query("SELECT finding_id FROM findings WHERE case_id=? AND evidence_pk IS ? AND rule=? AND artifact_path=? AND IFNULL(timestamp_utc,'')=IFNULL(?,'')",
                              [self.case_id, self.evidence_pk, rule, artifact_path, timestamp_utc])
        if dup:
            return None
        fid = self.repo.next_finding_id(self.case_id)
        self.repo.insert("findings", dict(finding_id=fid, case_id=self.case_id, evidence_pk=self.evidence_pk, rule=rule, category=category, title=title,
                                          evidence_source=evidence_source, artifact_path=artifact_path, timestamp_utc=timestamp_utc, explanation=explanation,
                                          indicators=indicators or [], confidence=confidence, classification=classification,
                                          recommended_action=recommended_action or ACTIONS.get(category, "Investigate further."), created_utc=utc_now()))
        return fid

    def add_draft(self, d: dict) -> Optional[str]:
        return self.add(d["rule"], d["category"], d["title"], d["artifact_path"], d["explanation"], d.get("evidence_source", ""), d.get("timestamp_utc"),
                        d.get("indicators"), d.get("confidence", "low"), d.get("classification", CLS_OBSERVATION), d.get("recommended_action", ""))

    def from_persistence(self, f: dict) -> Optional[str]:
        ind = [f"reason: {r}" for r in f["reasons"]] + [f"benign consideration: {b}" for b in f.get("benign_considerations", [])] + [f"command: {f['command']}"] * bool(f["command"])
        ev = f.get("evidence", {})
        if ev.get("target_path"):
            ind.append(f"target: {ev['target_path']} exists={ev.get('target_exists', True)}")
        return self.add(f["rule_id"], "persistence", f"{f['mechanism']}: {f['name']}", f["location"] or f["artifact_path"],
                        f"{f['reasons'][0] if f['reasons'] else f['mechanism']}. User: {f['user'] or 'n/a'}. Location: {f['location']}", "registry/filesystem",
                        f["timestamp"], ind, f["confidence"], f["classification"])

    def from_event(self, e: dict) -> Optional[str]:
        if e.get("severity") not in ("medium", "high"):
            return None
        ind = [f"event_id={e['event_id']}", f"record_id={e['record_id']}", f"computer={e['computer']}"] + [f"{k}={v}" for k, v in list(e["data"].items())[:8]] + [f"note: {n}" for n in e.get("notes", [])]
        return self.add(f"EVT-{e['event_id']}", "eventlog", e["detection_rule"] or f"Event {e['event_id']}", f"{e['log_file']}#record{e['record_id']}", e["description"],
                        "evtx", e["timestamp_utc"], ind, "medium" if e["severity"] == "high" else "low", CLS_INDICATOR if e.get("notes") else CLS_OBSERVATION)

    def list(self, category: Optional[str] = None, min_confidence: Optional[str] = None) -> list[dict]:
        sql, p = "SELECT * FROM findings WHERE case_id=?", [self.case_id]
        if self.evidence_pk is not None:
            sql += " AND evidence_pk=?"; p.append(self.evidence_pk)
        if category:
            sql += " AND category=?"; p.append(category)
        rows = [dict(r) for r in self.repo.query(sql + " ORDER BY id", p)]
        order = {"low": 0, "medium": 1, "high": 2}
        if min_confidence:
            rows = [r for r in rows if order.get(r["confidence"], 0) >= order[min_confidence]]
        for r in rows:
            r["indicators"] = json.loads(r["indicators"]) if r["indicators"] else []
        return rows
