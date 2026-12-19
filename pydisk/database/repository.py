"""Data access layer. Column names are validated against the live schema (no SQL injection via dict keys)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Iterable, Optional

from ..exceptions import DatabaseError
from ..utils.formatting import utc_now
from .connection import Database
from .models import EvidenceRecord


def _ser(v: Any) -> Any:
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(v, default=str, sort_keys=True)
    if isinstance(v, bool):
        return int(v)
    return v


class Repository:
    """All persistence goes through here."""

    def __init__(self, db: Database):
        self.db = db
        self._cols: dict[str, set[str]] = {}

    # ---------- generic ----------
    def _columns(self, table: str) -> set[str]:
        if table not in self._cols:
            rows = self.db.conn.execute(f"PRAGMA table_info({table})").fetchall()
            if not rows:
                raise DatabaseError(f"Unknown table {table}")
            self._cols[table] = {r["name"] for r in rows}
        return self._cols[table]

    def insert(self, table: str, row: dict[str, Any]) -> int:
        cols = self._columns(table)
        bad = set(row) - cols
        if bad:
            raise DatabaseError(f"Unknown columns for {table}: {sorted(bad)}")
        keys = list(row)
        sql = f"INSERT INTO {table}({','.join(keys)}) VALUES({','.join('?' * len(keys))})"
        try:
            with self.db.transaction() as c:
                return c.execute(sql, [_ser(row[k]) for k in keys]).lastrowid
        except sqlite3.Error as e:
            raise DatabaseError(f"Insert into {table} failed: {e}") from e

    def insert_many(self, table: str, rows: Iterable[dict[str, Any]]) -> int:
        rows = list(rows)
        if not rows:
            return 0
        keys = list(rows[0])
        cols = self._columns(table)
        if set(keys) - cols:
            raise DatabaseError(f"Unknown columns for {table}: {sorted(set(keys) - cols)}")
        sql = f"INSERT INTO {table}({','.join(keys)}) VALUES({','.join('?' * len(keys))})"
        try:
            with self.db.transaction() as c:
                c.executemany(sql, [[_ser(r.get(k)) for k in keys] for r in rows])
        except sqlite3.Error as e:
            raise DatabaseError(f"Bulk insert into {table} failed: {e}") from e
        return len(rows)

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        try:
            return self.db.conn.execute(sql, list(params)).fetchall()
        except sqlite3.Error as e:
            raise DatabaseError(f"Query failed: {e}") from e

    def delete_where(self, table: str, where: str, params: Iterable[Any]) -> None:
        self._columns(table)
        with self.db.transaction() as c:
            c.execute(f"DELETE FROM {table} WHERE {where}", list(params))

    # ---------- cases ----------
    def create_case(self, case_id: str, investigator: str, name: str = "", organization: str = "", description: str = "") -> None:
        if self.get_case(case_id):
            raise DatabaseError(f"Case {case_id} already exists")
        self.insert("cases", dict(case_id=case_id, name=name, investigator=investigator, organization=organization,
                                  description=description, created_utc=utc_now()))
        self.add_custody(case_id, None, "case_created", investigator, f"Case {case_id} created")

    def get_case(self, case_id: str) -> Optional[sqlite3.Row]:
        r = self.query("SELECT * FROM cases WHERE case_id=?", [case_id])
        return r[0] if r else None

    def list_cases(self) -> list[sqlite3.Row]:
        return self.query("SELECT c.*, (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.case_id) AS evidence_count FROM cases c ORDER BY created_utc")

    # ---------- evidence ----------
    def add_evidence(self, **kw: Any) -> int:
        kw.setdefault("registered_utc", utc_now())
        return self.insert("evidence", kw)

    def get_evidence(self, case_id: str, evidence_id: str) -> Optional[EvidenceRecord]:
        r = self.query("SELECT * FROM evidence WHERE case_id=? AND evidence_id=?", [case_id, evidence_id])
        return self._rec(r[0]) if r else None

    def get_evidence_by_path(self, case_id: str, path: str) -> Optional[EvidenceRecord]:
        r = self.query("SELECT * FROM evidence WHERE case_id=? AND path=?", [case_id, path])
        return self._rec(r[0]) if r else None

    def list_evidence(self, case_id: Optional[str] = None) -> list[EvidenceRecord]:
        rows = self.query("SELECT * FROM evidence" + (" WHERE case_id=?" if case_id else "") + " ORDER BY id", [case_id] if case_id else [])
        return [self._rec(r) for r in rows]

    @staticmethod
    def _rec(r: sqlite3.Row) -> EvidenceRecord:
        j = lambda s, d: json.loads(s) if s else d  # noqa: E731
        return EvidenceRecord(pk=r["id"], evidence_id=r["evidence_id"], case_id=r["case_id"], path=r["path"],
                              segments=j(r["segments"], [r["path"]]), format=r["format"] or "", size_bytes=r["size_bytes"] or 0,
                              media_size_bytes=r["media_size_bytes"] or 0, sector_size=r["sector_size"] or 512,
                              description=r["description"] or "", acquisition_date=r["acquisition_date"],
                              examination_date=r["examination_date"], source_stat=j(r["source_stat"], {}),
                              stored_hashes=j(r["stored_hashes"], {}))

    def add_hash(self, evidence_pk: int, algorithm: str, value: str, phase: str, scope: str = "container",
                 duration_s: Optional[float] = None, matches_initial: Optional[bool] = None, note: str = "") -> int:
        return self.insert("evidence_hashes", dict(evidence_pk=evidence_pk, algorithm=algorithm, value=value, scope=scope, phase=phase,
                                                    computed_utc=utc_now(), duration_s=duration_s,
                                                    matches_initial=None if matches_initial is None else int(matches_initial), note=note))

    def get_hashes(self, evidence_pk: int, phase: Optional[str] = None, scope: Optional[str] = None) -> list[sqlite3.Row]:
        sql, p = "SELECT * FROM evidence_hashes WHERE evidence_pk=?", [evidence_pk]
        if phase:
            sql += " AND phase=?"; p.append(phase)
        if scope:
            sql += " AND scope=?"; p.append(scope)
        return self.query(sql + " ORDER BY id", p)

    def replace_partitions(self, evidence_pk: int, rows: list[dict]) -> None:
        with self.db.transaction():
            self.delete_where("partitions", "evidence_pk=?", [evidence_pk])
            self.insert_many("partitions", [dict(r, evidence_pk=evidence_pk) for r in rows])

    # ---------- logging / custody ----------
    def log_operation(self, case_id: Optional[str], evidence_pk: Optional[int], operation: str, status: str, params: Optional[dict] = None,
                      message: str = "", duration_s: Optional[float] = None, tool_versions: Optional[dict] = None,
                      config: Optional[dict] = None) -> int:
        return self.insert("operation_logs", dict(case_id=case_id, evidence_pk=evidence_pk, ts_utc=utc_now(), operation=operation,
                                                  status=status, params=params, message=message, duration_s=duration_s,
                                                  tool_versions=tool_versions, config=config))

    def add_custody(self, case_id: str, evidence_pk: Optional[int], action: str, actor: str, details: str = "") -> int:
        """Append a hash-chained custody record (each entry commits to the previous one)."""
        with self.db.transaction():
            prev = self.query("SELECT entry_hash FROM chain_of_custody WHERE case_id=? ORDER BY id DESC LIMIT 1", [case_id])
            prev_hash = prev[0][0] if prev else ""
            ts = utc_now()
            payload = json.dumps([case_id, evidence_pk, ts, action, actor, details, prev_hash])
            return self.insert("chain_of_custody", dict(case_id=case_id, evidence_pk=evidence_pk, ts_utc=ts, action=action, actor=actor,
                                                         details=details, prev_hash=prev_hash,
                                                         entry_hash=hashlib.sha256(payload.encode()).hexdigest()))

    def verify_custody_chain(self, case_id: str) -> tuple[bool, Optional[int]]:
        prev = ""
        for r in self.query("SELECT * FROM chain_of_custody WHERE case_id=? ORDER BY id", [case_id]):
            payload = json.dumps([r["case_id"], r["evidence_pk"], r["ts_utc"], r["action"], r["actor"], r["details"], prev])
            if r["prev_hash"] != prev or r["entry_hash"] != hashlib.sha256(payload.encode()).hexdigest():
                return False, r["id"]
            prev = r["entry_hash"]
        return True, None

    # ---------- checkpoints (resumable operations) ----------
    def save_checkpoint(self, evidence_pk: int, task: str, state: dict, completed: bool = False) -> None:
        with self.db.transaction() as c:
            c.execute("INSERT INTO checkpoints(evidence_pk,task,state,updated_utc,completed) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(evidence_pk,task) DO UPDATE SET state=excluded.state, updated_utc=excluded.updated_utc, completed=excluded.completed",
                      (evidence_pk, task, json.dumps(state), utc_now(), int(completed)))

    def load_checkpoint(self, evidence_pk: int, task: str) -> Optional[dict]:
        r = self.query("SELECT state, completed FROM checkpoints WHERE evidence_pk=? AND task=?", [evidence_pk, task])
        return dict(json.loads(r[0]["state"]), _completed=bool(r[0]["completed"])) if r else None

    def clear_checkpoint(self, evidence_pk: int, task: str) -> None:
        self.delete_where("checkpoints", "evidence_pk=? AND task=?", [evidence_pk, task])

    # ---------- findings ----------
    def next_finding_id(self, case_id: str) -> str:
        n = self.query("SELECT COUNT(*) FROM findings WHERE case_id=?", [case_id])[0][0]
        return f"{case_id}-F{n + 1:04d}"
