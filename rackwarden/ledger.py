"""Evidence ledger and tamper-evident audit chain, persisted in SQLite.

* **Evidence**: every tool call result is stored content-addressed (``ev-`` + SHA-256 prefix of
  the canonical JSON). Agents must cite evidence IDs for every claim and every proposed action;
  the policy guard rejects actions whose citations do not exist or do not concern the target.
* **Audit chain**: every decision (guard verdicts, approvals, executions, state changes) is
  appended to a hash chain (``hash = sha256(prev_hash || canonical(entry))``). ``verify()``
  recomputes the chain and reports the first broken link, so tampering with history is detectable.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, ws TEXT, incident_id TEXT, agent TEXT, tool TEXT,
  args TEXT, result TEXT, subjects TEXT, t_wall REAL, t_sim REAL, digest TEXT
);
CREATE INDEX IF NOT EXISTS evidence_incident ON evidence(incident_id);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ws TEXT, incident_id TEXT, kind TEXT,
  payload TEXT, t_wall REAL, prev_hash TEXT, hash TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ws TEXT, incident_id TEXT, t_wall REAL, t_sim REAL,
  agent TEXT, kind TEXT, payload TEXT
);
CREATE INDEX IF NOT EXISTS events_incident ON events(incident_id);
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, ws TEXT, updated REAL, doc TEXT);
CREATE INDEX IF NOT EXISTS incidents_ws ON incidents(ws);
"""


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ evidence

    def add_evidence(self, ws: str, incident_id: str, agent: str, tool: str, args: dict, result: Any,
                     subjects: list[str], t_sim: float) -> str:
        # the incident is part of the address: identical observations in two incidents are two pieces of evidence
        body = {"ws": ws, "incident_id": incident_id, "tool": tool, "args": args, "result": result, "t_sim": t_sim}
        digest = sha256(canonical(body))
        eid = "ev-" + digest[:10]
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (eid, ws, incident_id, agent, tool, canonical(args), canonical(result),
                 canonical(sorted(set(subjects))), time.time(), t_sim, digest),
            )
        return eid

    def get_evidence(self, eid: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        if not row:
            return None
        return {
            "id": row["id"], "ws": row["ws"], "incident_id": row["incident_id"], "agent": row["agent"], "tool": row["tool"],
            "args": json.loads(row["args"]), "result": json.loads(row["result"]),
            "subjects": json.loads(row["subjects"]), "t_sim": row["t_sim"], "digest": row["digest"],
        }

    def verify_evidence(self, eid: str) -> bool:
        ev = self.get_evidence(eid)
        if not ev:
            return False
        body = {"ws": ev["ws"], "incident_id": ev["incident_id"], "tool": ev["tool"], "args": ev["args"],
                "result": ev["result"], "t_sim": ev["t_sim"]}
        digest = sha256(canonical(body))
        return digest == ev["digest"] and eid == "ev-" + digest[:10]

    def evidence_for(self, incident_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT id FROM evidence WHERE incident_id=? ORDER BY t_wall", (incident_id,))
        return [e for r in rows.fetchall() if (e := self.get_evidence(r["id"]))]

    # ------------------------------------------------------------------ audit chain

    def audit(self, ws: str, incident_id: str | None, kind: str, payload: dict) -> str:
        with self._lock:
            last = self.conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            t = time.time()
            entry = {"ws": ws, "incident_id": incident_id, "kind": kind, "payload": payload, "t_wall": t}
            h = sha256(prev + canonical(entry))
            self.conn.execute(
                "INSERT INTO audit (ws, incident_id, kind, payload, t_wall, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (ws, incident_id, kind, canonical(payload), t, prev, h),
            )
            return h

    def verify_chain(self) -> dict:
        prev = GENESIS
        n = 0
        for row in self.conn.execute("SELECT * FROM audit ORDER BY seq"):
            entry = {"ws": row["ws"], "incident_id": row["incident_id"], "kind": row["kind"],
                     "payload": json.loads(row["payload"]), "t_wall": row["t_wall"]}
            expect = sha256(prev + canonical(entry))
            if row["prev_hash"] != prev or row["hash"] != expect:
                return {"ok": False, "entries": n, "broken_at": row["seq"]}
            prev = row["hash"]
            n += 1
        return {"ok": True, "entries": n, "head": prev}

    def audit_for(self, incident_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM audit WHERE incident_id=? ORDER BY seq", (incident_id,))
        return [{"seq": r["seq"], "kind": r["kind"], "payload": json.loads(r["payload"]), "t_wall": r["t_wall"],
                 "hash": r["hash"], "prev_hash": r["prev_hash"]} for r in rows.fetchall()]

    # ------------------------------------------------------------------ trace events & incidents

    def add_event(self, ws: str, incident_id: str, agent: str, kind: str, payload: dict, t_sim: float) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO events (ws, incident_id, t_wall, t_sim, agent, kind, payload) VALUES (?,?,?,?,?,?,?)",
                (ws, incident_id, time.time(), t_sim, agent, kind, canonical(payload)),
            )
            return int(cur.lastrowid or 0)

    def events_for(self, incident_id: str, after: int = 0) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM events WHERE incident_id=? AND id>? ORDER BY id",
                                 (incident_id, after))
        return [{"id": r["id"], "t_wall": r["t_wall"], "t_sim": r["t_sim"], "agent": r["agent"], "kind": r["kind"],
                 "payload": json.loads(r["payload"])} for r in rows.fetchall()]

    def save_incident(self, ws: str, doc: dict) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?)",
                              (doc["id"], ws, time.time(), canonical(doc)))

    def get_incident(self, incident_id: str) -> dict | None:
        row = self.conn.execute("SELECT doc FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return json.loads(row["doc"]) if row else None

    def list_incidents(self, ws: str) -> list[dict]:
        rows = self.conn.execute("SELECT doc FROM incidents WHERE ws=? ORDER BY updated DESC", (ws,))
        return [json.loads(r["doc"]) for r in rows.fetchall()]
