"""A workspace is one isolated estate: a twin fleet, its alerting, its incidents and its crew.

The public demo gives every visitor their own workspace (bounded LRU with TTL) so judges can
inject faults without stepping on each other.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable

import httpx2 as httpx

from .guard import Guard, Policy
from .ledger import Store
from .llm import AnthropicRunner
from .sim.alerts import AlertEvaluator, AlertState
from .sim.fleet import Fleet
from .sim.ops import DryRunActionBackend, SimActionBackend
from .sim.promql import Evaluator
from .sim.scenarios import SCENARIOS, grade, inject
from .tools import Endpoints

FINAL = {"resolved", "mitigated", "escalated", "failed", "proposed"}
TIER = {"web": "web-tier", "db": "web-tier"}


class FleetInventory:
    def __init__(self, fleet: Fleet) -> None:
        self.fleet = fleet

    def host(self, name: str) -> dict | None:
        h = self.fleet.hosts.get(name)
        return None if h is None else {"name": h.name, "role": h.role, "rack": h.rack, "drained": h.drained}

    def rack_hosts(self, rack: str) -> list[dict]:
        return [{"name": h.name, "drained": h.drained} for h in self.fleet.hosts.values() if h.rack == rack]


class Workspace:
    def __init__(self, ws_id: str, store: Store, client_factory: Callable[[], httpx.AsyncClient],
                 runner: AnthropicRunner | None, policy: Policy, seed: int | None = None,
                 auto_respond: bool = True, approval_mode: str = "human", verify_wait_s: float = 480) -> None:
        self.id = ws_id
        self.store = store
        self.runner = runner
        self.client_factory = client_factory
        self.fleet = Fleet(seed=seed if seed is not None else secrets.randbelow(10_000))
        self.alerts = AlertEvaluator(Evaluator(self.fleet.tsdb))
        external = Endpoints.external_from_env()
        self.shadow = external is not None or os.getenv("RACKWARDEN_EXECUTOR") == "dryrun"
        self.backend = DryRunActionBackend() if self.shadow else SimActionBackend(self.fleet)
        self.guard = Guard(policy, store, FleetInventory(self.fleet))
        self.endpoints = external or Endpoints.for_twin(ws_id)
        if external is not None:  # talk to real systems over the network, not to the in-process twin
            self.client_factory = lambda: httpx.AsyncClient(timeout=20.0)
        self.auto_respond = auto_respond
        self.approval_mode = approval_mode  # human | auto_deny | auto_approve
        self.verify_wait_s = verify_wait_s
        self.incidents: dict[str, dict] = {}
        self.tasks: dict[str, asyncio.Task] = {}
        self.approvals: dict[str, asyncio.Future] = {}
        self.subscribers: set[asyncio.Queue] = set()
        self.faults: list[dict] = []
        self.created = time.time()
        self.touched = time.time()
        self._seq = 0
        self.paused = False
        self.alerts.evaluate(self.fleet.t)

    # ------------------------------------------------------------------ events

    def publish(self, event: dict) -> None:
        for q in list(self.subscribers):
            if q.qsize() < 1000:
                q.put_nowait(event)

    # ------------------------------------------------------------------ time

    def step(self) -> None:
        self.fleet.tick()
        firing, resolved = self.alerts.evaluate(self.fleet.t)
        for a in firing:
            self.on_alert(a)
        if firing or resolved:
            self.publish({"type": "alerts", "firing": len(self.alerts.firing())})

    async def advance(self, seconds: float) -> None:
        steps = max(1, int(round(seconds / 15)))
        for i in range(steps):
            self.step()
            if i % 8 == 7:
                await asyncio.sleep(0)
        self.publish({"type": "fleet"})

    # ------------------------------------------------------------------ correlation

    def _group(self, host: str) -> str:
        h = self.fleet.hosts.get(host)
        return TIER.get(h.role, host) if h else host

    def correlate(self, a: AlertState) -> dict | None:
        host = a.labels.get("instance", "")
        for doc in self.incidents.values():
            if doc["status"] in FINAL:
                continue
            groups = {self._group(h) for h in doc["hosts"]}
            if host in doc["hosts"] or self._group(host) in groups:
                return doc
        return None

    def on_alert(self, a: AlertState) -> None:
        alert = self.alerts.to_alertmanager(a, self.fleet.iso)
        doc = self.correlate(a)
        host = a.labels.get("instance", "")
        if doc is not None:
            if a.fp not in {x["fingerprint"] for x in doc["alerts"]}:
                doc["alerts"].append(alert)
                if host and host not in doc["hosts"]:
                    doc["hosts"].append(host)
                self.store.add_event(self.id, doc["id"], "correlator", "alert_attached", alert, self.fleet.t)
                self.publish({"type": "incident", "id": doc["id"]})
                self.save(doc)
            return
        self._seq += 1
        inc_id = f"INC-{self.id[:4].upper()}-{self._seq:03d}"
        recurrence = [d["id"] for d in self.incidents.values()
                      if host in d["hosts"] and d["status"] in FINAL
                      and self.fleet.t - d.get("closed_sim_t", 0) < 7200
                      and a.labels["alertname"] in {x["labels"]["alertname"] for x in d["alerts"]}]
        doc = {
            "id": inc_id, "ws": self.id, "title": f"{a.labels['alertname']} on {host or 'fleet'}",
            "status": "open", "severity": None, "mode": None, "hosts": [host] if host else [],
            "alerts": [alert], "opened_sim_t": self.fleet.t, "opened_wall": time.time(),
            "recurrence_of": recurrence, "attempts": [], "findings": {}, "triage": None,
            "security_flags": [], "usage": {}, "metrics": {}, "pending_approval": None, "postmortem": None,
        }
        self.incidents[inc_id] = doc
        self.store.add_event(self.id, inc_id, "correlator", "incident_opened", alert, self.fleet.t)
        self.store.audit(self.id, inc_id, "incident_opened", {"alert": alert["labels"]})
        self.save(doc)
        self.publish({"type": "incident", "id": inc_id})
        if self.auto_respond:
            self.start(inc_id)

    def start(self, inc_id: str) -> None:
        from .orchestrator import IncidentRunner

        if inc_id in self.tasks and not self.tasks[inc_id].done():
            return
        self.tasks[inc_id] = asyncio.get_running_loop().create_task(IncidentRunner(self, self.incidents[inc_id]).run())

    def save(self, doc: dict) -> None:
        self.store.save_incident(self.id, doc)

    # ------------------------------------------------------------------ faults

    def inject(self, scenario: str, host: str | None = None) -> dict:
        if scenario not in SCENARIOS:
            raise KeyError(scenario)
        rec = inject(self.fleet, scenario, host)
        self.faults.append(rec)
        self.store.audit(self.id, None, "fault_injected", rec)
        self.publish({"type": "fault", **rec})
        return rec

    def grades(self) -> list[dict]:
        return [grade(self.fleet, f) for f in self.faults]

    # ------------------------------------------------------------------ approvals

    def resolve_approval(self, approval_id: str, approved: bool, who: str) -> bool:
        fut = self.approvals.get(approval_id)
        if fut is None or fut.done():
            return False
        fut.set_result({"approved": approved, "by": who})
        return True


class WorkspaceRegistry:
    def __init__(self, store: Store, client_factory_for: Callable[[str], Callable[[], httpx.AsyncClient]],
                 runner: AnthropicRunner | None, policy: Policy, max_workspaces: int = 40,
                 ttl_s: float = 3 * 3600) -> None:
        self.store = store
        self.client_factory_for = client_factory_for
        self.runner = runner
        self.policy = policy
        self.max = max_workspaces
        self.ttl = ttl_s
        self.items: OrderedDict[str, Workspace] = OrderedDict()

    def create(self, **kw) -> Workspace:
        self.evict()
        ws_id = kw.pop("ws_id", None) or secrets.token_hex(4)
        ws = Workspace(ws_id, self.store, self.client_factory_for(ws_id), self.runner, self.policy, **kw)
        self.items[ws_id] = ws
        return ws

    def get(self, ws_id: str) -> Workspace:
        ws = self.items[ws_id]
        ws.touched = time.time()
        self.items.move_to_end(ws_id)
        return ws

    def evict(self) -> None:
        now = time.time()
        for k in [k for k, w in self.items.items() if now - w.touched > self.ttl]:
            self._drop(k)
        while len(self.items) >= self.max:
            self._drop(next(iter(self.items)))

    def _drop(self, k: str) -> None:
        ws = self.items.pop(k)
        for t in ws.tasks.values():
            t.cancel()


def env_flag(name: str, default: str = "") -> str:
    return os.getenv(name, default)
