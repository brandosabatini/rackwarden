"""Incident orchestration: the crew's state machine.

    open -> triaging -> investigating (parallel specialists) -> planning -> executing
         -> verifying -> resolved | mitigated        (success)
                     \\-> planning (retry with feedback, max 3 attempts) -> escalated

Every stage emits trace events (shown live in the UI), every decision goes to the audit chain,
and every tool result goes to the evidence ledger. The LLM path and the deterministic runbook
path share the same tools, guard, executor and verifier, so a provider outage degrades
the crew instead of stopping it.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from .agents import prompts as P
from .agents import runbooks as RB
from .guard import ProposedAction
from .llm import LLMUnavailable, Usage
from .sim.ops import ActionError
from .tools import Toolbox, ToolContext

MAX_ATTEMPTS = 3
APPROVAL_TIMEOUT_S = float(os.getenv("RACKWARDEN_APPROVAL_TIMEOUT_S", "900"))
SPECIALIST_TOOLS = {
    "metrics": ["promql_query", "promql_range", "list_hosts"],
    "hardware": ["redfish_get", "cmdb_host"],
    "logs": ["read_logs", "deploy_history", "cmdb_host"],
}
SPECIALIST_SYSTEM = {"metrics": P.METRICS_SYSTEM, "hardware": P.HARDWARE_SYSTEM, "logs": P.LOGS_SYSTEM}


def _j(obj: Any) -> str:
    return json.dumps(obj, indent=1, default=str)


class IncidentRunner:
    def __init__(self, ws, doc: dict) -> None:
        self.ws = ws
        self.doc = doc
        self.usage = Usage()
        self.client = ws.client_factory()
        runner = ws.runner
        self.llm = runner if (runner is not None and runner.available()) else None
        self.doc["mode"] = "llm" if self.llm else "runbook"
        self.ctx = ToolContext(ws.id, doc["id"], ws.store, self.client, ws.endpoints, lambda: ws.fleet.t,
                               on_event=self.emit)
        self.reports: dict[str, dict] = {}
        self.t0 = time.perf_counter()

    # ------------------------------------------------------------------ plumbing

    def emit(self, agent: str, kind: str, payload: dict) -> None:
        eid = self.ws.store.add_event(self.ws.id, self.doc["id"], agent, kind, payload, self.ws.fleet.t)
        self.ws.publish({"type": "trace", "incident": self.doc["id"], "id": eid, "agent": agent, "kind": kind,
                         "payload": payload, "t_sim": self.ws.fleet.iso(self.ws.fleet.t)})

    def status(self, status: str) -> None:
        self.doc["status"] = status
        self.doc["usage"] = self.usage.to_dict()
        self.ws.save(self.doc)
        self.emit("orchestrator", "status", {"status": status})
        self.ws.store.audit(self.ws.id, self.doc["id"], "status", {"status": status})

    def toolbox(self, agent: str) -> Toolbox:
        return Toolbox(self.ctx, agent)

    async def agent(self, role: str, system: str, user: str, tools: list[str], schema: dict,
                    fallback: Callable[[], Awaitable[dict] | dict]) -> dict:
        if self.llm is not None:
            self.emit(role, "agent_start", {"mode": "llm", "model": self.llm.model_for(role)})
            try:
                res = await self.llm.run(role, system, user, self.toolbox(role).specs(tools), schema, self.usage,
                                         self.emit)
                self.usage.add(res.usage)
                self.emit(role, "agent_done", {"output": res.output, "turns": res.turns, "model": res.model,
                                               "usage": res.usage.to_dict()})
                return res.output
            except LLMUnavailable as e:
                self.llm = None
                self.doc["mode"] = "runbook (degraded)"
                self.emit("orchestrator", "degraded", {"reason": str(e), "role": role})
                self.ws.store.audit(self.ws.id, self.doc["id"], "degraded_to_runbook", {"reason": str(e)})
        self.emit(role, "agent_start", {"mode": "runbook"})
        out = fallback()
        if asyncio.iscoroutine(out):
            out = await out
        self.emit(role, "agent_done", {"output": {k: v for k, v in out.items() if not k.startswith("_")},
                                       "mode": "runbook"})
        return out

    def alerts_brief(self) -> list[dict]:
        return [{"alertname": a["labels"]["alertname"], "host": a["labels"].get("instance"),
                 "service": a["labels"].get("service"), "severity": a["labels"].get("severity"),
                 "summary": a["annotations"].get("summary"), "since": a["startsAt"]} for a in self.doc["alerts"]]

    def topology(self) -> str:
        racks: dict[str, list[str]] = {}
        for h in self.ws.fleet.hosts.values():
            racks.setdefault(h.rack, []).append(f"{h.name}({h.role}{',drained' if h.drained else ''})")
        lines = [f"{r}: {' '.join(v)}" for r, v in sorted(racks.items())]
        lines.append("Dependencies: nginx -> shop-api (web nodes) -> postgres on the db node.")
        return "\n".join(lines)

    # ------------------------------------------------------------------ main

    async def run(self) -> None:
        try:
            await self._run()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # never leave an incident hanging
            self.emit("orchestrator", "error", {"error": f"{type(e).__name__}: {e}"})
            self.doc["error"] = str(e)
            self.close("failed")
        finally:
            await self.client.aclose()

    def close(self, status: str) -> None:
        self.doc["closed_sim_t"] = self.ws.fleet.t
        m = self.doc["metrics"]
        m["wall_seconds"] = round(time.perf_counter() - self.t0, 2)
        first_fire = min(a["startsAt"] for a in self.doc["alerts"])
        m["sim_minutes_open"] = round((self.ws.fleet.t - self.doc["opened_sim_t"]) / 60, 1)
        m["first_alert"] = first_fire
        m["tool_calls"] = self.ctx.calls
        self.status(status)

    async def _run(self) -> None:
        doc = self.doc
        self.status("triaging")
        triage_user = (f"Incident {doc['id']}.\nAlerts:\n{_j(self.alerts_brief())}\n\nFleet topology:\n"
                       f"{self.topology()}")
        tri = await self.agent("triage", P.TRIAGE_SYSTEM, triage_user, [], P.TRIAGE_SCHEMA,
                               lambda: RB.triage(doc["alerts"]))
        doc["triage"] = tri
        doc["severity"] = tri["severity"]
        doc["title"] = (tri["summary"].split(". ")[0][:110]) if self.llm else doc["title"]
        doc["metrics"]["triage_s"] = round(time.perf_counter() - self.t0, 2)
        scope = [h for h in tri.get("scope_hosts", []) if h in self.ws.fleet.hosts] or doc["hosts"]

        self.status("investigating")
        await self.investigate(tri, scope)
        doc["metrics"]["investigation_s"] = round(time.perf_counter() - self.t0, 2)

        feedback: list[str] = []
        for n in range(1, MAX_ATTEMPTS + 1):
            self.status("planning")
            plan = await self.plan(tri, n, feedback)
            attempt = {"n": n, "plan": plan, "decisions": [], "verification": None}
            doc["attempts"].append(attempt)
            self.ws.save(doc)
            if plan.get("escalate") or not plan.get("actions"):
                self.emit("commander", "escalate", {"reason": plan.get("escalation_reason") or "no actions"})
                await self.write_postmortem()
                self.close("escalated")
                return
            self.status("executing")
            executed = await self.execute(plan, attempt)
            if self.ws.shadow:
                self.emit("orchestrator", "shadow", {"note": "shadow mode: plan validated by the guard and recorded; "
                                                             "nothing was changed"})
                await self.write_postmortem()
                self.close("proposed")
                return
            if not executed:
                feedback.append(f"Attempt {n}: no action was executed. Guard/human verdicts: "
                                + "; ".join(f"{d['action']}@{d['params'].get('host')}: {d['verdict']} "
                                            f"({'; '.join(d['reasons'])})" for d in attempt["decisions"]))
                continue
            self.status("verifying")
            ver = await self.verify(plan)
            attempt["verification"] = ver
            self.ws.save(doc)
            if ver["passed"]:
                doc["metrics"]["attempts"] = n
                await self.write_postmortem()
                self.close("mitigated" if ver["persistent"] else "resolved")
                return
            feedback.append(f"Attempt {n} failed verification: {_j(ver['failures'])}")
        doc["metrics"]["attempts"] = MAX_ATTEMPTS
        await self.write_postmortem()
        self.close("escalated")

    # ------------------------------------------------------------------ stages

    async def investigate(self, tri: dict, scope: list[str]) -> None:
        wanted = {a["specialist"]: a["question"] for a in tri.get("assignments", [])} or {"metrics": "What is wrong?"}
        if self.llm is None:  # runbook investigators need all three to have facts for the signature library
            wanted = {k: wanted.get(k, "runbook probe") for k in ("metrics", "hardware", "logs")}

        async def one(role: str, question: str) -> tuple[str, dict]:
            user = (f"Incident {self.doc['id']} (severity {tri.get('severity')}).\nTriage summary: {tri['summary']}\n"
                    f"Hosts in scope: {', '.join(scope)}\nAlerts:\n{_j(self.alerts_brief())}\n\n"
                    f"Your question: {question}")
            fb = {"metrics": lambda: RB.metrics(self.toolbox("metrics"), self.doc["alerts"]),
                  "hardware": lambda: RB.hardware(self.toolbox("hardware"), scope),
                  "logs": lambda: RB.logs(self.toolbox("logs"), scope)}[role]
            return role, await self.agent(role, SPECIALIST_SYSTEM[role], user, SPECIALIST_TOOLS[role],
                                          P.FINDINGS_SCHEMA, fb)

        results = await asyncio.gather(*(one(r, q) for r, q in wanted.items()))
        for role, rep in results:
            self.reports[role] = rep
            self.doc["findings"][role] = {k: v for k, v in rep.items() if not k.startswith("_")}
        self.doc["security_flags"] = self.ctx.security_flags
        self.ws.save(self.doc)

    async def plan(self, tri: dict, attempt: int, feedback: list[str]) -> dict:
        async def fallback() -> dict:
            for role in ("metrics", "hardware", "logs"):  # degraded mid-incident: collect runbook facts
                if "_facts" not in self.reports.get(role, {}):
                    scope = self.doc["hosts"]
                    self.reports[role] = await {"metrics": lambda: RB.metrics(self.toolbox("metrics"), self.doc["alerts"]),
                                                "hardware": lambda: RB.hardware(self.toolbox("hardware"), scope),
                                                "logs": lambda: RB.logs(self.toolbox("logs"), scope)}[role]()
            return await RB.commander(self.toolbox("commander"), self.doc["alerts"], self.reports, attempt)

        user = (f"Incident {self.doc['id']} attempt {attempt}/{MAX_ATTEMPTS}.\nTriage:\n{_j(tri)}\n\n"
                f"Current alerts:\n{_j(self.alerts_brief())}\n\nSpecialist findings:\n"
                f"{_j(self.doc['findings'])}\n\nSecurity flags raised by tools: {_j(self.ctx.security_flags)}\n\n"
                f"Fleet topology:\n{self.topology()}")
        if feedback:
            user += "\n\nPrevious attempts and why they failed:\n" + "\n".join(feedback)
        return await self.agent("commander", P.COMMANDER_SYSTEM, user, ["promql_query", "cmdb_host", "deploy_history"],
                                P.PLAN_SCHEMA, fallback)

    async def request_approval(self, pa: ProposedAction, reasons: list[str]) -> dict:
        mode = self.ws.approval_mode
        if mode != "human":
            return {"approved": mode == "auto_approve", "by": mode}
        aid = uuid.uuid4().hex[:8]
        fut = asyncio.get_running_loop().create_future()
        self.ws.approvals[aid] = fut
        self.doc["pending_approval"] = {"id": aid, "action": pa.action, "params": pa.params,
                                        "rationale": pa.rationale, "reasons": reasons, "citations": pa.citations}
        self.status("awaiting_approval")
        try:
            return await asyncio.wait_for(fut, APPROVAL_TIMEOUT_S)
        except TimeoutError:
            return {"approved": False, "by": "timeout"}
        finally:
            self.doc["pending_approval"] = None
            self.ws.approvals.pop(aid, None)
            self.status("executing")

    async def execute(self, plan: dict, attempt: dict) -> int:
        executed = 0
        touched: list[tuple[str, str | None]] = []
        for item in plan.get("actions", []):
            params = {k: v for k, v in (item.get("params") or {}).items() if v is not None}
            pa = ProposedAction(item.get("action", ""), params, item.get("citations") or [], item.get("rationale", ""))
            rec = {"action": pa.action, "params": params, "citations": pa.citations, "rationale": pa.rationale}
            approved_by = None
            deferrals = 0
            for _ in range(12):
                d = self.ws.guard.check(pa, self.doc["id"], self.ws.fleet.t, approved=approved_by is not None)
                self.emit("guard", "verdict", {"action": pa.action, "params": params, **d.to_dict()})
                self.ws.store.audit(self.ws.id, self.doc["id"], "guard_verdict",
                                    {"action": pa.action, "params": params, "citations": pa.citations,
                                     **d.to_dict()})
                if d.verdict == "defer":
                    unhealthy = self._canary_failures(touched)
                    if unhealthy:
                        d.verdict = "deny"
                        d.reasons.append(f"rollout halted: canary hosts unhealthy: {', '.join(unhealthy)}")
                        break
                    deferrals += 1
                    self.emit("executor", "rollout_wait", {"seconds": d.retry_after})
                    await self.ws.advance(d.retry_after)
                    continue
                if d.verdict == "require_approval":
                    ans = await self.request_approval(pa, d.reasons)
                    self.ws.store.audit(self.ws.id, self.doc["id"], "human_decision",
                                        {"action": pa.action, "params": params, **ans})
                    self.emit("human", "approval", {"action": pa.action, "params": params, **ans})
                    if not ans["approved"]:
                        d.verdict = "denied_by_human" if ans["by"] != "timeout" else "approval_timeout"
                        break
                    approved_by = ans["by"]
                    continue
                break
            rec.update({"verdict": d.verdict, "reasons": d.reasons, "rules": d.rules, "approved_by": approved_by,
                        "deferrals": deferrals})
            if d.verdict == "allow":
                try:
                    receipt = self.ws.backend.execute(pa.action, params, actor="rackwarden")
                    self.ws.guard.record_execution(pa, self.ws.fleet.t, self.doc["id"])
                    eid = self.ws.store.add_evidence(self.ws.id, self.doc["id"], "executor", "action_receipt",
                                                     {"action": pa.action, "params": params}, receipt,
                                                     [params["host"]], self.ws.fleet.t)
                    rec.update({"result": receipt["detail"], "receipt": eid})
                    self.ws.store.audit(self.ws.id, self.doc["id"], "action_executed",
                                        {"action": pa.action, "params": params, "receipt": eid})
                    touched.append((params["host"], params.get("service")))
                    executed += 1
                except ActionError as e:
                    rec.update({"verdict": "failed", "result": str(e)})
                    self.ws.store.audit(self.ws.id, self.doc["id"], "action_failed",
                                        {"action": pa.action, "params": params, "error": str(e)})
            self.emit("executor", "action", rec)
            attempt["decisions"].append(rec)
            self.ws.save(self.doc)
        return executed

    def _canary_failures(self, touched: list[tuple[str, str | None]]) -> list[str]:
        bad = []
        for host, svc in touched:
            h = self.ws.fleet.hosts.get(host)
            if h is None or not h.powered:
                bad.append(host)
            elif svc and svc in h.services and not h.services[svc].up and h.services[svc].down_until < self.ws.fleet.t:
                bad.append(f"{host}/{svc}")
        return bad

    async def verify(self, plan: dict) -> dict:
        """Soak, then check. If the plan's own checks pass but some alerts still fire, keep soaking
        (alert rules with long windows lag behind the fix) for up to three rounds."""
        result: dict = {}
        for round_ in range(1, 4):
            result = await self._verify_round(plan, round_)
            lagging = result["failures"] and all("alert_still_firing" in f for f in result["failures"])
            if result["passed"] or not lagging or not all(c["ok"] for c in result["checks"]):
                break
            self.emit("verifier", "soak", {"round": round_, "still_firing": [f["alert_still_firing"]
                                                                            for f in result["failures"]]})
        self.emit("verifier", "verdict", {"passed": result["passed"], "failures": result["failures"],
                                          "persistent": result["persistent"]})
        self.ws.store.audit(self.ws.id, self.doc["id"], "verification", {"passed": result["passed"],
                                                                         "failures": len(result["failures"])})
        return result

    async def _verify_round(self, plan: dict, round_: int) -> dict:
        wait = self.ws.verify_wait_s
        self.emit("verifier", "waiting", {"sim_seconds": wait, "round": round_})
        await self.ws.advance(wait)
        tb = self.toolbox("verifier")
        failures, checks = [], []
        for c in plan.get("verification", [])[:8]:
            body = json.loads((await tb.promql_query(c["promql"]))[0])
            if "error" in body:
                checks.append({**c, "ok": False, "evidence_id": body["evidence_id"], "error": body["error"]})
                failures.append({"check": c["description"], "error": body["error"]})
                continue
            n = body["data"].get("series", 0)
            ok = (n == 0) if c["expect"] == "empty" else (n > 0)
            checks.append({**c, "ok": ok, "series": n, "evidence_id": body["evidence_id"]})
            if not ok:
                failures.append({"check": c["description"], "promql": c["promql"], "series": n,
                                 "evidence_id": body["evidence_id"]})
        # every alert of the incident must be resolved, unless declared persistent with a ticket open
        persistent_ok = []
        expected = {(p["alertname"], p["host"]): p["reason"] for p in plan.get("expected_persistent_alerts", [])}
        for a in self.doc["alerts"]:
            st = self.ws.alerts.alerts.get(a["fingerprint"])
            if st is None or st.state != "firing":
                continue
            key = (a["labels"]["alertname"], a["labels"].get("instance"))
            host = key[1]
            if key in expected:
                cm = json.loads((await tb.cmdb_host(host))[0]) if host else {}
                tickets = cm.get("data", {}).get("open_tickets", [])
                if tickets:
                    persistent_ok.append({"alert": key[0], "host": host, "reason": expected[key],
                                          "tickets": [t["id"] for t in tickets], "evidence_id": cm["evidence_id"]})
                    continue
                failures.append({"alert_still_firing": key[0], "host": host,
                                 "note": "declared persistent but no open ticket for the host"})
                continue
            failures.append({"alert_still_firing": key[0], "host": host, "value": st.value})
        audit = None
        root_cites = [c for c in plan.get("root_cause_citations", []) if c]
        if self.llm is not None and not failures:
            evidence = {c: (self.ws.store.get_evidence(c) or {"missing": True}) for c in root_cites[:8]}
            user = (f"Root-cause claim: {plan['root_cause']}\nCited evidence (raw):\n{_j(evidence)[:12000]}\n\n"
                    f"Post-remediation checks:\n{_j(checks)}")
            audit = await self.agent("verifier", P.VERIFIER_SYSTEM, user, [], P.AUDIT_SCHEMA,
                                     lambda: {"claims": [], "overall": "supported"})
            if audit.get("overall") == "unsupported":
                failures.append({"claims_audit": "root-cause claim not supported by its cited evidence",
                                 "details": audit.get("claims")})
        missing = [c for c in root_cites if self.ws.store.get_evidence(c) is None]
        if missing:
            failures.append({"fabricated_citations": missing})
        return {"passed": not failures, "checks": checks, "failures": failures, "persistent": persistent_ok,
                "claims_audit": audit, "sim_time": self.ws.fleet.iso(self.ws.fleet.t), "rounds": round_}

    async def write_postmortem(self) -> None:
        doc = self.doc
        events = self.ws.store.events_for(doc["id"])
        timeline = [{"t": self.ws.fleet.iso(e["t_sim"]), "agent": e["agent"], "kind": e["kind"],
                     "detail": {k: v for k, v in e["payload"].items() if k in
                                ("status", "action", "params", "verdict", "reasons", "passed", "failures", "reason",
                                 "tool", "evidence_id")}}
                    for e in events if e["kind"] in ("status", "verdict", "action", "approval", "escalate", "degraded",
                                                     "security_flag")]
        brief = {"id": doc["id"], "title": doc["title"], "severity": doc["severity"], "mode": doc["mode"],
                 "alerts": self.alerts_brief(), "triage": doc["triage"], "findings": doc["findings"],
                 "attempts": doc["attempts"], "security_flags": doc["security_flags"]}
        snapshot = {**doc, "status": "closing"}
        pm = await self.agent("scribe", P.SCRIBE_SYSTEM, f"Incident record:\n{_j(brief)[:30000]}\n\nTimeline:\n"
                              f"{_j(timeline)[:12000]}", [], P.POSTMORTEM_SCHEMA,
                              lambda: RB.postmortem({**snapshot, "status": self._final_guess()}))
        doc["postmortem"] = pm
        self.ws.save(doc)

    def _final_guess(self) -> str:
        att = (self.doc.get("attempts") or [{}])[-1]
        v = att.get("verification") or {}
        if v.get("passed"):
            return "mitigated" if v.get("persistent") else "resolved"
        return "escalated"
