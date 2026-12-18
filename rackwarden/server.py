"""FastAPI application: REST + Server-Sent Events API, the web console, and the twin's HTTP surfaces."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import time
from collections import Counter

import httpx2 as httpx
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .guard import Policy
from .ledger import Store
from .llm import AnthropicRunner, LLMConfig
from .sim.alerts import AlertState
from .sim.http_api import build_router
from .sim.ops import ACTION_SPECS
from .sim.scenarios import SCENARIOS
from .workspace import FINAL, WorkspaceRegistry

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
KEY_RE = re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,200}")
TICK_SECONDS = float(os.getenv("RACKWARDEN_TICK_SECONDS", "1.0"))


def create_app(store: Store | None = None, runner: AnthropicRunner | None = None, start_ticker: bool = True,
               verify_wait_s: float = 480) -> FastAPI:
    store = store or Store(os.getenv("RACKWARDEN_DB", "data/rackwarden.db"))
    if runner is None and os.getenv("RACKWARDEN_MODE", "auto") != "runbook" and AnthropicRunner.key_configured():
        runner = AnthropicRunner(LLMConfig.from_env())
    policy = Policy.load(os.getenv("RACKWARDEN_POLICY"))

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(ticker()) if start_ticker else None
        yield
        if task:
            task.cancel()
        for ws in list(registry.items.values()):
            for t in ws.tasks.values():
                t.cancel()

    app = FastAPI(title="RackWarden", version=__version__, lifespan=lifespan,
                  description="Evidence-gated multi-agent on-call crew for data-centre incidents.")

    def client_factory_for(ws_id: str):
        return lambda: httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://twin")

    registry = WorkspaceRegistry(store, client_factory_for, runner, policy,
                                 max_workspaces=int(os.getenv("RACKWARDEN_MAX_WORKSPACES", "40")))
    app.state.registry = registry
    app.state.store = store
    app.state.runner = runner
    last_inject: dict[str, float] = {}
    last_key: dict[str, float] = {}

    app.include_router(build_router(lambda ws: registry.get(ws).fleet))

    async def ticker() -> None:
        while True:
            await asyncio.sleep(TICK_SECONDS)
            for ws in list(registry.items.values()):
                if not ws.paused:
                    ws.step()
                    ws.publish({"type": "fleet"})

    def ws_or_404(ws_id: str):
        try:
            return registry.get(ws_id)
        except KeyError:
            raise HTTPException(404, "workspace not found (it may have expired); create a new one") from None

    # ------------------------------------------------------------------ meta

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__, "workspaces": len(registry.items),
                "llm": runner is not None, "model": runner.cfg.model if runner else None}

    @app.get("/api/info")
    def info():
        return {
            "version": __version__,
            "mode": "llm" if runner else "runbook",
            "model": runner.cfg.model if runner else None,
            "role_models": {r: runner.model_for(r) for r in ("triage", "metrics", "hardware", "logs", "commander",
                                                               "verifier", "scribe")} if runner else {},
            "budget": {"daily_usd": runner.budget.daily_usd, "spent_today_usd": round(runner.budget.spent, 4)}
            if runner else None,
            "scenarios": [{"key": s.key, "title": s.title, "description": s.description} for s in SCENARIOS.values()],
            "actions": ACTION_SPECS,
            "policy": policy.doc,
        }

    # ------------------------------------------------------------------ workspaces

    @app.post("/api/workspaces")
    def create_workspace(body: dict = Body(default={})):
        seed = body.get("seed")
        ws = registry.create(seed=int(seed) if seed is not None else None, verify_wait_s=verify_wait_s)
        return {"id": ws.id, "seed": ws.fleet.seed}

    @app.get("/api/workspaces/{ws_id}")
    def get_workspace(ws_id: str):
        ws = ws_or_404(ws_id)
        f = ws.fleet
        return {
            "id": ws.id, "sim_time": f.iso(f.t), "paused": ws.paused, "seed": f.seed,
            "hosts": f.summary(),
            "alerts": [ws.alerts.to_alertmanager(a, f.iso) for a in ws.alerts.firing()],
            "incidents": [{k: d[k] for k in ("id", "title", "status", "severity", "mode", "hosts")}
                          for d in sorted(ws.incidents.values(), key=lambda d: d["opened_sim_t"], reverse=True)],
            "faults": ws.faults, "grades": ws.grades(), "tickets": f.tickets[-20:],
            "llm": {"mode": "llm" if ws.runner else "runbook",
                    "model": ws.runner.cfg.model if ws.runner else None,
                    "source": None if not ws.runner else ("visitor" if getattr(ws.runner, "visitor_key", False) else "server"),
                    "spent_usd": round(ws.runner.budget.spent, 4) if ws.runner else 0.0},
        }

    @app.post("/api/workspaces/{ws_id}/llm-key")
    async def set_visitor_key(ws_id: str, body: dict = Body(...)):
        """Bring your own Anthropic key: kept in memory for this workspace only, never stored or logged."""
        ws = ws_or_404(ws_id)
        if os.getenv("RACKWARDEN_ALLOW_VISITOR_KEYS", "1") != "1":
            raise HTTPException(403, "this deployment does not accept visitor keys")
        key = str(body.get("key", "")).strip()
        if not KEY_RE.fullmatch(key):
            raise HTTPException(422, "that does not look like an Anthropic API key (sk-ant-...)")
        now = time.time()
        if now - last_key.get(ws_id, 0) < 5:
            raise HTTPException(429, "one key check every 5 seconds, please")
        last_key[ws_id] = now
        candidate = AnthropicRunner(LLMConfig.from_env(), api_key=key)
        try:
            await candidate.client.models.list(limit=1)
        except Exception as e:  # noqa: BLE001 - report the class only, never the request
            raise HTTPException(400, f"Anthropic rejected the key ({type(e).__name__})") from None
        ws.runner = candidate
        return {"ok": True, "mode": "llm", "model": candidate.cfg.model, "source": "visitor"}

    @app.delete("/api/workspaces/{ws_id}/llm-key")
    def clear_visitor_key(ws_id: str):
        ws = ws_or_404(ws_id)
        ws.runner = runner
        return {"ok": True, "mode": "llm" if runner else "runbook"}

    @app.post("/api/workspaces/{ws_id}/inject")
    def inject_fault(ws_id: str, body: dict = Body(...)):
        ws = ws_or_404(ws_id)
        now = time.time()
        if now - last_inject.get(ws_id, 0) < 5:
            raise HTTPException(429, "one fault every 5 seconds, please")
        active = [d for d in ws.incidents.values() if d["status"] not in FINAL]
        if len(active) >= 3:
            raise HTTPException(429, "three incidents are already in progress in this workspace")
        try:
            rec = ws.inject(body.get("scenario", ""), body.get("host"))
        except KeyError:
            raise HTTPException(400, f"unknown scenario; choose one of {sorted(SCENARIOS)}") from None
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        last_inject[ws_id] = now
        return {**rec, "sim_time": ws.fleet.iso(rec["injected_at"])}

    @app.post("/api/workspaces/{ws_id}/advance")
    async def advance(ws_id: str, body: dict = Body(default={})):
        ws = ws_or_404(ws_id)
        minutes = max(0.25, min(float(body.get("minutes", 5)), 60))
        await ws.advance(minutes * 60)
        return {"sim_time": ws.fleet.iso(ws.fleet.t)}

    @app.post("/api/workspaces/{ws_id}/pause")
    def pause(ws_id: str, body: dict = Body(default={})):
        ws = ws_or_404(ws_id)
        ws.paused = bool(body.get("paused", not ws.paused))
        return {"paused": ws.paused}

    # ------------------------------------------------------------------ incidents

    @app.get("/api/workspaces/{ws_id}/incidents/{inc_id}")
    def get_incident(ws_id: str, inc_id: str):
        ws = ws_or_404(ws_id)
        doc = ws.incidents.get(inc_id)
        if doc is None:
            raise HTTPException(404, "incident not found")
        evidence = store.evidence_for(inc_id)
        return {
            "incident": doc,
            "events": store.events_for(inc_id),
            "evidence": [{"id": e["id"], "agent": e["agent"], "tool": e["tool"], "args": e["args"],
                          "subjects": e["subjects"]} for e in evidence],
            "audit": store.audit_for(inc_id),
        }

    @app.get("/api/workspaces/{ws_id}/evidence/{eid}")
    def get_evidence(ws_id: str, eid: str):
        ws_or_404(ws_id)
        ev = store.get_evidence(eid)
        if ev is None:
            raise HTTPException(404, "no such evidence")
        return {**ev, "integrity_ok": store.verify_evidence(eid)}

    @app.post("/api/workspaces/{ws_id}/approvals/{aid}")
    def approve(ws_id: str, aid: str, body: dict = Body(...)):
        ws = ws_or_404(ws_id)
        ok = ws.resolve_approval(aid, bool(body.get("approved")), str(body.get("by", "console-user"))[:40])
        if not ok:
            raise HTTPException(404, "no pending approval with that id")
        return {"ok": True}

    @app.post("/api/workspaces/{ws_id}/incidents/{inc_id}/start")
    async def start_incident(ws_id: str, inc_id: str):
        ws = ws_or_404(ws_id)
        if inc_id not in ws.incidents:
            raise HTTPException(404, "incident not found")
        ws.start(inc_id)
        return {"ok": True}

    @app.get("/api/workspaces/{ws_id}/stream")
    async def stream(ws_id: str, request: Request):
        ws = ws_or_404(ws_id)
        q: asyncio.Queue = asyncio.Queue()
        ws.subscribers.add(q)

        async def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15)
                    except TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                    yield f"data: {json.dumps(ev, default=str)}\n\n"
            finally:
                ws.subscribers.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------------ integrations

    @app.post("/api/workspaces/{ws_id}/alertmanager")
    async def alertmanager_webhook(ws_id: str, payload: dict = Body(...)):
        """Alertmanager webhook receiver (``webhook_configs.url``): opens/updates incidents."""
        ws = ws_or_404(ws_id)
        accepted = 0
        for a in payload.get("alerts", []):
            if a.get("status") != "firing" or "alertname" not in a.get("labels", {}):
                continue
            fp = a.get("fingerprint") or json.dumps(a["labels"], sort_keys=True)
            st = AlertState(dict(a["labels"]), dict(a.get("annotations", {})), ws.fleet.t, 0.0,
                            state="firing", fired_at=ws.fleet.t, fp=fp)
            ws.on_alert(st)
            accepted += 1
        return {"accepted": accepted}

    @app.get("/api/audit/verify")
    def audit_verify():
        return store.verify_chain()

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics():
        statuses: Counter = Counter()
        verdicts: Counter = Counter()
        tool_calls, cost = 0, 0.0
        for ws in registry.items.values():
            for d in ws.incidents.values():
                statuses[d["status"]] += 1
                tool_calls += d.get("metrics", {}).get("tool_calls", 0)
                cost += d.get("usage", {}).get("cost_usd", 0.0)
                for att in d.get("attempts", []):
                    for dec in att.get("decisions", []):
                        verdicts[dec["verdict"]] += 1
        lines = ["# HELP rackwarden_workspaces Active workspaces", "# TYPE rackwarden_workspaces gauge",
                 f"rackwarden_workspaces {len(registry.items)}",
                 "# HELP rackwarden_incidents Incidents by status", "# TYPE rackwarden_incidents gauge"]
        lines += [f'rackwarden_incidents{{status="{s}"}} {n}' for s, n in sorted(statuses.items())]
        lines += ["# HELP rackwarden_guard_verdicts Guard verdicts on proposed actions",
                  "# TYPE rackwarden_guard_verdicts gauge"]
        lines += [f'rackwarden_guard_verdicts{{verdict="{v}"}} {n}' for v, n in sorted(verdicts.items())]
        lines += ["# TYPE rackwarden_tool_calls gauge", f"rackwarden_tool_calls {tool_calls}",
                  "# TYPE rackwarden_llm_cost_usd gauge", f"rackwarden_llm_cost_usd {cost:.4f}"]
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ console

    if os.path.isdir(WEB_DIR):
        app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(WEB_DIR, "index.html"))

    return app


def main() -> None:  # pragma: no cover - entry point
    import uvicorn

    uvicorn.run("rackwarden.server:create_app", factory=True, host="0.0.0.0",
                port=int(os.getenv("PORT", "8000")), proxy_headers=True)


if __name__ == "__main__":  # pragma: no cover
    main()
