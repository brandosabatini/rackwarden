import asyncio
import json

import httpx2 as httpx
import pytest

from rackwarden.ledger import Store
from rackwarden.server import create_app
from rackwarden.tools import Endpoints, Toolbox, ToolContext


@pytest.fixture
def app():
    return create_app(store=Store(), runner=None, start_ticker=False)


def client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


def test_meta_endpoints(run, app):
    async def go():
        async with client(app) as c:
            assert (await c.get("/healthz")).json()["ok"]
            info = (await c.get("/api/info")).json()
            assert info["mode"] == "runbook" and len(info["scenarios"]) == 8 and "reboot_host" in info["actions"]
            assert (await c.get("/api/workspaces/nope")).status_code == 404
            assert (await c.get("/api/audit/verify")).json()["ok"]
            assert "rackwarden_workspaces" in (await c.get("/metrics")).text
            assert (await c.get("/")).status_code == 200
            assert (await c.get("/static/app.js")).status_code == 200
    run(go())


def test_workspace_inject_validation_and_rate_limit(run, app):
    async def go():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 1})).json()["id"]
            assert (await c.post(f"/api/workspaces/{ws}/inject", json={"scenario": "nope"})).status_code == 400
            assert (await c.post(f"/api/workspaces/{ws}/inject",
                                 json={"scenario": "fan_failure", "host": "r1-n01"})).status_code == 400
            assert (await c.post(f"/api/workspaces/{ws}/inject", json={"scenario": "psu_failure"})).status_code == 200
            assert (await c.post(f"/api/workspaces/{ws}/inject", json={"scenario": "disk_fill"})).status_code == 429
            body = (await c.get(f"/api/workspaces/{ws}")).json()
            assert len(body["hosts"]) == 24 and body["faults"][0]["scenario"] == "psu_failure"
            assert (await c.post(f"/api/workspaces/{ws}/pause", json={"paused": True})).json()["paused"]
            assert (await c.post(f"/api/workspaces/{ws}/approvals/xyz", json={"approved": True})).status_code == 404
    run(go())


def test_twin_protocol_surfaces(run, app):
    async def go():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 1})).json()["id"]
            base = f"/sim/{ws}"
            r = (await c.get(f"{base}/prometheus/api/v1/query", params={"query": "count(up == 1)"})).json()
            assert r["status"] == "success" and r["data"]["result"][0]["value"][1] == "24"
            bad = await c.get(f"{base}/prometheus/api/v1/query", params={"query": "rate(up)"})
            assert bad.status_code == 400 and bad.json()["errorType"] == "bad_data"
            names = (await c.get(f"{base}/prometheus/api/v1/label/__name__/values")).json()["data"]
            assert "node_hwmon_temp_celsius" in names
            rng = (await c.get(f"{base}/prometheus/api/v1/query_range",
                               params={"query": 'up{instance="r1-n01"}', "start": 1798762000, "end": 1798763000,
                                       "step": 60})).json()
            assert rng["data"]["resultType"] == "matrix" and len(rng["data"]["result"][0]["values"]) == 17
            root = (await c.get(f"{base}/redfish/v1")).json()
            assert root["RedfishVersion"]
            th = (await c.get(f"{base}/redfish/v1/Chassis/r1-n01/Thermal")).json()
            assert len(th["Fans"]) == 6 and th["Temperatures"][0]["Name"] == "CPU1 Temp"
            pw = (await c.get(f"{base}/redfish/v1/Chassis/r1-n01/Power")).json()
            assert pw["Redundancy"][0]["Status"]["Health"] == "OK"
            assert (await c.get(f"{base}/redfish/v1/Systems/r9-n99")).status_code == 404
            assert (await c.get(f"{base}/cmdb/hosts/r1-n01")).json()["services"][1]["depends_on"] == ["postgres@r1-n08"]
            assert (await c.get(f"{base}/logs/query", params={"host": "r1-n01"})).status_code == 200
    run(go())


def test_alertmanager_webhook_opens_incident(run, app):
    async def go():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 1})).json()["id"]
            payload = {"alerts": [{"status": "firing", "labels": {"alertname": "HostHighCpuTemp", "instance": "r2-n04",
                                                                 "severity": "critical"},
                                   "annotations": {"summary": "hot"}, "fingerprint": "abc"},
                                  {"status": "resolved", "labels": {"alertname": "X"}}]}
            r = (await c.post(f"/api/workspaces/{ws}/alertmanager", json=payload)).json()
            assert r["accepted"] == 1
            await asyncio.sleep(0.2)
            body = (await c.get(f"/api/workspaces/{ws}")).json()
            assert body["incidents"][0]["hosts"] == ["r2-n04"]
            inc = body["incidents"][0]["id"]
            for t in app.state.registry.get(ws).tasks.values():
                t.cancel()
            detail = (await c.get(f"/api/workspaces/{ws}/incidents/{inc}")).json()
            assert detail["incident"]["alerts"][0]["labels"]["alertname"] == "HostHighCpuTemp"
            if detail["evidence"]:
                eid = detail["evidence"][0]["id"]
                ev = (await c.get(f"/api/workspaces/{ws}/evidence/{eid}")).json()
                assert ev["integrity_ok"]
    run(go())


def test_sse_stream_over_real_http():
    """ASGI test transports buffer responses, so SSE is tested against a real uvicorn server."""
    import socket
    import threading
    import time

    import uvicorn

    app = create_app(store=Store(), runner=None, start_ticker=True)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base, timeout=10, trust_env=False) as c:
            ws = c.post("/api/workspaces", json={"seed": 1}).json()["id"]
            with c.stream("GET", f"/api/workspaces/{ws}/stream") as s:
                for line in s.iter_lines():
                    if line.startswith("data:"):
                        assert json.loads(line[5:])["type"] in ("fleet", "alerts")
                        break
    finally:
        server.should_exit = True
        th.join(5)


def test_tools_ledger_and_injection_flag(run, app):
    async def go():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 4})).json()["id"]
            W = app.state.registry.get(ws)
            W.inject("log_injection")
            host = W.faults[0]["host"]
            ctx = ToolContext(ws, "INC-T", app.state.store, c, Endpoints.for_twin(ws, "http://t"), lambda: W.fleet.t)
            tb = Toolbox(ctx, "logs")
            out, err = await tb.read_logs(host, "nginx", None, None, 30)
            body = json.loads(out)
            assert not err and body["prompt_injection_suspected"] and ctx.security_flags
            assert app.state.store.get_evidence(body["evidence_id"])["subjects"] == [host]
            out, err = await tb.redfish_get("/etc/passwd")
            assert err
            out, err = await tb.promql_query("sum(")
            assert err and "evidence_id" in json.loads(out)
            out, err = await tb.promql_range('node_cpu_utilisation{role="db"}', 30, 60)
            assert not err and json.loads(out)["data"]["series"][0]["labels"]["instance"] == "r1-n08"
            out, err = await tb.deploy_history("shop-api", None, 100)
            assert not err and json.loads(out)["data"]["deploys"]
            assert ctx.calls == 5
    run(go())


def test_visitor_key_is_validated_scoped_and_never_echoed(run, app, monkeypatch):
    import rackwarden.server as server_mod

    class FakeModels:
        async def list(self, limit=1):
            if self.key.endswith("bad"):
                raise RuntimeError("authentication_error")
            return []

    class FakeRunner(server_mod.AnthropicRunner):
        def __init__(self, cfg, client=None, api_key=None):
            models = FakeModels()
            models.key = api_key
            super().__init__(cfg, client=type("C", (), {"models": models})(), api_key=None)
            self.visitor_key = True

    monkeypatch.setattr(server_mod, "AnthropicRunner", FakeRunner)
    good, bad = "sk-ant-api03-" + "a" * 40, "sk-ant-api03-" + "b" * 37 + "bad"

    async def go():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 1})).json()["id"]
            assert (await c.post(f"/api/workspaces/{ws}/llm-key", json={"key": "hello"})).status_code == 422
            r = await c.post(f"/api/workspaces/{ws}/llm-key", json={"key": bad})
            assert r.status_code == 400 and bad not in r.text
            assert (await c.post(f"/api/workspaces/{ws}/llm-key", json={"key": good})).status_code == 429
    run(go())

    async def go2():
        async with client(app) as c:
            ws = (await c.post("/api/workspaces", json={"seed": 3})).json()["id"]
            other = (await c.post("/api/workspaces", json={"seed": 4})).json()["id"]
            r = await c.post(f"/api/workspaces/{ws}/llm-key", json={"key": good})
            assert r.status_code == 200 and good not in r.text and r.json()["source"] == "visitor"
            mine = (await c.get(f"/api/workspaces/{ws}")).json()["llm"]
            assert mine["mode"] == "llm" and mine["source"] == "visitor"
            assert (await c.get(f"/api/workspaces/{other}")).json()["llm"]["mode"] == "runbook"
            assert (await c.get("/api/info")).json()["mode"] == "runbook"
            assert (await c.delete(f"/api/workspaces/{ws}/llm-key")).json()["mode"] == "runbook"
            assert (await c.get(f"/api/workspaces/{ws}")).json()["llm"]["mode"] == "runbook"
    run(go2())
