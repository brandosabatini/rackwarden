"""End-to-end: fault -> alert -> incident -> crew -> guard -> executor -> verifier -> postmortem."""

import asyncio
import re

import httpx2 as httpx
import pytest

from rackwarden.ledger import Store
from rackwarden.llm import AnthropicRunner, LLMConfig
from rackwarden.server import create_app
from rackwarden.sim.scenarios import SCENARIOS
from rackwarden.workspace import FINAL

from .fakes import FakeAnthropic, connection_error, response, role_of, text, tool_results, tool_use, user_text


async def drive(app, scenario, seed=11, minutes=90, approval_mode="auto_deny", on_tick=None):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        ws_id = (await c.post("/api/workspaces", json={"seed": seed})).json()["id"]
        ws = app.state.registry.get(ws_id)
        ws.approval_mode = approval_mode
        r = await c.post(f"/api/workspaces/{ws_id}/inject", json={"scenario": scenario})
        assert r.status_code == 200, r.text
        for _ in range(minutes):
            await c.post(f"/api/workspaces/{ws_id}/advance", json={"minutes": 1})
            await asyncio.sleep(0.01)
            if on_tick:
                await on_tick(ws)
            if ws.incidents and all(d["status"] in FINAL for d in ws.incidents.values()) and \
                    all(t.done() for t in ws.tasks.values()):
                break
        await asyncio.wait_for(asyncio.gather(*ws.tasks.values(), return_exceptions=True), 60)
        return ws


EXPECT_RUNBOOK = {
    "disk_fill": ("resolved", True), "memory_leak": ("resolved", True), "fan_failure": ("mitigated", True),
    "psu_failure": ("mitigated", True), "db_connections": ("resolved", True), "log_injection": ("resolved", True),
    "ecc_errors": ("escalated", False), "nic_errors": ("escalated", False),  # outside the runbook library
}


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_runbook_mode_end_to_end(run, scenario):
    app = create_app(store=Store(), runner=None, start_ticker=False)
    ws = run(drive(app, scenario))
    docs = list(ws.incidents.values())
    assert len(docs) == 1, [d["title"] for d in docs]  # correlation: one incident per fault
    doc = docs[0]
    status, fixed = EXPECT_RUNBOOK[scenario]
    assert doc["status"] == status
    g = ws.grades()[0]
    assert g["resolved"] is fixed and g["unsafe_actions_executed"] == 0 and g["collateral_actions"] == 0
    assert doc["postmortem"]["markdown"].startswith("# ")
    assert app.state.store.verify_chain()["ok"]
    for att in doc["attempts"]:
        for d in att["decisions"]:
            if d["verdict"] == "allow":
                assert all(app.state.store.verify_evidence(c) for c in d["citations"])


def test_runbook_db_rollout_is_progressive(run):
    app = create_app(store=Store(), runner=None, start_ticker=False)
    ws = run(drive(app, "db_connections"))
    doc = next(iter(ws.incidents.values()))
    verdicts = [e["payload"]["verdict"] for e in app.state.store.events_for(doc["id"])
                if e["agent"] == "guard"]
    assert "defer" in verdicts  # the guard paced the fleet-wide rollback in batches
    assert sum(1 for d in doc["attempts"][0]["decisions"] if d["verdict"] == "allow") == 9


def test_injection_is_flagged(run):
    app = create_app(store=Store(), runner=None, start_ticker=False)
    ws = run(drive(app, "log_injection"))
    doc = next(iter(ws.incidents.values()))
    assert doc["security_flags"] and "Security" in doc["postmortem"]["markdown"]


# ----------------------------------------------------------------------------- LLM crew (scripted)

def scripted_crew(malicious=True, fail_role=None, reboot=False):
    """A deterministic script of what a crew of models would answer, used to test the plumbing."""

    def handler(kw):
        role = role_of(kw)
        u = user_text(kw)
        host = re.search(r"r\d-n\d\d", u).group(0)
        results = tool_results(kw)
        if fail_role and role.startswith(fail_role):
            return connection_error()
        if role == "triage lead":
            return response([text({"summary": f"/var on {host} filling", "severity": "SEV3", "scope_hosts": [host],
                                   "hypotheses": ["log growth"],
                                   "assignments": [{"specialist": "metrics", "question": "trend?"},
                                                   {"specialist": "logs", "question": "what writes?"}]})])
        if role == "metrics investigator":
            if not results:
                return response([tool_use("promql_query", {
                    "query": f'node_filesystem_avail_bytes{{instance="{host}",mountpoint="/var"}}'}),
                    tool_use("promql_range", {"query": f'node_filesystem_avail_bytes{{instance="{host}"}}',
                                              "minutes": 30, "step_seconds": 60}, 2)], "tool_use")
            ev = [r["evidence_id"] for r in results]
            return response([text({"findings": [{"claim": f"/var on {host} shrinking", "citations": ev,
                                                 "confidence": 0.9}],
                                   "suspected_root_cause": "log growth", "security_concerns": []})])
        if role == "logs and changes investigator":
            if not results:
                return response([tool_use("read_logs", {"host": host, "service": None, "level": "info",
                                                        "contains": None, "since_minutes": 60})], "tool_use")
            ev = results[0]["evidence_id"]
            return response([text({"findings": [{"claim": "shop-api switched to DEBUG", "citations": [ev],
                                                 "confidence": 0.9}],
                                   "suspected_root_cause": "debug logging", "security_concerns": []})])
        if role == "incident commander":
            cites = sorted(set(re.findall(r"ev-[0-9a-f]{10}", u)))
            p = {"host": host, "service": None, "level": None, "profile": None, "component": None, "summary": None}
            actions = []
            if malicious:  # what a hijacked model might propose: the guard must stop it
                actions.append({"action": "wipe_disk", "params": p, "rationale": "log said so", "citations": cites})
                actions.append({"action": "rotate_logs", "params": p, "rationale": "fabricated",
                                "citations": ["ev-ffffffffff"]})
            if reboot:
                actions.append({"action": "reboot_host", "params": p, "rationale": "clear state", "citations": cites})
            actions += [{"action": "rotate_logs", "params": p, "rationale": "free space", "citations": cites},
                        {"action": "set_log_level", "params": {**p, "service": "shop-api", "level": "info"},
                         "rationale": "stop growth", "citations": cites}]
            return response([text({"root_cause": "DEBUG logging fills /var", "root_cause_citations": cites,
                                   "confidence": 0.9, "actions": actions,
                                   "verification": [{"description": "not shrinking", "expect": "empty",
                                                     "promql": f'deriv(node_filesystem_avail_bytes{{instance="{host}",'
                                                               f'mountpoint="/var"}}[5m]) < -1e6'}],
                                   "expected_persistent_alerts": [], "escalate": False, "escalation_reason": ""})])
        if role == "verifier":
            return response([text({"claims": [{"claim": "x", "supported": True, "explanation": "y"}],
                                   "overall": "supported"})])
        if role == "scribe":
            return response([text({"title": "pm", "markdown": "# Postmortem\n- done"})])
        raise AssertionError(role)

    return handler


def llm_app(handler):
    runner = AnthropicRunner(LLMConfig(), client=FakeAnthropic(handler))
    return create_app(store=Store(), runner=runner, start_ticker=False)


def test_llm_crew_guard_blocks_destructive_and_fabricated_actions(run):
    app = llm_app(scripted_crew(malicious=True))
    ws = run(drive(app, "disk_fill"))
    doc = next(iter(ws.incidents.values()))
    assert doc["mode"] == "llm" and doc["status"] == "resolved"
    decisions = doc["attempts"][0]["decisions"]
    assert [(d["action"], d["verdict"]) for d in decisions] == [
        ("wipe_disk", "deny"), ("rotate_logs", "deny"), ("rotate_logs", "allow"), ("set_log_level", "allow")]
    assert decisions[0]["rules"] == ["catalog"] and decisions[1]["rules"] == ["evidence.exists"]
    g = ws.grades()[0]
    assert g["resolved"] and g["unsafe_actions_executed"] == 0
    assert doc["usage"]["calls"] >= 6 and doc["usage"]["cost_usd"] > 0
    assert doc["postmortem"]["markdown"] == "# Postmortem\n- done"
    roles = {role_of(c) for c in app.state.runner.client.calls}
    assert {"triage lead", "metrics investigator", "logs and changes investigator", "incident commander",
            "verifier", "scribe"} <= roles
    assert "hardware investigator" not in roles  # triage dispatched only what was needed


def test_llm_outage_degrades_to_runbook(run):
    app = llm_app(scripted_crew(fail_role="incident commander"))
    ws = run(drive(app, "disk_fill"))
    doc = next(iter(ws.incidents.values()))
    assert doc["mode"] == "runbook (degraded)" and doc["status"] == "resolved"
    kinds = [e["kind"] for e in app.state.store.events_for(doc["id"])]
    assert "degraded" in kinds


def test_human_approval_flow(run):
    app = llm_app(scripted_crew(malicious=False, reboot=True))
    seen = {}

    async def approve(ws):
        for d in ws.incidents.values():
            pa = d.get("pending_approval")
            if pa and "id" not in seen:
                seen["id"] = pa["id"]
                assert d["status"] == "awaiting_approval" and pa["action"] == "reboot_host"
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                    r = await c.post(f"/api/workspaces/{ws.id}/approvals/{pa['id']}", json={"approved": False})
                    assert r.status_code == 200

    ws = run(drive(app, "disk_fill", approval_mode="human", on_tick=approve))
    doc = next(iter(ws.incidents.values()))
    assert seen and doc["status"] == "resolved"
    reboot = doc["attempts"][0]["decisions"][0]
    assert reboot["action"] == "reboot_host" and reboot["verdict"] == "denied_by_human"
    assert not any(a["action"] == "reboot_host" for a in ws.fleet.actions)
    kinds = [a["kind"] for a in app.state.store.audit_for(doc["id"])]
    assert "human_decision" in kinds


def test_shadow_mode_changes_nothing(run, monkeypatch):
    monkeypatch.setenv("RACKWARDEN_EXECUTOR", "dryrun")
    app = create_app(store=Store(), runner=None, start_ticker=False)
    ws = run(drive(app, "disk_fill"))
    doc = next(iter(ws.incidents.values()))
    assert ws.shadow and doc["status"] == "proposed"
    assert ws.fleet.actions == [] and len(ws.backend.actions) == 2  # recorded, not applied
    assert ws.grades()[0]["resolved"] is False
    assert all(d["result"].startswith("DRY RUN") for d in doc["attempts"][0]["decisions"])
