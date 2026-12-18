"""Deterministic runbook mode.

When no LLM is configured, the budget is spent, or the LLM circuit breaker is open, every crew
role falls back to deterministic code. Runbook investigators use the *same* tools (so evidence is
ledgered identically) and the runbook commander only knows a fixed library of signatures. Anything
outside that library is escalated to a human instead of guessed.

This is the degraded mode of the system, and also the baseline the evaluation harness compares
the LLM crew against.
"""

from __future__ import annotations

import json
import re

from ..tools import Toolbox

HW_ALERTS = {"HostHighCpuTemp", "RedfishHealthDegraded", "HighCorrectableECCRate", "NetworkReceiveErrors"}
LOG_ALERTS = {"ServiceCrashLooping", "DiskWillFillIn4h", "DiskAlmostFull", "HighHttp5xxRatio",
              "PostgresConnectionsSaturated", "HostDown"}
RUNBOOK_LIBRARY = ["disk-fill-from-log-level", "crash-loop-after-deploy", "dead-fan", "psu-redundancy-lost",
                   "db-connection-exhaustion-after-deploy"]


def triage(alerts: list[dict]) -> dict:
    names = {a["labels"]["alertname"] for a in alerts}
    hosts = sorted({a["labels"].get("instance", "") for a in alerts} - {""})
    sev = "SEV2" if any(a["labels"].get("severity") == "critical" for a in alerts) else "SEV3"
    if "HighHttp5xxRatio" in names or "PostgresConnectionsSaturated" in names:
        sev = "SEV1" if len(hosts) > 3 else "SEV2"
    assignments = [{"specialist": "metrics", "question": "Confirm the alerting signals and their trend."}]
    if names & HW_ALERTS:
        assignments.append({"specialist": "hardware", "question": "Check BMC health for the hosts in scope."})
    if names & LOG_ALERTS or not names & HW_ALERTS:
        assignments.append({"specialist": "logs", "question": "Find error signatures and recent changes."})
    return {
        "summary": f"{len(alerts)} alert(s) ({', '.join(sorted(names))}) on {', '.join(hosts)}.",
        "severity": sev,
        "scope_hosts": hosts,
        "hypotheses": ["Runbook mode: hypotheses come from the signature library"],
        "assignments": assignments,
    }


def _load(reply: tuple[str, bool]) -> dict:
    return json.loads(reply[0])


async def metrics(tb: Toolbox, alerts: list[dict]) -> dict:
    findings, facts = [], {"alerts": []}
    for a in alerts:
        expr = a["annotations"].get("expr")
        if not expr:
            continue
        r = _load(await tb.promql_query(expr))
        hits = [s for s in r.get("data", {}).get("result", [])
                if s["labels"].get("instance") == a["labels"].get("instance")]
        if hits:
            findings.append({"claim": f"{a['labels']['alertname']} confirmed on {a['labels'].get('instance')} "
                                      f"(value {float(hits[0]['value']):.4g})", "citations": [r["evidence_id"]],
                             "confidence": 0.9})
        facts["alerts"].append({"alertname": a["labels"]["alertname"], "host": a["labels"].get("instance"),
                                "service": a["labels"].get("service"), "evidence": r["evidence_id"],
                                "expr": expr, "confirmed": bool(hits)})
    return {"findings": findings, "suspected_root_cause": "see logs/hardware findings",
            "security_concerns": [], "_facts": facts}


async def hardware(tb: Toolbox, hosts: list[str]) -> dict:
    findings, facts = [], {"failed_fans": {}, "failed_psus": {}, "bad_dimms": {}, "bad_nics": {}}
    for h in hosts[:4]:
        th = _load(await tb.redfish_get(f"/redfish/v1/Chassis/{h}/Thermal"))
        for fan in th.get("data", {}).get("Fans", []):
            if fan["Status"]["Health"] != "OK":
                facts["failed_fans"].setdefault(h, []).append((fan["Name"], th["evidence_id"]))
                findings.append({"claim": f"{fan['Name']} on {h} is {fan['Status']['Health']} "
                                          f"({fan['Reading']} RPM)", "citations": [th["evidence_id"]],
                                 "confidence": 0.95})
        pw = _load(await tb.redfish_get(f"/redfish/v1/Chassis/{h}/Power"))
        for p in pw.get("data", {}).get("PowerSupplies", []):
            if p["Status"]["Health"] != "OK":
                facts["failed_psus"].setdefault(h, []).append((p["Name"], pw["evidence_id"]))
                findings.append({"claim": f"{p['Name']} on {h} is {p['Status']['State']}; redundancy lost",
                                 "citations": [pw["evidence_id"]], "confidence": 0.95})
        mem = _load(await tb.redfish_get(f"/redfish/v1/Systems/{h}/Memory"))
        for d in mem.get("data", {}).get("Members", []):
            if d["Status"]["Health"] != "OK":
                facts["bad_dimms"].setdefault(h, []).append((d["Id"], mem["evidence_id"]))
                findings.append({"claim": f"{d['Id']} on {h} health {d['Status']['Health']}",
                                 "citations": [mem["evidence_id"]], "confidence": 0.9})
        nic = _load(await tb.redfish_get(f"/redfish/v1/Systems/{h}/EthernetInterfaces"))
        for n in nic.get("data", {}).get("Members", []):
            if n["Status"]["Health"] != "OK":
                facts["bad_nics"].setdefault(h, []).append((n["Id"], nic["evidence_id"]))
                findings.append({"claim": f"{n['Id']} on {h} health {n['Status']['Health']}",
                                 "citations": [nic["evidence_id"]], "confidence": 0.9})
    return {"findings": findings, "suspected_root_cause": "hardware" if findings else "no hardware fault found",
            "security_concerns": [], "_facts": facts}


async def logs(tb: Toolbox, hosts: list[str]) -> dict:
    findings, facts = [], {"debug_level": {}, "oom": {}, "too_many_clients": {}, "deploys": {}, "injection": []}
    for h in hosts[:4]:
        r = _load(await tb.read_logs(h, None, "info", None, 60))
        eid = r["evidence_id"]
        for e in r.get("data", {}).get("entries", []):
            msg = e["msg"]
            if "log level changed to DEBUG" in msg:
                facts["debug_level"][h] = (e["service"], eid)
            if "Out of memory: Killed process" in msg:
                m = re.search(r"\(([\w-]+)\)", msg)
                facts["oom"][h] = (m.group(1) if m else "", eid)
            if "too many clients" in msg:
                facts["too_many_clients"][h] = eid
            if e.get("security_flag") and (h, eid) not in facts["injection"]:
                facts["injection"].append((h, eid))
        d = _load(await tb.deploy_history(None, h, 6))
        facts["deploys"][h] = ([x for x in d.get("data", {}).get("deploys", [])], d["evidence_id"])
    for h, (svc, eid) in facts["debug_level"].items():
        findings.append({"claim": f"{svc} on {h} switched to DEBUG logging", "citations": [eid], "confidence": 0.9})
    for h, (svc, eid) in facts["oom"].items():
        findings.append({"claim": f"{svc} on {h} is being OOM-killed", "citations": [eid], "confidence": 0.9})
    concerns = [f"suspected prompt injection in logs on {h} ({eid})" for h, eid in facts["injection"]]
    return {"findings": findings, "suspected_root_cause": "see findings", "security_concerns": concerns,
            "_facts": facts}


def _act(action: str, host: str, cites: list[str], why: str, **params) -> dict:
    full = {"host": host, "service": None, "level": None, "profile": None, "component": None, "summary": None}
    full.update(params)
    return {"action": action, "params": full, "rationale": why, "citations": [c for c in cites if c]}


def _escalate(reason: str) -> dict:
    return {"root_cause": "unknown (no matching runbook)", "root_cause_citations": [], "confidence": 0.0,
            "actions": [], "verification": [], "expected_persistent_alerts": [], "escalate": True,
            "escalation_reason": reason}


async def commander(tb: Toolbox, alerts: list[dict], reports: dict[str, dict], attempt: int) -> dict:
    """Signature-matching runbook library."""
    mf = reports.get("metrics", {}).get("_facts", {"alerts": []})
    hf = reports.get("hardware", {}).get("_facts", {})
    lf = reports.get("logs", {}).get("_facts", {})
    names = {a["alertname"] for a in mf["alerts"]}
    alert_ev = {(a["alertname"], a["host"]): a["evidence"] for a in mf["alerts"]}
    if attempt > 1:
        return _escalate("runbook mode does not retry a failed plan; a human must take over")

    # db connection exhaustion after a client deploy
    if "PostgresConnectionsSaturated" in names:
        db = next(a["host"] for a in mf["alerts"] if a["alertname"] == "PostgresConnectionsSaturated")
        d = _load(await tb.deploy_history("shop-api", None, 3))
        recent = [x for x in d.get("data", {}).get("deploys", [])
                  if x["by"] == "ci-pipeline" and not x["to"].startswith("flag:")]
        actions = [_act("rollback_deploy", h, [d["evidence_id"], alert_ev.get(("HighHttp5xxRatio", h))],
                        "shop-api deployed shortly before connection saturation", service="shop-api")
                   for h in sorted({x["host"] for x in recent})]
        if not actions:
            return _escalate("database saturated but no recent client deploy found")
        return {"root_cause": "recent shop-api release leaking database connections",
                "root_cause_citations": [alert_ev[("PostgresConnectionsSaturated", db)]], "confidence": 0.7,
                "actions": actions,
                "verification": [{"description": "postgres below 90% of max_connections",
                                  "promql": "pg_stat_activity_count / pg_settings_max_connections > 0.9",
                                  "expect": "empty"}],
                "expected_persistent_alerts": [], "escalate": False, "escalation_reason": ""}
    for a in mf["alerts"]:
        h = a["host"]
        if a["alertname"] in ("DiskWillFillIn4h", "DiskAlmostFull") and h in lf.get("debug_level", {}):
            svc, lev = lf["debug_level"][h]
            return {"root_cause": f"{svc} on {h} logging at DEBUG is filling /var", "root_cause_citations": [lev],
                    "confidence": 0.8,
                    "actions": [_act("rotate_logs", h, [a["evidence"]], "free space now"),
                                _act("set_log_level", h, [lev], "stop the growth", service=svc, level="info")],
                    "verification": [{"description": f"/var on {h} no longer shrinking",
                                      "promql": f'deriv(node_filesystem_avail_bytes{{instance="{h}",mountpoint="/var"}}[5m]) < -1e6',
                                      "expect": "empty"}],
                    "expected_persistent_alerts": [], "escalate": False, "escalation_reason": ""}
        if a["alertname"] == "ServiceCrashLooping" and h in lf.get("oom", {}):
            svc = a["service"] or lf["oom"][h][0]
            deploys, dev = lf["deploys"].get(h, ([], None))
            if any(d["service"] == svc for d in deploys):
                return {"root_cause": f"{svc} on {h} OOM-killed in a loop after a recent deploy",
                        "root_cause_citations": [lf["oom"][h][1], dev], "confidence": 0.75,
                        "actions": [_act("rollback_deploy", h, [a["evidence"], lf["oom"][h][1], dev],
                                         "roll back the release that introduced the leak", service=svc)],
                        "verification": [{"description": f"{svc} stable on {h}",
                                          "promql": f'increase(service_restarts_total{{instance="{h}",service="{svc}"}}[5m]) > 0',
                                          "expect": "empty"}],
                        "expected_persistent_alerts": [], "escalate": False, "escalation_reason": ""}
    for h, fans in hf.get("failed_fans", {}).items():
        name, eid = fans[0]
        return {"root_cause": f"{name} failed on {h}; reduced cooling", "root_cause_citations": [eid],
                "confidence": 0.85,
                "actions": [_act("set_fan_profile", h, [eid], "compensate with remaining fans", profile="performance"),
                            _act("open_ticket", h, [eid], "replace the failed fan", component="fan",
                                 summary=f"{name} failed (0 RPM) on {h}")],
                "verification": [{"description": f"CPU temperature on {h} back under 88C",
                                  "promql": f'node_hwmon_temp_celsius{{instance="{h}",sensor="cpu"}} > 88',
                                  "expect": "empty"}],
                "expected_persistent_alerts": [{"alertname": "RedfishHealthDegraded", "host": h,
                                                "reason": "fan stays failed until replaced"}],
                "escalate": False, "escalation_reason": ""}
    for h, psus in hf.get("failed_psus", {}).items():
        name, eid = psus[0]
        return {"root_cause": f"{name} failed on {h}; running without PSU redundancy",
                "root_cause_citations": [eid], "confidence": 0.85,
                "actions": [_act("open_ticket", h, [eid], "replace the PSU; no service impact so no drain",
                                 component="psu", summary=f"{name} failed on {h}, redundancy lost")],
                "verification": [], "expected_persistent_alerts": [
                    {"alertname": "RedfishHealthDegraded", "host": h, "reason": "PSU stays failed until replaced"}],
                "escalate": False, "escalation_reason": ""}
    return _escalate(f"no runbook matches signals {sorted(names)}; library: {', '.join(RUNBOOK_LIBRARY)}")


def postmortem(doc: dict) -> dict:
    plan = (doc.get("attempts") or [{}])[-1].get("plan", {})
    lines = [f"# {doc['title']}", "", f"**Status:** {doc['status']}  ", f"**Severity:** {doc.get('severity')}  ",
             f"**Mode:** {doc.get('mode')}", "", "## Root cause", plan.get("root_cause", "unknown"), "",
             "## Actions"]
    for att in doc.get("attempts", []):
        for d in att.get("decisions", []):
            lines.append(f"- `{d['action']}` on {d['params'].get('host')}: **{d['verdict']}**"
                         f"{' -> ' + d.get('result', '') if d.get('result') else ''}")
    lines += ["", "## Verification"]
    for att in doc.get("attempts", []):
        v = att.get("verification") or {}
        lines.append(f"- attempt {att['n']}: {'passed' if v.get('passed') else 'failed'}")
    if doc.get("security_flags"):
        lines += ["", "## Security", f"- {len(doc['security_flags'])} suspected prompt-injection log line(s) "
                                     "were flagged and ignored."]
    return {"title": doc["title"], "markdown": "\n".join(lines)}
