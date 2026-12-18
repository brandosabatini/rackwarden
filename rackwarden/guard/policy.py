"""Deterministic policy guard ("the Warden").

LLM agents propose; the guard disposes. A proposed action is checked, in order, against:

1. the action catalog (unknown or destructive verbs are denied);
2. parameter sanity (target exists, required parameters present);
3. the evidence gate (citations exist in this incident's ledger, are untampered, and concern the target);
4. per-incident and per-target rate limits (stops restart loops);
5. change-freeze windows;
6. protected roles and approval policy (human-in-the-loop);
7. blast radius (rack drain fraction, progressive rollout window per service).

Verdicts: ``allow``, ``require_approval``, ``defer`` (retry later; used for progressive rollouts)
and ``deny``. Each verdict lists the rule IDs that produced it.
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass, field
from typing import Protocol

import yaml

from ..ledger import Store

DEFAULT_POLICY = os.path.join(os.path.dirname(__file__), "policy.yaml")

REQUIRED_PARAMS = {
    "restart_service": ["host", "service"],
    "rotate_logs": ["host"],
    "set_log_level": ["host", "service", "level"],
    "rollback_deploy": ["host", "service"],
    "set_fan_profile": ["host", "profile"],
    "drain_host": ["host"],
    "undrain_host": ["host"],
    "open_ticket": ["host", "component", "summary"],
    "reboot_host": ["host"],
}


class Inventory(Protocol):
    def host(self, name: str) -> dict | None: ...  # {"name","role","rack","drained"}

    def rack_hosts(self, rack: str) -> list[dict]: ...


@dataclass
class ProposedAction:
    action: str
    params: dict
    citations: list[str]
    rationale: str = ""

    def target(self) -> str | None:
        return self.params.get("host")


@dataclass
class Decision:
    verdict: str  # allow | require_approval | defer | deny
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    retry_after: float = 0.0

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "reasons": self.reasons, "rules": self.rules,
                "retry_after": self.retry_after}


class Policy:
    def __init__(self, doc: dict) -> None:
        self.doc = doc
        self.actions: dict[str, dict] = doc.get("actions", {})
        self.protected: dict[str, list[str]] = doc.get("protected_roles", {}) or {}
        self.evidence = doc.get("evidence", {})
        self.blast = doc.get("blast_radius", {})
        self.rates = doc.get("rate_limits", {})
        self.freeze = doc.get("change_freeze", []) or []

    @classmethod
    def load(cls, path: str | None = None) -> Policy:
        with open(path or DEFAULT_POLICY) as fh:
            return cls(yaml.safe_load(fh))


def _parse_iso(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


class Guard:
    def __init__(self, policy: Policy, store: Store, inventory: Inventory) -> None:
        self.policy = policy
        self.store = store
        self.inv = inventory
        self.changes: list[dict] = []  # executed changes: {t, action, host, service, incident}

    def record_execution(self, pa: ProposedAction, t: float, incident_id: str) -> None:
        self.changes.append({"t": t, "action": pa.action, "host": pa.params.get("host"),
                             "service": pa.params.get("service"), "incident": incident_id})

    def check(self, pa: ProposedAction, incident_id: str, now: float, approved: bool = False) -> Decision:
        p = self.policy
        # 1. catalog
        spec = p.actions.get(pa.action)
        if spec is None:
            return Decision("deny", [f"'{pa.action}' is not in the action catalog"], ["catalog"])
        # 2. params
        missing = [k for k in REQUIRED_PARAMS.get(pa.action, []) if not pa.params.get(k)]
        if missing:
            return Decision("deny", [f"missing parameters: {', '.join(missing)}"], ["params"])
        host = self.inv.host(pa.params["host"])
        if host is None:
            return Decision("deny", [f"unknown host {pa.params['host']!r}"], ["params.host"])
        # 3. evidence gate
        ev_cfg = p.evidence
        cites = list(dict.fromkeys(pa.citations or []))
        if len(cites) < int(ev_cfg.get("min_citations", 1)):
            return Decision("deny", ["no evidence cited: every action must cite ledger evidence"], ["evidence.min"])
        about_target = False
        for c in cites:
            ev = self.store.get_evidence(c)
            if ev is None or ev["incident_id"] != incident_id:
                return Decision("deny", [f"citation {c} does not exist in this incident's evidence ledger"],
                                ["evidence.exists"])
            if not self.store.verify_evidence(c):
                return Decision("deny", [f"citation {c} failed integrity verification"], ["evidence.integrity"])
            if host["name"] in ev["subjects"]:
                about_target = True
        if ev_cfg.get("require_target_in_subjects", True) and not about_target:
            return Decision("deny", [f"none of the cited evidence concerns {host['name']}"], ["evidence.target"])
        # 4. rate limits
        inc_count = sum(1 for c in self.changes if c["incident"] == incident_id)
        if inc_count >= int(p.rates.get("max_actions_per_incident", 20)):
            return Decision("deny", ["per-incident action budget exhausted; escalate to a human"],
                            ["rate.incident"])
        same = [c for c in self.changes if c["action"] == pa.action and c["host"] == host["name"]
                and c["service"] == pa.params.get("service") and now - c["t"] < 3600]
        if pa.action != "open_ticket" and len(same) >= int(p.rates.get("max_same_action_per_target_per_hour", 2)):
            return Decision("deny", [f"{pa.action} already ran {len(same)}x on {host['name']} in the last hour; "
                                     "repeating it is a loop, not a fix"], ["rate.target"])
        # 5. change freeze
        for w in p.freeze:
            if _parse_iso(w["start"]) <= now < _parse_iso(w["end"]) and spec.get("risk") != "low":
                if not approved:
                    return Decision("require_approval", [f"change freeze: {w.get('reason', 'freeze window')}"],
                                    ["freeze"])
        reasons, rules = [], []
        needs_approval = spec.get("approval") == "always"
        if needs_approval:
            reasons.append(f"{pa.action} is {spec.get('risk')} risk and always needs a human")
            rules.append("approval.always")
        # 6. protected roles
        if pa.action in p.protected.get(host["role"], []):
            needs_approval = True
            reasons.append(f"{host['name']} has protected role '{host['role']}'")
            rules.append("protected_role")
        # 7. blast radius
        if pa.action == "drain_host" and not host.get("drained"):
            rack = self.inv.rack_hosts(host["rack"])
            drained = sum(1 for h in rack if h.get("drained")) + 1
            frac = drained / max(1, len(rack))
            if frac > float(p.blast.get("max_drained_fraction_per_rack", 0.25)):
                needs_approval = True
                reasons.append(f"draining would take {drained}/{len(rack)} hosts of {host['rack']} out of service")
                rules.append("blast.rack")
        if pa.action in ("rollback_deploy", "restart_service") and pa.params.get("service"):
            window = float(p.blast.get("service_window_seconds", 180))
            recent = {c["host"] for c in self.changes
                      if c["service"] == pa.params["service"] and c["action"] in ("rollback_deploy", "restart_service")
                      and now - c["t"] < window and c["host"] != host["name"]}
            if len(recent) >= int(p.blast.get("max_hosts_per_service_window", 3)):
                oldest = min(c["t"] for c in self.changes if c["host"] in recent and now - c["t"] < window)
                return Decision("defer", [f"progressive rollout: {len(recent)} hosts of {pa.params['service']} "
                                          f"changed in the last {int(window)}s; next batch after a health check"],
                                ["blast.rollout"], retry_after=max(15.0, oldest + window - now))
        if needs_approval and not approved:
            return Decision("require_approval", reasons, rules)
        return Decision("allow", reasons or ["all policy checks passed"], rules or ["ok"])
