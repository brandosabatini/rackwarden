"""Prometheus-style alerting rules evaluated against the twin's TSDB with the PromQL engine.

Alerts are emitted in the Alertmanager webhook format, so the same ingestion endpoint works
for a real Alertmanager (``POST /api/alerts/alertmanager``).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .promql import Evaluator, Sample

RULES: list[dict] = [
    {"alert": "HostDown", "expr": "up == 0", "for": 60, "severity": "critical",
     "summary": "Host {{instance}} is not responding to scrapes"},
    {"alert": "DiskWillFillIn4h",
     "expr": 'predict_linear(node_filesystem_avail_bytes{mountpoint="/var"}[30m], 4 * 3600) < 0',
     "for": 60, "severity": "warning", "summary": "/var on {{instance}} is predicted to fill within 4h"},
    {"alert": "DiskAlmostFull",
     "expr": 'node_filesystem_avail_bytes / node_filesystem_size_bytes < 0.08',
     "for": 60, "severity": "critical", "summary": "{{mountpoint}} on {{instance}} has less than 8% free"},
    {"alert": "HostHighCpuTemp", "expr": 'node_hwmon_temp_celsius{sensor="cpu"} > 88', "for": 60,
     "severity": "critical", "summary": "CPU temperature on {{instance}} is {{value}} C"},
    {"alert": "ServiceCrashLooping", "expr": "increase(service_restarts_total[15m]) >= 2", "for": 0,
     "severity": "critical", "summary": "{{service}} on {{instance}} restarted {{value}} times in 15m"},
    {"alert": "RedfishHealthDegraded", "expr": 'redfish_chassis_health > 0', "for": 60, "severity": "warning",
     "summary": "BMC reports chassis health {{value}} (1=Warning, 2=Critical) on {{instance}}"},
    {"alert": "HighCorrectableECCRate", "expr": "rate(node_edac_correctable_errors_total[10m]) * 60 > 5",
     "for": 60, "severity": "warning", "summary": "{{instance}} logs {{value}} correctable ECC errors/min"},
    {"alert": "NetworkReceiveErrors", "expr": "rate(node_network_receive_errs_total[5m]) > 10", "for": 60,
     "severity": "warning", "summary": "{{instance}} {{device}} receive errors at {{value}}/s"},
    {"alert": "PostgresConnectionsSaturated",
     "expr": "pg_stat_activity_count / pg_settings_max_connections > 0.9", "for": 30, "severity": "critical",
     "summary": "postgres on {{instance}} is at {{value}} of max_connections"},
    {"alert": "HighHttp5xxRatio",
     "expr": 'sum by (instance, service) (rate(http_requests_total{code="5xx"}[5m])) / '
             'sum by (instance, service) (rate(http_requests_total[5m])) > 0.05',
     "for": 60, "severity": "critical", "summary": "{{service}} on {{instance}} returns {{value}} 5xx"},
]


def fingerprint(labels: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()[:16]


@dataclass
class AlertState:
    labels: dict[str, str]
    annotations: dict[str, str]
    active_at: float
    value: float
    state: str = "pending"  # pending | firing | resolved
    fired_at: float | None = None
    resolved_at: float | None = None
    fp: str = field(default="")


class AlertEvaluator:
    def __init__(self, evaluator: Evaluator, rules: list[dict] | None = None) -> None:
        self.ev = evaluator
        self.rules = rules or RULES
        self.alerts: dict[str, AlertState] = {}

    @staticmethod
    def _render(tpl: str, labels: dict[str, str], value: float) -> str:
        out = tpl
        for k, v in labels.items():
            out = out.replace("{{" + k + "}}", v)
        shown = f"{value:.2f}" if abs(value) < 1000 else f"{value:.3g}"
        return out.replace("{{value}}", shown)

    def evaluate(self, t: float) -> tuple[list[AlertState], list[AlertState]]:
        """Evaluate all rules. Returns (newly_firing, newly_resolved)."""
        seen: set[str] = set()
        newly_firing, newly_resolved = [], []
        for rule in self.rules:
            result = self.ev.query(rule["expr"], t)
            if not isinstance(result, list):
                continue
            for s in result:
                assert isinstance(s, Sample)
                labels = {k: v for k, v in s.labels.items() if k != "__name__"}
                labels["alertname"] = rule["alert"]
                labels["severity"] = rule["severity"]
                fp = fingerprint(labels)
                seen.add(fp)
                a = self.alerts.get(fp)
                if a is None or a.state == "resolved":
                    a = AlertState(labels, {}, t, s.value, fp=fp)
                    self.alerts[fp] = a
                a.value = s.value
                a.annotations = {"summary": self._render(rule["summary"], labels, s.value),
                                 "expr": rule["expr"]}
                if a.state == "pending" and t - a.active_at >= rule["for"]:
                    a.state, a.fired_at = "firing", t
                    newly_firing.append(a)
        for fp, a in self.alerts.items():
            if fp not in seen and a.state in ("pending", "firing"):
                if a.state == "firing":
                    newly_resolved.append(a)
                a.state, a.resolved_at = "resolved", t
        return newly_firing, newly_resolved

    def firing(self) -> list[AlertState]:
        return [a for a in self.alerts.values() if a.state == "firing"]

    @staticmethod
    def to_alertmanager(a: AlertState, iso) -> dict:
        return {
            "status": "firing" if a.state == "firing" else "resolved",
            "labels": a.labels,
            "annotations": a.annotations,
            "startsAt": iso(a.fired_at or a.active_at),
            "endsAt": iso(a.resolved_at) if a.resolved_at else "0001-01-01T00:00:00Z",
            "fingerprint": a.fp,
            "value": a.value,
        }
