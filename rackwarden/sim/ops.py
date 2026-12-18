"""Remediation actions against the twin (the 'hands' of the executor).

In production these map to Ansible playbooks, systemd over SSH, Kubernetes, the BMC
(Redfish PATCH), and the ticketing system. Each action is idempotent and returns a
structured receipt that is recorded in the evidence ledger.
"""

from __future__ import annotations

from .fleet import Fleet

ACTION_SPECS: dict[str, dict] = {
    "restart_service": {"params": ["host", "service"], "doc": "Restart a systemd service on a host."},
    "rotate_logs": {"params": ["host"], "doc": "Force logrotate on /var/log and compress/delete rotated logs."},
    "set_log_level": {"params": ["host", "service", "level"], "doc": "Change a service log level (debug|info|warning)."},
    "rollback_deploy": {"params": ["host", "service"], "doc": "Roll a service back to its previous version on a host."},
    "set_fan_profile": {"params": ["host", "profile"], "doc": "Set BMC fan profile (balanced|performance) via Redfish."},
    "drain_host": {"params": ["host"], "doc": "Drain a host: stop scheduling work and remove it from load balancers."},
    "undrain_host": {"params": ["host"], "doc": "Return a drained host to service."},
    "open_ticket": {"params": ["host", "component", "summary"],
                    "doc": "Open a vendor/DC-ops ticket for a hardware component (fan|psu|memory|nic|disk|other)."},
    "reboot_host": {"params": ["host"], "doc": "Graceful reboot via the BMC (host unavailable ~3 minutes)."},
}

COMPONENTS = {"fan", "psu", "memory", "nic", "disk", "other"}


class ActionError(Exception):
    pass


class SimActionBackend:
    def __init__(self, fleet: Fleet) -> None:
        self.fleet = fleet

    def execute(self, action: str, params: dict, actor: str = "rackwarden") -> dict:
        if action not in ACTION_SPECS:
            raise ActionError(f"unknown action {action!r}")
        f = self.fleet
        host_name = params.get("host")
        if host_name not in f.hosts:
            raise ActionError(f"unknown host {host_name!r}")
        h = f.hosts[host_name]
        if not h.powered and action != "open_ticket":
            raise ActionError(f"{host_name} is powered off or rebooting")
        svc = None
        if "service" in ACTION_SPECS[action]["params"]:
            svc = h.services.get(params.get("service") or "")
            if svc is None:
                raise ActionError(f"service {params.get('service')!r} not found on {host_name}")
        detail: str
        if action == "restart_service":
            assert svc
            svc.up, svc.down_until = False, f.t + 10
            svc.mem_mb, svc.open_conns = svc.mem_base_mb, 10.0
            f.log(h, "systemd", "info", f"Stopping {svc.name}.service (requested by {actor})")
            detail = f"{svc.name} restarted"
        elif action == "rotate_logs":
            var = h.fs["/var"]
            freed = var["logs"] * 0.92
            var["logs"] -= freed
            var["used"] = max(0.0, var["used"] - freed)
            f.log(h, "logrotate", "info", f"rotated and compressed logs, freed {freed / 1024**3:.1f} GiB")
            detail = f"freed {freed / 1024**3:.1f} GiB on /var"
        elif action == "set_log_level":
            assert svc
            level = params.get("level")
            if level not in ("debug", "info", "warning"):
                raise ActionError("level must be debug|info|warning")
            old, svc.log_level = svc.log_level, level
            f.log(h, svc.name, "info", f"log level changed {old.upper()} -> {level.upper()} (by {actor})")
            detail = f"{svc.name} log level {old} -> {level}"
        elif action == "rollback_deploy":
            assert svc
            if svc.version == svc.prev_version:
                raise ActionError(f"{svc.name} on {host_name} has no previous version to roll back to")
            old = svc.version
            svc.version, svc.prev_version = svc.prev_version, old
            svc.up, svc.down_until = False, f.t + 15
            svc.mem_mb, svc.open_conns = svc.mem_base_mb, 10.0
            f.deploys.append({"time": f.t, "host": h.name, "service": svc.name, "from": old,
                              "to": svc.version, "by": actor})
            f.log(h, svc.name, "info", f"rolled back {old} -> {svc.version}")
            detail = f"{svc.name} {old} -> {svc.version}"
        elif action == "set_fan_profile":
            profile = params.get("profile")
            if profile not in ("balanced", "performance"):
                raise ActionError("profile must be balanced|performance")
            h.fan_profile = profile
            detail = f"fan profile -> {profile}"
        elif action == "drain_host":
            h.drained = True
            f.log(h, "scheduler", "info", f"node cordoned and drained by {actor}")
            detail = "host drained"
        elif action == "undrain_host":
            h.drained = False
            detail = "host returned to service"
        elif action == "open_ticket":
            component = params.get("component")
            if component not in COMPONENTS:
                raise ActionError(f"component must be one of {sorted(COMPONENTS)}")
            existing = next((t for t in f.tickets if t["host"] == host_name and t["component"] == component
                             and t["status"] == "open"), None)
            if existing:
                return {"ok": True, "idempotent": True, "ticket": existing["id"], "detail": "ticket already open"}
            tid = f"INC{len(f.tickets) + 104200}"
            f.tickets.append({"id": tid, "host": host_name, "component": component, "status": "open",
                              "summary": params.get("summary", ""), "serial": h.serial, "t": f.t})
            detail = f"ticket {tid} opened for {component} (serial {h.serial})"
        elif action == "reboot_host":
            h.powered, h.boot_until = False, f.t + 180
            for s in h.services.values():
                s.up = False
            detail = "reboot initiated"
        else:  # pragma: no cover - guarded above
            raise ActionError(action)
        receipt = {"t": f.t, "action": action, "params": params, "actor": actor, "detail": detail}
        f.actions.append(receipt)
        return {"ok": True, "detail": detail, "sim_time": f.iso(f.t)}


class DryRunActionBackend:
    """Shadow mode: validate and record what would be done, change nothing.

    Used when RackWarden is pointed at real infrastructure for a pilot: the crew investigates
    live Prometheus/Redfish data and proposes guarded plans, humans keep their hands on the keys.
    """

    dry_run = True

    def __init__(self) -> None:
        self.actions: list[dict] = []

    def execute(self, action: str, params: dict, actor: str = "rackwarden") -> dict:
        if action not in ACTION_SPECS:
            raise ActionError(f"unknown action {action!r}")
        missing = [p for p in ACTION_SPECS[action]["params"] if not params.get(p)]
        if missing:
            raise ActionError(f"missing parameters {missing}")
        self.actions.append({"action": action, "params": params, "actor": actor})
        return {"ok": True, "dry_run": True, "detail": f"DRY RUN: would {action} {params}"}
