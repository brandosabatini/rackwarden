"""HTTP surfaces of the twin, shaped like the real systems they stand in for.

* ``/prometheus/api/v1/...``  Prometheus HTTP API (query, query_range, label values)
* ``/redfish/v1/...``         DMTF Redfish (an aggregator exposing one System/Chassis per host)
* ``/logs/query``             journald-style log search
* ``/cmdb/...``               inventory, dependencies and deploy history

The agents' tools talk to these over HTTP, so pointing RackWarden at a real Prometheus and a
real BMC/Redfish aggregator is a configuration change, not a code change.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse

from .fleet import Fleet, Host
from .promql import Evaluator, PromQLError, to_prom_json

DEPENDENCIES = {"shop-api": ["postgres"], "nginx": ["shop-api"]}


def build_router(get_fleet: Callable[[str], Fleet]) -> APIRouter:
    r = APIRouter()

    def fleet(ws: str) -> Fleet:
        try:
            return get_fleet(ws)
        except KeyError:
            raise HTTPException(404, f"unknown workspace {ws}") from None

    def host(f: Fleet, name: str) -> Host:
        h = f.hosts.get(name)
        if h is None:
            raise HTTPException(404, {"error": {"code": "Base.1.0.ResourceMissingAtURI",
                                                "message": f"{name} not found"}})
        return h

    # ------------------------------------------------------------------ Prometheus

    def prom_error(msg: str) -> JSONResponse:
        return JSONResponse({"status": "error", "errorType": "bad_data", "error": msg}, status_code=400)

    @r.get("/sim/{ws}/prometheus/api/v1/query")
    def prom_query(ws: str, query: str, time: float | None = None):
        f = fleet(ws)
        t = time or f.t
        try:
            res = Evaluator(f.tsdb).query(query, t)
        except (PromQLError, ValueError, ZeroDivisionError) as e:
            return prom_error(str(e))
        return {"status": "success", "data": to_prom_json(res, t)}

    @r.get("/sim/{ws}/prometheus/api/v1/query_range")
    def prom_query_range(ws: str, query: str, start: float, end: float, step: float = 60):
        f = fleet(ws)
        if step <= 0 or (end - start) / step > 2000:
            return prom_error("exceeded maximum resolution of 2000 points per timeseries")
        ev = Evaluator(f.tsdb)
        series: dict[tuple, dict] = {}
        t = start
        try:
            while t <= end + 1e-9:
                res = ev.query(query, t)
                if isinstance(res, float):
                    return prom_error("query_range needs an instant-vector expression")
                for s in res:
                    key = tuple(sorted(s.labels.items()))
                    series.setdefault(key, {"metric": s.labels, "values": []})["values"].append(
                        [t, f"{s.value:.6g}"])
                t += step
        except (PromQLError, ValueError) as e:
            return prom_error(str(e))
        return {"status": "success", "data": {"resultType": "matrix", "result": list(series.values())}}

    @r.get("/sim/{ws}/prometheus/api/v1/label/{label}/values")
    def prom_label_values(ws: str, label: str):
        f = fleet(ws)
        vals = f.tsdb.metric_names() if label == "__name__" else f.tsdb.label_values(label)
        return {"status": "success", "data": vals}

    # ------------------------------------------------------------------ Redfish

    @r.get("/sim/{ws}/redfish/v1")
    @r.get("/sim/{ws}/redfish/v1/")
    def rf_root(ws: str):
        fleet(ws)
        return {"@odata.id": "/redfish/v1", "@odata.type": "#ServiceRoot.v1_15_0.ServiceRoot",
                "RedfishVersion": "1.17.0", "Name": "RackWarden twin aggregation service",
                "Systems": {"@odata.id": "/redfish/v1/Systems"}, "Chassis": {"@odata.id": "/redfish/v1/Chassis"}}

    @r.get("/sim/{ws}/redfish/v1/Systems")
    def rf_systems(ws: str):
        f = fleet(ws)
        return {"@odata.id": "/redfish/v1/Systems", "Members@odata.count": len(f.hosts),
                "Members": [{"@odata.id": f"/redfish/v1/Systems/{h}"} for h in f.hosts]}

    @r.get("/sim/{ws}/redfish/v1/Systems/{name}")
    def rf_system(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        health = f.chassis_health(h)
        return {
            "@odata.id": f"/redfish/v1/Systems/{name}", "@odata.type": "#ComputerSystem.v1_20_0.ComputerSystem",
            "Id": name, "HostName": name, "Model": h.model, "SerialNumber": h.serial, "BiosVersion": h.bios,
            "PowerState": "On" if h.powered else "Off",
            "Status": {"State": "Enabled" if h.powered else "StandbyOffline", "Health": health},
            "ProcessorSummary": {"Count": 2, "Model": "Intel Xeon Gold 6430", "Status": {"Health": "OK"}},
            "MemorySummary": {"TotalSystemMemoryGiB": h.mem_gb,
                              "Status": {"Health": "Warning" if any(d.ce_per_min for d in h.dimms) else "OK"}},
            "Memory": {"@odata.id": f"/redfish/v1/Systems/{name}/Memory"},
            "LogServices": {"@odata.id": f"/redfish/v1/Systems/{name}/LogServices"},
            "EthernetInterfaces": {"@odata.id": f"/redfish/v1/Systems/{name}/EthernetInterfaces"},
            "Links": {"Chassis": [{"@odata.id": f"/redfish/v1/Chassis/{name}"}]},
        }

    @r.get("/sim/{ws}/redfish/v1/Systems/{name}/Memory")
    def rf_memory(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        return {"@odata.id": f"/redfish/v1/Systems/{name}/Memory", "Members@odata.count": len(h.dimms),
                "Members": [{
                    "@odata.id": f"/redfish/v1/Systems/{name}/Memory/{d.name}", "Id": d.name,
                    "CapacityMiB": 32768, "MemoryDeviceType": "DDR5",
                    "Status": {"State": "Enabled", "Health": "Warning" if d.ce_per_min else "OK"},
                    "Oem": {"RackWarden": {"CorrectableECCErrorCount": int(d.ce_total)}},
                } for d in h.dimms]}

    @r.get("/sim/{ws}/redfish/v1/Systems/{name}/EthernetInterfaces")
    def rf_nics(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        return {"Members": [{
            "@odata.id": f"/redfish/v1/Systems/{name}/EthernetInterfaces/eth0", "Id": "eth0",
            "SpeedMbps": 25000, "LinkStatus": "LinkUp", "IPv4Addresses": [{"Address": h.ip}],
            "Status": {"State": "Enabled", "Health": "Warning" if h.nic_errs_per_s else "OK"},
            "Oem": {"RackWarden": {"RxCRCErrors": int(h.nic_errs_total)}},
        }]}

    @r.get("/sim/{ws}/redfish/v1/Systems/{name}/LogServices")
    def rf_logservices(ws: str, name: str):
        host(fleet(ws), name)
        return {"Members": [{"@odata.id": f"/redfish/v1/Systems/{name}/LogServices/SEL"}]}

    @r.get("/sim/{ws}/redfish/v1/Systems/{name}/LogServices/SEL/Entries")
    def rf_sel(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        return {"@odata.id": f"/redfish/v1/Systems/{name}/LogServices/SEL/Entries",
                "Members@odata.count": len(h.sel), "Members": list(reversed(h.sel[-50:]))}

    @r.get("/sim/{ws}/redfish/v1/Chassis")
    def rf_chassis_coll(ws: str):
        f = fleet(ws)
        return {"Members": [{"@odata.id": f"/redfish/v1/Chassis/{h}"} for h in f.hosts]}

    @r.get("/sim/{ws}/redfish/v1/Chassis/{name}")
    def rf_chassis(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        return {"@odata.id": f"/redfish/v1/Chassis/{name}", "Id": name, "ChassisType": "RackMount",
                "Location": {"Placement": {"Rack": h.rack}}, "Status": {"Health": f.chassis_health(h)},
                "Thermal": {"@odata.id": f"/redfish/v1/Chassis/{name}/Thermal"},
                "Power": {"@odata.id": f"/redfish/v1/Chassis/{name}/Power"}}

    @r.get("/sim/{ws}/redfish/v1/Chassis/{name}/Thermal")
    def rf_thermal(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        return {
            "@odata.id": f"/redfish/v1/Chassis/{name}/Thermal", "@odata.type": "#Thermal.v1_7_0.Thermal",
            "Oem": {"RackWarden": {"FanProfile": h.fan_profile}},
            "Fans": [{"Name": fan.name, "Reading": int(fan.rpm), "ReadingUnits": "RPM",
                      "LowerThresholdCritical": 1000,
                      "Status": {"State": "Enabled", "Health": "Critical" if fan.failed else "OK"}}
                     for fan in h.fans],
            "Temperatures": [
                {"Name": "CPU1 Temp", "ReadingCelsius": round(h.cpu_c, 1), "UpperThresholdCritical": 95,
                 "UpperThresholdNonCritical": 88,
                 "Status": {"Health": "Critical" if h.cpu_c >= 95 else "Warning" if h.cpu_c >= 88 else "OK"}},
                {"Name": "System Board Inlet Temp", "ReadingCelsius": round(h.inlet_c, 1),
                 "UpperThresholdCritical": 42, "Status": {"Health": "OK"}},
            ],
        }

    @r.get("/sim/{ws}/redfish/v1/Chassis/{name}/Power")
    def rf_power(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        ok = sum(p.ok for p in h.psus)
        return {
            "@odata.id": f"/redfish/v1/Chassis/{name}/Power", "@odata.type": "#Power.v1_7_0.Power",
            "PowerSupplies": [{"Name": p.name, "PowerOutputWatts": round(p.watts), "PowerCapacityWatts": 1400,
                               "Status": {"State": "Enabled" if p.ok else "UnavailableOffline",
                                          "Health": "OK" if p.ok else "Critical"}} for p in h.psus],
            "Redundancy": [{"Name": "PSU Redundancy", "Mode": "N+1",
                            "Status": {"Health": "OK" if ok == len(h.psus) else "Critical",
                                       "State": "Enabled"}}],
        }

    # ------------------------------------------------------------------ logs and CMDB

    @r.get("/sim/{ws}/logs/query")
    def logs_query(ws: str, host_name: str = Query(..., alias="host"), service: str | None = None,
                   level: str | None = None, contains: str | None = None, since_minutes: float = 30,
                   limit: int = 50):
        f = fleet(ws)
        h = host(f, host_name)
        limit = max(1, min(limit, 200))
        since = f.t - since_minutes * 60
        levels = {"debug": 0, "info": 1, "warning": 2, "error": 3}
        out = []
        for e in reversed(h.logs):
            if e["t"] < since:
                break
            if service and e["service"] != service:
                continue
            if level and levels.get(e["level"], 0) < levels.get(level, 0):
                continue
            if contains and contains.lower() not in e["msg"].lower():
                continue
            out.append({**e, "time": f.iso(e["t"])})
            if len(out) >= limit:
                break
        return {"host": host_name, "count": len(out), "entries": out}

    @r.get("/sim/{ws}/cmdb/hosts")
    def cmdb_hosts(ws: str, role: str | None = None, rack: str | None = None):
        f = fleet(ws)
        return {"hosts": [{"name": h.name, "rack": h.rack, "role": h.role, "ip": h.ip,
                           "services": list(h.services), "drained": h.drained}
                          for h in f.hosts.values() if (not role or h.role == role) and (not rack or h.rack == rack)]}

    @r.get("/sim/{ws}/cmdb/hosts/{name}")
    def cmdb_host(ws: str, name: str):
        f = fleet(ws)
        h = host(f, name)
        db = f.db_host().name
        return {
            "name": h.name, "rack": h.rack, "role": h.role, "ip": h.ip, "serial": h.serial, "model": h.model,
            "drained": h.drained, "owner_team": {"web": "storefront", "db": "dba", "compute": "data-eng",
                                                  "storage": "storage-ops"}[h.role],
            "services": [{"name": s.name, "version": s.version, "previous_version": s.prev_version,
                          "depends_on": [f"{d}@{db}" if d == "postgres" else d for d in DEPENDENCIES.get(s.name, [])]}
                         for s in h.services.values()],
            "open_tickets": [t for t in f.tickets if t["host"] == name and t["status"] == "open"],
        }

    @r.get("/sim/{ws}/cmdb/deploys")
    def cmdb_deploys(ws: str, service: str | None = None, host_name: str | None = Query(None, alias="host"),
                     since_hours: float = 24):
        f = fleet(ws)
        since = f.t - since_hours * 3600
        rows = [{**d, "time": f.iso(d["time"])} for d in f.deploys
                if d["time"] >= since and (not service or d["service"] == service)
                and (not host_name or d["host"] == host_name)]
        return {"deploys": sorted(rows, key=lambda d: d["time"], reverse=True)[:50]}

    return r
