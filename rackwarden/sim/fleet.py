"""Digital twin of a small data-centre fleet.

The twin models enough physics to make incidents behave like real ones:

* thermal: CPU temperature follows inlet temperature, load and *cooling capacity*, which
  depends on how many fans work and the BMC fan profile;
* memory: services can leak memory and get OOM-killed, then restarted by "systemd";
* disks: log volume grows with the service log level and fills ``/var``;
* databases: web services hold connections to the database; a connection leak saturates
  ``max_connections`` and turns into HTTP 5xx on every web node;
* hardware: PSUs, fans, DIMMs (correctable ECC errors) and NICs (CRC errors) can fail.

Every 15 simulated seconds the fleet is "scraped" into a TSDB that the PromQL engine
queries, exactly like Prometheus scraping node_exporter, redfish_exporter and app exporters.
Nothing here is visible to the agents except through the tool APIs (PromQL, Redfish, logs,
CMDB), so they have to investigate the way a human on-call engineer would.
"""

from __future__ import annotations

import random
from collections import deque
from dataclasses import dataclass, field

from .tsdb import TSDB

SCRAPE_INTERVAL = 15.0
GIB = 1024**3
EPOCH = 1_798_761_600.0  # 2027-01-01T00:00:00Z: simulated wall-clock start


@dataclass
class Service:
    name: str
    version: str
    prev_version: str
    mem_base_mb: float
    mem_limit_mb: float
    log_mb_per_min: float
    mem_mb: float = 0.0
    up: bool = True
    restarts: int = 0
    log_level: str = "info"
    down_until: float = 0.0
    leak_mb_per_min: float = 0.0  # set by faults, tied to ``faulty_version``
    conn_leak_per_min: float = 0.0
    faulty_version: str | None = None
    open_conns: float = 10.0
    requests_total: float = 0.0
    errors_total: float = 0.0
    deployed_at: float = 0.0

    def __post_init__(self) -> None:
        self.mem_mb = self.mem_base_mb


@dataclass
class Fan:
    name: str
    rpm: float = 7200.0
    failed: bool = False


@dataclass
class PSU:
    name: str
    ok: bool = True
    watts: float = 0.0


@dataclass
class Dimm:
    name: str
    ce_total: float = 0.0
    ce_per_min: float = 0.0


@dataclass
class Host:
    name: str
    rack: str
    role: str
    ip: str
    serial: str
    model: str = "PowerEdge R760"
    bios: str = "2.3.5"
    mem_gb: int = 256
    services: dict[str, Service] = field(default_factory=dict)
    fans: list[Fan] = field(default_factory=list)
    psus: list[PSU] = field(default_factory=list)
    dimms: list[Dimm] = field(default_factory=list)
    fs: dict[str, dict[str, float]] = field(default_factory=dict)
    inlet_c: float = 22.0
    cpu_c: float = 55.0
    util: float = 0.3
    throttled: bool = False
    drained: bool = False
    fan_profile: str = "balanced"
    powered: bool = True
    boot_until: float = 0.0
    nic_errs_total: float = 0.0
    nic_errs_per_s: float = 0.0
    net_rx_bytes_total: float = 0.0
    sel: list[dict] = field(default_factory=list)
    logs: deque = field(default_factory=lambda: deque(maxlen=4000))

    @property
    def up(self) -> bool:
        return self.powered


ROLE_PROFILE = {
    # role: (base utilisation, services)
    "web": (0.35, [("nginx", "1.26.2", "1.26.1", 300, 2048, 0.4), ("shop-api", "3.2.0", "3.1.4", 1400, 4096, 1.6)]),
    "db": (0.45, [("postgres", "16.4", "16.3", 48000, 160000, 0.8)]),
    "compute": (0.65, [("batch-worker", "2.4.1", "2.4.0", 9000, 24000, 0.6)]),
    "storage": (0.25, [("ceph-osd", "18.2.4", "18.2.2", 6000, 16000, 0.5)]),
}

DB_MAX_CONNECTIONS = 200


class Fleet:
    """The simulated estate. Deterministic for a given seed."""

    def __init__(self, seed: int = 7, racks: int = 3, hosts_per_rack: int = 8) -> None:
        self.rng = random.Random(seed)
        self.seed = seed
        self.t = EPOCH
        self.tsdb = TSDB()
        self.hosts: dict[str, Host] = {}
        self.tickets: list[dict] = []
        self.actions: list[dict] = []
        self.deploys: list[dict] = []
        self.active_faults: list[dict] = []
        self._sel_id = 0
        layout = ["web", "web", "web", "compute", "compute", "storage", "storage", "compute"]
        for r in range(1, racks + 1):
            for n in range(1, hosts_per_rack + 1):
                role = layout[(n - 1) % len(layout)]
                if r == 1 and n == 8:
                    role = "db"  # one primary database for the whole web tier
                name = f"r{r}-n{n:02d}"
                h = Host(
                    name=name,
                    rack=f"rack-{r}",
                    role=role,
                    ip=f"10.20.{r}.{10 + n}",
                    serial=f"CZ{r}{n:02d}{self.rng.randint(1000, 9999)}",
                )
                base, svcs = ROLE_PROFILE[role]
                h.util = base
                for sname, ver, prev, mem, limit, lograte in svcs:
                    h.services[sname] = Service(sname, ver, prev, mem, limit, lograte, deployed_at=self.t - 86400 * 3)
                h.fans = [Fan(f"Fan{i}") for i in range(1, 7)]
                h.psus = [PSU("PSU1"), PSU("PSU2")]
                h.dimms = [Dimm(f"DIMM_{c}{i}") for c in "AB" for i in range(1, 5)]
                h.fs = {
                    "/": {"size": 100 * GIB, "used": 31 * GIB + self.rng.random() * 8 * GIB},
                    "/var": {"size": 200 * GIB, "used": 52 * GIB + self.rng.random() * 30 * GIB, "logs": 9 * GIB},
                }
                h.inlet_c = 21.0 + self.rng.random() * 3
                self.hosts[name] = h
        for h in self.hosts.values():
            for s in h.services.values():
                self.deploys.append({"time": s.deployed_at, "host": h.name, "service": s.name,
                                     "from": s.prev_version, "to": s.version, "by": "ci-pipeline"})
        # warm up an hour of history so range queries have data
        for _ in range(240):
            self.tick()

    # ------------------------------------------------------------------ helpers

    def log(self, host: Host, service: str, level: str, msg: str) -> None:
        host.logs.append({"t": self.t, "host": host.name, "service": service, "level": level, "msg": msg})

    def sel(self, host: Host, severity: str, msg: str, component: str) -> None:
        self._sel_id += 1
        host.sel.append({
            "Id": str(self._sel_id), "Created": self.iso(self.t), "Severity": severity,
            "Message": msg, "SensorType": component, "EntryType": "SEL",
        })

    @staticmethod
    def iso(t: float) -> str:
        import datetime as dt

        return dt.datetime.fromtimestamp(t, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def web_hosts(self) -> list[Host]:
        return [h for h in self.hosts.values() if h.role == "web"]

    def db_host(self) -> Host:
        return next(h for h in self.hosts.values() if h.role == "db")

    def cooling_capacity(self, h: Host) -> float:
        boost = 1.45 if h.fan_profile == "performance" else 1.0
        working = sum(f.rpm for f in h.fans if not f.failed) * boost
        nominal = 7200.0 * len(h.fans)
        return min(working / nominal, 1.25)

    # ------------------------------------------------------------------ physics

    def advance(self, seconds: float) -> None:
        steps = max(1, int(round(seconds / SCRAPE_INTERVAL)))
        for _ in range(steps):
            self.tick()

    def tick(self) -> None:
        dt = SCRAPE_INTERVAL
        self.t += dt
        rng = self.rng
        db = self.db_host()
        db_conns = 0.0
        for h in self.hosts.values():
            if not h.powered and self.t >= h.boot_until:
                h.powered = True
                self.log(h, "kernel", "info", "System booted; all services starting")
                for s in h.services.values():
                    s.up, s.mem_mb, s.open_conns = True, s.mem_base_mb, 10.0
            if not h.powered:
                continue
            base, _ = ROLE_PROFILE[h.role]
            load = base * (0.12 if h.drained else 1.0)
            h.util = max(0.02, min(0.99, load + rng.gauss(0, 0.03)))
            # thermal model: first-order lag toward a target set by load and cooling
            for f in h.fans:
                f.rpm = 0.0 if f.failed else (7200 * (1.45 if h.fan_profile == "performance" else 1.0)
                                               + rng.gauss(0, 60))
            cap = self.cooling_capacity(h)
            target = h.inlet_c + 20 + 38 * h.util + (1 - min(cap, 1.0)) * 210
            target -= max(0.0, cap - 1.0) * 30
            h.cpu_c += (target - h.cpu_c) * 0.18 + rng.gauss(0, 0.3)
            was_throttled = h.throttled
            h.throttled = h.cpu_c >= 92.0
            if h.throttled and not was_throttled:
                self.log(h, "kernel", "warning", "CPU0: Core temperature above threshold, cpu clock throttled")
                self.sel(h, "Warning", "CPU 1 Temp: upper critical going high", "Temperature")
            # services
            for s in h.services.values():
                if not s.up:
                    if self.t >= s.down_until:
                        s.up, s.mem_mb, s.open_conns = True, s.mem_base_mb, 10.0
                        self.log(h, "systemd", "info", f"Started {s.name}.service")
                    continue
                if s.leak_mb_per_min and s.version == s.faulty_version:
                    s.mem_mb += s.leak_mb_per_min * dt / 60 * (0.2 if h.drained else 1.0)
                    if s.mem_mb > s.mem_limit_mb:
                        s.up = False
                        s.restarts += 1
                        s.down_until = self.t + 30
                        self.log(h, "kernel", "error",
                                 f"Out of memory: Killed process {rng.randint(2000, 60000)} ({s.name}) "
                                 f"total-vm:{int(s.mem_mb * 1024)}kB, anon-rss:{int(s.mem_mb * 1000)}kB")
                        self.log(h, "systemd", "warning",
                                 f"{s.name}.service: Main process exited, code=killed, status=9/KILL")
                        continue
                    if rng.random() < 0.08:
                        self.log(h, s.name, "info", f"job queue drained; rss={int(s.mem_mb)}MB")
                if s.conn_leak_per_min and s.version == s.faulty_version:
                    s.open_conns += s.conn_leak_per_min * dt / 60
                if s.name == "shop-api":
                    db_conns += s.open_conns
                    reqs = (0 if h.drained else 220) * dt
                    s.requests_total += reqs
                # log volume
                mult = {"debug": 120.0, "info": 1.0, "warning": 0.4}.get(s.log_level, 1.0)
                log_bytes = s.log_mb_per_min * mult * dt / 60 * 1024**2
                var = h.fs["/var"]
                var["used"] = min(var["size"], var["used"] + log_bytes)
                var["logs"] += log_bytes
                if s.log_level == "debug" and rng.random() < 0.3:
                    self.log(h, s.name, "debug", f"trace span={rng.getrandbits(48):012x} cache lookup key=sku:{rng.randint(1, 99999)}")
                if var["used"] >= var["size"] * 0.999 and rng.random() < 0.3:
                    self.log(h, s.name, "error", "write /var/log/app.log: no space left on device")
            # hardware counters
            for d in h.dimms:
                if d.ce_per_min:
                    d.ce_total += d.ce_per_min * dt / 60
                    if rng.random() < 0.15:
                        self.log(h, "kernel", "warning",
                                 f"EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0 ({d.name})")
            if h.nic_errs_per_s:
                h.nic_errs_total += h.nic_errs_per_s * dt
                if rng.random() < 0.1:
                    self.log(h, "kernel", "warning", "mlx5_core 0000:3b:00.0 eth0: rx_crc_errors increasing, link flaps=1")
            h.net_rx_bytes_total += (1.2e8 if h.role != "db" else 3e8) * (0.1 if h.drained else 1) * dt
            for p in h.psus:
                p.watts = 0.0 if not p.ok else (380 + 260 * h.util) / max(1, sum(q.ok for q in h.psus))
        # database connections are shared state across the web tier
        pg = db.services["postgres"]
        pg.open_conns = min(db_conns + 18, DB_MAX_CONNECTIONS)
        saturated = db_conns + 18 >= DB_MAX_CONNECTIONS
        if saturated and rng.random() < 0.5:
            self.log(db, "postgres", "error", "FATAL:  sorry, too many clients already")
        for h in self.web_hosts():
            api = h.services["shop-api"]
            if not h.powered or not api.up:
                continue
            reqs = (0 if h.drained else 220) * dt
            err_ratio = 0.002
            if saturated:
                err_ratio = 0.35
                if rng.random() < 0.4:
                    self.log(h, "shop-api", "error",
                             "psycopg.OperationalError: connection failed: FATAL: sorry, too many clients already")
            if h.nic_errs_per_s:
                err_ratio = max(err_ratio, 0.04)
            api.errors_total += reqs * err_ratio
        self.scrape()

    # ------------------------------------------------------------------ scrape

    def scrape(self) -> None:
        t, db = self.t, self.tsdb
        for h in self.hosts.values():
            L = {"instance": h.name, "rack": h.rack, "role": h.role, "job": "node"}
            db.append("up", L, t, 1.0 if h.powered else 0.0)
            if not h.powered:
                continue
            db.append("node_cpu_utilisation", L, t, h.util)
            used_mb = sum(s.mem_mb for s in h.services.values() if s.up) + 6000
            db.append("node_memory_utilisation", L, t, min(1.0, used_mb / (h.mem_gb * 1024)))
            for mp, fs in h.fs.items():
                FL = {**L, "mountpoint": mp, "device": "/dev/sda" + ("2" if mp == "/" else "3")}
                db.append("node_filesystem_size_bytes", FL, t, fs["size"])
                db.append("node_filesystem_avail_bytes", FL, t, max(0.0, fs["size"] - fs["used"]))
            db.append("node_hwmon_temp_celsius", {**L, "sensor": "cpu"}, t, h.cpu_c)
            db.append("node_hwmon_temp_celsius", {**L, "sensor": "inlet"}, t, h.inlet_c)
            db.append("node_cpu_throttled", L, t, 1.0 if h.throttled else 0.0)
            db.append("node_network_receive_errs_total", {**L, "device": "eth0"}, t, h.nic_errs_total)
            db.append("node_network_receive_bytes_total", {**L, "device": "eth0"}, t, h.net_rx_bytes_total)
            db.append("node_edac_correctable_errors_total", L, t, sum(d.ce_total for d in h.dimms))
            health = self.chassis_health(h)
            db.append("redfish_chassis_health", {**L, "job": "redfish"}, t,
                      {"OK": 0.0, "Warning": 1.0, "Critical": 2.0}[health])
            db.append("node_drained", L, t, 1.0 if h.drained else 0.0)
            for s in h.services.values():
                SL = {**L, "job": "app", "service": s.name}
                db.append("service_info", {**SL, "version": s.version, "log_level": s.log_level}, t, 1.0)
                db.append("service_up", SL, t, 1.0 if s.up else 0.0)
                db.append("service_restarts_total", SL, t, float(s.restarts))
                db.append("service_memory_bytes", SL, t, s.mem_mb * 1024**2 if s.up else 0.0)
                if s.name == "shop-api":
                    db.append("http_requests_total", {**SL, "code": "2xx"}, t, s.requests_total - s.errors_total)
                    db.append("http_requests_total", {**SL, "code": "5xx"}, t, s.errors_total)
                if s.name == "postgres":
                    db.append("pg_stat_activity_count", SL, t, s.open_conns)
                    db.append("pg_settings_max_connections", SL, t, float(DB_MAX_CONNECTIONS))

    # ------------------------------------------------------------------ hardware views

    def chassis_health(self, h: Host) -> str:
        if any(f.failed for f in h.fans) or h.cpu_c >= 95:
            return "Critical"
        if any(not p.ok for p in h.psus) or any(d.ce_per_min > 0 and d.ce_total > 50 for d in h.dimms):
            return "Critical" if all(not p.ok for p in h.psus) else "Warning"
        if h.nic_errs_per_s:
            return "Warning"
        return "OK"

    # ------------------------------------------------------------------ summary for the UI

    def summary(self) -> list[dict]:
        out = []
        for h in self.hosts.values():
            out.append({
                "name": h.name, "rack": h.rack, "role": h.role, "ip": h.ip, "powered": h.powered,
                "drained": h.drained, "cpu_c": round(h.cpu_c, 1), "util": round(h.util, 2),
                "var_used_pct": round(100 * h.fs["/var"]["used"] / h.fs["/var"]["size"], 1),
                "health": self.chassis_health(h), "fan_profile": h.fan_profile,
                "services": {s.name: {"up": s.up, "version": s.version, "restarts": s.restarts,
                                      "log_level": s.log_level} for s in h.services.values()},
            })
        return out
