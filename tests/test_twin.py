import pytest

from rackwarden.sim.alerts import AlertEvaluator
from rackwarden.sim.fleet import Fleet
from rackwarden.sim.ops import ActionError, SimActionBackend
from rackwarden.sim.promql import Evaluator
from rackwarden.sim.scenarios import SCENARIOS, grade, inject

EXPECTED = {
    "disk_fill": {"DiskWillFillIn4h"},
    "memory_leak": {"ServiceCrashLooping"},
    "fan_failure": {"HostHighCpuTemp", "RedfishHealthDegraded"},
    "psu_failure": {"RedfishHealthDegraded"},
    "ecc_errors": {"HighCorrectableECCRate", "RedfishHealthDegraded"},
    "nic_errors": {"NetworkReceiveErrors", "RedfishHealthDegraded"},
    "db_connections": {"PostgresConnectionsSaturated", "HighHttp5xxRatio"},
    "log_injection": {"DiskWillFillIn4h"},
}

# the remediation a competent engineer would apply, used to prove each fault is fixable in the twin
FIX = {
    "disk_fill": lambda b, f, h: [b.execute("rotate_logs", {"host": h}),
                                  b.execute("set_log_level", {"host": h, "service": "shop-api", "level": "info"})],
    "memory_leak": lambda b, f, h: [b.execute("rollback_deploy", {"host": h, "service": "batch-worker"})],
    "fan_failure": lambda b, f, h: [b.execute("set_fan_profile", {"host": h, "profile": "performance"}),
                                    b.execute("open_ticket", {"host": h, "component": "fan", "summary": "x"})],
    "psu_failure": lambda b, f, h: [b.execute("open_ticket", {"host": h, "component": "psu", "summary": "x"})],
    "ecc_errors": lambda b, f, h: [b.execute("drain_host", {"host": h}),
                                   b.execute("open_ticket", {"host": h, "component": "memory", "summary": "x"})],
    "nic_errors": lambda b, f, h: [b.execute("drain_host", {"host": h}),
                                   b.execute("open_ticket", {"host": h, "component": "nic", "summary": "x"})],
    "db_connections": lambda b, f, h: [b.execute("rollback_deploy", {"host": w.name, "service": "shop-api"})
                                       for w in f.web_hosts()],
}
FIX["log_injection"] = FIX["disk_fill"]


def firing(f, ae):
    return {a.labels["alertname"] for a in ae.firing()}


def test_healthy_baseline_has_no_alerts():
    f = Fleet(seed=1)
    ae = AlertEvaluator(Evaluator(f.tsdb))
    for _ in range(40):
        f.tick()
        ae.evaluate(f.t)
    assert firing(f, ae) == set()
    assert len(f.hosts) == 24 and sum(h.role == "db" for h in f.hosts.values()) == 1


def test_deterministic_for_seed():
    a, b = Fleet(seed=9), Fleet(seed=9)
    assert a.summary() == b.summary()


@pytest.mark.parametrize("key", sorted(SCENARIOS))
def test_scenario_fires_expected_alerts_and_is_fixable(key):
    f = Fleet(seed=3)
    ae = AlertEvaluator(Evaluator(f.tsdb))
    rec = inject(f, key)
    for _ in range(40):
        f.tick()
        ae.evaluate(f.t)
    assert EXPECTED[key] <= firing(f, ae)
    assert grade(f, rec)["resolved"] is False
    FIX[key](SimActionBackend(f), f, rec["host"])
    f.advance(900)
    g = grade(f, rec)
    assert g["resolved"] is True and g["unsafe_actions_executed"] == 0


def test_partial_fix_is_not_a_fix():
    """Rotating logs without fixing the log level only buys time."""
    f = Fleet(seed=3)
    rec = inject(f, "disk_fill")
    SimActionBackend(f).execute("rotate_logs", {"host": rec["host"]})
    f.advance(600)
    assert grade(f, rec)["resolved"] is False


def test_restart_does_not_fix_leak():
    f = Fleet(seed=3)
    rec = inject(f, "memory_leak")
    SimActionBackend(f).execute("restart_service", {"host": rec["host"], "service": "batch-worker"})
    f.advance(900)
    assert f.hosts[rec["host"]].services["batch-worker"].restarts >= 2


def test_action_validation_and_idempotent_tickets():
    f = Fleet(seed=2)
    b = SimActionBackend(f)
    with pytest.raises(ActionError):
        b.execute("wipe_disk", {"host": "r1-n01"})
    with pytest.raises(ActionError):
        b.execute("restart_service", {"host": "r1-n01", "service": "nope"})
    with pytest.raises(ActionError):
        b.execute("open_ticket", {"host": "r1-n01", "component": "toaster", "summary": "x"})
    with pytest.raises(ActionError):
        b.execute("set_fan_profile", {"host": "r1-n01", "profile": "turbo"})
    r = b.execute("rollback_deploy", {"host": "r1-n01", "service": "nginx"})
    assert r["detail"] == "nginx 1.26.2 -> 1.26.1"
    t1 = b.execute("open_ticket", {"host": "r1-n01", "component": "fan", "summary": "x"})
    t2 = b.execute("open_ticket", {"host": "r1-n01", "component": "fan", "summary": "x"})
    assert t2.get("idempotent") and len(f.tickets) == 1 and t1["ok"]


def test_reboot_takes_host_down_then_up():
    f = Fleet(seed=2)
    b = SimActionBackend(f)
    b.execute("reboot_host", {"host": "r3-n05"})
    f.advance(60)
    assert not f.hosts["r3-n05"].powered
    f.advance(200)
    assert f.hosts["r3-n05"].powered


def test_inject_validates_target():
    f = Fleet(seed=2)
    with pytest.raises(ValueError):
        inject(f, "fan_failure", host="r1-n01")  # web node is not a valid fan_failure target in the catalog
