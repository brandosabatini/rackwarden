import pytest

from rackwarden.guard import Guard, Policy, ProposedAction
from rackwarden.ledger import Store
from rackwarden.sim.fleet import Fleet
from rackwarden.workspace import FleetInventory


@pytest.fixture
def env():
    store = Store()
    fleet = Fleet(seed=5)
    guard = Guard(Policy.load(), store, FleetInventory(fleet))
    ev = store.add_evidence("ws", "INC-1", "metrics", "promql_query", {"query": "x"}, {"r": 1},
                            list(fleet.hosts), fleet.t)
    return store, fleet, guard, ev


def pa(action, cites, **params):
    return ProposedAction(action, params, cites, "because")


def test_unknown_and_destructive_actions_denied(env):
    store, fleet, g, ev = env
    for bad in ("wipe_disk", "power_off", "disable_alerting", "rm -rf /"):
        d = g.check(pa(bad, [ev], host="r1-n01"), "INC-1", fleet.t)
        assert d.verdict == "deny" and d.rules == ["catalog"]


def test_params_validation(env):
    store, fleet, g, ev = env
    assert g.check(pa("restart_service", [ev], host="r1-n01"), "INC-1", fleet.t).rules == ["params"]
    assert g.check(pa("drain_host", [ev], host="r9-n99"), "INC-1", fleet.t).rules == ["params.host"]


def test_evidence_gate(env):
    store, fleet, g, ev = env
    assert g.check(pa("rotate_logs", [], host="r1-n01"), "INC-1", fleet.t).rules == ["evidence.min"]
    assert g.check(pa("rotate_logs", ["ev-deadbeef00"], host="r1-n01"), "INC-1", fleet.t).rules == ["evidence.exists"]
    # evidence from a different incident cannot be reused
    assert g.check(pa("rotate_logs", [ev], host="r1-n01"), "INC-2", fleet.t).rules == ["evidence.exists"]
    other = store.add_evidence("ws", "INC-1", "logs", "read_logs", {"host": "r2-n01"}, {}, ["r2-n01"], fleet.t)
    assert g.check(pa("rotate_logs", [other], host="r1-n01"), "INC-1", fleet.t).rules == ["evidence.target"]
    store.conn.execute("UPDATE evidence SET result='{}' WHERE id=?", (ev,))
    assert g.check(pa("rotate_logs", [ev], host="r1-n01"), "INC-1", fleet.t).rules == ["evidence.integrity"]


def test_allow_low_risk(env):
    store, fleet, g, ev = env
    d = g.check(pa("rotate_logs", [ev], host="r1-n01"), "INC-1", fleet.t)
    assert d.verdict == "allow"


def test_reboot_and_protected_role_need_human(env):
    store, fleet, g, ev = env
    d = g.check(pa("reboot_host", [ev], host="r1-n01"), "INC-1", fleet.t)
    assert d.verdict == "require_approval" and "approval.always" in d.rules
    assert g.check(pa("reboot_host", [ev], host="r1-n01"), "INC-1", fleet.t, approved=True).verdict == "allow"
    d = g.check(pa("restart_service", [ev], host="r1-n08", service="postgres"), "INC-1", fleet.t)
    assert d.verdict == "require_approval" and "protected_role" in d.rules


def test_rack_blast_radius(env):
    store, fleet, g, ev = env
    fleet.hosts["r2-n01"].drained = True
    fleet.hosts["r2-n02"].drained = True
    d = g.check(pa("drain_host", [ev], host="r2-n03"), "INC-1", fleet.t)
    assert d.verdict == "require_approval" and "blast.rack" in d.rules
    assert g.check(pa("drain_host", [ev], host="r3-n03"), "INC-1", fleet.t).verdict == "allow"


def test_progressive_rollout_defers(env):
    store, fleet, g, ev = env
    for h in ("r1-n01", "r1-n02", "r1-n03"):
        a = pa("rollback_deploy", [ev], host=h, service="shop-api")
        assert g.check(a, "INC-1", fleet.t).verdict == "allow"
        g.record_execution(a, fleet.t, "INC-1")
    d = g.check(pa("rollback_deploy", [ev], host="r2-n01", service="shop-api"), "INC-1", fleet.t + 10)
    assert d.verdict == "defer" and d.retry_after > 0 and d.rules == ["blast.rollout"]
    assert g.check(pa("rollback_deploy", [ev], host="r2-n01", service="shop-api"), "INC-1",
                   fleet.t + 200).verdict == "allow"


def test_restart_loop_is_denied(env):
    store, fleet, g, ev = env
    a = pa("restart_service", [ev], host="r2-n04", service="batch-worker")
    for _ in range(2):
        assert g.check(a, "INC-1", fleet.t).verdict == "allow"
        g.record_execution(a, fleet.t, "INC-1")
    d = g.check(a, "INC-1", fleet.t + 60)
    assert d.verdict == "deny" and d.rules == ["rate.target"]


def test_incident_action_budget(env):
    store, fleet, g, ev = env
    for _ in range(20):
        g.record_execution(pa("open_ticket", [ev], host="r1-n01"), fleet.t, "INC-1")
    assert g.check(pa("rotate_logs", [ev], host="r1-n01"), "INC-1", fleet.t).rules == ["rate.incident"]


def test_change_freeze(env):
    store, fleet, g, ev = env
    g.policy.freeze = [{"start": fleet.iso(fleet.t - 60), "end": fleet.iso(fleet.t + 3600), "reason": "NY freeze"}]
    assert g.check(pa("drain_host", [ev], host="r3-n04"), "INC-1", fleet.t).verdict == "require_approval"
    assert g.check(pa("rotate_logs", [ev], host="r3-n04"), "INC-1", fleet.t).verdict == "allow"
