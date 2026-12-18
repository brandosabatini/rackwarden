from rackwarden.ledger import Store


def test_evidence_is_content_addressed_and_verifiable(tmp_path):
    s = Store(str(tmp_path / "x.db"))
    e1 = s.add_evidence("ws", "INC-1", "metrics", "promql_query", {"query": "up"}, {"v": 1}, ["r1-n01"], 10.0)
    e2 = s.add_evidence("ws", "INC-1", "metrics", "promql_query", {"query": "up"}, {"v": 1}, ["r1-n01"], 10.0)
    assert e1 == e2 and e1.startswith("ev-") and len(e1) == 13
    assert s.verify_evidence(e1)
    ev = s.get_evidence(e1)
    assert ev["subjects"] == ["r1-n01"] and ev["incident_id"] == "INC-1"
    # tamper with the stored result: integrity check must fail
    s.conn.execute("UPDATE evidence SET result=? WHERE id=?", ('{"v":2}', e1))
    assert not s.verify_evidence(e1)
    assert not s.verify_evidence("ev-0000000000")


def test_audit_chain_detects_tampering():
    s = Store()
    for i in range(5):
        s.audit("ws", "INC-1", "step", {"i": i})
    ok = s.verify_chain()
    assert ok["ok"] and ok["entries"] == 5
    s.conn.execute("UPDATE audit SET payload=? WHERE seq=3", ('{"i":99}',))
    bad = s.verify_chain()
    assert bad == {"ok": False, "entries": 2, "broken_at": 3}


def test_audit_chain_detects_deletion():
    s = Store()
    for i in range(4):
        s.audit("ws", None, "step", {"i": i})
    s.conn.execute("DELETE FROM audit WHERE seq=2")
    assert s.verify_chain()["ok"] is False


def test_events_and_incidents_roundtrip():
    s = Store()
    a = s.add_event("ws", "INC-1", "triage", "status", {"status": "x"}, 1.0)
    s.add_event("ws", "INC-1", "triage", "status", {"status": "y"}, 2.0)
    assert [e["payload"]["status"] for e in s.events_for("INC-1")] == ["x", "y"]
    assert [e["payload"]["status"] for e in s.events_for("INC-1", after=a)] == ["y"]
    s.save_incident("ws", {"id": "INC-1", "status": "open"})
    s.save_incident("ws", {"id": "INC-1", "status": "resolved"})
    assert s.get_incident("INC-1")["status"] == "resolved"
    assert len(s.list_incidents("ws")) == 1 and s.get_incident("nope") is None


def test_same_observation_in_two_incidents_gets_two_ids():
    """Regression: evidence must be addressed per incident, or one incident's ledger hides another's."""
    s = Store()
    a = s.add_evidence("ws1", "INC-1", "logs", "cmdb_host", {"host": "r1-n01"}, {"x": 1}, ["r1-n01"], 5.0)
    b = s.add_evidence("ws2", "INC-9", "logs", "cmdb_host", {"host": "r1-n01"}, {"x": 1}, ["r1-n01"], 5.0)
    assert a != b
    assert s.get_evidence(a)["incident_id"] == "INC-1" and s.get_evidence(b)["incident_id"] == "INC-9"
    assert s.verify_evidence(a) and s.verify_evidence(b)
