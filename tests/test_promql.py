import math

import pytest

from rackwarden.sim.promql import Evaluator, PromQLError, Sample, parse_duration, to_prom_json
from rackwarden.sim.tsdb import TSDB


@pytest.fixture
def db():
    d = TSDB()
    for i in range(0, 61):  # 15 minutes of 15s samples
        t = 1000 + i * 15
        d.append("reqs_total", {"instance": "a", "code": "2xx"}, t, i * 30)  # 2/s
        d.append("reqs_total", {"instance": "a", "code": "5xx"}, t, i * 3)  # 0.2/s
        d.append("reqs_total", {"instance": "b", "code": "2xx"}, t, (i % 20) * 15)  # resets every 20 samples, 1/s
        d.append("temp", {"instance": "a", "sensor": "cpu"}, t, 50 + i * 0.5)
        d.append("temp", {"instance": "b", "sensor": "cpu"}, t, 60)
        d.append("size", {"instance": "a"}, t, 100)
        d.append("avail", {"instance": "a"}, t, 100 - i)
    return d


T = 1000 + 60 * 15


def q(db, expr, t=T):
    return Evaluator(db).query(expr, t)


def vals(res):
    return sorted((tuple(sorted((k, v) for k, v in s.labels.items() if k != "__name__")), round(s.value, 4))
                  for s in res)


def test_duration():
    assert parse_duration("5m") == 300
    assert parse_duration("1h30m") == 5400
    with pytest.raises(PromQLError):
        parse_duration("5x")


def test_selector_and_matchers(db):
    assert len(q(db, "temp")) == 2
    assert vals(q(db, 'temp{instance="a"}')) == [((("instance", "a"), ("sensor", "cpu")), 80.0)]
    assert len(q(db, 'reqs_total{code=~"5.."}')) == 1
    assert len(q(db, 'reqs_total{code!~"5.."}')) == 2
    assert len(q(db, '{__name__="temp", instance!="a"}')) == 1


def test_lookback_staleness(db):
    assert q(db, "temp", t=T + 301) == []
    assert len(q(db, "temp", t=T + 299)) == 2


def test_rate_and_counter_reset(db):
    r = {s.labels["instance"] + s.labels["code"]: s.value for s in q(db, "rate(reqs_total[5m])")}
    assert r["a2xx"] == pytest.approx(2.0)
    assert r["a5xx"] == pytest.approx(0.2)
    # one interval contains a reset to 0: Prometheus counts the post-reset value (0) for it
    assert r["b2xx"] == pytest.approx(18 * 15 / (19 * 15))


def test_increase_and_aggregations(db):
    res = q(db, 'sum by (instance) (increase(reqs_total{instance="a"}[5m]))')
    assert len(res) == 1 and res[0].labels == {"instance": "a"}
    assert res[0].value == pytest.approx(2.2 * 300, rel=0.01)
    assert q(db, "count(temp)")[0].value == 2
    assert q(db, "max(temp)")[0].value == 80
    assert q(db, "avg without (instance) (temp)")[0].labels == {"sensor": "cpu"}
    top = q(db, "topk(1, temp)")
    assert len(top) == 1 and top[0].labels["instance"] == "a"


def test_deriv_predict_linear_over_time(db):
    d = q(db, 'deriv(temp{instance="a"}[5m])')[0].value
    assert d == pytest.approx(0.5 / 15)
    p = q(db, 'predict_linear(avail[10m], 600)')[0].value
    assert p == pytest.approx(100 - 60 - 40, abs=0.01)
    assert q(db, 'max_over_time(temp{instance="a"}[5m])')[0].value == 80
    assert q(db, 'avg_over_time(temp{instance="b"}[5m])')[0].value == 60
    assert q(db, 'count_over_time(temp{instance="b"}[1m])')[0].value == 4


def test_binary_ops(db):
    r = q(db, "avail / size")
    assert vals(r) == [((("instance", "a"),), 0.4)]
    assert q(db, "temp > 70")[0].labels["instance"] == "a"
    assert vals(q(db, "temp > bool 70")) == [((("instance", "a"), ("sensor", "cpu")), 1.0),
                                             ((("instance", "b"), ("sensor", "cpu")), 0.0)]
    assert q(db, "2 * 3 + 1") == 7.0
    assert q(db, "1 > bool 2") == 0.0
    assert vals(q(db, "-temp{instance=\"b\"}")) == [((("instance", "b"), ("sensor", "cpu")), -60.0)]
    assert len(q(db, 'temp and on(instance) size')) == 1
    assert len(q(db, 'temp unless on(instance) size')) == 1
    assert len(q(db, 'size or on(instance) temp')) == 2


def test_division_by_zero_is_inf_not_crash(db):
    r = q(db, "size / (size - size)")
    assert math.isinf(r[0].value)


@pytest.mark.parametrize("bad", ["rate(temp)", "temp{instance=a}", "nosuchfn(temp)", "sum(", "temp )",
                                 "1 > 2", "temp + on(instance) reqs_total"])
def test_errors(db, bad):
    with pytest.raises(PromQLError):
        q(db, bad)


def test_prom_json_shapes(db):
    assert to_prom_json(q(db, "temp"), T)["resultType"] == "vector"
    assert to_prom_json(q(db, "temp[1m]"), T)["resultType"] == "matrix"
    assert to_prom_json(3.0, T) == {"resultType": "scalar", "result": [T, "3"]}
    assert to_prom_json([Sample({}, math.nan)], T)["result"][0]["value"][1] == "NaN"
