import asyncio

import pytest

from rackwarden.llm import (
    AnthropicRunner,
    BudgetExceeded,
    CircuitBreaker,
    LLMConfig,
    LLMUnavailable,
    SchemaError,
    Usage,
    validate,
)
from rackwarden.tools import ToolSpec, _obj

from .fakes import FakeAnthropic, connection_error, response, text, tool_use

SCHEMA = _obj({"answer": {"type": "string"}, "n": {"type": "integer"}})


def make_tool(log):
    async def echo(x):
        log.append(x)
        await asyncio.sleep(0.01)
        return f'{{"evidence_id": "ev-000000000{len(log)}", "data": "{x}"}}', False
    return ToolSpec("echo", "echo", _obj({"x": {"type": "string"}}), echo)


def runner(handler, **cfg):
    return AnthropicRunner(LLMConfig(**cfg), client=FakeAnthropic(handler))


def test_tool_loop_parallel_calls_single_result_message(run):
    log = []
    turns = iter([
        response([text("checking"), tool_use("echo", {"x": "a"}, 1), tool_use("echo", {"x": "b"}, 2)], "tool_use"),
        response([text({"answer": "done", "n": 2})]),
    ])
    r = runner(lambda kw: next(turns))
    res = run(r.run("metrics", "sys", "user", [make_tool(log)], SCHEMA, Usage()))
    assert res.output == {"answer": "done", "n": 2} and res.turns == 2 and res.tool_calls == 2
    assert sorted(log) == ["a", "b"]
    second = r.client.calls[1]["messages"]
    results = second[-1]["content"]
    assert [b["tool_use_id"] for b in results] == ["toolu_echo_1", "toolu_echo_2"]  # one message, both results
    kw = r.client.calls[0]
    assert kw["output_config"]["format"]["type"] == "json_schema" and kw["output_config"]["effort"] == "medium"
    assert kw["tools"][0]["strict"] is True and kw["fallbacks"] == "default"
    assert res.usage.calls == 2 and res.usage.cost_usd > 0


def test_unknown_tool_and_bad_args_return_errors_not_crash(run):
    turns = iter([
        response([tool_use("nope", {}, 1), tool_use("echo", {"y": "?"}, 2)], "tool_use"),
        response([text({"answer": "ok", "n": 0})]),
    ])
    r = runner(lambda kw: next(turns))
    run(r.run("metrics", "s", "u", [make_tool([])], SCHEMA, Usage()))
    results = r.client.calls[1]["messages"][-1]["content"]
    assert all(b["is_error"] for b in results)


def test_invalid_output_is_repaired_once(run):
    turns = iter([response([text({"answer": 1})]), response([text({"answer": "x", "n": 1})])])
    r = runner(lambda kw: next(turns))
    assert run(r.run("triage", "s", "u", [], SCHEMA, Usage())).output["n"] == 1
    turns2 = iter([response([text("not json")]), response([text("still not")])])
    r2 = runner(lambda kw: next(turns2))
    with pytest.raises(LLMUnavailable):
        run(r2.run("triage", "s", "u", [], SCHEMA, Usage()))


def test_refusal_and_max_tokens(run):
    with pytest.raises(LLMUnavailable, match="refusal"):
        run(runner(lambda kw: response([], "refusal")).run("triage", "s", "u", [], SCHEMA, Usage()))
    with pytest.raises(LLMUnavailable, match="max_tokens"):
        run(runner(lambda kw: response([text("{")], "max_tokens")).run("triage", "s", "u", [], SCHEMA, Usage()))


def test_turn_limit(run):
    r = runner(lambda kw: response([tool_use("echo", {"x": "a"})], "tool_use"), max_turns=3)
    with pytest.raises(LLMUnavailable, match="did not finish"):
        run(r.run("metrics", "s", "u", [make_tool([])], SCHEMA, Usage()))
    last_user = r.client.calls[-1]["messages"][-1]["content"]
    assert last_user[-1]["type"] == "text" and "final JSON" in last_user[-1]["text"]


def test_budgets(run):
    r = runner(lambda kw: response([text({"answer": "x", "n": 1})]), daily_budget_usd=0.0)
    with pytest.raises(BudgetExceeded):
        run(r.run("triage", "s", "u", [], SCHEMA, Usage()))
    r = runner(lambda kw: response([text({"answer": "x", "n": 1})]), incident_budget_usd=1.0)
    with pytest.raises(BudgetExceeded):
        run(r.run("triage", "s", "u", [], SCHEMA, Usage(cost_usd=1.5)))


def test_circuit_breaker_opens_after_failures(run):
    r = runner(lambda kw: connection_error())
    for _ in range(3):
        with pytest.raises(LLMUnavailable):
            run(r.run("triage", "s", "u", [], SCHEMA, Usage()))
    assert r.breaker.open
    n = len(r.client.calls)
    with pytest.raises(LLMUnavailable, match="circuit breaker"):
        run(r.run("triage", "s", "u", [], SCHEMA, Usage()))
    assert len(r.client.calls) == n  # no request sent while open


def test_breaker_half_open():
    b = CircuitBreaker(threshold=1, cooldown_s=0.0)
    b.failure()
    assert not b.open  # cooldown elapsed: half-open allows a probe
    b.success()
    assert b.failures == 0


def test_validator():
    validate({"a": None}, _obj({"a": {"anyOf": [{"type": "string"}, {"type": "null"}]}}))
    for bad, schema in [({"a": 1}, _obj({"a": {"type": "string"}})), ({}, _obj({"a": {"type": "string"}})),
                        ({"a": "x", "b": 1}, _obj({"a": {"type": "string"}})),
                        ({"a": True}, _obj({"a": {"type": "integer"}})),
                        ({"a": "z"}, _obj({"a": {"type": "string", "enum": ["x"]}}))]:
        with pytest.raises(SchemaError):
            validate(bad, schema)
