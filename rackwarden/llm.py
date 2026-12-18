"""LLM runtime: a tool-using agent loop over the Claude Messages API, with production guardrails.

* Manual agent loop (not a black-box runner) so every tool call is ledgered and observable.
* Parallel tool calls run concurrently; all results go back in a single user turn.
* Structured outputs (JSON schema) for every agent's final answer, re-validated locally.
* Spend control: per-call pre-check against a global daily USD budget and a per-incident budget.
* Circuit breaker: after repeated API failures the runtime opens and the orchestrator switches
  to deterministic runbook mode instead of hanging the incident.
* Refusals and server-side model fallback are handled explicitly.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .tools import ToolSpec

# USD per million tokens: (input, output, cache read). Cache writes are billed at 1.25x input.
PRICES = {
    "claude-opus-5-5": (4.0, 20.0, 0.20),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
}

ROLE_EFFORT = {"triage": "low", "metrics": "medium", "hardware": "medium", "logs": "medium",
               "commander": "high", "verifier": "medium", "scribe": "low"}


class LLMUnavailable(Exception):
    """The model cannot be used right now (no key, budget, breaker open, refusal...)."""


class BudgetExceeded(LLMUnavailable):
    pass


class SchemaError(ValueError):
    pass


def validate(value: Any, schema: dict, path: str = "$") -> None:
    """Minimal JSON-schema validator for the subset our agent schemas use."""
    if "anyOf" in schema:
        errors = []
        for sub in schema["anyOf"]:
            try:
                validate(value, sub, path)
                return
            except SchemaError as e:
                errors.append(str(e))
        raise SchemaError(f"{path}: matches no alternative ({'; '.join(errors)})")
    t = schema.get("type")
    if "enum" in schema and value not in schema["enum"]:
        raise SchemaError(f"{path}: {value!r} not in {schema['enum']}")
    if t == "object":
        if not isinstance(value, dict):
            raise SchemaError(f"{path}: expected object")
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                raise SchemaError(f"{path}: missing '{k}'")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                raise SchemaError(f"{path}: unexpected keys {sorted(extra)}")
        for k, v in value.items():
            if k in props:
                validate(v, props[k], f"{path}.{k}")
    elif t == "array":
        if not isinstance(value, list):
            raise SchemaError(f"{path}: expected array")
        for i, v in enumerate(value):
            validate(v, schema.get("items", {}), f"{path}[{i}]")
    elif t == "string":
        if not isinstance(value, str):
            raise SchemaError(f"{path}: expected string")
    elif t == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SchemaError(f"{path}: expected number")
    elif t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SchemaError(f"{path}: expected integer")
    elif t == "boolean":
        if not isinstance(value, bool):
            raise SchemaError(f"{path}: expected boolean")
    elif t == "null":
        if value is not None:
            raise SchemaError(f"{path}: expected null")


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float = 0.0
    calls: int = 0

    def add(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens
        self.cost_usd += other.cost_usd
        self.calls += other.calls

    def to_dict(self) -> dict:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cache_read_tokens": self.cache_read_tokens, "cache_write_tokens": self.cache_write_tokens,
                "cost_usd": round(self.cost_usd, 4), "calls": self.calls}


@dataclass
class AgentResult:
    output: dict
    usage: Usage
    turns: int
    model: str
    tool_calls: int = 0


class Budget:
    """Global daily spend cap shared by all workspaces (protects a public demo)."""

    def __init__(self, daily_usd: float) -> None:
        self.daily_usd = daily_usd
        self.day = time.strftime("%Y-%m-%d", time.gmtime())
        self.spent = 0.0

    def _roll(self) -> None:
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if today != self.day:
            self.day, self.spent = today, 0.0

    def check(self) -> None:
        self._roll()
        if self.spent >= self.daily_usd:
            raise BudgetExceeded(f"daily LLM budget of ${self.daily_usd:.2f} exhausted")

    def charge(self, usd: float) -> None:
        self._roll()
        self.spent += usd


class CircuitBreaker:
    def __init__(self, threshold: int = 3, cooldown_s: float = 120.0) -> None:
        self.threshold, self.cooldown = threshold, cooldown_s
        self.failures = 0
        self.opened_at: float | None = None

    @property
    def open(self) -> bool:
        if self.opened_at is None:
            return False
        if time.monotonic() - self.opened_at >= self.cooldown:
            self.opened_at, self.failures = None, self.threshold - 1  # half-open: one probe allowed
            return False
        return True

    def success(self) -> None:
        self.failures, self.opened_at = 0, None

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = time.monotonic()


@dataclass
class LLMConfig:
    model: str = "claude-opus-5-5"
    role_models: dict[str, str] = field(default_factory=dict)
    daily_budget_usd: float = 25.0
    incident_budget_usd: float = 3.0
    max_turns: int = 10
    timeout_s: float = 120.0

    @classmethod
    def from_env(cls) -> LLMConfig:
        cfg = cls(
            model=os.getenv("RACKWARDEN_MODEL", "claude-opus-5-5"),
            daily_budget_usd=float(os.getenv("RACKWARDEN_DAILY_BUDGET_USD", "25")),
            incident_budget_usd=float(os.getenv("RACKWARDEN_INCIDENT_BUDGET_USD", "3")),
        )
        for role in ROLE_EFFORT:
            m = os.getenv(f"RACKWARDEN_MODEL_{role.upper()}")
            if m:
                cfg.role_models[role] = m
        return cfg


def _cost(model: str, u: Usage) -> float:
    pin, pout, pcache = PRICES.get(model, PRICES["claude-opus-5-5"])
    return (u.input_tokens * pin + u.output_tokens * pout + u.cache_read_tokens * pcache
            + u.cache_write_tokens * pin * 1.25) / 1e6


class AnthropicRunner:
    """Runs one agent to completion with tools and a JSON-schema final answer."""

    name = "anthropic"

    def __init__(self, cfg: LLMConfig, client: Any | None = None, api_key: str | None = None) -> None:
        self.cfg = cfg
        self.budget = Budget(cfg.daily_budget_usd)
        self.breaker = CircuitBreaker()
        # A visitor-supplied key lives only in this object, in memory, for one workspace.
        self.visitor_key = api_key is not None
        self._injected = client is not None or api_key is not None
        if client is None:
            import anthropic

            kw = {"api_key": api_key} if api_key is not None else {}
            client = anthropic.AsyncAnthropic(timeout=cfg.timeout_s, max_retries=2, **kw)
        self.client = client

    @staticmethod
    def key_configured() -> bool:
        return bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"))

    def available(self) -> bool:
        return self._injected or self.key_configured()

    def model_for(self, role: str) -> str:
        return self.cfg.role_models.get(role, self.cfg.model)

    async def run(self, role: str, system: str, user: str, tools: list[ToolSpec], schema: dict,
                  incident_usage: Usage, on_event: Callable[[str, str, dict], None] | None = None) -> AgentResult:
        import anthropic

        emit = on_event or (lambda *a: None)
        if self.breaker.open:
            raise LLMUnavailable("LLM circuit breaker is open after repeated API failures")
        model = self.model_for(role)
        by_name = {t.name: t for t in tools}
        messages: list[dict] = [{"role": "user", "content": user}]
        usage = Usage()
        repaired = False
        tool_calls = 0
        for turn in range(1, self.cfg.max_turns + 1):
            self.budget.check()
            if incident_usage.cost_usd + usage.cost_usd >= self.cfg.incident_budget_usd:
                raise BudgetExceeded(f"incident LLM budget of ${self.cfg.incident_budget_usd:.2f} exhausted")
            kwargs: dict[str, Any] = dict(
                model=model,
                max_tokens=16000,
                system=system,
                messages=messages,
                output_config={"effort": ROLE_EFFORT.get(role, "medium"),
                               "format": {"type": "json_schema", "schema": schema}},
                cache_control={"type": "ephemeral"},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
            if tools:
                kwargs["tools"] = [t.api_schema() for t in tools]
            t0 = time.perf_counter()
            try:
                resp = await self.client.beta.messages.create(**kwargs)
            except (anthropic.APIConnectionError, anthropic.RateLimitError, anthropic.InternalServerError,
                    anthropic.APITimeoutError) as e:
                self.breaker.failure()
                raise LLMUnavailable(f"{type(e).__name__}: {e}") from e
            except anthropic.APIStatusError as e:
                self.breaker.failure()
                raise LLMUnavailable(f"API error {e.status_code}: {e.message}") from e
            self.breaker.success()
            u = Usage(
                input_tokens=resp.usage.input_tokens or 0,
                output_tokens=resp.usage.output_tokens or 0,
                cache_read_tokens=getattr(resp.usage, "cache_read_input_tokens", 0) or 0,
                cache_write_tokens=getattr(resp.usage, "cache_creation_input_tokens", 0) or 0,
                calls=1,
            )
            u.cost_usd = _cost(resp.model or model, u)
            usage.add(u)
            self.budget.charge(u.cost_usd)
            emit(role, "llm_call", {"model": resp.model, "turn": turn, "stop_reason": resp.stop_reason,
                                    "latency_ms": int((time.perf_counter() - t0) * 1000), **u.to_dict()})
            if resp.stop_reason == "refusal":
                raise LLMUnavailable("model declined the request (refusal)")
            if resp.stop_reason == "max_tokens":
                raise LLMUnavailable("model output hit max_tokens")
            messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason == "pause_turn":
                continue
            uses = [b for b in resp.content if getattr(b, "type", None) == "tool_use"]
            if uses:
                async def call(b):
                    spec = by_name.get(b.name)
                    if spec is None:
                        return {"type": "tool_result", "tool_use_id": b.id, "is_error": True,
                                "content": f"unknown tool {b.name}"}
                    try:
                        content, is_err = await asyncio.wait_for(spec.fn(**dict(b.input)), timeout=30)
                    except TimeoutError:
                        content, is_err = "tool timed out after 30s", True
                    except TypeError as e:
                        content, is_err = f"bad arguments: {e}", True
                    return {"type": "tool_result", "tool_use_id": b.id, "content": content, "is_error": is_err}

                results = await asyncio.gather(*(call(b) for b in uses))
                tool_calls += len(uses)
                content: list[dict] = list(results)
                if turn + 1 == self.cfg.max_turns:
                    content.append({"type": "text", "text": "Tool budget reached. Do not call more tools: "
                                                            "give your final JSON answer now."})
                messages.append({"role": "user", "content": content})
                continue
            text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", None) == "text")
            try:
                out = json.loads(text)
                validate(out, schema)
            except (json.JSONDecodeError, SchemaError) as e:
                if repaired:
                    raise LLMUnavailable(f"invalid structured output after repair: {e}") from e
                repaired = True
                messages.append({"role": "user", "content": f"Your final answer failed validation: {e}. "
                                                            "Reply again with only the corrected JSON."})
                continue
            return AgentResult(out, usage, turn, resp.model or model, tool_calls)
        raise LLMUnavailable(f"{role} did not finish within {self.cfg.max_turns} turns")
