"""A scripted stand-in for the Anthropic async client.

It mimics the response shapes the runner relies on (content blocks, stop_reason, usage, model)
so the agent loop, tool execution, ledgering, guard and orchestrator can be tested end to end
without network access or cost. It is a test double, not a model: every reply is scripted.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from types import SimpleNamespace

import anthropic
import httpx2


def text(obj) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=obj if isinstance(obj, str) else json.dumps(obj))


def tool_use(name: str, inp: dict, i: int = 0) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"toolu_{name}_{i}", name=name, input=inp)


def response(blocks: list, stop: str = "end_turn", model: str = "claude-opus-5-5") -> SimpleNamespace:
    return SimpleNamespace(content=blocks, stop_reason=stop, model=model,
                           usage=SimpleNamespace(input_tokens=1200, output_tokens=300, cache_read_input_tokens=800,
                                                 cache_creation_input_tokens=0))


def role_of(kwargs: dict) -> str:
    m = re.search(r"Role: ([A-Z ]+?)[.(]", kwargs["system"])
    return m.group(1).strip().lower() if m else "?"


def user_text(kwargs: dict) -> str:
    first = kwargs["messages"][0]["content"]
    return first if isinstance(first, str) else json.dumps(first)


def tool_results(kwargs: dict) -> list[dict]:
    last = kwargs["messages"][-1]
    if last["role"] != "user" or isinstance(last["content"], str):
        return []
    return [json.loads(b["content"]) for b in last["content"] if b.get("type") == "tool_result" and
            not b.get("is_error")]


def connection_error() -> Exception:
    return anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))


class FakeAnthropic:
    def __init__(self, handler: Callable[[dict], SimpleNamespace]) -> None:
        self.handler = handler
        self.calls: list[dict] = []
        outer = self

        class _Messages:
            async def create(self, **kwargs):
                outer.calls.append({**kwargs, "messages": list(kwargs["messages"])})
                r = outer.handler(kwargs)
                if isinstance(r, Exception):
                    raise r
                return r

        self.beta = SimpleNamespace(messages=_Messages())
