"""A tiny in-memory time-series store with Prometheus-style series identity."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable

Labels = tuple[tuple[str, str], ...]


def labels_key(labels: dict[str, str]) -> Labels:
    return tuple(sorted(labels.items()))


class TSDB:
    """Stores float samples per series. Retention is bounded by ``max_samples`` per series."""

    def __init__(self, max_samples: int = 960) -> None:
        self.max_samples = max_samples
        self._series: dict[Labels, deque[tuple[float, float]]] = {}

    def append(self, name: str, labels: dict[str, str], t: float, value: float) -> None:
        full = dict(labels)
        full["__name__"] = name
        key = labels_key(full)
        buf = self._series.get(key)
        if buf is None:
            buf = deque(maxlen=self.max_samples)
            self._series[key] = buf
        buf.append((t, float(value)))

    def select(self, name: str | None, matchers: Iterable[Matcher]) -> list[tuple[dict[str, str], deque]]:
        out = []
        matchers = list(matchers)
        for key, buf in self._series.items():
            labels = dict(key)
            if name is not None and labels.get("__name__") != name:
                continue
            if all(m.matches(labels.get(m.label, "")) for m in matchers):
                out.append((labels, buf))
        return out

    def metric_names(self) -> list[str]:
        return sorted({dict(k)["__name__"] for k in self._series})

    def label_values(self, label: str) -> list[str]:
        return sorted({dict(k)[label] for k in self._series if label in dict(k)})

    def __len__(self) -> int:
        return len(self._series)


class Matcher:
    def __init__(self, label: str, op: str, value: str) -> None:
        import re

        if op not in ("=", "!=", "=~", "!~"):
            raise ValueError(f"bad matcher op {op}")
        self.label, self.op, self.value = label, op, value
        self._re = re.compile(f"^(?:{value})$") if op in ("=~", "!~") else None

    def matches(self, v: str) -> bool:
        if self.op == "=":
            return v == self.value
        if self.op == "!=":
            return v != self.value
        assert self._re is not None
        m = bool(self._re.match(v))
        return m if self.op == "=~" else not m

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"{self.label}{self.op}{self.value!r}"
