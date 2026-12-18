"""A deliberately small PromQL evaluator.

It supports the subset of PromQL that on-call engineers (and the agents) actually use when
triaging infrastructure: selectors with label matchers, range selectors, the common
``*_over_time`` / ``rate`` / ``increase`` / ``deriv`` / ``predict_linear`` functions,
aggregations with ``by`` / ``without``, ``topk`` / ``bottomk``, arithmetic, comparison
(with ``bool``), and the ``and`` / ``or`` / ``unless`` set operators.

Differences from upstream Prometheus are documented in docs/ARCHITECTURE.md (no
extrapolation in ``rate``; vector matching is one-to-one only).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .tsdb import TSDB, Matcher

LOOKBACK = 300.0  # seconds, same default as Prometheus

_DURATION_RE = re.compile(r"^(\d+)(ms|s|m|h|d|w)$")
_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


class PromQLError(ValueError):
    pass


def parse_duration(text: str) -> float:
    total = 0.0
    for part in re.findall(r"\d+(?:ms|s|m|h|d|w)", text):
        m = _DURATION_RE.match(part)
        assert m
        total += int(m.group(1)) * _UNITS[m.group(2)]
    if total <= 0 or "".join(re.findall(r"\d+(?:ms|s|m|h|d|w)", text)) != text:
        raise PromQLError(f"invalid duration {text!r}")
    return total


# ----------------------------------------------------------------------------- lexer

_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<number>\d+\.\d*(?:[eE][-+]?\d+)?|\d*\.\d+(?:[eE][-+]?\d+)?|\d+(?:[eE][-+]?\d+)?)
  | (?P<duration>\[[0-9smhdw]+\])
  | (?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
  | (?P<op>==|!=|>=|<=|=~|!~|[-+*/(){},=<>%^])
  | (?P<ident>[a-zA-Z_:][a-zA-Z0-9_:]*)
    """,
    re.VERBOSE,
)


@dataclass
class Tok:
    kind: str
    text: str


def tokenize(src: str) -> list[Tok]:
    pos, out = 0, []
    while pos < len(src):
        m = _TOKEN_RE.match(src, pos)
        if not m:
            raise PromQLError(f"unexpected character {src[pos]!r} at {pos}")
        pos = m.end()
        kind = m.lastgroup
        assert kind
        if kind == "ws":
            continue
        out.append(Tok(kind, m.group(kind)))
    out.append(Tok("eof", ""))
    return out


# ----------------------------------------------------------------------------- AST

@dataclass
class Num:
    value: float


@dataclass
class Selector:
    name: str | None
    matchers: list[Matcher]
    range: float | None = None


@dataclass
class Call:
    func: str
    args: list


@dataclass
class Agg:
    op: str
    expr: object
    grouping: list[str]
    without: bool
    param: object | None = None


@dataclass
class BinOp:
    op: str
    lhs: object
    rhs: object
    bool_mod: bool = False
    on: list[str] | None = None
    ignoring: list[str] | None = None


@dataclass
class Neg:
    expr: object


AGGREGATIONS = {"sum", "avg", "max", "min", "count", "topk", "bottomk"}
RANGE_FUNCS = {
    "rate", "increase", "delta", "deriv", "avg_over_time", "max_over_time", "min_over_time",
    "sum_over_time", "count_over_time", "last_over_time", "predict_linear", "changes",
}
INSTANT_FUNCS = {"abs", "clamp_min", "clamp_max", "round", "time"}
CMP_OPS = {"==", "!=", ">", "<", ">=", "<="}


class Parser:
    def __init__(self, src: str) -> None:
        self.toks = tokenize(src)
        self.i = 0

    def peek(self) -> Tok:
        return self.toks[self.i]

    def next(self) -> Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, text: str) -> Tok:
        t = self.next()
        if t.text != text:
            raise PromQLError(f"expected {text!r}, got {t.text!r}")
        return t

    def parse(self):
        node = self.parse_or()
        if self.peek().kind != "eof":
            raise PromQLError(f"unexpected trailing token {self.peek().text!r}")
        return node

    def _matching(self, node: BinOp) -> BinOp:
        t = self.peek()
        if t.kind == "ident" and t.text in ("on", "ignoring"):
            self.next()
            labels = self.parse_label_list()
            if t.text == "on":
                node.on = labels
            else:
                node.ignoring = labels
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek().kind == "ident" and self.peek().text == "or":
            self.next()
            node = BinOp("or", node, None)
            self._matching(node)
            node.rhs = self.parse_and()
        return node

    def parse_and(self):
        node = self.parse_cmp()
        while self.peek().kind == "ident" and self.peek().text in ("and", "unless"):
            op = self.next().text
            node = BinOp(op, node, None)
            self._matching(node)
            node.rhs = self.parse_cmp()
        return node

    def parse_cmp(self):
        node = self.parse_add()
        while self.peek().text in CMP_OPS:
            op = self.next().text
            b = BinOp(op, node, None)
            if self.peek().kind == "ident" and self.peek().text == "bool":
                self.next()
                b.bool_mod = True
            self._matching(b)
            b.rhs = self.parse_add()
            node = b
        return node

    def parse_add(self):
        node = self.parse_mul()
        while self.peek().text in ("+", "-"):
            op = self.next().text
            b = self._matching(BinOp(op, node, None))
            b.rhs = self.parse_mul()
            node = b
        return node

    def parse_mul(self):
        node = self.parse_unary()
        while self.peek().text in ("*", "/", "%"):
            op = self.next().text
            b = self._matching(BinOp(op, node, None))
            b.rhs = self.parse_unary()
            node = b
        return node

    def parse_unary(self):
        if self.peek().text == "-":
            self.next()
            return Neg(self.parse_unary())
        if self.peek().text == "+":
            self.next()
        return self.parse_primary()

    def parse_label_list(self) -> list[str]:
        self.expect("(")
        labels = []
        while self.peek().text != ")":
            t = self.next()
            if t.kind != "ident":
                raise PromQLError(f"expected label name, got {t.text!r}")
            labels.append(t.text)
            if self.peek().text == ",":
                self.next()
        self.expect(")")
        return labels

    def parse_matchers(self) -> list[Matcher]:
        self.expect("{")
        ms = []
        while self.peek().text != "}":
            lt = self.next()
            if lt.kind != "ident":
                raise PromQLError(f"expected label name, got {lt.text!r}")
            op = self.next().text
            if op not in ("=", "!=", "=~", "!~"):
                raise PromQLError(f"bad matcher operator {op!r}")
            vt = self.next()
            if vt.kind != "string":
                raise PromQLError("label value must be a quoted string")
            value = bytes(vt.text[1:-1], "utf-8").decode("unicode_escape")
            ms.append(Matcher(lt.text, op, value))
            if self.peek().text == ",":
                self.next()
        self.expect("}")
        return ms

    def maybe_range(self, sel: Selector) -> Selector:
        if self.peek().kind == "duration":
            sel.range = parse_duration(self.next().text[1:-1])
        return sel

    def parse_primary(self):
        t = self.peek()
        if t.kind == "number":
            self.next()
            return Num(float(t.text))
        if t.text == "(":
            self.next()
            node = self.parse_or()
            self.expect(")")
            return node
        if t.text == "{":
            return self.maybe_range(Selector(None, self.parse_matchers()))
        if t.kind == "ident":
            self.next()
            name = t.text
            if name in AGGREGATIONS:
                grouping, without = [], False
                if self.peek().text in ("by", "without"):
                    without = self.next().text == "without"
                    grouping = self.parse_label_list()
                self.expect("(")
                param = None
                if name in ("topk", "bottomk"):
                    param = self.parse_or()
                    self.expect(",")
                expr = self.parse_or()
                self.expect(")")
                if self.peek().text in ("by", "without"):
                    without = self.next().text == "without"
                    grouping = self.parse_label_list()
                return Agg(name, expr, grouping, without, param)
            if self.peek().text == "(" and (name in RANGE_FUNCS or name in INSTANT_FUNCS):
                self.next()
                args = []
                while self.peek().text != ")":
                    args.append(self.parse_or())
                    if self.peek().text == ",":
                        self.next()
                self.expect(")")
                return Call(name, args)
            if self.peek().text == "(":
                raise PromQLError(f"unsupported function {name!r}")
            matchers = self.parse_matchers() if self.peek().text == "{" else []
            return self.maybe_range(Selector(name, matchers))
        raise PromQLError(f"unexpected token {t.text!r}")


# ----------------------------------------------------------------------------- evaluation

# Values: float (scalar), list[Sample] (instant vector), list[RangeSeries] (range vector)


@dataclass
class Sample:
    labels: dict[str, str]
    value: float


@dataclass
class RangeSeries:
    labels: dict[str, str]
    points: list[tuple[float, float]]


def _drop_name(labels: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in labels.items() if k != "__name__"}


def _sig(labels: dict[str, str], on: list[str] | None, ignoring: list[str] | None) -> tuple:
    if on is not None:
        return tuple(sorted((k, labels.get(k, "")) for k in on))
    ign = set(ignoring or []) | {"__name__"}
    return tuple(sorted((k, v) for k, v in labels.items() if k not in ign))


def _arith(op: str, a: float, b: float) -> float:
    try:
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            return a / b if b != 0 else (math.nan if a == 0 else math.copysign(math.inf, a))
        if op == "%":
            return math.fmod(a, b) if b != 0 else math.nan
    except OverflowError:  # pragma: no cover
        return math.inf
    raise PromQLError(op)


def _cmp(op: str, a: float, b: float) -> bool:
    return {
        "==": a == b, "!=": a != b, ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b,
    }[op]


def _lin_reg(points: list[tuple[float, float]], at: float) -> tuple[float, float]:
    n = len(points)
    xs = [p[0] - at for p in points]
    ys = [p[1] for p in points]
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return 0.0, my
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    return slope, my - slope * mx  # intercept at time ``at``


def _counter_increase(points: list[tuple[float, float]]) -> float:
    inc = 0.0
    for (_, a), (_, b) in zip(points, points[1:]):
        inc += b - a if b >= a else b  # counter reset
    return inc


class Evaluator:
    def __init__(self, db: TSDB) -> None:
        self.db = db

    def query(self, src: str, at: float):
        return self.eval(Parser(src).parse(), at)

    def eval(self, node, t: float):
        if isinstance(node, Num):
            return node.value
        if isinstance(node, Neg):
            v = self.eval(node.expr, t)
            if isinstance(v, float):
                return -v
            return [Sample(_drop_name(s.labels), -s.value) for s in self._vec(v)]
        if isinstance(node, Selector):
            if node.range is not None:
                out = []
                for labels, buf in self.db.select(node.name, node.matchers):
                    pts = [(ts, v) for ts, v in buf if t - node.range < ts <= t]
                    if pts:
                        out.append(RangeSeries(labels, pts))
                return out
            out = []
            for labels, buf in self.db.select(node.name, node.matchers):
                last = None
                for ts, v in reversed(buf):
                    if ts <= t:
                        last = (ts, v)
                        break
                if last and t - last[0] <= LOOKBACK:
                    out.append(Sample(labels, last[1]))
            return out
        if isinstance(node, Call):
            return self._call(node, t)
        if isinstance(node, Agg):
            return self._agg(node, t)
        if isinstance(node, BinOp):
            return self._binop(node, t)
        raise PromQLError(f"cannot evaluate {node!r}")  # pragma: no cover

    def _vec(self, v) -> list[Sample]:
        if not isinstance(v, list) or (v and not isinstance(v[0], Sample)):
            raise PromQLError("expected instant vector")
        return v

    def _range(self, v) -> list[RangeSeries]:
        if not isinstance(v, list) or (v and not isinstance(v[0], RangeSeries)):
            raise PromQLError("expected range vector, e.g. metric[5m]")
        return v

    def _call(self, node: Call, t: float):
        f, args = node.func, node.args
        if f == "time":
            return float(t)
        if f in RANGE_FUNCS:
            if not args or not isinstance(args[0], Selector) or args[0].range is None:
                raise PromQLError(f"{f}() requires a range selector argument such as x[5m]")
            rng = args[0].range
            series = self._range(self.eval(args[0], t))
            out = []
            for s in series:
                pts = s.points
                labels = _drop_name(s.labels)
                if f == "rate":
                    if len(pts) < 2:
                        continue
                    span = pts[-1][0] - pts[0][0]
                    out.append(Sample(labels, _counter_increase(pts) / span if span else 0.0))
                elif f == "increase":
                    if len(pts) < 2:
                        continue
                    span = pts[-1][0] - pts[0][0]
                    # scale the observed increase to the full window (like Prometheus' extrapolation, simplified)
                    inc = _counter_increase(pts)
                    out.append(Sample(labels, inc * (rng / span) if span else 0.0))
                elif f == "delta":
                    if len(pts) < 2:
                        continue
                    out.append(Sample(labels, pts[-1][1] - pts[0][1]))
                elif f == "deriv":
                    if len(pts) < 2:
                        continue
                    out.append(Sample(labels, _lin_reg(pts, t)[0]))
                elif f == "predict_linear":
                    if len(args) != 2:
                        raise PromQLError("predict_linear(v range-vector, t scalar)")
                    if len(pts) < 2:
                        continue
                    ahead = self.eval(args[1], t)
                    if not isinstance(ahead, float):
                        raise PromQLError("predict_linear second argument must be a scalar")
                    slope, icpt = _lin_reg(pts, t)
                    out.append(Sample(labels, icpt + slope * ahead))
                elif f == "changes":
                    out.append(Sample(labels, float(sum(1 for a, b in zip(pts, pts[1:]) if a[1] != b[1]))))
                else:
                    vals = [v for _, v in pts]
                    agg = {
                        "avg_over_time": lambda: sum(vals) / len(vals),
                        "max_over_time": lambda: max(vals),
                        "min_over_time": lambda: min(vals),
                        "sum_over_time": lambda: sum(vals),
                        "count_over_time": lambda: float(len(vals)),
                        "last_over_time": lambda: vals[-1],
                    }[f]()
                    out.append(Sample(labels, agg))
            return out
        # instant functions
        if not args:
            raise PromQLError(f"{f}() needs an argument")
        vec = self._vec(self.eval(args[0], t))
        if f == "abs":
            return [Sample(_drop_name(s.labels), abs(s.value)) for s in vec]
        if f == "round":
            return [Sample(_drop_name(s.labels), float(round(s.value))) for s in vec]
        bound = self.eval(args[1], t) if len(args) > 1 else None
        if not isinstance(bound, float):
            raise PromQLError(f"{f}() needs a scalar bound")
        if f == "clamp_min":
            return [Sample(_drop_name(s.labels), max(s.value, bound)) for s in vec]
        return [Sample(_drop_name(s.labels), min(s.value, bound)) for s in vec]

    def _agg(self, node: Agg, t: float):
        vec = self._vec(self.eval(node.expr, t))
        if node.op in ("topk", "bottomk"):
            k = self.eval(node.param, t)
            if not isinstance(k, float):
                raise PromQLError("topk/bottomk need a scalar k")
            groups: dict[tuple, list[Sample]] = {}
            for s in vec:
                key = self._group_key(s.labels, node)
                groups.setdefault(key, []).append(s)
            out = []
            for items in groups.values():
                items.sort(key=lambda s: s.value, reverse=node.op == "topk")
                out.extend(items[: int(k)])
            return out
        groups2: dict[tuple, list[float]] = {}
        glabels: dict[tuple, dict[str, str]] = {}
        for s in vec:
            key = self._group_key(s.labels, node)
            groups2.setdefault(key, []).append(s.value)
            glabels[key] = dict(key)
        out = []
        for key, vals in groups2.items():
            v = {
                "sum": lambda: sum(vals),
                "avg": lambda: sum(vals) / len(vals),
                "max": lambda: max(vals),
                "min": lambda: min(vals),
                "count": lambda: float(len(vals)),
            }[node.op]()
            out.append(Sample(glabels[key], v))
        return out

    @staticmethod
    def _group_key(labels: dict[str, str], node: Agg) -> tuple:
        if node.without:
            drop = set(node.grouping) | {"__name__"}
            return tuple(sorted((k, v) for k, v in labels.items() if k not in drop))
        return tuple(sorted((k, labels[k]) for k in node.grouping if k in labels))

    def _binop(self, node: BinOp, t: float):
        lhs = self.eval(node.lhs, t)
        rhs = self.eval(node.rhs, t)
        op = node.op
        if op in ("and", "or", "unless"):
            lv, rv = self._vec(lhs), self._vec(rhs)
            rsigs = {_sig(s.labels, node.on, node.ignoring) for s in rv}
            if op == "and":
                return [s for s in lv if _sig(s.labels, node.on, node.ignoring) in rsigs]
            if op == "unless":
                return [s for s in lv if _sig(s.labels, node.on, node.ignoring) not in rsigs]
            lsigs = {_sig(s.labels, node.on, node.ignoring) for s in lv}
            return lv + [s for s in rv if _sig(s.labels, node.on, node.ignoring) not in lsigs]
        is_cmp = op in CMP_OPS
        if isinstance(lhs, float) and isinstance(rhs, float):
            if is_cmp:
                if not node.bool_mod:
                    raise PromQLError("comparisons between scalars must use bool")
                return 1.0 if _cmp(op, lhs, rhs) else 0.0
            return _arith(op, lhs, rhs)
        if isinstance(lhs, float) or isinstance(rhs, float):
            scalar_left = isinstance(lhs, float)
            vec = self._vec(rhs if scalar_left else lhs)
            sc = lhs if scalar_left else rhs
            out = []
            for s in vec:
                a, b = (sc, s.value) if scalar_left else (s.value, sc)
                if is_cmp:
                    ok = _cmp(op, a, b)
                    if node.bool_mod:
                        out.append(Sample(_drop_name(s.labels), 1.0 if ok else 0.0))
                    elif ok:
                        out.append(Sample(s.labels, s.value))
                else:
                    out.append(Sample(_drop_name(s.labels), _arith(op, a, b)))
            return out
        lv, rv = self._vec(lhs), self._vec(rhs)
        index: dict[tuple, Sample] = {}
        for s in rv:
            sig = _sig(s.labels, node.on, node.ignoring)
            if sig in index:
                raise PromQLError("many-to-many matching not allowed: use on()/ignoring() or aggregate first")
            index[sig] = s
        out = []
        for s in lv:
            other = index.get(_sig(s.labels, node.on, node.ignoring))
            if other is None:
                continue
            if is_cmp:
                ok = _cmp(op, s.value, other.value)
                if node.bool_mod:
                    out.append(Sample(_drop_name(s.labels), 1.0 if ok else 0.0))
                elif ok:
                    out.append(Sample(s.labels, s.value))
            else:
                out.append(Sample(_drop_name(s.labels), _arith(op, s.value, other.value)))
        return out


def to_prom_json(value, t: float) -> dict:
    """Render an evaluation result in the Prometheus HTTP API ``data`` format."""

    def fmt(v: float) -> str:
        if math.isnan(v):
            return "NaN"
        if math.isinf(v):
            return "+Inf" if v > 0 else "-Inf"
        return repr(round(v, 6)) if v != int(v) or abs(v) > 1e15 else str(int(v))

    if isinstance(value, float):
        return {"resultType": "scalar", "result": [t, fmt(value)]}
    if value and isinstance(value[0], RangeSeries):
        return {
            "resultType": "matrix",
            "result": [{"metric": s.labels, "values": [[ts, fmt(v)] for ts, v in s.points]} for s in value],
        }
    return {"resultType": "vector", "result": [{"metric": s.labels, "value": [t, fmt(s.value)]} for s in value]}
