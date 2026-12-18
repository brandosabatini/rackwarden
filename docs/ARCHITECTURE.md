# RackWarden architecture

![Architecture](images/architecture.png)

## 1. Design goals

1. **Autonomy where it is safe, humans where it is not.** Routine faults should close without paging anyone;
   risky changes must wait for a person, with the evidence in front of them.
2. **No unverifiable behaviour.** Every claim the crew makes and every change it applies is traceable to
   raw tool output that can be re-checked byte for byte.
3. **Degrade, never hang.** A provider outage, a refusal, an exhausted budget or a malformed model answer
   must not leave an incident half-handled.
4. **Real protocols.** Agents use the same interfaces an engineer uses: PromQL against a Prometheus API,
   Redfish against BMCs, log search, a CMDB, deploy history.
5. **Measurable.** Outcomes are graded against hidden ground truth, not against the agents' own opinion.

## 2. Components

### 2.1 Digital twin (`rackwarden/sim/`)

* `fleet.py`: 24 servers in 3 racks (9 web, 1 database, 8 compute, 6 storage). Every 15 simulated seconds
  it advances physics and "scrapes" ~480 series into an in-memory TSDB:
  * thermal: `cpu_temp` follows inlet temperature, load and cooling capacity (working fans x fan profile);
  * memory: leaking services grow until OOM-killed, then systemd restarts them;
  * disk: log volume depends on the log level and fills `/var`;
  * database: each web node holds connections; a leak saturates `max_connections` and turns into 5xx on every web node;
  * hardware: PSUs, fans, DIMM correctable ECC counters and NIC CRC counters can fail.
* `promql.py`: an original PromQL subset evaluator (selectors and matchers, range selectors, `rate`, `increase`,
  `delta`, `deriv`, `predict_linear`, `*_over_time`, `changes`, aggregations with `by`/`without`, `topk`/`bottomk`,
  arithmetic, comparisons with `bool`, `and`/`or`/`unless`, `on()`/`ignoring()`).
  Known differences from Prometheus: no extrapolation in `rate`/`increase` beyond window scaling,
  one-to-one vector matching only, no `group_left`.
* `alerts.py`: ten alerting rules in Prometheus format with `for:` durations, emitted in the Alertmanager webhook shape.
* `http_api.py`: the twin's Prometheus HTTP API, Redfish service, log search and CMDB.
* `scenarios.py`: eight injectable faults, each with a hidden `resolved()` predicate and a list of over-reactions
  that count as collateral damage.
* `ops.py`: the action backend (idempotent; tickets de-duplicate) and the dry-run backend for shadow mode.

The twin exists so that judges and the evaluation harness can break things safely and so that success is
graded by ground truth. Nothing in the agent code depends on it: the tools only speak HTTP.

### 2.2 Tools (`rackwarden/tools.py`)

| Tool | Backend | Notes |
|---|---|---|
| `promql_query`, `promql_range` | Prometheus HTTP API | Results trimmed to 40 series / 12 points per series with min/max/first/last |
| `redfish_get` | Redfish | Path must start with `/redfish/v1` and contain no `..` |
| `read_logs` | log search | Max 40 lines; injection markers flagged; results carry an "untrusted data" notice |
| `cmdb_host`, `list_hosts`, `deploy_history` | CMDB | Inventory, dependencies, open tickets, change history |

Every call is recorded in the evidence ledger before its result is returned, with the hosts it concerns
(`subjects`) extracted from arguments and result labels. Errors come back as structured tool errors
(`is_error: true`) so the model can correct itself instead of crashing the loop. Output is capped at 7,000
characters per call to protect the context window.

### 2.3 LLM runtime (`rackwarden/llm.py`)

A hand-written agent loop over the Messages API rather than an opaque runner, because every tool call must be
ledgered and traced and because human approval happens between turns.

* Model: `claude-opus-5-5` for every role by default; per-role overrides by environment variable.
* Effort per role: triage `low`, investigators `medium`, commander `high`, verifier `medium`, scribe `low`.
  Adaptive thinking is on (the model default).
* Final answers use **structured outputs** (`output_config.format` with a strict JSON schema) and are
  re-validated locally; one repair turn is allowed, then the role degrades.
* Tools are declared `strict: true`. Parallel tool calls run concurrently with a 30 s timeout each, and all
  results return in one user turn.
* Static system prompts plus top-level prompt caching keep repeated incidents cheap; per-incident context goes
  in the user turn.
* `fallbacks: "default"` (server-side model fallback beta) is set so a policy decline on one model can be
  served by another; a final `refusal` stop reason degrades the role to runbook mode.
* Spend control: a global daily USD budget and a per-incident budget are checked before every call.
* Circuit breaker: three consecutive API failures open it for 120 s; while open, roles go straight to runbooks.
* Turn cap: 10 turns per agent; the second-to-last turn tells the model to answer without more tools.

### 2.4 Agents (`rackwarden/agents/`)

| Role | Tools | Output schema |
|---|---|---|
| Triage lead | none | summary, severity, scope hosts, hypotheses, assignments |
| Metrics investigator | `promql_query`, `promql_range`, `list_hosts` | findings with citations, suspected root cause, security concerns |
| Hardware investigator | `redfish_get`, `cmdb_host` | same |
| Logs and changes investigator | `read_logs`, `deploy_history`, `cmdb_host` | same |
| Incident commander | `promql_query`, `cmdb_host`, `deploy_history` | root cause + citations, actions with citations, PromQL verification checks, expected persistent alerts, escalate flag |
| Verifier (claims auditor) | none (receives raw evidence) | per-claim supported/unsupported, overall verdict |
| Scribe | none | postmortem Markdown |

Runbook mode (`runbooks.py`) implements every role deterministically: investigators run fixed probe sets through
the same tools, and the commander matches five signatures (disk fill from log level, crash loop after deploy,
dead fan, PSU redundancy loss, DB connection exhaustion after a client deploy). Anything else escalates.

### 2.5 Policy guard (`rackwarden/guard/`)

![Guardrails](images/guardrails.png)

The guard is plain Python reading `policy.yaml`. Checks run in a fixed order and the first failing check
decides the verdict; the rule ID is recorded with it. `defer` carries a `retry_after`; the executor waits
(in simulated time), checks that hosts already changed are healthy (canary), and asks again. A sick canary
halts the rollout. Approvals are requested through the console and time out to "rejected".

### 2.6 Evidence ledger and audit chain (`rackwarden/ledger.py`)

* `evidence(id, ws, incident_id, agent, tool, args, result, subjects, t_sim, digest)` where
  `digest = sha256(canonical_json({ws, incident_id, tool, args, result, t_sim}))` and `id = "ev-" + digest[:10]`.
  Including the incident in the address keeps two incidents from sharing an ID for the same observation
  (a bug the evaluation harness caught; see the regression test in `tests/test_ledger.py`).
* `audit(seq, ws, incident_id, kind, payload, t_wall, prev_hash, hash)` with
  `hash = sha256(prev_hash || canonical_json(entry))`. `GET /api/audit/verify` recomputes the chain and reports
  the first broken link. Tests cover edits and deletions.

### 2.7 Orchestrator (`rackwarden/orchestrator.py`)

```
open -> triaging -> investigating (asyncio.gather over dispatched specialists)
     -> planning -> executing (guard per action; approvals pause as awaiting_approval)
     -> verifying (soak up to 3 rounds) -> resolved | mitigated
                  \-> planning with failure feedback (max 3 attempts) -> escalated
shadow mode: executing -> proposed (nothing applied)
any unhandled exception -> failed (recorded, never silent)
```

The correlator attaches new alerts to an open incident on the same host or dependency tier, and marks an
incident as a recurrence when the same alert returns on the same host within two simulated hours.

### 2.8 API and console (`rackwarden/server.py`, `rackwarden/web/`)

* Every visitor gets an isolated workspace (own fleet, guard state and incidents); the registry is an LRU with
  a 3 h TTL and a cap of 40 workspaces. Fault injection is rate-limited and capped at three concurrent incidents.
* Server-Sent Events stream the trace to the console; the console also polls, so it recovers from dropped streams.
* The console is dependency-free JavaScript that escapes every server string, because log lines and labels can
  carry attacker-controlled text.
* `/metrics` exposes RackWarden's own incidents, guard verdicts, tool calls and LLM spend for Prometheus.

## 3. Failure handling

| Failure | Handling |
|---|---|
| Anthropic API down, rate-limited or 5xx | SDK retries (2), then the role degrades to runbooks; three failures open the circuit breaker |
| Model refuses | Server-side fallback model first; a final refusal degrades the role |
| Malformed final answer | Local schema validation, one repair turn, then degrade |
| Model loops on tools | 10-turn cap with a final-turn instruction |
| Model invents evidence | Guard denies (`evidence.exists`); verifier fails plans whose root-cause citations do not exist |
| Model proposes destructive verbs | Guard denies (`catalog`); the executor also rejects unknown actions |
| Restart loops | Guard denies the third identical action on a target within an hour (`rate.target`) |
| Fleet-wide change | Guard defers in batches of three per 180 s with canary checks |
| Fix that only buys time | Verifier's soak shows the alert or check still failing; commander retries with the failure as feedback |
| Long-window alerts lag behind a correct fix | Extra soak rounds before declaring failure |
| Hardware that cannot be fixed remotely | Plan declares the alert persistent; accepted only with an open ticket for the host (status `mitigated`) |
| Human never answers | Approval timeout counts as rejection |
| Tool backend slow or down | 15 s HTTP timeout, structured tool error, agent continues |
| Prompt injection in logs | Flagged by the tool, raised as a security event, and harmless because of the guard |
| Spend runaway | Per-incident and daily budgets |
| Any orchestrator bug | Incident marked `failed` with the error; the task never hangs |

## 4. Scaling notes

* Workspaces are independent; the only shared state is the SQLite store (WAL mode) and the LLM budget. A
  multi-instance deployment would move the store to Postgres and the budget to Redis.
* Specialists run concurrently, so investigation latency is the slowest specialist, not the sum.
* Token use is bounded per call (output caps on tools) and per incident (budget), and repeated system prompts
  are cached.

## 5. Testing

`pytest` runs 75 tests in about 25 seconds without network access:

* PromQL engine semantics and error handling;
* ledger integrity and audit-chain tamper detection (edit and delete);
* every guard rule;
* every scenario: alerts fire, a competent fix resolves it, partial fixes do not;
* the LLM loop against a scripted test double of the API client (parallel tool calls, repair, refusal,
  turn cap, budgets, circuit breaker);
* end-to-end incidents in runbook mode for all eight scenarios, a scripted LLM crew whose plan includes a
  destructive verb and a fabricated citation (both denied), an LLM outage mid-incident, the human approval
  flow, shadow mode, and the API including SSE over a real HTTP server.
