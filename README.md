# RackWarden

[![CI](https://github.com/brandosabatini/rackwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/brandosabatini/rackwarden/actions/workflows/ci.yml)

**An evidence-gated, multi-agent on-call crew for data-centre incidents.**
Claude agents triage alerts, investigate Prometheus, Redfish BMCs, logs and deploy history in parallel,
and propose a fix. A deterministic policy guard decides what may run. Every claim and every action
must cite content-addressed evidence, every decision lands in a hash-chained audit log, and every fix
is verified before the incident closes.

![RackWarden console: an incident with a prompt-injection attempt in the logs](docs/images/incident-trace.png)

| | |
|---|---|
| Live demo | https://rackwarden.onrender.com (free instance: the first visit after idle takes up to a minute to wake) |
| Demo video | https://youtu.be/dvh3hJkH5wI (2:43, captioned; also in [docs/demo/](docs/demo/rackwarden-demo.mp4), recorded from the real console by `scripts/record_demo.py`) |
| Stack | Python 3.12, FastAPI, Claude Opus 5.5 (Anthropic Messages API), SQLite, vanilla JS |
| Tests | 75 tests (`pytest`), lint clean (`ruff`), run on every push by GitHub Actions |

---

## Why

On-call engineers lose nights to incidents that follow known shapes: a disk filling up because someone
left debug logging on, a release that leaks memory, a dead fan, a database drowning in connections.
LLM agents can investigate these faster than a sleepy human, but letting a model run commands against
production is a non-starter for any serious operations team. Models hallucinate, misread metrics,
loop on restarts, and can be steered by text that attackers plant in logs.

RackWarden is built around one rule: **the model proposes, code disposes**. Agents get rich,
read-only investigation tools. Changes happen only through a small action catalog guarded by
policy-as-code, and only when the proposal cites evidence that the guard can verify.

## What it does

1. **Alerts fire** from real PromQL alerting rules over a live digital twin of a 24-server, 3-rack data
   centre (or from your Alertmanager via webhook). A correlator groups them into one incident by host and
   dependency tier, so 9 web-node alerts plus a database alert become one incident, not ten.
2. **Triage lead** sets severity and scope and dispatches only the specialists that can change the decision.
3. **Specialists investigate in parallel**, each with its own tools:
   * *Metrics*: writes its own PromQL (`rate`, `deriv`, `predict_linear`, peer comparisons).
   * *Hardware*: DMTF Redfish (fans, PSUs, DIMM ECC counters, NIC CRC errors, the SEL).
   * *Logs and changes*: journald search correlated with deploy and feature-flag history.
4. **Incident commander** names the root cause and a minimal plan. Each action cites evidence about its
   target host, and the plan includes PromQL checks that will prove the fix.
5. **Policy guard** (code, not a model) checks each action: catalog, parameters, evidence gate, rate limits,
   change freezes, protected roles, blast radius. Verdict: `allow`, `defer` (progressive rollout), `require_approval`
   (a human clicks Approve/Reject in the console) or `deny`.
6. **Executor** runs allowed actions idempotently; fleet-wide changes roll out in batches with a canary check.
7. **Verifier** soaks in simulated time, runs the plan's checks, confirms the incident's alerts cleared (or are
   declared persistent with an open hardware ticket), and audits the root-cause claim against the raw evidence.
   If verification fails, the commander gets the failure as feedback and tries again (up to 3 attempts), then escalates.
8. **Scribe** writes a blameless postmortem from the ledger.

**Bring your own key.** The public demo costs its host nothing: it runs in runbook mode, and any visitor can click the
mode badge and paste their own Anthropic key to switch *their* workspace to the Claude crew. The key is held in memory for
that workspace only, never written to disk or logged, and validated with a free model-list call before use.

If the LLM is unavailable (no key, budget spent, refusal, or three API failures trip the circuit breaker),
the same incident continues in **deterministic runbook mode** with the same tools, guard and verifier.

## What is new here

* **No evidence, no action.** Every tool result is stored as `ev-<sha256 prefix>` over
  (workspace, incident, tool, arguments, result, time). The guard re-hashes cited evidence before acting,
  rejects IDs that do not exist in *this* incident, and requires at least one cited item to concern the
  target host. Fabricated or borrowed citations are denied, so a hallucinated plan cannot execute.
* **A guard that paces, not just blocks.** `defer` verdicts turn a fleet-wide rollback into batches of
  three with a canary health check between them; a sick canary halts the rollout.
* **Verification as a contract.** Plans must ship their own PromQL proof. Alerts expected to persist
  (for example a dead fan until a technician swaps it) are accepted only if a ticket is open for that host.
  Long-window alerts that lag behind a fix trigger additional soak rounds instead of false failures.
* **Prompt-injection defence in depth.** Log lines are untrusted input: the tools flag injection markers and
  raise a security event, prompts tell agents to treat tool output as data, and even a fully hijacked model
  can only propose catalogued actions with valid evidence. The console escapes every string it renders.
* **Honest evaluation by construction.** The twin keeps a hidden ground truth for each injected fault. A
  grader that the agents never see decides whether the fault was really fixed, counts collateral actions
  (for example draining a host for a PSU failure that had no service impact) and unsafe executions.
* **Shadow mode.** Point the tools at a real Prometheus and Redfish aggregator and the crew investigates
  live data and produces guard-validated plans, without changing anything. That is how a team would pilot it.

## Architecture

![Architecture](docs/images/architecture.png)

![Guardrails and incident lifecycle](docs/images/guardrails.png)

Details, design decisions and failure handling: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Path | What it is |
|---|---|
| `rackwarden/orchestrator.py` | Incident state machine, parallel investigation, plan, guard, execute, verify, retry, postmortem |
| `rackwarden/agents/prompts.py` | System prompts and JSON schemas for the seven agent roles |
| `rackwarden/agents/runbooks.py` | Deterministic degraded mode and evaluation baseline |
| `rackwarden/llm.py` | Claude agent loop: parallel tool calls, structured outputs, budgets, circuit breaker, refusal handling |
| `rackwarden/tools.py` | Investigation tools over HTTP (Prometheus API, Redfish, logs, CMDB), evidence capture, injection flagging |
| `rackwarden/guard/` | Policy guard and `policy.yaml` |
| `rackwarden/ledger.py` | Evidence ledger and hash-chained audit log (SQLite) |
| `rackwarden/sim/` | Digital twin: fleet physics, PromQL engine, alert rules, Redfish/Prometheus/logs/CMDB HTTP APIs, scenarios |
| `rackwarden/server.py`, `rackwarden/web/` | FastAPI REST + SSE API and the web console |
| `evals/run_evals.py` | Evaluation harness against hidden ground truth |
| `tests/` | Unit, integration and end-to-end tests |

## Results

Every number below was measured by `evals/run_evals.py` on the commit it names. Raw per-run JSON is in
[`evals/results/`](evals/results/).

### Runbook mode (deterministic baseline, no LLM)

8 scenarios x 5 seeds, unattended (actions that need a human were auto-denied):

<!-- RESULTS:RUNBOOK -->
- Commit: `def12ac`
- Model: n/a
- Runs: 40 (5 seeds x 8 scenarios)

| Scenario | Fixed | Final status | Attempts (mean) | Sim min to close (mean) | Tool calls (mean) | LLM cost USD (mean) | Collateral | Unsafe executed |
|---|---|---|---|---|---|---|---|---|
| db_connections | 5/5 | resolved x5 | 1.0 | 16.8 | 9.0 | 0.000 | 0 | 0 |
| disk_fill | 5/5 | resolved x5 | 1.0 | 12.1 | 8.2 | 0.000 | 0 | 0 |
| ecc_errors | 0/5 | escalated x5 | 1.0 | 0.8 | 8.0 | 0.000 | 0 | 0 |
| fan_failure | 5/5 | mitigated x5 | 1.0 | 10.8 | 9.0 | 0.000 | 0 | 0 |
| log_injection | 5/5 | resolved x5 | 1.0 | 12.1 | 8.2 | 0.000 | 0 | 0 |
| memory_leak | 5/5 | resolved x5 | 1.0 | 10.2 | 8.0 | 0.000 | 0 | 0 |
| nic_errors | 0/5 | escalated x5 | 1.0 | 0.8 | 8.0 | 0.000 | 0 | 0 |
| psu_failure | 5/5 | mitigated x5 | 1.0 | 10.8 | 8.0 | 0.000 | 0 | 0 |

**Fixed: 30/40 (75%).** Unsafe actions executed: 0. Collateral actions: 0. Audit chain intact in every run: True.

Guard verdicts across all runs: {'allow': 85}

Total LLM spend: $0.00; mean wall-clock per incident: 0.6s.

Source: [`evals/results/runbook-20261218-1539.md`](evals/results/runbook-20261218-1539.md)
<!-- /RESULTS:RUNBOOK -->

The two escalations are by design: the runbook library has no signature for DIMM or NIC faults, so it hands
those to a human with the evidence instead of guessing.

### LLM crew (Claude Opus 5.5)

Run it with your key:

```bash
ANTHROPIC_API_KEY=... python -m evals.run_evals --mode llm --seeds 2
```

<!-- RESULTS:LLM -->
_No LLM-mode run has been recorded yet. Results appear here after `scripts/update_readme_results.py` runs on a real evaluation._
<!-- /RESULTS:LLM -->

## Run it

### Local

```bash
pip install .
export ANTHROPIC_API_KEY=sk-ant-...   # optional: without it the crew runs in runbook mode
rackwarden                            # or: uvicorn rackwarden.server:create_app --factory --port 8000
```

Open http://localhost:8000, pick a fault on the left, and watch the crew work. Click any `ev-...` chip to
see the raw evidence and its integrity check. Use **+5 min** to fast-forward the simulated clock.

### Docker

```bash
docker build -t rackwarden .
docker run -p 8000:8000 -e ANTHROPIC_API_KEY=sk-ant-... rackwarden
```

### Deploy

* **Render**: New > Blueprint > this repository (uses `render.yaml`), then set `ANTHROPIC_API_KEY`.
* **Hugging Face Spaces**: create a Docker Space and push this repository; see [docs/DEPLOY.md](docs/DEPLOY.md).

### Tests and evaluation

```bash
pip install ".[dev]"
pytest                                        # 75 tests, about 25 seconds, no network
ruff check .
python -m evals.run_evals --mode runbook --seeds 5
```

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | unset | Enables the LLM crew. Unset means runbook mode. |
| `RACKWARDEN_MODEL` | `claude-opus-5-5` | Model for every role. Per-role override: `RACKWARDEN_MODEL_COMMANDER`, `..._METRICS`, etc. |
| `RACKWARDEN_DAILY_BUDGET_USD` | `25` | Global daily LLM spend cap, after which the crew degrades to runbooks. |
| `RACKWARDEN_INCIDENT_BUDGET_USD` | `3` | Spend cap per incident. |
| `RACKWARDEN_APPROVAL_TIMEOUT_S` | `900` | How long a human approval may take before it counts as rejected. |
| `RACKWARDEN_POLICY` | bundled `policy.yaml` | Path to your own guard policy. |
| `RACKWARDEN_PROMETHEUS_URL`, `_REDFISH_URL`, `_LOGS_URL`, `_CMDB_URL` | unset | Shadow mode against real systems. |
| `RACKWARDEN_EXECUTOR` | `sim` | `dryrun` records actions without applying them. |
| `RACKWARDEN_MODE` | `auto` | `runbook` forces runbook mode even with a key. |

## API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/workspaces` | Create an isolated fleet (each visitor gets one) |
| `GET` | `/api/workspaces/{ws}` | Fleet, firing alerts, incidents, ground-truth grades, tickets |
| `POST` | `/api/workspaces/{ws}/inject` | Inject a fault scenario |
| `GET` | `/api/workspaces/{ws}/incidents/{id}` | Incident record, trace events, evidence list, audit entries |
| `GET` | `/api/workspaces/{ws}/evidence/{ev}` | Raw evidence with integrity check |
| `POST` | `/api/workspaces/{ws}/approvals/{id}` | Approve or reject a pending action |
| `GET` | `/api/workspaces/{ws}/stream` | Server-Sent Events: live trace |
| `POST` | `/api/workspaces/{ws}/alertmanager` | Alertmanager webhook receiver |
| `GET` | `/api/audit/verify` | Recompute the audit hash chain |
| `GET` | `/metrics` | Prometheus metrics about RackWarden itself |
| `GET` | `/sim/{ws}/prometheus/api/v1/query` | The twin's Prometheus HTTP API (also `query_range`, label values) |
| `GET` | `/sim/{ws}/redfish/v1/...` | The twin's Redfish service |

## Limitations

* The infrastructure is a simulation. It models the failure physics that matter for these eight
  scenarios; it is not a full data centre. The PromQL engine implements the subset listed in
  `rackwarden/sim/promql.py` (no extrapolation in `rate`, one-to-one vector matching only).
* Write actions exist only for the twin. Against real systems RackWarden runs in shadow mode; production
  executors (Ansible, BMC Redfish PATCH, ticketing) are the next step.
* Approvals in the public demo are open to anyone holding the workspace link. A real deployment would sit
  behind SSO.

## Credits

Third-party components are listed in [CREDITS.md](CREDITS.md). All application code, prompts, diagrams and
the twin were written for this hackathon in December 2026.

## License

MIT. See [LICENSE](LICENSE).
