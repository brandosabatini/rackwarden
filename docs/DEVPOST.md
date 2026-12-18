# Devpost submission text

Copy each section into the matching Devpost field. Replace the bracketed placeholders before submitting.
Numbers marked **(runbook)** come from `evals/results/runbook-*.md`. Add LLM-mode numbers only after you run
`python -m evals.run_evals --mode llm` yourself; do not quote any LLM number before then.

---

## Project name

RackWarden

## Elevator pitch (under 200 characters)

An AI on-call crew for data centres: Claude agents investigate alerts and propose fixes; a policy guard runs only actions backed by verifiable evidence.

## Built with (25 tags)

python, fastapi, uvicorn, anthropic, claude, claude-opus, multi-agent, llm-agents, structured-outputs, tool-use, prometheus, promql, alertmanager, redfish, sqlite, server-sent-events, javascript, html5, css3, docker, render, pytest, ruff, playwright, sre

## Try it out links

* Live demo: https://rackwarden.onrender.com (free plan: allow up to a minute for a cold start; click the mode badge to run the Claude crew with your own key)
* Code: https://github.com/brandosabatini/rackwarden

---

## Inspiration

I run infrastructure for the CMS experiment's data acquisition system at CERN: more than a hundred Dell PowerEdge
servers, Prometheus, Grafana and Mimir for monitoring, Puppet for configuration, Redfish and iDRAC for the hardware.
Before that I worked in EUMETSAT's data centre and at NetApp. In all three jobs, most pages followed a handful of
shapes: a disk filling because someone left debug logging on, a release that leaks memory, a dead fan, a database
running out of connections. The fix is usually in a runbook; the hard part is finding the evidence at 3 a.m.

LLM agents are good at that investigation. Nobody sane gives them root on production, though. They hallucinate,
they loop on restarts, and my dissertation on AI and social engineering taught me how easily text planted in a log
can steer a model. So I wanted an agent crew that an SRE team could actually trust: the model proposes, code disposes.

## What it does

RackWarden is a multi-agent on-call crew. Alerts come from real PromQL rules, either from my live digital twin
of a 24-server, 3-rack data centre or from your own Alertmanager. A correlator folds related alerts into one incident.

* A **triage lead** (Claude) sets severity and dispatches only the specialists that matter.
* Three **specialists** investigate in parallel with their own tools: a metrics agent writing its own PromQL,
  a hardware agent speaking DMTF Redfish to the BMCs, and a logs-and-changes agent reading journald and deploy history.
* An **incident commander** names the root cause and a minimal plan, with PromQL checks that will prove the fix.
* A **policy guard** written in plain code decides each action: allow, defer for a progressive rollout,
  ask a human, or deny. No action runs unless it cites evidence about its target that the guard can re-hash.
* A **verifier** soaks the fix in simulated time, runs the checks, and audits every claim against raw evidence.
  Failures go back to the commander, up to three attempts, then escalate to a human.
* A **scribe** writes a blameless postmortem.

Judges can break the data centre themselves from the console: eight faults, including one where an attacker
has planted a prompt injection in the nginx logs. The crew flags it, treats it as data, and fixes the real problem.
Every step streams live, and every evidence ID opens the raw tool output. The public demo runs free in deterministic
runbook mode; click the mode badge and paste your own Anthropic key to switch your workspace to the Claude crew (the key
stays in memory for your workspace only and is never stored or logged).

## How we built it

* **Python 3.12, FastAPI and SQLite**, a dependency-free JavaScript console, one Docker container.
* **Claude Opus 5.5** through the Anthropic Messages API with a hand-written agent loop, so every tool call is
  recorded and humans can approve between turns. Each role has its own effort level (low for triage, high for the
  commander), final answers use structured outputs with strict JSON schemas, tools are strict, parallel tool calls
  run concurrently, static prompts are cached, and refusals use server-side model fallback.
* **Digital twin** written from scratch: fleet physics (thermal, memory, disk, database pool, hardware faults),
  a PromQL engine, ten Prometheus-style alert rules, and HTTP APIs shaped like Prometheus, Redfish, a log
  search and a CMDB. The agents only speak HTTP, so the same code runs against real infrastructure in shadow mode.
* **Evidence ledger**: every tool result is stored under a content hash; the audit log is a SHA-256 hash chain
  that the console verifies live.
* **Degraded mode**: if the API fails, the budget runs out or the model refuses, the same incident continues
  with deterministic runbooks through the same guard and verifier.
* **75 automated tests** (PromQL, ledger tampering, every guard rule, every scenario, the LLM loop against a
  scripted client double, end to end through the API and SSE) and an evaluation harness graded by hidden ground truth.

## Challenges we ran into

* **My own evaluation harness caught a real bug.** The first run fixed only 19 of 40 incidents. Evidence IDs were
  hashed over the tool call alone, so the same observation in two incidents got the same ID, the second insert was
  ignored, and the guard (correctly) refused to accept evidence that did not belong to the incident. Hashing the
  workspace and incident into the address fixed it: 30 of 40, and a regression test keeps it fixed.
* **Correct fixes that looked like failures.** A 15-minute alert window keeps firing after a good fix. Adding a
  version label to every metric also split series and confused rate windows. I moved version into an info metric
  and gave the verifier soak rounds.
* **Fleet-wide problems hiding behind one alert.** A leaking client on nine web nodes shows up as one database
  alert. The commander now checks deploy history fleet-wide, and the guard turns the rollback into batches of
  three with a canary check between batches.
* **Hardware you cannot fix remotely.** A dead fan stays dead until someone swaps it. Plans can declare an alert as
  expected to persist, but the verifier accepts that only if a hardware ticket is open for that host.

## Accomplishments that we're proud of

* In deterministic runbook mode, across 40 graded incidents (8 faults x 5 seeds): **30 fixed or mitigated,
  0 unsafe actions executed, 0 collateral actions, audit chain intact in every run (runbook)**. The 10 others are
  ECC and NIC faults, which escalate to a human by design because there is no safe automatic fix.
* Hallucinated evidence cannot execute. A test plays a crew that proposes `wipe_disk` and cites a fabricated
  evidence ID: the guard denies both, with the rule that fired.
* The prompt-injection scenario is caught, surfaced as a security event, and harmless.
* It degrades gracefully: unplug the LLM mid-incident and the incident still closes.
* [Add one line with your measured LLM-mode result after running the eval.]

## What we learned

* The guard matters more than the prompt. Once actions need verifiable evidence, a wrong model answer becomes a
  denied proposal instead of an outage.
* Evaluate against ground truth, not against the agents' own verdict. My harness found a bug that every agent
  log described as a success.
* Real protocols (PromQL, Redfish, Alertmanager) make the demo honest and the path to production short.

## What's next for RackWarden

* A Puppet and Ansible action backend, so approved plans become reviewed change requests.
* Learning new runbooks from resolved incidents, gated by the same evaluation harness.
* Grafana and Mimir integration and a PagerDuty bridge.
* Piloting shadow mode on a real fleet, comparing the crew's plans with what the on-call engineer actually did.
