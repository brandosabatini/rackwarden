# Credits and third-party disclosure

All RackWarden application code, agent and orchestration logic, prompts, policy, the digital twin,
the PromQL subset engine, the web console, diagrams and tests were written for the Zyrelyx Global AI
Hackathon during the submission window (December 2026). No starter template was used.

## Model

| Component | Provider | Use |
|---|---|---|
| Claude Opus 5.5 (`claude-opus-5-5`) via the Anthropic Messages API | Anthropic | Reasoning for the triage, investigator, commander, verifier and scribe agents |

## Runtime dependencies

| Package | License | Use |
|---|---|---|
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) | Apache-2.0 | Claude API client |
| [FastAPI](https://github.com/fastapi/fastapi) | MIT | HTTP API |
| [Starlette](https://github.com/encode/starlette) | BSD-3-Clause | ASGI toolkit under FastAPI (static files, streaming) |
| [Pydantic](https://github.com/pydantic/pydantic) | MIT | Request validation inside FastAPI |
| [Uvicorn](https://github.com/encode/uvicorn) | BSD-3-Clause | ASGI server |
| [httpx2](https://pypi.org/project/httpx2/) | BSD-3-Clause | HTTP client for the agents' tools (also used by the Anthropic SDK) |
| [PyYAML](https://github.com/yaml/pyyaml) | MIT | Loading `policy.yaml` |
| Python standard library (`sqlite3`, `hashlib`, `asyncio`) | PSF | Ledger storage, hashing, concurrency |

## Development dependencies

| Package | License | Use |
|---|---|---|
| [pytest](https://github.com/pytest-dev/pytest) | MIT | Test runner |
| [Ruff](https://github.com/astral-sh/ruff) | MIT | Linting |
| [Playwright for Python](https://github.com/microsoft/playwright-python) | Apache-2.0 | Rendering diagrams and capturing screenshots |

## Standards and formats implemented (no code copied)

| Specification | Owner | How it is used |
|---|---|---|
| Prometheus HTTP API and PromQL semantics | Prometheus Authors (CNCF) | The twin serves a compatible `/api/v1/query` and `query_range`; `rackwarden/sim/promql.py` is an original implementation of a subset |
| Prometheus alerting rules and Alertmanager webhook format | Prometheus Authors (CNCF) | Alert rule shape and the webhook receiver payload |
| DMTF Redfish (ComputerSystem, Chassis Thermal/Power, Memory, LogService) | DMTF | Resource shapes served by the twin and read by the hardware agent |
| node_exporter / postgres_exporter metric naming conventions | Prometheus community | Metric names in the twin so queries look like production ones |

## Assistance

The author built the project with help from Claude (Anthropic) as a coding assistant.

## Demo video music

The background music in `docs/demo/rackwarden-demo.mp4` is original: it was composed and synthesized by
`scripts/compose_music.py` (numpy only, no samples or third-party recordings), so it needs no license.
