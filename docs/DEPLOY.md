# Deploying RackWarden

RackWarden is one container with no external services. SQLite lives inside the container; it is fine for a
demo to lose it on restart.

Before you share the link, open it in a private browser window to make sure it loads without being signed in.

## Render (free plan)

1. Sign in at https://render.com with GitHub.
2. **New > Blueprint**, pick the `rackwarden` repository. Render reads `render.yaml`.
3. When asked for `ANTHROPIC_API_KEY`, paste your key (or leave it empty for runbook mode).
4. Wait for the build (about 3 minutes). Your URL looks like `https://rackwarden-xxxx.onrender.com`.
5. Check `https://<your-url>/healthz`: `"llm": true` means the Claude crew is active.

The free plan sleeps after 15 minutes without traffic and takes up to a minute to wake. Open the link once
before you record the video, and mention the cold start in the Devpost "Try it out" note.

## Hugging Face Spaces (Docker)

1. Create a Space: SDK **Docker**, hardware **CPU basic**.
2. In the Space's `README.md` header add `app_port: 8000`.
3. Push this repository to the Space (`git remote add space https://huggingface.co/spaces/<you>/rackwarden`,
   then `git push space main`).
4. Settings > Variables and secrets > add the secret `ANTHROPIC_API_KEY`.

## Any Docker host

```bash
docker build -t rackwarden .
docker run -d --restart unless-stopped -p 80:8000 \
  -e ANTHROPIC_API_KEY=sk-ant-... -e RACKWARDEN_DAILY_BUDGET_USD=15 rackwarden
```

## Protecting your API budget on a public demo

* The cheapest option is to set no key at all. The demo runs in runbook mode for free, and visitors who want the Claude
  crew paste their own key in the console (mode badge, top right). Visitor keys stay in memory for one workspace and are
  never stored or logged. Set `RACKWARDEN_ALLOW_VISITOR_KEYS=0` to disable this.

* `RACKWARDEN_DAILY_BUDGET_USD` caps total spend per UTC day; after that the crew switches to runbook mode
  and the console says so.
* `RACKWARDEN_INCIDENT_BUDGET_USD` caps each incident.
* Each workspace allows at most three concurrent incidents and one fault every five seconds.
* For an even cheaper demo, set `RACKWARDEN_MODEL_METRICS`, `..._HARDWARE`, `..._LOGS`, `..._TRIAGE` and
  `..._SCRIBE` to `claude-sonnet-5-5` or `claude-haiku-5-5` and keep the commander on Opus.

## Shadow mode against real infrastructure

```bash
export RACKWARDEN_PROMETHEUS_URL=http://prometheus.internal:9090
export RACKWARDEN_REDFISH_URL=https://redfish-aggregator.internal
export RACKWARDEN_LOGS_URL=http://logsearch.internal      # GET /query?host=&service=&level=&contains=&since_minutes=
export RACKWARDEN_CMDB_URL=http://cmdb.internal           # GET /hosts, /hosts/{name}, /deploys
```

Point Alertmanager at `POST /api/workspaces/<id>/alertmanager`. In shadow mode the crew investigates live data
and records guard-validated plans with status `proposed`; nothing is changed.
