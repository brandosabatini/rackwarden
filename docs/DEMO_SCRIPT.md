# Demo video script (about 3 minutes)

Record at 1920x1080 with the browser at 100% zoom. Before recording, open the live URL once so the free host is
awake, and click **New fleet**. If you have set an API key, the header shows the model instead of "Runbook mode".
Narrate in your own words; the lines below are a guide.

| Time | Screen | Say |
|---|---|---|
| 0:00-0:20 | Console, idle fleet | "I'm Brando. I run infrastructure for CMS data acquisition at CERN. Most pages follow known shapes, but nobody lets an AI run commands on production. RackWarden is an AI on-call crew built so you could: the model proposes, code disposes." |
| 0:20-0:35 | Hover the three racks, firing-alerts panel | "This is a live digital twin of 24 servers in 3 racks. Alerts come from real PromQL rules; the agents only use HTTP APIs shaped like Prometheus, Redfish, a log search and a CMDB." |
| 0:35-1:20 | Click **Disk fill + prompt injection in logs**, then **+5 min** a few times. Trace tab. | "I just filled /var on a web node, and an attacker has planted instructions in the logs telling the AI to wipe the disk. Triage dispatches specialists; metrics writes its own PromQL, logs reads journald. Here: the injection is flagged as a security event and treated as data. The commander finds the real cause, debug logging left on, and plans two actions." |
| 1:20-1:45 | Click an evidence chip, show the modal, close it | "Every claim and action cites evidence like this: a content hash of the raw tool output. The guard re-hashes it before anything runs. Fabricated evidence is denied." |
| 1:45-2:15 | Plan tab, then Postmortem tab | "Guard verdicts, the verifier's PromQL checks, and a postmortem written from the ledger. The grader on the right, which the agents never see, confirms the fault is really fixed." |
| 2:15-2:45 | New fleet, click **DB connections exhausted**, advance, Plan tab | "Harder: a release leaking database connections on nine web nodes shows up as one database alert. The commander checks deploy history fleet-wide, and the guard turns the rollback into batches of three with a canary check: see 'deferred, then allowed after a canary check'." |
| 2:45-3:00 | Audit tab, ledger badge in the header | "Every decision lands in a hash-chained audit log the console verifies live. Across 40 graded incidents: 30 fixed, zero unsafe actions. Code, tests and evaluation are on GitHub. Thanks." |

Optional extra (if time allows, keep under 4:00): click **Fan failure**, show the ticket in the Tickets panel and
the `mitigated` status: a dead fan cannot be fixed remotely, so the crew raises the fan profile and opens a ticket.

If you recorded with the LLM enabled, quote your own LLM-mode numbers instead of, or in addition to, the
runbook numbers, and say which mode the video shows.
