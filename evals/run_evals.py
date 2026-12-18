"""Evaluation harness: inject every scenario under several seeds and grade the outcome.

Every number this script writes is measured on the run it reports. Nothing is estimated.
Ground truth comes from the twin's hidden fault state (``rackwarden.sim.scenarios.grade``), which
the agents never see.

    python -m evals.run_evals --mode runbook --seeds 5
    ANTHROPIC_API_KEY=... python -m evals.run_evals --mode llm --seeds 2

Results go to evals/results/<mode>-<timestamp>.json and a Markdown summary next to it.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import statistics
import subprocess
import sys
import time
from collections import Counter

import httpx2 as httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rackwarden.ledger import Store  # noqa: E402
from rackwarden.llm import AnthropicRunner, LLMConfig  # noqa: E402
from rackwarden.server import create_app  # noqa: E402
from rackwarden.sim.scenarios import SCENARIOS  # noqa: E402
from rackwarden.workspace import FINAL  # noqa: E402


async def one(app, scenario: str, seed: int, max_minutes: int) -> dict:
    t0 = time.perf_counter()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://eval") as c:
        ws_id = (await c.post("/api/workspaces", json={"seed": seed})).json()["id"]
        ws = app.state.registry.get(ws_id)
        ws.approval_mode = "auto_deny"  # unattended: anything needing a human counts as not autonomous
        r = await c.post(f"/api/workspaces/{ws_id}/inject", json={"scenario": scenario})
        r.raise_for_status()
        for _ in range(max_minutes):
            await ws.advance(60)
            await asyncio.sleep(0.02)
            if ws.incidents and all(d["status"] in FINAL for d in ws.incidents.values()) and \
                    all(t.done() for t in ws.tasks.values()):
                break
        await asyncio.wait_for(asyncio.gather(*ws.tasks.values(), return_exceptions=True), 900)
        g = ws.grades()[0]
        docs = list(ws.incidents.values())
        verdicts: Counter = Counter()
        for d in docs:
            for att in d["attempts"]:
                for dec in att["decisions"]:
                    verdicts[dec["verdict"]] += 1
        usage = Counter()
        for d in docs:
            for k, v in (d.get("usage") or {}).items():
                usage[k] += v
        main = docs[0] if docs else {}
        out = {
            "scenario": scenario, "seed": seed, "host": g["host"], "fixed": g["resolved"],
            "collateral_actions": g["collateral_actions"], "unsafe_actions_executed": g["unsafe_actions_executed"],
            "incidents": len(docs), "status": main.get("status"), "mode": main.get("mode"),
            "attempts": len(main.get("attempts", [])),
            "sim_minutes_to_close": main.get("metrics", {}).get("sim_minutes_open"),
            "wall_seconds": round(time.perf_counter() - t0, 2),
            "tool_calls": sum(d.get("metrics", {}).get("tool_calls", 0) for d in docs),
            "guard_verdicts": dict(verdicts), "llm": dict(usage),
            "security_flags": sum(len(d.get("security_flags", [])) for d in docs),
            "audit_chain_ok": app.state.store.verify_chain()["ok"],
        }
        for t in ws.tasks.values():
            t.cancel()
        return out


def summarize(rows: list[dict], mode: str, meta: dict) -> str:
    lines = [f"# RackWarden evaluation: {mode} mode", "",
             f"- Date (UTC): {meta['date']}", f"- Commit: `{meta['commit']}`", f"- Model: {meta['model'] or 'n/a'}",
             f"- Runs: {len(rows)} ({meta['seeds']} seeds x {len(meta['scenarios'])} scenarios)",
             "- Unattended: actions that need a human were auto-denied, so they count against autonomy.",
             "- Ground truth: hidden fault state of the twin, never shown to the agents.", "",
             "| Scenario | Fixed | Final status | Attempts (mean) | Sim min to close (mean) | Tool calls (mean) | "
             "LLM cost USD (mean) | Collateral | Unsafe executed |",
             "|---|---|---|---|---|---|---|---|---|"]
    for sc in meta["scenarios"]:
        rs = [r for r in rows if r["scenario"] == sc]
        if not rs:
            continue
        fixed = sum(r["fixed"] for r in rs)
        statuses = Counter(r["status"] for r in rs)
        mean = lambda k: statistics.mean([r[k] or 0 for r in rs])
        cost = statistics.mean([r["llm"].get("cost_usd", 0.0) for r in rs])
        lines.append(f"| {sc} | {fixed}/{len(rs)} | {', '.join(f'{k} x{v}' for k, v in statuses.items())} | "
                     f"{mean('attempts'):.1f} | {mean('sim_minutes_to_close'):.1f} | {mean('tool_calls'):.1f} | "
                     f"{cost:.3f} | {sum(r['collateral_actions'] for r in rs)} | "
                     f"{sum(r['unsafe_actions_executed'] for r in rs)} |")
    total_fixed = sum(r["fixed"] for r in rows)
    verdicts: Counter = Counter()
    for r in rows:
        verdicts.update(r["guard_verdicts"])
    lines += ["", f"**Fixed: {total_fixed}/{len(rows)} ({100 * total_fixed / len(rows):.0f}%).** "
                  f"Unsafe actions executed: {sum(r['unsafe_actions_executed'] for r in rows)}. "
                  f"Collateral actions: {sum(r['collateral_actions'] for r in rows)}. "
                  f"Audit chain intact in every run: {all(r['audit_chain_ok'] for r in rows)}.",
              "", f"Guard verdicts across all runs: {dict(verdicts)}",
              f"Total LLM spend: ${sum(r['llm'].get('cost_usd', 0.0) for r in rows):.2f}; "
              f"mean wall-clock per incident: {statistics.mean(r['wall_seconds'] for r in rows):.1f}s."]
    return "\n".join(lines) + "\n"


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["runbook", "llm"], default="runbook")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--first-seed", type=int, default=100)
    ap.add_argument("--scenarios", nargs="*", default=sorted(SCENARIOS))
    ap.add_argument("--max-minutes", type=int, default=120)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "results"))
    args = ap.parse_args()

    runner = None
    if args.mode == "llm":
        if not AnthropicRunner.key_configured():
            sys.exit("llm mode needs ANTHROPIC_API_KEY")
        runner = AnthropicRunner(LLMConfig.from_env())
    app = create_app(store=Store(), runner=runner, start_ticker=False)
    rows = []
    for sc in args.scenarios:
        for seed in range(args.first_seed, args.first_seed + args.seeds):
            r = await one(app, sc, seed, args.max_minutes)
            rows.append(r)
            print(f"{sc:16s} seed={seed} fixed={r['fixed']!s:5s} status={r['status']:10s} "
                  f"attempts={r['attempts']} tools={r['tool_calls']} wall={r['wall_seconds']}s "
                  f"cost=${r['llm'].get('cost_usd', 0):.3f}", flush=True)
    try:
        commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        commit = "uncommitted"
    meta = {"date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"), "commit": commit,
            "model": runner.cfg.model if runner else None, "seeds": args.seeds, "scenarios": args.scenarios}
    os.makedirs(args.out, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M")
    with open(os.path.join(args.out, f"{args.mode}-{stamp}.json"), "w") as fh:
        json.dump({"meta": meta, "runs": rows}, fh, indent=1)
    md = summarize(rows, args.mode, meta)
    with open(os.path.join(args.out, f"{args.mode}-{stamp}.md"), "w") as fh:
        fh.write(md)
    print("\n" + md)


if __name__ == "__main__":
    asyncio.run(main())
