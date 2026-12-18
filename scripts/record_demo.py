"""Record a captioned walkthrough of the RackWarden console as an MP4.

    python -m rackwarden.server &                      # runbook mode is fine
    python scripts/record_demo.py --url http://localhost:8000 --out docs/demo/rackwarden-demo.mp4

Everything shown is the real console driving the real backend; captions are overlaid in the page.
Requires Playwright (`pip install -e ".[dev]"`), Chrome or Chromium, and ffmpeg. Frames come from Chrome's
screencast, so Playwright's own video recorder is not needed.
"""

import argparse
import base64
import os
import shutil
import subprocess
import tempfile

from playwright.sync_api import sync_playwright

W, H = 1600, 900
PACE = 1.35  # reading time multiplier for captions and cards

OVERLAY_JS = """
(() => {
  const s = document.createElement('style');
  s.textContent = `
    #rw-cap { position: fixed; left: 50%; bottom: 28px; transform: translateX(-50%); z-index: 99999;
      max-width: 1180px; padding: 14px 22px; border-radius: 12px; background: rgba(3,7,18,.92);
      border: 1px solid #334155; color: #f8fafc; font: 600 24px/1.35 Inter, system-ui, sans-serif;
      text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,.5); transition: opacity .3s; }
    #rw-cap:empty { opacity: 0; }
    #rw-card { position: fixed; inset: 0; z-index: 100000; display: none; align-items: center; justify-content: center;
      flex-direction: column; gap: 18px; background: #020617; color: #f8fafc; font-family: Inter, system-ui, sans-serif; }
    #rw-card h1 { font-size: 64px; margin: 0; color: #34d399; }
    #rw-card p { font-size: 28px; margin: 0; max-width: 1200px; text-align: center; color: #cbd5e1; line-height: 1.4; }
    .rw-hl { outline: 3px solid #f472b6 !important; outline-offset: 3px; border-radius: 8px; }`;
  document.head.appendChild(s);
  const c = document.createElement('div'); c.id = 'rw-cap'; document.body.appendChild(c);
  const k = document.createElement('div'); k.id = 'rw-card'; document.body.appendChild(k);
})();
"""


class Demo:
    def __init__(self, page):
        self.p = page

    def cap(self, text: str, secs: float = 0) -> None:
        self.p.evaluate("t => { document.getElementById('rw-cap').textContent = t; }", text)
        if secs:
            self.p.wait_for_timeout(int(secs * PACE * 1000))

    def card(self, title: str, lines: list[str], secs: float) -> None:
        html = f"<h1>{title}</h1>" + "".join(f"<p>{ln}</p>" for ln in lines)
        self.p.evaluate("h => { const k = document.getElementById('rw-card'); k.innerHTML = h; k.style.display = 'flex'; }", html)
        self.p.wait_for_timeout(int(secs * PACE * 1000))
        self.p.evaluate("() => { document.getElementById('rw-card').style.display = 'none'; }")

    def highlight(self, selector: str, on: bool = True) -> None:
        self.p.evaluate("([s, on]) => document.querySelectorAll(s).forEach(e => e.classList.toggle('rw-hl', on))", [selector, on])

    def ff(self, times: int, pause: float = 1.6) -> None:
        for _ in range(times):
            self.p.click("#btn-ff")
            self.p.wait_for_timeout(int(pause * 1000))

    def tab(self, name: str, secs: float) -> None:
        self.p.click(f"#detail [data-tab={name}]")
        self.p.wait_for_timeout(int(secs * 1000))

    def scroll_detail(self, px: int, secs: float) -> None:
        self.p.mouse.move(800, 600)
        self.p.mouse.wheel(0, px)
        self.p.wait_for_timeout(int(secs * 1000))

    def wait_status(self, statuses: tuple[str, ...], ff_between: bool = True, limit: int = 12) -> None:
        for _ in range(limit):
            txt = self.p.inner_text("#incidents") if self.p.query_selector("#incidents") else self.p.inner_text("body")
            if any(s in txt for s in statuses):
                return
            if ff_between:
                self.ff(1, 1.2)


def record(url: str, out: str, chrome: str | None) -> None:
    tmp = tempfile.mkdtemp(prefix="rw-video-")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=chrome) if chrome else pw.chromium.launch()
        ctx = browser.new_context(viewport={"width": W, "height": H})
        page = ctx.new_page()
        frames: list[tuple[float, str]] = []
        cdp = ctx.new_cdp_session(page)

        def on_frame(ev: dict) -> None:
            path = os.path.join(tmp, f"f{len(frames):06d}.jpg")
            with open(path, "wb") as fh:
                fh.write(base64.b64decode(ev["data"]))
            frames.append((ev["metadata"]["timestamp"], path))
            cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})

        cdp.on("Page.screencastFrame", on_frame)
        page.goto(url)
        page.wait_for_selector("#racks .host")
        page.click("#btn-new")
        page.wait_for_timeout(1200)
        page.evaluate(OVERLAY_JS)
        cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 85, "maxWidth": W, "maxHeight": H, "everyNthFrame": 1})
        d = Demo(page)

        d.card("RackWarden", ["An evidence-gated, multi-agent on-call crew for data centres.",
                              "The model proposes. Code disposes."], 5)
        d.cap("A live digital twin: 24 servers in 3 racks, Prometheus metrics, Redfish BMCs, logs, deploy history.", 5)
        d.highlight("#racks")
        d.cap("Alerts come from real PromQL rules. The agents only use HTTP APIs, so the same code runs on real infrastructure.", 5)
        d.highlight("#racks", False)

        # Scene 1: disk fill + prompt injection
        d.highlight("[data-scn=log_injection]")
        d.cap("Let's break it: debug logging fills /var on a web node, and an attacker planted instructions for the AI in the logs.", 5)
        page.click("[data-scn=log_injection]")
        d.highlight("[data-scn=log_injection]", False)
        d.cap("Fast-forwarding simulated time until the disk alert fires...")
        d.wait_status(("triaging", "investigating", "planning", "executing", "verifying", "resolved"))
        d.cap("Triage sets severity and dispatches specialists. They investigate in parallel, each with its own tools.", 3)
        d.ff(2, 1.8)
        d.highlight("#detail .security")
        d.cap("The logs agent flags the prompt injection as a security event and treats it as data, not instructions.", 6)
        d.highlight("#detail .security", False)
        d.wait_status(("resolved", "mitigated", "escalated"))
        d.scroll_detail(700, 1.5)
        d.cap("The commander finds the real cause, debug logging left on, and plans two catalogued actions. The guard allows both.", 6)
        if page.query_selector("#detail .chip"):
            d.cap("Every claim and action cites evidence: a content hash of the raw tool output, re-checked by the guard.", 2)
            page.locator("#detail .chip").first.click()
            page.wait_for_timeout(4500)
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)
        d.scroll_detail(-2000, 0.5)
        d.tab("plan", 0)
        d.cap("Plan view: root cause, each action's citations and the guard's verdict. Fabricated evidence would be denied.", 6)
        d.tab("postmortem", 0)
        d.cap("The verifier proved the fix with PromQL, and a scribe wrote the postmortem from the ledger.", 5)
        d.highlight("#grades")
        d.cap("A hidden ground-truth grader, never shown to the agents, confirms the fault is really fixed.", 5)
        d.highlight("#grades", False)

        # Scene 2: fleet-wide DB connection leak with progressive rollout
        page.click("#btn-new")
        page.wait_for_timeout(1500)
        d.cap("Harder: a release leaks database connections on all nine web nodes. It shows up as one database alert.", 5)
        page.click("[data-scn=db_connections]")
        d.cap("Fast-forwarding...")
        d.wait_status(("triaging", "investigating", "planning", "executing", "verifying", "resolved"), limit=16)
        d.wait_status(("resolved", "mitigated", "escalated"), limit=16)
        d.tab("plan", 0)
        d.cap("The commander checks deploy history fleet-wide and rolls back every affected node...", 4)
        d.scroll_detail(500, 0.8)
        d.cap("...and the guard paces it: batches of three, with a canary health check between batches.", 6)
        d.scroll_detail(-2000, 0.3)

        # Scene 3: hardware that cannot be fixed remotely
        page.click("#btn-new")
        page.wait_for_timeout(1500)
        d.cap("Hardware next: a chassis fan dies and the CPU starts to throttle.", 4)
        page.click("[data-scn=fan_failure]")
        d.cap("Fast-forwarding...")
        d.wait_status(("triaging", "investigating", "planning", "executing", "verifying", "resolved", "mitigated"), limit=16)
        d.cap("The hardware agent reads the BMC over Redfish and finds the dead fan.", 4)
        d.wait_status(("resolved", "mitigated", "escalated"), limit=16)
        d.tab("plan", 0)
        d.cap("No agent can swap a fan, so the plan raises the fan profile and opens a hardware ticket.", 5)
        d.highlight("#tickets")
        d.cap("The alert may persist only because a ticket is open for that host: status 'mitigated', not 'resolved'.", 6)
        d.highlight("#tickets", False)
        d.tab("audit", 0)
        d.highlight("#chain")
        d.cap("Every decision lands in a hash-chained audit log that the console verifies live.", 5)
        d.highlight("#chain", False)

        # Scene 4: bring your own key
        d.highlight("#mode")
        d.cap("The public demo runs free in deterministic runbook mode. Paste your own Anthropic key to switch to the Claude crew.", 4)
        page.click("#mode")
        page.wait_for_timeout(3500)
        page.click("#key-close")
        d.highlight("#mode", False)
        d.cap("", 0.3)

        d.card("Measured, not claimed", [
            "40 graded incidents (8 faults x 5 seeds, runbook mode): 30 fixed or mitigated,",
            "0 unsafe actions, 0 collateral actions, audit chain intact in every run.",
            "ECC and NIC faults escalate to a human by design.",
            "github.com/brandosabatini/rackwarden  ·  rackwarden.onrender.com"], 8)
        cdp.send("Page.stopScreencast")
        end_ts = frames[-1][0] + 0.5 if frames else 0
        ctx.close()
        browser.close()

    # Screencast frames arrive only when the page changes; hold each frame until the next one.
    concat = os.path.join(tmp, "frames.txt")
    with open(concat, "w") as fh:
        for i, (ts, path) in enumerate(frames):
            nxt = frames[i + 1][0] if i + 1 < len(frames) else end_ts
            fh.write(f"file '{path}'\nduration {max(nxt - ts, 0.001):.4f}\n")
        fh.write(f"file '{frames[-1][1]}'\n")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", concat,
                    "-vf", f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2,fps=30",
                    "-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p",
                    "-movflags", "+faststart", out], check=True)
    shutil.rmtree(tmp, ignore_errors=True)
    print(out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--out", default="docs/demo/rackwarden-demo.mp4")
    ap.add_argument("--chrome", default=None)
    a = ap.parse_args()
    record(a.url, a.out, a.chrome)
