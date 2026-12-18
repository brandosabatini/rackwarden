"""Capture console screenshots for the README from a running RackWarden.

    python scripts/capture_screenshots.py --url http://localhost:8000 [--chrome /usr/bin/google-chrome]

Screens are taken from whatever mode the server runs in (the header badge shows it), so the
images always reflect a real run.
"""

import argparse
import asyncio
import os

from playwright.async_api import async_playwright

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "images")


async def wait_final(page, timeout_s=240):
    for _ in range(timeout_s):
        sts = await page.eval_on_selector_all(".inc .st", "els => els.map(e => e.textContent.trim())")
        if sts and all(s in ("resolved", "mitigated", "escalated", "failed") for s in sts):
            return
        await page.wait_for_timeout(1000)


async def main(url: str, chrome: str | None, prefix: str) -> None:
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=chrome, args=["--no-sandbox"]) if chrome else await p.chromium.launch()
        page = await b.new_page(viewport={"width": 1600, "height": 1000})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        await page.goto(url + "/#")
        await page.wait_for_timeout(1500)
        await page.click("#btn-new")
        await page.wait_for_timeout(1500)
        await page.screenshot(path=f"{OUT}/{prefix}console-idle.png")

        # 1. prompt-injection disk fill: trace view with the security flag
        await page.click("button[data-scn=log_injection]")
        await page.wait_for_timeout(500)
        for _ in range(3):
            await page.click("#btn-ff")
            await page.wait_for_timeout(1500)
        await wait_final(page)
        await page.wait_for_timeout(1500)
        await page.screenshot(path=f"{OUT}/{prefix}incident-trace.png")
        await page.click("button[data-tab=postmortem]")
        await page.wait_for_timeout(400)
        await page.screenshot(path=f"{OUT}/{prefix}postmortem.png")
        await page.click("button[data-tab=trace]")
        await page.wait_for_timeout(400)
        chip = await page.query_selector(".trace .chip")
        await chip.click()
        await page.wait_for_timeout(600)
        await page.screenshot(path=f"{OUT}/{prefix}evidence.png")
        await page.keyboard.press("Escape")

        # 2. fan failure: the rack view while the crew works
        await page.click("#btn-new")
        await page.wait_for_timeout(1500)
        await page.click("button[data-scn=fan_failure]")
        await page.wait_for_timeout(300)
        await page.click("#btn-ff")
        await page.wait_for_timeout(1500)
        await page.screenshot(path=f"{OUT}/{prefix}fleet-incident.png")
        await wait_final(page)

        # 3. database connection exhaustion: fleet-wide progressive rollback
        await page.click("#btn-new")
        await page.wait_for_timeout(1500)
        await page.click("button[data-scn=db_connections]")
        await page.wait_for_timeout(500)
        for _ in range(3):
            await page.click("#btn-ff")
            await page.wait_for_timeout(1500)
        await wait_final(page)
        await page.wait_for_timeout(1500)
        await page.click("button[data-tab=plan]")
        await page.wait_for_timeout(500)
        await page.screenshot(path=f"{OUT}/{prefix}plan-guard.png")
        await page.click("button[data-tab=audit]")
        await page.wait_for_timeout(400)
        await page.screenshot(path=f"{OUT}/{prefix}audit-chain.png")
        print("page errors:", errors)
        await b.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--chrome", default=None)
    ap.add_argument("--prefix", default="")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.chrome, a.prefix))
