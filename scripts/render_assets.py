"""Render the diagram sources in docs/diagrams/*.html to PNGs in docs/images/ with headless Chromium.

    python scripts/render_assets.py [--chrome /usr/bin/google-chrome]
"""

import argparse
import asyncio
import glob
import os

from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def main(chrome: str | None) -> None:
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=chrome, args=["--no-sandbox"]) if chrome else await p.chromium.launch()
        page = await b.new_page(viewport={"width": 1600, "height": 900}, device_scale_factor=1)
        for src in sorted(glob.glob(os.path.join(ROOT, "docs", "diagrams", "*.html"))):
            name = os.path.splitext(os.path.basename(src))[0]
            await page.goto("file://" + src)
            await page.wait_for_timeout(200)
            el = await page.query_selector(".canvas")
            out = os.path.join(ROOT, "docs", "images", f"{name}.png")
            await el.screenshot(path=out)
            print("wrote", os.path.relpath(out, ROOT))
        await b.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=None)
    asyncio.run(main(ap.parse_args().chrome))
