"""Copy the newest evaluation summary for each mode into README.md between the RESULTS markers.

    python scripts/update_readme_results.py
"""

import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def latest(mode: str) -> str | None:
    files = sorted(glob.glob(os.path.join(ROOT, "evals", "results", f"{mode}-*.md")))
    return files[-1] if files else None


def body(path: str) -> str:
    lines = open(path).read().splitlines()
    keep = [ln for ln in lines if ln.startswith(("|", "**", "- Commit", "- Model", "- Runs", "Guard verdicts", "Total LLM"))]
    rel = os.path.relpath(path, ROOT)
    return "\n".join(keep) + f"\n\nSource: [`{rel}`]({rel})"


def main() -> None:
    readme = os.path.join(ROOT, "README.md")
    text = open(readme).read()
    for mode in ("runbook", "llm"):
        path = latest(mode)
        if not path:
            continue
        tag = mode.upper()
        text = re.sub(rf"<!-- RESULTS:{tag} -->.*?<!-- /RESULTS:{tag} -->",
                      f"<!-- RESULTS:{tag} -->\n{body(path)}\n<!-- /RESULTS:{tag} -->", text, flags=re.S)
    open(readme, "w").write(text)
    print("README updated")


if __name__ == "__main__":
    main()
