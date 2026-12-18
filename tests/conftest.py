import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.pop("ANTHROPIC_API_KEY", None)  # tests never call the real API
os.environ.setdefault("RACKWARDEN_MODE", "runbook")


@pytest.fixture
def run():
    """Run a coroutine to completion (keeps the suite free of async plugins)."""
    return lambda coro: asyncio.run(coro)
