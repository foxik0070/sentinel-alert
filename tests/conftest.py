"""
Shared pytest configuration.

Marks all async tests to use asyncio automatically.
Suppresses FastAPI lifespan background tasks during testing
(scanner, collector, heartbeat loop, service bg loop, etc.)
"""
import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import pytest


# Make pytest-asyncio work without per-test decoration
def pytest_collection_modifyitems(items):
    for item in items:
        if asyncio.iscoroutinefunction(getattr(item, "function", None)):
            item.add_marker(pytest.mark.asyncio)


# Suppress all background tasks so tests start/stop instantly
@pytest.fixture(autouse=True)
def suppress_lifespan(monkeypatch):
    """Replace FastAPI lifespan with a no-op so no background tasks run."""
    import app as _app

    @asynccontextmanager
    async def _noop_lifespan(application):
        yield

    monkeypatch.setattr(_app, "lifespan", _noop_lifespan)
    _app.app.router.lifespan_context = _noop_lifespan


# The record of blocks must never be written outside the test's own directory
@pytest.fixture(autouse=True)
def private_block_record(tmp_path, monkeypatch):
    import blocks
    monkeypatch.setattr(blocks, "DB_PATH", str(tmp_path / "blocks.db"))


# A router that did not answer in one test must not send the blocks of the next one to the queue
@pytest.fixture(autouse=True)
def router_answers(monkeypatch):
    import mikrotik
    monkeypatch.setattr(mikrotik, "_down_until", 0.0)


# Tests block well-known addresses as examples; nor may the network of the machine they run on matter
@pytest.fixture(autouse=True)
def nothing_protected(monkeypatch):
    import app_core
    import mikrotik
    monkeypatch.setattr(mikrotik, "PUBLIC_DNS", frozenset())
    monkeypatch.setattr(mikrotik, "_own", (float("inf"), frozenset()))
    monkeypatch.setattr(app_core, "HOME_IP", None)


# Failed logins are counted per account and in total as well: one test must not use up another's limit
@pytest.fixture(autouse=True)
def fresh_login_limits():
    import routes.auth as auth
    for name in ("_login_attempts", "_user_attempts", "_all_attempts"):
        getattr(auth, name, {}).clear()


# Saved threat lists of a test must not land in data/ of the working copy
@pytest.fixture(autouse=True)
def private_threat_cache(tmp_path, monkeypatch):
    import threatintel
    monkeypatch.setattr(threatintel, "_cache_path", lambda: str(tmp_path / "threatintel.json"))
