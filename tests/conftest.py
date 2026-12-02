"""Shared fixtures: a store, seeded data, and a live server on a free port."""

from __future__ import annotations

import threading

import pytest

from socdash.demo import seed_store
from socdash.server import create_server
from socdash.store import Store

BASE_TS = 1_700_000_000.0


@pytest.fixture
def store():
    instance = Store(":memory:")
    yield instance
    instance.close()


@pytest.fixture
def seeded(store):
    seed_store(store, base_ts=BASE_TS)
    return store


@pytest.fixture
def server(seeded):
    httpd = create_server(seeded, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]
    try:
        yield f"http://{host}:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
