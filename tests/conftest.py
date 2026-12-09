"""Shared test fixtures. All API traffic is mocked: tests never touch the network."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.database import Database  # noqa: E402

BASE = "https://ransomwhere.org"


class FakeResponse:
    def __init__(self, payload=None, status=200, bad_json=False):
        self._payload, self.status_code, self._bad = payload, status, bad_json

    def json(self):
        if self._bad:
            raise ValueError("not json")
        return self._payload


class FakeSession:
    """Maps URL -> payload / FakeResponse / Exception. Records requested URLs."""

    def __init__(self, routes: dict):
        self.routes, self.calls = routes, []

    def get(self, url, **kwargs):
        self.calls.append(url)
        item = self.routes.get(url)
        if item is None:
            return FakeResponse(status=404)
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, FakeResponse) else FakeResponse(item)


def iso(days_ago: float, now=None) -> str:
    now = now or datetime.now(timezone.utc)
    return (now - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def victims_payload(extra=()):
    base = [
        {"victim": "Acme Corp", "group": "lockbit3", "country": "US", "sector": "Manufacturing", "discovered": iso(1)},
        {"victim": "Beta Clinic", "group": "akira", "country": "GB", "activity": "Healthcare", "discovered": iso(2)},
        {"victim": "Gamma Schools", "group": "akira", "country": "US", "sector": "Education", "discovered": iso(3)},
    ]
    return base + list(extra)


GROUPS_PAYLOAD = [
    {"name": "lockbit3", "locations": [{"available": True}, {"available": False}], "profile": ["https://example.org/lockbit"]},
    {"name": "akira", "locations": [{"available": True}], "profile": []},
]
NEWS_PAYLOAD = [{"title": "Ransomware report", "link": "https://news.example/a", "pubDate": "2026-12-01T10:00:00Z", "source": "Example News"}]
STATS_PAYLOAD = {"totalVictims": 26343, "totalGroups": 324, "totalAttacks": 3275, "countriesHit": 26, "lastUpdate": "2026-12-01T00:00:00Z", "source": "ransomware.live"}


def routes(victims=None, groups=None, news=None, stats=None):
    return {
        f"{BASE}/api/victims": victims if victims is not None else victims_payload(),
        f"{BASE}/api/groups": groups if groups is not None else GROUPS_PAYLOAD,
        f"{BASE}/api/news": news if news is not None else NEWS_PAYLOAD,
        f"{BASE}/api/stats": stats if stats is not None else STATS_PAYLOAD,
    }


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "test.db")
