"""Headless render of every navigation section (Streamlit AppTest), using mocked data only."""
import random
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

import src.config
from src.collector import Collector
from src.database import Database
from tests.conftest import BASE, FakeSession, iso, routes

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["Overview", "Victim Monitor", "Ransomware Groups", "Threat Analytics",
         "Vulnerability Intelligence", "Threat Investigation", "Threat Alerts",
         "Intelligence Reports", "Website Security Scanner", "Settings"]


def seeded_payload():
    rnd = random.Random(7)
    groups, sectors, countries = ["lockbit3", "akira", "play", "qilin"], ["Healthcare", "Retail", "Education", "Not Found"], ["US", "GB", "DE", "IN"]
    vics = [{"victim": f"Org {i}", "group": rnd.choice(groups), "country": rnd.choice(countries),
             "activity": rnd.choice(sectors), "discovered": iso(rnd.uniform(0, 60))} for i in range(150)]
    vics += [{"victim": f"Surge {i}", "group": "qilin", "country": "US", "activity": "Healthcare", "discovered": iso(i * 0.4)} for i in range(8)]
    return vics


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    path = tmp_path / "smoke.db"
    monkeypatch.setattr(src.config, "DB_PATH", path)
    st.cache_resource.clear()
    db = Database(path)
    db.set_setting("auto_refresh_enabled", "false")  # never hit the network in tests
    return db


def run_page(page):
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception, [e.value for e in at.exception]
    if page != "Overview":
        at.sidebar.radio[0].set_value(page).run()
    return at


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders_with_data(app_env, page):
    Collector(app_env, session=FakeSession(routes(victims=seeded_payload())), base_url=BASE, timeout=1, retries=0, backoff_seconds=0).collect()
    at = run_page(page)
    assert not at.exception, [e.value for e in at.exception]
    assert at.title[0].value == page


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders_with_empty_database(app_env, page):
    at = run_page(page)
    assert not at.exception, [e.value for e in at.exception]


def test_failed_collection_shows_error_not_fake_data(app_env):
    import requests
    bad = {f"{BASE}/api/{p}": requests.ConnectionError("down") for p in ("victims", "groups", "news", "stats")}
    Collector(app_env, session=FakeSession(bad), base_url=BASE, timeout=1, retries=0, backoff_seconds=0).collect()
    at = run_page("Overview")
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "failed" in text.lower() and "No intelligence collected yet" in text


def test_analytics_filter_changes_output(app_env):
    Collector(app_env, session=FakeSession(routes(victims=seeded_payload())), base_url=BASE, timeout=1, retries=0, backoff_seconds=0).collect()
    at = run_page("Threat Analytics")
    before = " ".join(m.value for m in at.markdown if "records" in m.value)
    at.multiselect(key="an_groups").set_value(["akira"]).run()
    assert not at.exception
    after = " ".join(m.value for m in at.markdown if "records" in m.value)
    assert before != after
