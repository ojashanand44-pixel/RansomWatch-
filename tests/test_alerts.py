from datetime import datetime, timedelta, timezone

import pandas as pd

from src import alert_engine
from src.collector import Collector
from tests.conftest import BASE, FakeSession, iso, routes, victims_payload


def collector(db, rts):
    return Collector(db, session=FakeSession(rts), base_url=BASE, timeout=1, retries=0, backoff_seconds=0)


def types(db):
    return db.alerts_df()["alert_type"].tolist()


def test_first_load_creates_only_a_baseline_alert(db):
    collector(db, routes()).collect()
    assert types(db) == ["baseline"]


def test_new_victim_after_baseline_creates_alert_and_is_not_duplicated(db):
    collector(db, routes()).collect()
    extra = {"victim": "Delta Logistics", "group": "play", "country": "CA", "sector": "Transportation", "discovered": iso(0.1)}
    rts = routes(victims=victims_payload([extra]))
    collector(db, rts).collect()
    alerts = db.alerts_df()
    victim_alerts = alerts[alerts["alert_type"] == "new_victim"]
    assert len(victim_alerts) == 1 and "Delta Logistics" in victim_alerts.iloc[0]["title"]
    assert "not been independently verified" in victim_alerts.iloc[0]["message"]
    collector(db, rts).collect()  # same data again
    assert (db.alerts_df()["alert_type"] == "new_victim").sum() == 1


def test_new_group_alert_after_baseline(db):
    collector(db, routes()).collect()
    groups = [*routes()[f"{BASE}/api/groups"], {"name": "NewCrew", "locations": [], "profile": []}]
    collector(db, routes(groups=groups)).collect()
    assert "new_group" in types(db)
    collector(db, routes(groups=groups)).collect()
    assert types(db).count("new_group") == 1


def test_failure_alert_created_per_failed_attempt(db):
    import requests
    bad = {f"{BASE}/api/{p}": requests.Timeout("t") for p in ("victims", "groups", "news", "stats")}
    collector(db, bad).collect()
    collector(db, bad).collect()
    assert types(db).count("collection_failure") == 8  # 4 endpoints x 2 attempts, each a distinct event


def test_stale_feed_alert_only_when_threshold_exceeded_and_not_duplicated(db):
    assert alert_engine.stale_feed_alert(db) is False  # nothing collected yet: no fabricated alert
    collector(db, routes()).collect()
    assert alert_engine.stale_feed_alert(db) is False  # fresh
    later = datetime.now(timezone.utc) + timedelta(hours=30)
    assert alert_engine.stale_feed_alert(db, now=later) is True
    assert alert_engine.stale_feed_alert(db, now=later) is False  # deduplicated
    assert db.alerts_df().query("alert_type == 'stale_feed'").iloc[0]["severity"] == "Medium"
    assert alert_engine.stale_feed_alert(db, now=datetime.now(timezone.utc) + timedelta(hours=100)) is True
    assert db.alerts_df().query("alert_type == 'stale_feed'").iloc[0]["severity"] == "High"


def test_emerging_activity_alert_from_real_rule_and_dedupe(db):
    now = datetime.now(timezone.utc)
    recent = [{"victim": f"R{i}", "group": "surgegroup", "country": "US", "sector": "Retail", "discovered": iso(i * 0.5 + 0.2, now)} for i in range(6)]
    prior = [{"victim": "P0", "group": "surgegroup", "country": "US", "sector": "Retail", "discovered": iso(9, now)}]
    collector(db, routes(victims=recent + prior)).collect()
    emerging = db.alerts_df().query("alert_type == 'emerging_activity'")
    assert len(emerging) == 1 and "surgegroup" in emerging.iloc[0]["title"]
    assert alert_engine.activity_alerts(db) == 0  # same day: no duplicate


def test_ordinary_fluctuation_creates_no_emerging_alert(db):
    now = datetime.now(timezone.utc)
    vics = [{"victim": f"V{i}", "group": "steady", "discovered": iso(d, now)} for i, d in enumerate([1, 2, 3, 8, 9, 10])]
    collector(db, routes(victims=vics)).collect()
    assert "emerging_activity" not in types(db)


def test_mark_reviewed_persists(db):
    collector(db, routes()).collect()
    db.mark_alerts_reviewed()
    assert db.alerts_df()["reviewed"].eq(1).all()
