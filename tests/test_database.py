import sqlite3

import pytest

from src.database import Database

REC = {"name": "Acme Corp", "group_name": "LockBit3", "group_slug": "lockbit3", "country": "US",
       "sector": "Manufacturing", "discovered_at": "2026-12-01T10:00:00Z", "source": "test"}


def test_initialisation_creates_tables_and_default_settings(db):
    with db.connect() as conn:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"victims", "ransomware_groups", "threat_news", "alerts", "collection_logs",
            "application_settings"} <= tables
    assert db.get_int("refresh_interval_hours") == 6
    assert db.get_bool("auto_refresh_enabled") is True


def test_insert_and_retrieve_victim(db):
    assert db.upsert_victim(REC) is True
    df = db.victims_df()
    assert len(df) == 1 and df.loc[0, "name"] == "Acme Corp" and df.loc[0, "group_slug"] == "lockbit3"


def test_duplicate_victim_is_detected_not_inserted(db):
    assert db.upsert_victim(REC) is True
    # Same victim/group/day with different casing and time-of-day is the same claim
    again = {**REC, "name": "ACME CORP ", "discovered_at": "2026-12-01T23:59:59Z", "website": "acme.example"}
    assert db.upsert_victim(again) is False
    df = db.victims_df()
    assert len(df) == 1
    assert df.loc[0, "website"] == "acme.example"  # missing field backfilled on re-sight


def test_same_victim_different_group_is_distinct(db):
    db.upsert_victim(REC)
    assert db.upsert_victim({**REC, "group_name": "Akira", "group_slug": "akira"}) is True
    assert db.count("victims") == 2


def test_group_and_news_upsert_dedupe(db):
    g = {"slug": "akira", "name": "Akira", "source": "t", "leak_site_count": 1, "profile_links": ["https://x.example"]}
    assert db.upsert_group(g) is True and db.upsert_group(g) is False
    assert db.groups_df().loc[0, "profile_links"] == ["https://x.example"]
    n = {"link": "https://n.example/1", "title": "T", "source": "t"}
    assert db.upsert_news(n) is True and db.upsert_news(n) is False


def test_data_persists_after_reopening(tmp_path):
    path = tmp_path / "persist.db"
    first = Database(path)
    first.upsert_victim(REC)
    first.insert_alert("k1", "new_victim", "Low", "t", "m")
    second = Database(path)
    assert second.count("victims") == 1 and second.count("alerts") == 1


def test_constraints_reject_bad_severity(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_alert("bad", "x", "Critical", "t", "m")


def test_alert_key_uniqueness_and_review(db):
    assert db.insert_alert("k", "new_victim", "Low", "t", "m") is True
    assert db.insert_alert("k", "new_victim", "Low", "t", "m") is False
    aid = int(db.alerts_df().loc[0, "id"])
    assert db.mark_alerts_reviewed([aid]) == 1
    row = db.alerts_df().loc[0]
    assert row["reviewed"] == 1 and row["reviewed_at"]
    assert db.mark_alerts_reviewed([aid]) == 0


def test_settings_roundtrip(db):
    db.set_setting("refresh_interval_hours", 12)
    assert db.get_int("refresh_interval_hours") == 12


def test_count_rejects_unknown_table(db):
    with pytest.raises(ValueError):
        db.count("victims; DROP TABLE victims")
