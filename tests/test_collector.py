import pytest
import requests

from src import normalizer
from src.collector import Collector, due_for_refresh
from tests.conftest import BASE, FakeResponse, FakeSession, iso, routes, victims_payload


def make(db, rts):
    sess = FakeSession(rts)
    return Collector(db, session=sess, base_url=BASE, timeout=1, retries=0, backoff_seconds=0), sess


# ---- normaliser / validation ------------------------------------------------
def test_normalize_victim_maps_fields_and_aliases():
    rec = normalizer.normalize_victim({"victim": " Acme  Corp ", "group": "LockBit3", "country": "us",
                                       "activity": "Not Found", "discovered": "2026-12-01 10:00:00"}, "src")
    assert rec["name"] == "Acme Corp" and rec["group_slug"] == "lockbit3" and rec["country"] == "US"
    assert rec["sector"] == normalizer.UNCLASSIFIED and rec["discovered_at"] == "2026-12-01T10:00:00Z"


def test_normalize_victim_rejects_missing_name_and_non_dict():
    assert normalizer.normalize_victim({"group": "x"}, "s") is None
    assert normalizer.normalize_victim("junk", "s") is None


def test_missing_group_and_bad_date_handled():
    rec = normalizer.normalize_victim({"victim": "X", "discovered": "not a date"}, "s")
    assert rec["group_name"] == normalizer.UNKNOWN_GROUP and rec["discovered_at"] is None


def test_group_normalisation_does_not_store_leak_site_addresses():
    rec = normalizer.normalize_group({"name": "Akira", "locations": [{"fqdn": "x.onion", "available": True}, {"fqdn": "y.onion"}],
                                      "profile": ["https://ok.example", "javascript:alert(1)"]}, "s")
    assert rec["leak_site_count"] == 2 and rec["leak_site_online_count"] == 1
    assert rec["profile_links"] == ["https://ok.example"] and ".onion" not in str(rec)


def test_extract_list_and_stats_validation():
    assert normalizer.extract_list({"victims": [1]}, "v", ("victims",)) == [1]
    with pytest.raises(normalizer.ValidationError):
        normalizer.extract_list({"error": "x"}, "v")
    with pytest.raises(normalizer.ValidationError):
        normalizer.validate_stats([1, 2])
    with pytest.raises(normalizer.ValidationError):
        normalizer.validate_stats({"unrelated": 1})


# ---- collection ------------------------------------------------------------------
def test_successful_collection_stores_everything(db):
    col, _ = make(db, routes())
    res = col.collect()
    assert res.success and res.baseline
    assert db.count("victims") == 3 and db.count("ransomware_groups") == 2 and db.count("threat_news") == 1
    assert db.last_collection("success")["records_new"] == 3
    assert db.get_setting("source_stats")


def test_second_collection_creates_no_duplicates(db):
    col, _ = make(db, routes())
    col.collect()
    res = col.collect()
    assert res.new_victims == 0 and db.count("victims") == 3 and db.count("threat_news") == 1


def test_network_failure_is_logged_and_alerted_without_fabricating_data(db):
    rts = {f"{BASE}/api/{p}": requests.ConnectionError("down") for p in ("victims", "groups", "news", "stats")}
    col, _ = make(db, rts)
    res = col.collect()
    assert not res.any_success and db.count("victims") == 0
    assert db.last_collection("failed")["error_message"]
    assert db.alerts_df()["alert_type"].eq("collection_failure").all()
    assert db.last_collection("success") is None


def test_invalid_json_and_http_error_handled(db):
    col, _ = make(db, routes(victims=FakeResponse(bad_json=True), groups=FakeResponse(status=500)))
    res = col.collect()
    errs = {s.endpoint: s.error for s in res.steps}
    assert "not valid JSON" in errs["victims"] and "HTTP 500" in errs["groups"]
    assert db.count("victims") == 0
    assert any(s.status == "success" for s in res.steps if s.endpoint in ("news", "stats"))  # others continue


def test_wrong_shape_payload_fails_validation(db):
    col, _ = make(db, routes(victims={"error": "rate limited"}))
    res = col.collect()
    assert next(s for s in res.steps if s.endpoint == "victims").status == "failed"


def test_all_invalid_records_fail_but_partial_invalid_are_skipped(db):
    col, _ = make(db, routes(victims=[{"nope": 1}, "x"]))
    assert next(s for s in col.collect().steps if s.endpoint == "victims").status == "failed"
    col2, _ = make(db, routes(victims=victims_payload([{"nope": 1}])))
    step = next(s for s in col2.collect().steps if s.endpoint == "victims")
    assert step.status == "success" and step.skipped == 1 and step.new == 3


def test_retry_on_server_error_then_success(db):
    class Flaky(FakeSession):
        n = 0
        def get(self, url, **kw):
            if url.endswith("/api/stats"):
                Flaky.n += 1
                if Flaky.n == 1:
                    return FakeResponse(status=503)
            return super().get(url, **kw)
    col = Collector(db, session=Flaky(routes()), base_url=BASE, timeout=1, retries=1, backoff_seconds=0)
    assert col.collect().success


def test_due_for_refresh_logic(db):
    from datetime import datetime, timedelta, timezone
    assert due_for_refresh(db) is True  # never collected
    col, _ = make(db, routes())
    col.collect()
    assert due_for_refresh(db) is False  # just collected
    later = datetime.now(timezone.utc) + timedelta(hours=7)
    assert due_for_refresh(db, now=later) is True
    db.set_setting("auto_refresh_enabled", "false")
    assert due_for_refresh(db, now=later) is False


def test_backfill_uses_documented_upstream_and_raises_no_victim_alerts(db):
    from datetime import datetime, timezone
    from src.config import RANSOMWARE_LIVE_BASE_URL
    now = datetime.now(timezone.utc)
    url = f"{RANSOMWARE_LIVE_BASE_URL}/victims/{now.year}/{now.month:02d}"
    sess = FakeSession({url: [{"victim": "Old Co", "group": "akira", "country": "DE", "activity": "Retail", "discovered": iso(5)}]})
    col = Collector(db, session=sess, base_url=BASE, timeout=1, retries=0, backoff_seconds=0)
    res = col.backfill_history(1)
    assert res.success and db.count("victims") == 1
    assert db.victims_df().loc[0, "source"] == "ransomware.live API v2"
    assert (db.alerts_df()["alert_type"] == "new_victim").sum() == 0


def test_backfill_falls_back_to_unpadded_month(db):
    from datetime import datetime, timezone
    from src.config import RANSOMWARE_LIVE_BASE_URL
    now = datetime.now(timezone.utc)
    url = f"{RANSOMWARE_LIVE_BASE_URL}/victims/{now.year}/{now.month}"
    sess = FakeSession({url: [{"victim": "Old Co", "group": "akira", "discovered": iso(3)}]})
    col = Collector(db, session=sess, base_url=BASE, timeout=1, retries=0, backoff_seconds=0)
    assert col.backfill_history(1).success and db.count("victims") == 1
