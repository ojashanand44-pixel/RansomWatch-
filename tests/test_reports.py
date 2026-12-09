import io

import pandas as pd

from src import group_intelligence as gi
from src import report_generator as rg
from src import victim_monitor as vm
from src.collector import Collector
from tests.conftest import BASE, FakeSession, routes


def loaded(db):
    Collector(db, session=FakeSession(routes()), base_url=BASE, timeout=1, retries=0, backoff_seconds=0).collect()
    return db


def test_victims_csv_has_metadata_and_roundtrips(db):
    df = loaded(db).victims_df()
    csv = rg.victims_csv(df, "2026-12-09T10:00:00Z", exported_at="2026-12-09T11:00:00Z")
    back = pd.read_csv(io.StringIO(csv))
    assert len(back) == 3
    assert {"name", "group_name", "source", "export_source", "last_successful_collection", "exported_at_utc", "note"} <= set(back.columns)
    assert back["last_successful_collection"].eq("2026-12-09T10:00:00Z").all()
    assert back["note"].str.contains("not independently verified").all()


def test_filtered_export_contains_only_filtered_rows(db):
    df = loaded(db).victims_df()
    filtered = vm.apply_filters(df, vm.VictimFilters(groups=["akira"]))
    back = pd.read_csv(io.StringIO(rg.victims_csv(filtered, None)))
    assert len(back) == 2 and set(back["group_name"]) == {"akira"}


def test_groups_and_alerts_csv(db):
    loaded(db)
    table = gi.build_group_table(db.groups_df(), db.victims_df())
    g = pd.read_csv(io.StringIO(rg.groups_csv(table, "t")))
    assert set(g["group_name"]) == {"lockbit3", "akira"} and g.set_index("group_name").loc["akira", "victims"] == 2
    a = pd.read_csv(io.StringIO(rg.alerts_csv(db.alerts_df(), "t")))
    assert len(a) == 1 and a.loc[0, "severity"] == "Low"


def test_empty_exports_still_have_headers():
    csv = rg.victims_csv(pd.DataFrame(), None)
    assert csv.startswith("name,group_name")


def test_summary_is_labelled_and_data_driven(db):
    df = loaded(db).victims_df()
    text = rg.activity_summary(df, 7, "2026-12-09T10:00:00Z")
    assert "not independently verified" in text and "akira: 2" in text and "Publicly reported victims in window: **3**" in text


def test_filters_search_date_and_sort(db):
    df = loaded(db).victims_df()
    assert vm.apply_filters(df, vm.VictimFilters(search="clinic"))["name"].tolist() == ["Beta Clinic"]
    assert len(vm.apply_filters(df, vm.VictimFilters(countries=["US"], sectors=["Education"]))) == 1
    out = vm.apply_filters(df, vm.VictimFilters())
    assert out["discovered"].is_monotonic_decreasing
    future = pd.Timestamp.now(tz="UTC").date() + pd.Timedelta(days=5)
    assert vm.apply_filters(df, vm.VictimFilters(start=future)).empty


def test_group_profile_only_has_source_data(db):
    loaded(db)
    prof = gi.group_profile("lockbit3", db.groups_df(), db.victims_df())
    assert prof["description"] is None and prof["leak_sites"] == 2 and prof["leak_sites_online"] == 1
