import math

import pandas as pd
import pytest

from src import threat_analytics as ta
from src.normalizer import UNCLASSIFIED

AS_OF = pd.Timestamp("2026-12-09T12:00:00Z")


def frame(rows):
    """rows: (days_ago, group, sector, country)"""
    df = pd.DataFrame(rows, columns=["days_ago", "group_name", "sector", "country"])
    df["discovered"] = AS_OF - pd.to_timedelta(df.pop("days_ago"), unit="D")
    df["id"] = range(len(df))
    return df


def test_poisson_sf_matches_known_values():
    assert ta.poisson_sf(0, 2.0) == 1.0
    assert ta.poisson_sf(1, 1.0) == pytest.approx(1 - math.exp(-1))
    assert ta.poisson_sf(3, 0.5) == pytest.approx(0.0144, abs=1e-4)


def test_activity_over_time_fills_gaps():
    df = frame([(0.1, "a", "x", "US"), (2.1, "a", "x", "US")])
    out = ta.activity_over_time(df, "D")
    assert out["count"].sum() == 2 and len(out) == 3 and (out["count"] == 0).sum() == 1


def test_empty_frames_do_not_crash():
    empty = frame([]).iloc[0:0]
    assert ta.activity_over_time(empty).empty
    assert ta.emerging_groups(empty, AS_OF).empty
    assert ta.sector_shift(empty, AS_OF).empty
    assert ta.monthly_comparison(empty).empty


def test_top_counts_excludes_values():
    df = frame([(1, "a", UNCLASSIFIED, "US"), (1, "a", "Retail", "US"), (1, "b", "Retail", "DE")])
    top = ta.top_counts(df, "sector", 5, (UNCLASSIFIED,))
    assert top.to_dict("records") == [{"sector": "Retail", "count": 2}]


def test_monthly_comparison_change():
    df = frame([(1, "a", "x", "US")] * 4 + [(25, "a", "x", "US")] * 2)
    m = ta.monthly_comparison(df)
    assert list(m["count"]) == [2, 4] and m.iloc[1]["change"] == 2 and m.iloc[1]["change_pct"] == 100.0


def test_emerging_group_flagged_on_substantial_increase():
    rows = [(i * 0.5 + 0.1, "surge", "x", "US") for i in range(6)] + [(9, "surge", "x", "US")]
    out = ta.emerging_groups(frame(rows), AS_OF, window_days=7)
    row = out.iloc[0]
    assert row["group_name"] == "surge" and row["recent"] == 6 and row["previous"] == 1 and bool(row["flagged"])


def test_ordinary_fluctuation_not_flagged():
    rows = [(1, "steady", "x", "US"), (2, "steady", "x", "US"), (3, "steady", "x", "US"),
            (8, "steady", "x", "US"), (9, "steady", "x", "US"), (10, "steady", "x", "US")]
    assert not ta.emerging_groups(frame(rows), AS_OF)["flagged"].any()


def test_small_numbers_not_flagged_even_with_high_ratio():
    out = ta.emerging_groups(frame([(1, "tiny", "x", "US"), (2, "tiny", "x", "US")]), AS_OF)
    assert not out["flagged"].any()  # 2 reports < min_reports (3)


def test_declining_group_status():
    rows = [(1, "fade", "x", "US")] + [(8 + i * 0.1, "fade", "x", "US") for i in range(4)]
    assert ta.emerging_groups(frame(rows), AS_OF).iloc[0]["status"] == "Declining"


def test_window_boundaries_are_exclusive_of_old_data():
    out = ta.emerging_groups(frame([(20, "old", "x", "US")]), AS_OF, window_days=7)
    assert out.empty


def test_sector_shift_flags_large_share_change():
    recent = [(i + 0.5, "g", "Healthcare", "US") for i in range(8)] + [(i + 0.5, "g", "Retail", "US") for i in range(2)]
    prior = [(31 + i, "g", "Healthcare", "US") for i in range(2)] + [(31 + i, "g", "Retail", "US") for i in range(8)]
    out = ta.sector_shift(frame(recent + prior), AS_OF)
    hc = out[out["sector"] == "Healthcare"].iloc[0]
    assert bool(hc["flagged"]) and hc["change_pp"] == 60.0


def test_sector_shift_ignores_unclassified():
    rows = [(i + 0.5, "g", UNCLASSIFIED, "US") for i in range(10)] + [(31 + i, "g", UNCLASSIFIED, "US") for i in range(10)]
    assert ta.sector_shift(frame(rows), AS_OF).empty


def test_group_activity_and_coverage():
    df = frame([(1, "a", "x", "US"), (8, "a", "x", "US"), (1, "b", "x", "US")])
    assert ta.group_activity_over_time(df, ["a"], "W")["count"].sum() == 2
    assert ta.data_coverage(df)["days"] == 8
