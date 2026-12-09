"""Threat analytics: time series, rankings and the emerging-activity indicator.

All functions are pure (DataFrame in, DataFrame out) so they can be tested without a database
and so every chart can be driven by the same filtered DataFrame.
"""
from __future__ import annotations

import math

import pandas as pd

from .normalizer import UNCLASSIFIED


def _dated(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["discovered"].notna()] if len(df) else df


def utc_now() -> pd.Timestamp:
    return pd.Timestamp.now(tz="UTC")


def activity_over_time(df: pd.DataFrame, freq: str = "D") -> pd.DataFrame:
    """Reported victims per period (gaps filled with zero). freq: 'D', 'W' or 'MS'."""
    d = _dated(df)
    if d.empty:
        return pd.DataFrame({"period": pd.to_datetime([], utc=True), "count": []})
    counts = d.set_index("discovered").resample(freq).size()
    return counts.rename("count").reset_index().rename(columns={"discovered": "period"})


def top_counts(df: pd.DataFrame, column: str, n: int = 10, exclude: tuple[str, ...] = ()) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame({column: [], "count": []})
    s = df[column].dropna()
    s = s[~s.isin(exclude)]
    out = s.value_counts().head(n).rename_axis(column).reset_index(name="count")
    return out


def monthly_comparison(df: pd.DataFrame) -> pd.DataFrame:
    """Reports per calendar month with absolute and percentage change vs the previous month."""
    m = activity_over_time(df, "MS")
    if m.empty:
        return pd.DataFrame(columns=["month", "count", "change", "change_pct"])
    m["month"] = m["period"].dt.strftime("%Y-%m")
    m["change"] = m["count"].diff()
    m["change_pct"] = (m["change"] / m["count"].shift(1).replace(0, float("nan")) * 100).round(1)
    return m[["month", "count", "change", "change_pct"]]


def group_activity_over_time(df: pd.DataFrame, groups: list[str], freq: str = "W") -> pd.DataFrame:
    d = _dated(df[df["group_name"].isin(groups)]) if len(df) else df
    if d.empty:
        return pd.DataFrame(columns=["period", "group_name", "count"])
    out = (d.groupby([pd.Grouper(key="discovered", freq=freq), "group_name"]).size()
           .rename("count").reset_index().rename(columns={"discovered": "period"}))
    return out


def poisson_sf(k: int, lam: float) -> float:
    """P(X >= k) for X ~ Poisson(lam)."""
    if k <= 0:
        return 1.0
    term = math.exp(-lam)
    cdf = term
    for i in range(1, k):
        term *= lam / i
        cdf += term
    return max(0.0, 1.0 - cdf)


def _window_counts(df: pd.DataFrame, column: str, as_of: pd.Timestamp, days: int) -> tuple[pd.Series, pd.Series]:
    d = _dated(df)
    recent_start = as_of - pd.Timedelta(days=days)
    prev_start = as_of - pd.Timedelta(days=2 * days)
    recent = d[(d["discovered"] > recent_start) & (d["discovered"] <= as_of)][column].value_counts()
    previous = d[(d["discovered"] > prev_start) & (d["discovered"] <= recent_start)][column].value_counts()
    return recent, previous


def emerging_groups(df: pd.DataFrame, as_of: pd.Timestamp | None = None, window_days: int = 7,
                    min_reports: int = 3, ratio_threshold: float = 2.0, alpha: float = 0.05) -> pd.DataFrame:
    """Compare each group's reports in the latest window with the window before it.

    Method: with `previous` reports in the prior window as the baseline rate (+0.5 smoothing so a
    group with zero prior reports still has a usable baseline), the probability of seeing `recent`
    or more reports by chance is the Poisson upper tail. A group is flagged for investigation only
    if (1) recent >= min_reports, (2) recent/(previous+0.5) >= ratio_threshold and (3) p < alpha.
    Flags are statistical prompts for analyst review, not confirmation of a campaign.
    """
    cols = ["group_name", "recent", "previous", "change", "ratio", "p_value", "status", "flagged", "level"]
    as_of = as_of or utc_now()
    if df.empty:
        return pd.DataFrame(columns=cols)
    recent, previous = _window_counts(df, "group_name", as_of, window_days)
    rows = []
    for group in sorted(set(recent.index) | set(previous.index)):
        r, p = int(recent.get(group, 0)), int(previous.get(group, 0))
        lam = p + 0.5
        ratio = r / lam
        pval = poisson_sf(r, lam) if r else 1.0
        flagged = r >= min_reports and ratio >= ratio_threshold and pval < alpha
        level = ""
        if flagged:
            level = "High" if (pval < 0.01 and ratio >= 3) else "Medium"
            status = "Elevated: investigate"
        elif r > p and r > 0:
            status = "Increase: monitor"
        elif r < p:
            status = "Declining"
        else:
            status = "Within normal variation"
        rows.append((group, r, p, r - p, round(ratio, 2), round(pval, 4), status, flagged, level))
    out = pd.DataFrame(rows, columns=cols)
    return out.sort_values(["flagged", "p_value", "recent"], ascending=[False, True, False]).reset_index(drop=True)


def sector_shift(df: pd.DataFrame, as_of: pd.Timestamp | None = None, window_days: int = 30,
                 min_reports: int = 5, min_pp_change: float = 10.0) -> pd.DataFrame:
    """Change in each sector's share of classified reports: latest window vs the window before.

    A sector is flagged when it has at least `min_reports` recent reports and its share moved by at
    least `min_pp_change` percentage points.
    """
    cols = ["sector", "recent", "previous", "recent_share", "previous_share", "change_pp", "flagged"]
    as_of = as_of or utc_now()
    if df.empty:
        return pd.DataFrame(columns=cols)
    classified = df[df["sector"] != UNCLASSIFIED]
    recent, previous = _window_counts(classified, "sector", as_of, window_days)
    r_total, p_total = int(recent.sum()), int(previous.sum())
    if r_total == 0 or p_total == 0:
        return pd.DataFrame(columns=cols)
    rows = []
    for sector in sorted(set(recent.index) | set(previous.index)):
        r, p = int(recent.get(sector, 0)), int(previous.get(sector, 0))
        rs, ps = r / r_total * 100, p / p_total * 100
        change = rs - ps
        rows.append((sector, r, p, round(rs, 1), round(ps, 1), round(change, 1),
                     r >= min_reports and abs(change) >= min_pp_change))
    out = pd.DataFrame(rows, columns=cols)
    return out.sort_values("change_pp", key=lambda s: s.abs(), ascending=False).reset_index(drop=True)


def data_coverage(df: pd.DataFrame) -> dict[str, object]:
    d = _dated(df)
    if d.empty:
        return {"first": None, "last": None, "days": 0, "records": len(df)}
    first, last = d["discovered"].min(), d["discovered"].max()
    return {"first": first, "last": last, "days": int((last - first).days) + 1, "records": len(df)}
