"""Victim filtering and search logic used by the Victim Monitor and Analytics pages."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

import pandas as pd


@dataclass
class VictimFilters:
    search: str = ""
    start: date | None = None
    end: date | None = None
    groups: list[str] = field(default_factory=list)
    countries: list[str] = field(default_factory=list)
    sectors: list[str] = field(default_factory=list)


def apply_filters(df: pd.DataFrame, f: VictimFilters) -> pd.DataFrame:
    """Apply filters and return records newest first. Empty selections mean 'no restriction'."""
    out = df
    if f.search.strip():
        out = out[out["name"].str.contains(f.search.strip(), case=False, regex=False, na=False)]
    if f.start:
        out = out[out["discovered"] >= pd.Timestamp(f.start, tz="UTC")]
    if f.end:
        out = out[out["discovered"] < pd.Timestamp(f.end, tz="UTC") + pd.Timedelta(days=1)]
    if f.groups:
        out = out[out["group_name"].isin(f.groups)]
    if f.countries:
        out = out[out["country"].isin(f.countries)]
    if f.sectors:
        out = out[out["sector"].isin(f.sectors)]
    return out.sort_values(["discovered", "id"], ascending=False, na_position="last")


def filter_options(df: pd.DataFrame) -> dict[str, list[str]]:
    def uniq(col: str) -> list[str]:
        return sorted(df[col].dropna().unique().tolist(), key=str.casefold) if len(df) else []
    return {"groups": uniq("group_name"), "countries": uniq("country"), "sectors": uniq("sector")}


def added_since(df: pd.DataFrame, since_iso: str | None) -> pd.DataFrame:
    """Records first collected at or after `since_iso` (e.g. the start of the latest collection run)."""
    if not since_iso or df.empty:
        return df.iloc[0:0] if since_iso else df
    return df[df["first_seen"] >= pd.Timestamp(since_iso)]
