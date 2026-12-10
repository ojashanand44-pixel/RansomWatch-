"""Ransomware group tables and profiles built only from stored, source-supported fields."""
from __future__ import annotations

import pandas as pd

from .normalizer import UNCLASSIFIED


def build_group_table(groups: pd.DataFrame, victims: pd.DataFrame,
                      as_of: pd.Timestamp | None = None) -> pd.DataFrame:
    """One row per group, merging the group list with victim-derived activity.

    Groups that only appear in victim records (not in the group list) are still included.
    """
    as_of = as_of or pd.Timestamp.now(tz="UTC")
    cols = ["group_name", "group_slug", "victims", "last_30_days", "last_activity", "top_sector",
            "top_country", "leak_sites", "leak_sites_online", "description"]
    rows: dict[str, dict] = {}
    for g in groups.itertuples():
        rows[g.slug] = {"group_name": g.name, "group_slug": g.slug, "victims": 0, "last_30_days": 0,
                        "last_activity": pd.NaT, "top_sector": None, "top_country": None,
                        "leak_sites": g.leak_site_count, "leak_sites_online": g.leak_site_online_count,
                        "description": g.description}
    if len(victims):
        cutoff = as_of - pd.Timedelta(days=30)
        for slug, sub in victims.groupby("group_slug"):
            row = rows.setdefault(slug, {"group_name": sub["group_name"].iloc[0], "group_slug": slug,
                                         "leak_sites": None, "leak_sites_online": None, "description": None})
            sectors = sub.loc[sub["sector"] != UNCLASSIFIED, "sector"].value_counts()
            countries = sub["country"].dropna().value_counts()
            row.update(victims=len(sub),
                       last_30_days=int(((sub["discovered"] > cutoff) & (sub["discovered"] <= as_of)).sum()),
                       last_activity=sub["discovered"].max(),
                       top_sector=sectors.index[0] if len(sectors) else None,
                       top_country=countries.index[0] if len(countries) else None)
    out = pd.DataFrame(list(rows.values()), columns=cols)
    out["last_activity"] = pd.to_datetime(out["last_activity"], utc=True)
    return out.sort_values(["victims", "group_name"], ascending=[False, True]).reset_index(drop=True)


def group_profile(slug: str, groups: pd.DataFrame, victims: pd.DataFrame) -> dict:
    """Profile for one group. Missing source data stays missing (no invented descriptions)."""
    meta = groups[groups["slug"] == slug]
    vic = victims[victims["group_slug"] == slug]
    name = meta["name"].iloc[0] if len(meta) else (vic["group_name"].iloc[0] if len(vic) else slug)
    desc_val = meta["description"].iloc[0] if len(meta) else None
    if desc_val is not None and pd.isna(desc_val):
        desc_val = None
    return {
        "name": name,
        "description": desc_val,
        "profile_links": meta["profile_links"].iloc[0] if len(meta) else [],
        "leak_sites": int(meta["leak_site_count"].iloc[0]) if len(meta) else None,
        "leak_sites_online": int(meta["leak_site_online_count"].iloc[0]) if len(meta) else None,
        "victims": vic,
    }
