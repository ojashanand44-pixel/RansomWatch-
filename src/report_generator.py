"""CSV exports and the recent-activity summary. Every export carries timestamp + source metadata."""
from __future__ import annotations

import pandas as pd

from .config import DISCLAIMER
from .database import utc_now_iso
from . import threat_analytics as ta

VICTIM_EXPORT_COLUMNS = ["name", "group_name", "country", "sector", "discovered_at", "attack_date",
                         "website", "source", "first_seen_at", "last_seen_at"]
GROUP_EXPORT_COLUMNS = ["group_name", "victims", "last_30_days", "last_activity", "top_sector",
                        "top_country", "leak_sites", "leak_sites_online", "description"]
ALERT_EXPORT_COLUMNS = ["created_at", "severity", "alert_type", "title", "message", "related_ref",
                        "reviewed", "reviewed_at"]


def _export(df: pd.DataFrame, columns: list[str], source: str, collected_at: str | None,
            exported_at: str | None = None) -> str:
    out = df.reindex(columns=columns).copy()
    for col in out.columns:
        if pd.api.types.is_datetime64_any_dtype(out[col]):
            out[col] = out[col].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    out["export_source"] = source
    out["last_successful_collection"] = collected_at or ""
    out["exported_at_utc"] = exported_at or utc_now_iso()
    out["note"] = "Reported claim; not independently verified" if "name" in columns else ""
    return out.to_csv(index=False)


def victims_csv(df: pd.DataFrame, collected_at: str | None, exported_at: str | None = None) -> str:
    return _export(df, VICTIM_EXPORT_COLUMNS, "RansomWatch (Ransomwhere.org API / ransomware.live)",
                   collected_at, exported_at)


def groups_csv(group_table: pd.DataFrame, collected_at: str | None, exported_at: str | None = None) -> str:
    return _export(group_table, GROUP_EXPORT_COLUMNS, "RansomWatch (Ransomwhere.org API)",
                   collected_at, exported_at)


def alerts_csv(df: pd.DataFrame, collected_at: str | None, exported_at: str | None = None) -> str:
    return _export(df, ALERT_EXPORT_COLUMNS, "RansomWatch alert engine", collected_at, exported_at)


def activity_summary(victims: pd.DataFrame, days: int, collected_at: str | None,
                     as_of: pd.Timestamp | None = None) -> str:
    """Markdown summary of the last `days` days, computed only from stored records."""
    as_of = as_of or ta.utc_now()
    start = as_of - pd.Timedelta(days=days)
    recent = victims[(victims["discovered"] > start) & (victims["discovered"] <= as_of)] if len(victims) else victims
    lines = [f"# RansomWatch activity summary: last {days} days",
             f"Generated: {utc_now_iso()}  ",
             f"Last successful collection: {collected_at or 'never'}  ",
             f"Window: {start:%Y-%m-%d} to {as_of:%Y-%m-%d} (UTC)", "",
             f"> {DISCLAIMER}", "",
             f"Publicly reported victims in window: **{len(recent)}** (collected dataset total: {len(victims)})", ""]
    for title, col, exclude in (("Most active groups", "group_name", ()), ("Most reported sectors", "sector",
                                (ta.UNCLASSIFIED,)), ("Most reported countries", "country", ())):
        top = ta.top_counts(recent, col, 5, exclude)
        lines.append(f"## {title}")
        lines += [f"- {r[col]}: {r['count']}" for _, r in top.iterrows()] or ["- No data in window"]
        lines.append("")
    em = ta.emerging_groups(victims, as_of, window_days=min(days, 7))
    flagged = em[em["flagged"]] if len(em) else em
    lines.append("## Groups flagged for investigation")
    lines += [f"- {r.group_name}: {r.recent} recent vs {r.previous} prior (p={r.p_value})"
              for r in flagged.itertuples()] or ["- None flagged"]
    return "\n".join(lines) + "\n"
