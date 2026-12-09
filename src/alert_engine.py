"""Rule-based alert engine. Every alert is derived from stored data and deduplicated by key."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd

from .database import Database, make_victim_key
from . import threat_analytics as ta

ALERT_TYPES = {
    "new_victim": "Newly reported victim",
    "new_group": "New ransomware group record",
    "emerging_activity": "Significant increase in group activity",
    "sector_shift": "Unusual change in sector targeting",
    "collection_failure": "Data collection failure",
    "stale_feed": "Stale intelligence feed",
    "baseline": "Initial baseline collection",
    "new_kev_entry": "New CISA KEV entry",
    "new_critical_cve": "New critical vulnerability",
    "vuln_important_update": "Important vulnerability update",
    "epss_significant_change": "Significant EPSS probability change",
}


def new_victim_alerts(db: Database, victims: list[dict[str, Any]]) -> int:
    created = 0
    for v in victims:
        key = make_victim_key(v["name"], v["group_slug"], v.get("discovered_at"))
        msg = (f"{v['group_name']} has publicly claimed {v['name']}"
               f"{' (' + v['country'] + ')' if v.get('country') else ''}. "
               "This is an attacker claim reported by public feeds and has not been independently verified.")
        if db.insert_alert(f"victim:{key}", "new_victim", "Low",
                           f"New reported victim: {v['name']}", msg, v["group_name"]):
            created += 1
    return created


def new_group_alerts(db: Database, groups: list[dict[str, Any]]) -> int:
    created = 0
    for g in groups:
        if db.insert_alert(f"group:{g['slug']}", "new_group", "Medium",
                           f"New ransomware group record: {g['name']}",
                           f"{g['name']} appeared in the {g['source']} group list for the first time.",
                           g["name"]):
            created += 1
    return created


def baseline_alert(db: Database, victim_count: int, source: str) -> bool:
    return db.insert_alert("baseline:initial", "baseline", "Low", "Initial baseline collection completed",
                           f"Loaded {victim_count} publicly reported records from {source}. "
                           "Per-victim alerts start from the next collection.")


def activity_alerts(db: Database, as_of: pd.Timestamp | None = None) -> int:
    """Emerging group activity and sector-targeting shifts, using the configured thresholds."""
    df = db.victims_df()
    as_of = as_of or ta.utc_now()
    day = as_of.strftime("%Y-%m-%d")
    created = 0
    window = db.get_int("emerging_window_days")
    emerging = ta.emerging_groups(df, as_of, window, db.get_int("emerging_min_reports"),
                                  db.get_float("emerging_ratio_threshold"))
    for row in emerging[emerging["flagged"]].itertuples():
        sev = row.level or "Medium"
        if db.insert_alert(
            f"emerging:{row.group_name}:{day}", "emerging_activity", sev,
            f"Increased reported activity: {row.group_name}",
            f"{row.recent} reports in the last {window} days vs {row.previous} in the prior {window} days "
            f"(Poisson p={row.p_value}). Flagged for analyst review; this is a statistical indicator, "
            "not confirmation of a campaign.", row.group_name):
            created += 1
    shifts = ta.sector_shift(df, as_of)
    for row in shifts[shifts["flagged"]].itertuples() if len(shifts) else []:
        direction = "increased" if row.change_pp > 0 else "decreased"
        if db.insert_alert(
            f"sector:{row.sector}:{day}", "sector_shift", "Medium",
            f"Sector targeting shift: {row.sector}",
            f"{row.sector} share of classified reports {direction} from {row.previous_share}% to "
            f"{row.recent_share}% ({row.change_pp:+} pp) over the last 30 days.", row.sector):
            created += 1
    return created


def collection_failure_alert(db: Database, log_id: int, endpoint: str, error: str) -> bool:
    return db.insert_alert(f"failure:{log_id}", "collection_failure", "High",
                           f"Collection failed: {endpoint}", error[:500], endpoint)


def stale_feed_alert(db: Database, now: datetime | None = None) -> bool:
    """Alert if the victims feed has not been collected successfully within the threshold."""
    last = db.last_collection("success", "victims")
    if not last or not last.get("finished_at"):
        return False
    now = now or datetime.now(timezone.utc)
    finished = datetime.strptime(last["finished_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    age_h = (now - finished).total_seconds() / 3600
    threshold = db.get_float("stale_threshold_hours")
    if age_h <= threshold:
        return False
    sev = "High" if age_h > 3 * threshold else "Medium"
    return db.insert_alert(f"stale:{last['finished_at']}:{sev}", "stale_feed", sev,
                           "Intelligence feed is stale",
                           f"Last successful victim collection was {age_h:.1f} hours ago "
                           f"(threshold {threshold:g} h). Displayed data may be out of date.", "victims")


def process_collection(db: Database, new_victims: list[dict[str, Any]], new_groups: list[dict[str, Any]],
                       baseline: bool, source: str) -> dict[str, int]:
    """Run post-collection rules. On the very first load only a single baseline alert is raised."""
    out = {"victim_alerts": 0, "group_alerts": 0, "activity_alerts": 0}
    if baseline:
        if new_victims:
            baseline_alert(db, len(new_victims), source)
    else:
        out["victim_alerts"] = new_victim_alerts(db, new_victims)
        out["group_alerts"] = new_group_alerts(db, new_groups)
    out["activity_alerts"] = activity_alerts(db)
    return out


def process_vulnerability_collection(db: Database, events: list[dict[str, Any]]) -> dict[str, int]:
    """Generate deduplicated alerts for KEV additions, critical CVEs, updates, and EPSS shifts."""
    out = {"kev_alerts": 0, "critical_alerts": 0, "update_alerts": 0, "epss_alerts": 0}
    for ev in events:
        cve_id = ev["cve_id"]
        target = " ".join(p for p in (ev.get("vendor"), ev.get("product")) if p)
        target_note = f" ({target})" if target else ""

        if ev.get("kev_added"):
            name_note = f": {ev['kev_name']}" if ev.get("kev_name") else ""
            if db.insert_alert(
                f"kev:{cve_id}",
                "new_kev_entry",
                "High",
                f"New CISA KEV entry: {cve_id}",
                f"{cve_id}{target_note}{name_note} is listed in the CISA Known Exploited Vulnerabilities catalog.",
                cve_id,
            ):
                out["kev_alerts"] += 1

        if ev.get("new_critical"):
            score_note = f" (CVSS {ev['cvss_score']})" if ev.get("cvss_score") is not None else ""
            if db.insert_alert(
                f"critical_cve:{cve_id}",
                "new_critical_cve",
                "High",
                f"New critical vulnerability: {cve_id}",
                f"{cve_id}{target_note} was collected with CRITICAL severity{score_note}. "
                "CVSS measures technical severity, not exploitation probability.",
                cve_id,
            ):
                out["critical_alerts"] += 1

        if ev.get("important_update"):
            mod_tag = ev.get("last_modified_at") or "updated"
            sev_note = f" Current severity: {ev['cvss_severity']}." if ev.get("cvss_severity") else ""
            if db.insert_alert(
                f"vuln_update:{cve_id}:{mod_tag}",
                "vuln_important_update",
                "Medium",
                f"Important vulnerability update: {cve_id}",
                f"{cve_id}{target_note} received a metadata or severity update ({mod_tag}).{sev_note}",
                cve_id,
            ):
                out["update_alerts"] += 1

        if ev.get("epss_changed"):
            date_tag = ev.get("epss_date") or "latest"
            prev_e = ev.get("prev_epss")
            new_e = ev.get("new_epss")
            if db.insert_alert(
                f"epss_change:{cve_id}:{date_tag}",
                "epss_significant_change",
                "Medium",
                f"Significant EPSS change: {cve_id}",
                f"{cve_id}{target_note} EPSS probability shifted from {prev_e:.1%} to {new_e:.1%} "
                f"(date: {date_tag}). EPSS estimates exploitation likelihood and does not prove exploitation.",
                cve_id,
            ):
                out["epss_alerts"] += 1
    return out
