"""Validation and normalisation of raw API payloads into RansomWatch records."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import pandas as pd

UNCLASSIFIED = "Not Classified"
UNKNOWN_GROUP = "Unknown"
_UNCLASSIFIED_VALUES = {"", "not found", "not classified", "unknown", "n/a", "na", "none", "null", "-"}


class ValidationError(ValueError):
    """Raised when an API payload does not have the expected shape."""


def _first(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = data.get(key)
        if value is not None and value != "" and value != []:
            return value
    return None


def clean_text(value: Any, max_len: int = 2000) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = re.sub(r"\s+", " ", str(value)).strip()
    return text[:max_len] if text else None


def slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-") or "unknown"


def parse_datetime(value: Any) -> str | None:
    """Parse many date formats into 'YYYY-MM-DDTHH:MM:SSZ' (UTC); None if unparseable."""
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)):
            unit = "ms" if value > 1e11 else "s"
            ts = pd.to_datetime(value, unit=unit, utc=True)
        else:
            ts = pd.to_datetime(str(value).strip(), utc=True)
    except (ValueError, TypeError, OverflowError):
        return None
    if pd.isna(ts):
        return None
    return ts.to_pydatetime().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_country(value: Any) -> str | None:
    text = clean_text(value, 60)
    if not text or text.casefold() in _UNCLASSIFIED_VALUES:
        return None
    return text.upper() if len(text) <= 3 else text.title()


def normalize_sector(value: Any) -> str:
    text = clean_text(value, 120)
    if not text or text.casefold() in _UNCLASSIFIED_VALUES:
        return UNCLASSIFIED
    return text


def extract_list(payload: Any, endpoint: str, keys: tuple[str, ...] = ()) -> list[Any]:
    """Return the record list from a payload, accepting a bare list or a dict wrapping one."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in (*keys, "data", "items", "results"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise ValidationError(f"Unexpected response shape for {endpoint}: expected a JSON list")


def validate_stats(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("Unexpected response shape for stats: expected a JSON object")
    known = {"totalVictims", "totalGroups", "totalAttacks", "countriesHit", "lastUpdate"}
    if not known & payload.keys():
        raise ValidationError("Stats response contains none of the documented fields")
    return {k: payload[k] for k in (*known, "source") if k in payload}


def normalize_victim(raw: Any, source: str) -> dict[str, Any] | None:
    """Return a victim record or None when the entry has no usable victim name."""
    if not isinstance(raw, dict):
        return None
    name = clean_text(_first(raw, ("victim", "victim_name", "name", "post_title")), 300)
    if not name:
        return None
    group = clean_text(_first(raw, ("group", "group_name", "gang")), 120) or UNKNOWN_GROUP
    discovered = parse_datetime(_first(raw, ("discovered", "published", "discovered_at", "date")))
    return {
        "name": name,
        "group_name": group,
        "group_slug": slugify(group),
        "country": normalize_country(_first(raw, ("country", "country_code"))),
        "sector": normalize_sector(_first(raw, ("sector", "activity", "industry"))),
        "discovered_at": discovered,
        "attack_date": parse_datetime(_first(raw, ("attackdate", "attack_date"))),
        "website": clean_text(_first(raw, ("website", "domain")), 300),
        "description": clean_text(raw.get("description"), 1000),
        "source": source,
    }


def normalize_group(raw: Any, source: str) -> dict[str, Any] | None:
    """Return a group record. Leak-site addresses are deliberately NOT stored (counts only)."""
    if not isinstance(raw, dict):
        return None
    name = clean_text(_first(raw, ("name", "group", "group_name")), 120)
    if not name:
        return None
    locations = raw.get("locations") if isinstance(raw.get("locations"), list) else []
    online = sum(1 for loc in locations if isinstance(loc, dict) and loc.get("available") is True)
    profile = raw.get("profile") if isinstance(raw.get("profile"), list) else []
    links = [str(p) for p in profile if isinstance(p, str) and p.startswith(("http://", "https://"))]
    description = clean_text(raw.get("description") or (raw.get("meta") if isinstance(raw.get("meta"), str) else None), 1500)
    return {
        "slug": slugify(name),
        "name": name,
        "description": description,
        "leak_site_count": len(locations),
        "leak_site_online_count": online,
        "profile_links": links,
        "source": source,
    }


def normalize_news(raw: Any, source: str) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    title = clean_text(raw.get("title"), 400)
    link = clean_text(raw.get("link"), 1000)
    if not title or not link or not link.startswith(("http://", "https://")):
        return None
    return {
        "title": title,
        "link": link,
        "published_at": parse_datetime(_first(raw, ("pubDate", "published", "date"))),
        "publisher": clean_text(raw.get("source"), 120),
        "source": source,
    }
