"""Normalizers for CISA KEV, NVD CVE API v2, and FIRST EPSS API vulnerability feeds.

Every normalizer preserves missing values as None (never inventing values or conflating
missing data with zero) and keeps only http(s) advisory links.
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any

from .config import CISA_KEV_SOURCE, FIRST_EPSS_SOURCE, NVD_CVE_SOURCE

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def _clean_text(val: Any, max_len: int = 2000) -> str | None:
    if val is None or isinstance(val, bool):
        return None
    text = re.sub(r"\s+", " ", str(val)).strip()
    return text[:max_len] if text else None


def normalize_cve_id(raw: Any) -> str | None:
    text = _clean_text(raw, 40)
    if not text:
        return None
    upper = text.upper()
    return upper if CVE_RE.match(upper) else None


def _parse_iso_ts(raw: Any) -> str | None:
    text = _clean_text(raw, 64)
    if not text:
        return None
    # Handle YYYY-MM-DD directly
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return f"{text}T00:00:00Z"
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _safe_http_url(raw: Any) -> str | None:
    text = _clean_text(raw, 500)
    if not text:
        return None
    low = text.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return text
    return None


def _nvd_detail_link(cve_id: str) -> dict[str, str]:
    return {"label": "NVD Detail", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}


def normalize_cisa_kev_catalog(payload: Any) -> list[dict[str, Any]]:
    """Normalize CISA Known Exploited Vulnerabilities JSON catalog."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("CISA KEV payload must be an object containing a 'vulnerabilities' list")

    records: list[dict[str, Any]] = []
    for item in payload["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve_id = normalize_cve_id(item.get("cveID"))
        if not cve_id:
            continue

        links: list[dict[str, str]] = [
            {"label": "CISA KEV Catalog", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            _nvd_detail_link(cve_id),
        ]
        notes = _clean_text(item.get("notes"), 2000) or ""
        for found_url in URL_RE.findall(notes):
            clean_url = _safe_http_url(found_url.rstrip(".,;"))
            if clean_url:
                links.append({"label": "CISA KEV Reference", "url": clean_url})

        records.append({
            "cve_id": cve_id,
            "description": _clean_text(item.get("shortDescription")),
            "vendor": _clean_text(item.get("vendorProject"), 200),
            "product": _clean_text(item.get("product"), 200),
            "cvss_score": None,
            "cvss_severity": None,
            "cvss_version": None,
            "published_at": None,
            "last_modified_at": None,
            "kev_status": 1,
            "kev_date_added": _clean_text(item.get("dateAdded"), 32),
            "kev_due_date": _clean_text(item.get("dueDate"), 32),
            "kev_ransomware_use": _clean_text(item.get("knownRansomwareCampaignUse"), 64),
            "kev_name": _clean_text(item.get("vulnerabilityName"), 300),
            "epss_score": None,
            "epss_percentile": None,
            "epss_date": None,
            "affected_versions": [],
            "source_links": links,
            "sources": [CISA_KEV_SOURCE],
        })
    return records


def _extract_nvd_cvss(metrics: Any) -> tuple[float | None, str | None, str | None]:
    if not isinstance(metrics, dict):
        return None, None, None

    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        # Prefer Primary metric entry when available.
        chosen = next((e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"), entries[0])
        if not isinstance(chosen, dict):
            continue
        cvss_data = chosen.get("cvssData") or {}
        score = _safe_float(cvss_data.get("baseScore"))
        severity = _clean_text(chosen.get("baseSeverity") or cvss_data.get("baseSeverity"), 32)
        if severity:
            severity = severity.upper()
        version = _clean_text(cvss_data.get("version"), 16)
        if score is not None or severity is not None:
            return score, severity, version
    return None, None, None


def _extract_nvd_vendor_product(configurations: Any) -> tuple[str | None, str | None, list[str]]:
    if not isinstance(configurations, list):
        return None, None, []
    first_vendor: str | None = None
    first_product: str | None = None
    versions: list[str] = []

    for cfg in configurations:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict):
                    continue
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                # cpe:2.3:<part>:<vendor>:<product>:<version>:...
                if len(parts) >= 5 and parts[0] == "cpe":
                    vendor = _clean_text(parts[3].replace("_", " "), 200) if parts[3] not in ("*", "-") else None
                    product = _clean_text(parts[4].replace("_", " "), 200) if parts[4] not in ("*", "-") else None
                    if first_vendor is None and vendor:
                        first_vendor = vendor
                    if first_product is None and product:
                        first_product = product

                    exact_ver = parts[5] if len(parts) >= 6 and parts[5] not in ("*", "-") else None
                    bounds: list[str] = []
                    if match.get("versionStartIncluding"):
                        bounds.append(f">={match['versionStartIncluding']}")
                    if match.get("versionStartExcluding"):
                        bounds.append(f">{match['versionStartExcluding']}")
                    if match.get("versionEndIncluding"):
                        bounds.append(f"<={match['versionEndIncluding']}")
                    if match.get("versionEndExcluding"):
                        bounds.append(f"<{match['versionEndExcluding']}")

                    label_prefix = " ".join(p for p in (vendor, product) if p)
                    ver_str = " and ".join(bounds) if bounds else exact_ver
                    if ver_str:
                        entry = f"{label_prefix}: {ver_str}" if label_prefix else ver_str
                        if entry not in versions:
                            versions.append(entry)
    return first_vendor, first_product, versions[:25]


def normalize_nvd_cve_response(payload: Any) -> tuple[list[dict[str, Any]], int]:
    """Normalize NVD CVE API v2 response. Returns (records, total_results)."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("NVD CVE payload must be an object containing a 'vulnerabilities' list")

    total_results = int(payload.get("totalResults") or len(payload["vulnerabilities"]))
    records: list[dict[str, Any]] = []

    for wrapper in payload["vulnerabilities"]:
        if not isinstance(wrapper, dict):
            continue
        cve = wrapper.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = normalize_cve_id(cve.get("id"))
        if not cve_id:
            continue

        descriptions = cve.get("descriptions") or []
        desc = None
        for d in descriptions:
            if isinstance(d, dict) and str(d.get("lang", "")).lower() == "en":
                desc = _clean_text(d.get("value"))
                if desc:
                    break
        if desc is None:
            for d in descriptions:
                if isinstance(d, dict):
                    desc = _clean_text(d.get("value"))
                    if desc:
                        break

        score, severity, version = _extract_nvd_cvss(cve.get("metrics"))
        vendor, product, versions = _extract_nvd_vendor_product(cve.get("configurations"))

        links: list[dict[str, str]] = [_nvd_detail_link(cve_id)]
        for ref in (cve.get("references") or [])[:10]:
            if not isinstance(ref, dict):
                continue
            url = _safe_http_url(ref.get("url"))
            if url:
                label = _clean_text(ref.get("source"), 60) or "Advisory"
                links.append({"label": label, "url": url})

        records.append({
            "cve_id": cve_id,
            "description": desc,
            "vendor": vendor,
            "product": product,
            "cvss_score": score,
            "cvss_severity": severity,
            "cvss_version": version,
            "published_at": _parse_iso_ts(cve.get("published")),
            "last_modified_at": _parse_iso_ts(cve.get("lastModified")),
            "kev_status": 0,
            "kev_date_added": None,
            "kev_due_date": None,
            "kev_ransomware_use": None,
            "kev_name": None,
            "epss_score": None,
            "epss_percentile": None,
            "epss_date": None,
            "affected_versions": versions,
            "source_links": links,
            "sources": [NVD_CVE_SOURCE],
        })
    return records, total_results


def normalize_first_epss_response(payload: Any) -> list[dict[str, Any]]:
    """Normalize FIRST EPSS API response."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ValueError("FIRST EPSS payload must be an object containing a 'data' list")

    records: list[dict[str, Any]] = []
    for item in payload["data"]:
        if not isinstance(item, dict):
            continue
        cve_id = normalize_cve_id(item.get("cve"))
        if not cve_id:
            continue
        epss = _safe_float(item.get("epss"))
        pct = _safe_float(item.get("percentile"))
        date_str = _clean_text(item.get("date"), 32)
        records.append({
            "cve_id": cve_id,
            "epss_score": epss,
            "epss_percentile": pct,
            "epss_date": date_str,
            "source_links": [
                {"label": "FIRST EPSS", "url": f"https://api.first.org/data/v1/epss?cve={cve_id}"},
            ],
            "sources": [FIRST_EPSS_SOURCE],
        })
    return records


def _is_present(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, float) and math.isnan(val):
        return False
    return str(val).strip() != ""


def data_completeness(row: dict[str, Any]) -> tuple[int, int, list[str]]:
    """Count present core intelligence fields without inventing missing values.

    Returns (present_count, total_count, missing_field_labels).
    """
    checks = [
        ("Description", _is_present(row.get("description"))),
        ("Vendor/Product", _is_present(row.get("vendor")) or _is_present(row.get("product"))),
        ("CVSS", _is_present(row.get("cvss_score"))),
        ("Published date", _is_present(row.get("published_at"))),
        ("EPSS", _is_present(row.get("epss_score"))),
    ]
    missing = [label for label, ok in checks if not ok]
    return len(checks) - len(missing), len(checks), missing


def explain_vulnerability_importance(row: dict[str, Any]) -> list[str]:
    """Build factual, evidence-based notes explaining why a vulnerability matters."""
    notes: list[str] = []
    if row.get("kev_status") == 1:
        rw = _is_present(row.get("kev_ransomware_use")) and str(row.get("kev_ransomware_use")).lower() == "known"
        if rw:
            notes.append("Listed in CISA KEV with known ransomware campaign association — prioritize patching or mitigation.")
        else:
            notes.append("Listed in CISA KEV (confirmed active exploitation observed by CISA).")

    sev = str(row.get("cvss_severity") or "").upper()
    if sev in ("CRITICAL", "HIGH") and _is_present(row.get("cvss_score")):
        notes.append(f"Technical severity is {sev} (CVSS {float(row['cvss_score']):.1f}); CVSS reflects impact/exploitability mechanics, not active exploitation.")

    if _is_present(row.get("epss_score")):
        epss_val = float(row["epss_score"])
        if epss_val >= 0.50:
            notes.append(f"Elevated FIRST EPSS score ({epss_val:.1%}), indicating high estimated 30-day exploitation probability (not proof of exploitation).")
        elif epss_val >= 0.10:
            notes.append(f"Moderate FIRST EPSS score ({epss_val:.1%}) compared with typical CVEs.")

    if not notes:
        notes.append("No CISA KEV listing, Critical/High CVSS, or elevated EPSS signal is currently present; review vendor advisories for local exposure.")
    return notes
