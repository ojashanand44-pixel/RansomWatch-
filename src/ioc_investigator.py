"""IP & Domain Investigation engine for RansomWatch 2.0.

Performs defensive, evidence-based enrichment on public IP addresses and domains:
- Strict indicator validation (blocks private/loopback/link-local/reserved IPs)
- DNS resolution / reverse PTR
- Public RDAP (WHOIS/registration) and IP geolocation/ASN lookup
- Optional API-key integrations: VirusTotal v3, AbuseIPDB v2, AlienVault OTX v1

API keys are read only from environment variables (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY,
OTX_API_KEY) or an explicit mapping, and are never logged or included in outputs.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
from datetime import datetime, timezone
from typing import Any, Callable

import requests

from .config import USER_AGENT
from .database import Database
from .website_scanner import BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES, is_public_ip

log = logging.getLogger("ransomwatch.ioc_investigator")

DEFAULT_TIMEOUT = 8.0
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


class IndicatorValidationError(ValueError):
    """Raised when an IP address or domain fails format or safety validation."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_indicator(raw: str) -> tuple[str, str]:
    """Validate and normalize an IP address or domain name.

    Returns (normalized_indicator, indicator_type) where indicator_type is 'ip' or 'domain'.
    Raises IndicatorValidationError for malformed inputs or non-public IP/local hostnames.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise IndicatorValidationError("Enter an IPv4/IPv6 address or domain name (e.g., 8.8.8.8 or example.com).")

    cleaned = raw.strip().rstrip(".")
    if "://" in cleaned or "/" in cleaned or any(ch.isspace() for ch in cleaned):
        raise IndicatorValidationError("Enter a bare IP address or domain name without http://, paths, or spaces.")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_public_ip(str(ip_obj)):
            raise IndicatorValidationError(
                f"External investigation is blocked for non-public IP address '{ip_obj}'."
            )
        return str(ip_obj), "ip"

    lower = cleaned.lower()
    if lower in BLOCKED_HOSTNAMES or any(lower.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise IndicatorValidationError(f"Investigation is blocked for local or internal hostname '{cleaned}'.")

    if not DOMAIN_RE.match(lower):
        raise IndicatorValidationError(f"'{cleaned}' is not a valid public IP address or domain name.")

    return lower, "domain"


def configured_api_keys(override: dict[str, str] | None = None) -> dict[str, str]:
    """Return configured threat-intel API keys from env or override (never expose values in UI/logs)."""
    src = override or {}
    return {
        "virustotal": (src.get("virustotal") or os.environ.get("VIRUSTOTAL_API_KEY", "")).strip(),
        "abuseipdb": (src.get("abuseipdb") or os.environ.get("ABUSEIPDB_API_KEY", "")).strip(),
        "otx": (src.get("otx") or os.environ.get("OTX_API_KEY", "")).strip(),
    }


def _safe_get_json(
    session: Any,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[dict[str, Any] | None, str | None]:
    merged_headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    try:
        resp = session.get(url, headers=merged_headers, params=params, timeout=timeout)
    except requests.exceptions.Timeout:
        return None, f"Request timed out after {timeout:.0f}s."
    except requests.RequestException as exc:
        return None, f"Network error: {exc.__class__.__name__}"

    if resp.status_code == 200:
        try:
            data = resp.json()
            return (data if isinstance(data, dict) else {"data": data}), None
        except ValueError:
            return None, "Invalid JSON response."
    if resp.status_code == 429:
        return None, "Rate limit exceeded (HTTP 429)."
    if resp.status_code in (401, 403):
        return None, f"Authentication failed or unauthorized (HTTP {resp.status_code})."
    return None, f"HTTP {resp.status_code}"


def _lookup_dns(
    indicator: str,
    ind_type: str,
    dns_resolver: Callable[..., list[Any]] | None = None,
    ptr_resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None,
) -> dict[str, Any]:
    if ind_type == "ip":
        lookup_ptr = ptr_resolver or socket.gethostbyaddr
        try:
            host, aliases, _ = lookup_ptr(indicator)
            return {"ptr": host, "aliases": aliases}
        except OSError:
            return {"ptr": None, "aliases": []}

    lookup = dns_resolver or socket.getaddrinfo
    ipv4: list[str] = []
    ipv6: list[str] = []
    try:
        for family, _, _, _, sockaddr in lookup(indicator, None, type=socket.SOCK_STREAM):
            ip_str = sockaddr[0].split("%", 1)[0]
            if family == socket.AF_INET and ip_str not in ipv4:
                ipv4.append(ip_str)
            elif family == socket.AF_INET6 and ip_str not in ipv6:
                ipv6.append(ip_str)
    except OSError as exc:
        return {"ipv4": [], "ipv6": [], "error": str(exc)}
    return {"ipv4": ipv4, "ipv6": ipv6}


def _query_rdap(session: Any, indicator: str, ind_type: str, timeout: float) -> tuple[dict[str, Any], dict[str, Any]]:
    url = f"https://rdap.org/{'ip' if ind_type == 'ip' else 'domain'}/{indicator}"
    data, err = _safe_get_json(session, url, timeout=timeout)
    if err or not data:
        return {}, {
            "source": "RDAP",
            "status": "unavailable",
            "summary": err or "No RDAP data returned.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": url,
        }

    events = {e.get("eventAction"): e.get("eventDate") for e in (data.get("events") or []) if isinstance(e, dict)}
    registrar = None
    for ent in data.get("entities") or []:
        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray") or []
            if len(vcard) == 2 and isinstance(vcard[1], list):
                for entry in vcard[1]:
                    if isinstance(entry, list) and entry[0] == "fn" and len(entry) >= 4:
                        registrar = str(entry[3])
                        break

    whois_info = {
        "name": data.get("name") or data.get("ldhName"),
        "handle": data.get("handle"),
        "country": data.get("country"),
        "registrar": registrar,
        "registered": events.get("registration"),
        "last_changed": events.get("last changed"),
        "expiration": events.get("expiration"),
    }
    summary_parts = [f"{k}={v}" for k, v in whois_info.items() if v]
    return whois_info, {
        "source": "RDAP",
        "status": "ok",
        "summary": ", ".join(summary_parts[:5]) if summary_parts else "RDAP record retrieved.",
        "malicious_count": 0,
        "suspicious_count": 0,
        "url": url,
    }


def _query_geo(session: Any, ip_addr: str, timeout: float) -> tuple[dict[str, Any], dict[str, Any]]:
    url = f"https://ipwho.is/{ip_addr}"
    data, err = _safe_get_json(session, url, timeout=timeout)
    if err or not data or data.get("success") is False:
        reason = err or (data.get("message") if isinstance(data, dict) else None) or "Geolocation unavailable."
        return {}, {
            "source": "IPWhois Geolocation",
            "status": "unavailable",
            "summary": reason,
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": url,
        }
    conn = data.get("connection") or {}
    geo = {
        "country": data.get("country"),
        "country_code": data.get("country_code"),
        "region": data.get("region"),
        "city": data.get("city"),
        "asn": conn.get("asn"),
        "org": conn.get("org") or conn.get("isp"),
    }
    parts = [p for p in [geo["country"], geo["city"], f"AS{geo['asn']}" if geo["asn"] else None, geo["org"]] if p]
    return geo, {
        "source": "IPWhois Geolocation",
        "status": "ok",
        "summary": " · ".join(str(p) for p in parts) if parts else "Geolocation retrieved.",
        "malicious_count": 0,
        "suspicious_count": 0,
        "url": url,
    }


def _query_virustotal(session: Any, indicator: str, ind_type: str, api_key: str, timeout: float) -> dict[str, Any]:
    if not api_key:
        return {
            "source": "VirusTotal",
            "status": "not_configured",
            "summary": "Set VIRUSTOTAL_API_KEY to enable VirusTotal reputation lookups.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": "",
        }
    kind = "ip_addresses" if ind_type == "ip" else "domains"
    url = f"https://www.virustotal.com/api/v3/{kind}/{indicator}"
    gui_url = f"https://www.virustotal.com/gui/{'ip-address' if ind_type == 'ip' else 'domain'}/{indicator}"
    data, err = _safe_get_json(session, url, headers={"x-apikey": api_key}, timeout=timeout)
    if err or not data:
        return {
            "source": "VirusTotal",
            "status": "error",
            "summary": err or "VirusTotal lookup failed.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": gui_url,
        }
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious") or 0)
    susp = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    return {
        "source": "VirusTotal",
        "status": "ok",
        "summary": f"malicious={mal}, suspicious={susp}, harmless={harmless}",
        "malicious_count": mal,
        "suspicious_count": susp,
        "harmless_count": harmless,
        "url": gui_url,
    }


def _query_abuseipdb(session: Any, ip_addr: str, api_key: str, timeout: float) -> dict[str, Any]:
    if not api_key:
        return {
            "source": "AbuseIPDB",
            "status": "not_configured",
            "summary": "Set ABUSEIPDB_API_KEY to enable AbuseIPDB abuse report checks.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": "",
        }
    url = "https://api.abuseipdb.com/api/v2/check"
    gui_url = f"https://www.abuseipdb.com/check/{ip_addr}"
    data, err = _safe_get_json(
        session,
        url,
        headers={"Key": api_key},
        params={"ipAddress": ip_addr, "maxAgeInDays": 90},
        timeout=timeout,
    )
    if err or not data:
        return {
            "source": "AbuseIPDB",
            "status": "error",
            "summary": err or "AbuseIPDB lookup failed.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": gui_url,
        }
    d = data.get("data") or {}
    score = int(d.get("abuseConfidenceScore") or 0)
    reports = int(d.get("totalReports") or 0)
    return {
        "source": "AbuseIPDB",
        "status": "ok",
        "summary": f"abuseConfidenceScore={score}%, totalReports={reports}, ISP={d.get('isp') or 'unknown'}",
        "malicious_count": 1 if score >= 50 and reports >= 3 else 0,
        "suspicious_count": 1 if 15 <= score < 50 or (0 < reports < 3) else 0,
        "abuse_score": score,
        "total_reports": reports,
        "url": gui_url,
    }


def _query_otx(session: Any, indicator: str, ind_type: str, api_key: str, timeout: float) -> dict[str, Any]:
    kind = "IPv4" if ind_type == "ip" else "domain"
    if ind_type == "ip" and ":" in indicator:
        kind = "IPv6"
    url = f"https://otx.alienvault.com/api/v1/indicators/{kind}/{indicator}/general"
    gui_url = f"https://otx.alienvault.com/indicator/{'ip' if ind_type == 'ip' else 'domain'}/{indicator}"
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    data, err = _safe_get_json(session, url, headers=headers, timeout=timeout)
    if err or not data:
        return {
            "source": "AlienVault OTX",
            "status": "error",
            "summary": err or "OTX lookup failed.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "url": gui_url,
        }
    pulse_info = data.get("pulse_info") or {}
    pulses = int(pulse_info.get("count") or 0)
    return {
        "source": "AlienVault OTX",
        "status": "ok",
        "summary": f"pulses={pulses}",
        "malicious_count": 1 if pulses >= 3 else 0,
        "suspicious_count": 1 if 1 <= pulses < 3 else 0,
        "pulse_count": pulses,
        "url": gui_url,
    }


def _assess_risk(evidence: list[dict[str, Any]]) -> tuple[str, str, str]:
    """Compute risk_level, confidence, and summary from multi-source evidence.

    Never labels an indicator High risk / malicious based on a single inconclusive result.
    """
    rep_sources = [e for e in evidence if e["source"] in ("VirusTotal", "AbuseIPDB", "AlienVault OTX") and e["status"] == "ok"]
    if not rep_sources:
        return (
            "Unknown",
            "Low",
            "No threat-reputation sources returned data. Risk cannot be determined from DNS/RDAP alone.",
        )

    strong_sources = 0
    weak_sources = 0
    for e in rep_sources:
        if e["source"] == "VirusTotal":
            mal = int(e.get("malicious_count") or 0)
            susp = int(e.get("suspicious_count") or 0)
            if mal >= 3:
                strong_sources += 1
            elif mal >= 1 or susp >= 2:
                weak_sources += 1
        else:
            if int(e.get("malicious_count") or 0) > 0:
                strong_sources += 1
            elif int(e.get("suspicious_count") or 0) > 0:
                weak_sources += 1

    if strong_sources >= 2:
        return (
            "High",
            "High",
            f"Multiple independent reputation sources ({strong_sources} of {len(rep_sources)}) reported malicious activity.",
        )
    if strong_sources == 1:
        conf = "Medium" if len(rep_sources) >= 2 else "Low"
        return (
            "Medium",
            conf,
            "One reputation source reported strong malicious/abuse signals; corroborate before taking blocking action.",
        )
    if weak_sources >= 1:
        return (
            "Medium" if weak_sources >= 2 else "Low",
            "Low",
            "Low-confidence or single-source suspicious signals observed; treat as inconclusive.",
        )
    conf = "High" if len(rep_sources) >= 2 else "Medium"
    return (
        "Low",
        conf,
        f"No malicious or abuse detections across {len(rep_sources)} queried reputation source(s).",
    )


def _build_recommendations(ind_type: str, risk_level: str, rep_count: int) -> list[str]:
    recs: list[str] = []
    if risk_level == "High":
        recs.append("Search firewall, proxy, and DNS logs for any historical connections to this indicator.")
        recs.append("Verify whether any internal host communicated with it; isolate affected endpoints if unauthorized.")
        recs.append("Block the indicator at perimeter controls only after confirming it is not a legitimate business service.")
    elif risk_level == "Medium":
        recs.append("Corroborate with internal telemetry (DNS, proxy, EDR) before blocking.")
        recs.append("Monitor for repeated connections or lateral movement from hosts contacting this indicator.")
    else:
        recs.append("Keep standard monitoring in place; no immediate blocking is warranted from current evidence.")

    if rep_count == 0:
        recs.append("Configure VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or OTX_API_KEY in your environment for reputation checks.")
    if ind_type == "domain":
        recs.append("Check resolved IP addresses and recent DNS query logs for unexpected domain resolution.")
    return recs


def investigate_indicator(
    raw_indicator: str,
    *,
    db: Database | None = None,
    session: Any | None = None,
    api_keys: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    dns_resolver: Callable[..., list[Any]] | None = None,
    ptr_resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None,
) -> dict[str, Any]:
    """Investigate a public IP address or domain and optionally persist to SQLite."""
    indicator, ind_type = classify_indicator(raw_indicator)
    http = session or requests.Session()
    keys = configured_api_keys(api_keys)

    dns_info = _lookup_dns(indicator, ind_type, dns_resolver=dns_resolver, ptr_resolver=ptr_resolver)
    whois_info, rdap_ev = _query_rdap(http, indicator, ind_type, timeout)

    evidence: list[dict[str, Any]] = [rdap_ev]
    geo_info: dict[str, Any] = {}
    if ind_type == "ip":
        geo_info, geo_ev = _query_geo(http, indicator, timeout)
        evidence.append(geo_ev)

    evidence.append(_query_virustotal(http, indicator, ind_type, keys["virustotal"], timeout))
    if ind_type == "ip":
        evidence.append(_query_abuseipdb(http, indicator, keys["abuseipdb"], timeout))
    evidence.append(_query_otx(http, indicator, ind_type, keys["otx"], timeout))

    risk_level, confidence, summary = _assess_risk(evidence)
    rep_ok_count = sum(
        1 for e in evidence if e["source"] in ("VirusTotal", "AbuseIPDB", "AlienVault OTX") and e["status"] == "ok"
    )
    recommendations = _build_recommendations(ind_type, risk_level, rep_ok_count)
    sources_used = [e["source"] for e in evidence if e["status"] == "ok"]
    created_at = _utc_now_iso()

    result: dict[str, Any] = {
        "indicator": indicator,
        "indicator_type": ind_type,
        "risk_level": risk_level,
        "confidence": confidence,
        "summary": summary,
        "evidence": [
            {
                **ev,
                "provenance": "LIVE SOURCE" if ev.get("status") == "ok" else "SOURCE UNAVAILABLE",
            }
            for ev in evidence
        ],
        "dns": dns_info,
        "geo": geo_info,
        "whois": whois_info,
        "recommendations": recommendations,
        "sources_used": sources_used,
        "created_at": created_at,
    }
    if db is not None:
        result["id"] = db.insert_investigation(result, now=created_at)
    return result
