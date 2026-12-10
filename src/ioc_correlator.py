"""Evidence-based IOC Correlation Engine for RansomWatch 2.0.

Connects IPs, domains, CVEs, ransomware groups, reported victims, threat news,
PCAP captures, and alerts strictly from supporting evidence stored in SQLite.
Never invents relationships and clearly distinguishes empty/uncollected data
from non-matching queries or database errors.
"""
from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlparse

from .database import Database

log = logging.getLogger("ransomwatch.ioc_correlator")


def _domain_from_url_or_host(raw: Any) -> str | None:
    if raw is None or not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    if "://" in s:
        host = urlparse(s).hostname
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    return host.rstrip(".") if host else None


def _normalize_query(raw: str) -> tuple[str, str]:
    """Return (cleaned_query, normalized_lookup_token)."""
    q = (raw or "").strip()
    if not q:
        return "", ""
    if "://" in q:
        host = _domain_from_url_or_host(q)
        if host:
            return q, host
    return q, q.rstrip(".").casefold()


def _rel(
    source_entity: str,
    source_type: str,
    relation: str,
    target_entity: str,
    target_type: str,
    evidence_source: str,
    evidence: str,
    timestamp: str | None = None,
    confidence: str | None = None,
) -> dict[str, Any]:
    return {
        "source_entity": source_entity,
        "source_type": source_type,
        "relation": relation,
        "target_entity": target_entity,
        "target_type": target_type,
        "evidence_source": evidence_source,
        "evidence": evidence,
        "timestamp": timestamp or "unknown",
        "confidence": confidence or "n/a",
    }


def correlate_query(db: Database, query: str) -> dict[str, Any]:
    """Find evidence-backed relationships matching an IP, domain, CVE, vendor, group, or victim."""
    q, q_low = _normalize_query(query)
    if not q:
        return {
            "query": "",
            "status": "invalid_input",
            "status_message": "Enter an IP address, domain, CVE ID, vendor, ransomware group, or victim name.",
            "source_coverage": {},
            "relationships": [],
            "matched_entities": {},
        }

    try:
        inv_df = db.investigations_df(limit=500)
        pcap_df = db.pcap_analyses_df(limit=200)
        vuln_df = db.vulnerabilities_df()
        victims_df = db.victims_df()
        groups_df = db.groups_df()
        news_df = db.news_df(limit=200)
        alerts_df = db.alerts_df()
    except Exception as exc:
        log.exception("Database error during IOC correlation for %s", q)
        return {
            "query": q,
            "status": "error",
            "status_message": f"Database error while querying local intelligence tables: {exc}",
            "source_coverage": {},
            "relationships": [],
            "matched_entities": {},
        }

    coverage = {
        "victims": len(victims_df),
        "ransomware_groups": len(groups_df),
        "vulnerabilities": len(vuln_df),
        "investigations": len(inv_df),
        "pcap_analyses": len(pcap_df),
        "threat_news": len(news_df),
        "alerts": len(alerts_df),
    }

    if sum(coverage.values()) == 0:
        return {
            "query": q,
            "status": "data_not_collected",
            "status_message": (
                "No local intelligence data has been collected yet (all tables are empty). "
                "Use 'Collect now' in the sidebar, 'Sync vulnerabilities', or run an IP/Domain/PCAP investigation first."
            ),
            "source_coverage": coverage,
            "relationships": [],
            "matched_entities": {
                "investigations": [], "pcap_analyses": [], "vulnerabilities": [],
                "victims": [], "groups": [], "news": [], "alerts": [],
            },
        }

    relationships: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def add_rel(item: dict[str, Any]) -> None:
        key = (item["source_entity"], item["relation"], item["target_entity"], item["evidence_source"])
        if key not in seen_keys:
            seen_keys.add(key)
            relationships.append(item)

    related_ips: set[str] = set()
    related_domains: set[str] = set()
    related_cves: set[str] = set()
    related_groups: set[str] = set()
    related_victims: set[str] = set()

    if re.fullmatch(r"CVE-\d{4}-\d{4,}", q_low, re.IGNORECASE):
        related_cves.add(q_low.upper())
    elif re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+", q_low):
        related_ips.add(q_low)
    elif "." in q_low and " " not in q_low:
        related_domains.add(q_low)

    # 1. Investigations (IPs <-> Domains via DNS, plus investigation risk findings)
    matched_investigations: list[dict[str, Any]] = []
    if not inv_df.empty:
        for _, r in inv_df.iterrows():
            ind = str(r["indicator"])
            ind_low = ind.casefold()
            dns = r["dns_json"] or {}
            ips_in_dns = [str(x) for x in [*dns.get("ipv4", []), *dns.get("ipv6", [])]]
            ptr = str(dns.get("ptr") or "").casefold()

            hit = (
                q_low in ind_low
                or any(q_low == ip.casefold() for ip in ips_in_dns)
                or (ptr and q_low in ptr)
            )
            if hit:
                matched_investigations.append(r.to_dict())
                if r["indicator_type"] == "ip":
                    related_ips.add(ind)
                else:
                    related_domains.add(ind_low)
                for ip in ips_in_dns:
                    related_ips.add(ip)
                    add_rel(_rel(
                        ind, "Domain", "resolves_to", ip, "IP",
                        "DNS Resolution",
                        f"Domain {ind} resolved to {ip} during investigation.",
                        timestamp=str(r["created_at"]),
                        confidence="High",
                    ))
                if dns.get("ptr"):
                    related_domains.add(ptr)
                    add_rel(_rel(
                        ind, "IP", "reverse_ptr", str(dns["ptr"]), "Domain",
                        "Reverse DNS (PTR)",
                        f"IP {ind} has PTR record {dns['ptr']}.",
                        timestamp=str(r["created_at"]),
                        confidence="High",
                    ))
                add_rel(_rel(
                    ind, r["indicator_type"].upper(), "assessed_risk", f"{r['risk_level']} ({r['confidence']} conf.)", "Assessment",
                    ", ".join(r["sources_used"] or ["IOC Investigation"]),
                    str(r["summary"]),
                    timestamp=str(r["created_at"]),
                    confidence=str(r["confidence"]),
                ))

    # 2. PCAP analyses (IPs, DNS domains, suspicious ports, connections)
    matched_pcaps: list[dict[str, Any]] = []
    if not pcap_df.empty:
        for _, r in pcap_df.iterrows():
            fname = str(r["filename"])
            ips = [str(x) for x in (r["unique_ips_json"] or [])]
            dns_doms = [str(d.get("domain", "")).casefold() for d in (r["dns_queries_json"] or []) if isinstance(d, dict)]
            conns = r["connections_json"] or []

            matched_ips = [ip for ip in ips if q_low == ip.casefold() or ip in related_ips]
            matched_doms = [d for d in dns_doms if q_low in d or d in related_domains]
            if matched_ips or matched_doms or q_low in fname.casefold():
                matched_pcaps.append(r.to_dict())
                for ip in matched_ips:
                    related_ips.add(ip)
                    add_rel(_rel(
                        ip, "IP", "observed_in_pcap", fname, "PCAP",
                        "PCAP Traffic Analysis",
                        f"IP {ip} appeared in packet capture '{fname}' ({r['packet_count']} packets).",
                        timestamp=str(r["created_at"]),
                        confidence="High",
                    ))
                for dom in matched_doms:
                    related_domains.add(dom)
                    add_rel(_rel(
                        dom, "Domain", "queried_in_pcap", fname, "PCAP",
                        "PCAP DNS Extraction",
                        f"DNS query for '{dom}' observed in '{fname}'.",
                        timestamp=str(r["created_at"]),
                        confidence="High",
                    ))
                for fnd in (r["findings_json"] or []):
                    if isinstance(fnd, dict) and any(
                        tok.casefold() in str(fnd.get("indicator", "")).casefold()
                        or tok.casefold() in str(fnd.get("details", "")).casefold()
                        for tok in [q_low, *matched_ips, *matched_doms] if tok
                    ):
                        add_rel(_rel(
                            str(fnd.get("indicator") or fname), "Network Finding", "flagged_in_pcap",
                            fname, "PCAP",
                            f"PCAP ({fnd.get('category', 'Pattern')})",
                            str(fnd.get("details") or ""),
                            timestamp=str(r["created_at"]),
                            confidence="Medium",
                        ))
                for c in conns[:100]:
                    if isinstance(c, dict) and c.get("dst_ip") in matched_ips and c.get("src_ip"):
                        add_rel(_rel(
                            str(c["src_ip"]), "IP", f"connected_to ({c.get('protocol')}/{c.get('dst_port')})",
                            str(c["dst_ip"]), "IP",
                            f"PCAP ({fname})",
                            f"{c['packets']} packet(s), {c['bytes']} bytes to port {c.get('dst_port')}.",
                            timestamp=str(r["created_at"]),
                            confidence="High",
                        ))

    # 3. Reported Victims & Ransomware Groups
    matched_victims: list[dict[str, Any]] = []
    if not victims_df.empty:
        for _, r in victims_df.iterrows():
            v_name = str(r["name"])
            grp = str(r["group_name"])
            site_dom = _domain_from_url_or_host(r["website"])
            desc = str(r["description"] or "")
            hit = (
                q_low in v_name.casefold()
                or q_low in grp.casefold()
                or (site_dom and (q_low in site_dom or site_dom in related_domains))
                or any(dom in desc.casefold() for dom in related_domains if len(dom) >= 4)
            )
            if hit:
                matched_victims.append(r.to_dict())
                related_victims.add(v_name)
                related_groups.add(grp)
                add_rel(_rel(
                    v_name, "Victim", "claimed_by", grp, "Ransomware Group",
                    str(r["source"]),
                    f"{grp} publicly claimed {v_name} (discovered: {r['discovered_at'] or 'unknown'}).",
                    timestamp=str(r["discovered_at"] or r["first_seen_at"]),
                    confidence="Medium",  # Publicly reported claim, not independently verified breach
                ))
                if site_dom:
                    related_domains.add(site_dom)
                    add_rel(_rel(
                        v_name, "Victim", "reported_website", site_dom, "Domain",
                        str(r["source"]),
                        f"Reported victim record lists website '{site_dom}'.",
                        timestamp=str(r["discovered_at"] or r["first_seen_at"]),
                        confidence="Medium",
                    ))

    matched_groups: list[dict[str, Any]] = []
    if not groups_df.empty:
        for _, r in groups_df.iterrows():
            g_name = str(r["name"])
            g_slug = str(r["slug"])
            if q_low in g_name.casefold() or q_low in g_slug.casefold() or g_name in related_groups:
                matched_groups.append(r.to_dict())
                related_groups.add(g_name)
                add_rel(_rel(
                    g_name, "Ransomware Group", "tracked_group", str(r["source"]), "Intelligence Feed",
                    str(r["source"]),
                    f"Tracked group '{g_name}' (slug: {g_slug}, leak sites listed: {int(r['leak_site_count'] or 0)}).",
                    timestamp=str(r["last_seen_at"] or r["first_seen_at"]),
                    confidence="High",
                ))

    # 4. Vulnerabilities (CVEs, CISA KEV ransomware flag, vendor/product correlation)
    matched_vulns: list[dict[str, Any]] = []
    if not vuln_df.empty:
        org_tokens: set[str] = set()
        for inv in matched_investigations:
            for txt in (
                (inv.get("geo_json") or {}).get("org"),
                (inv.get("whois_json") or {}).get("name"),
                (inv.get("whois_json") or {}).get("registrar"),
            ):
                if txt and len(str(txt).strip()) >= 4:
                    org_tokens.add(str(txt).strip().casefold())

        for _, r in vuln_df.iterrows():
            cve_id = str(r["cve_id"])
            vendor = str(r["vendor"] or "") if r["vendor"] is not None and str(r["vendor"]) != "nan" else ""
            product = str(r["product"] or "") if r["product"] is not None and str(r["product"]) != "nan" else ""
            hit = (
                q_low in cve_id.casefold()
                or (vendor and q_low in vendor.casefold())
                or (product and q_low in product.casefold())
                or cve_id in related_cves
                or (vendor and any(vendor.casefold() in tok or tok in vendor.casefold() for tok in org_tokens if len(vendor) >= 4))
            )
            if hit:
                matched_vulns.append(r.to_dict())
                related_cves.add(cve_id)
                vuln_ts = str(r["published_at"] or r["last_modified_at"] or r["first_seen_at"])
                sources_str = ", ".join(r["sources"] or []) or "Vulnerability Feed"

                if vendor or product:
                    target_prod = " ".join(p for p in (vendor, product) if p)
                    add_rel(_rel(
                        cve_id, "CVE", "affects_product", target_prod, "Vendor / Product",
                        sources_str,
                        f"{cve_id} affects {target_prod}.",
                        timestamp=vuln_ts,
                        confidence="High",
                    ))
                elif r["cvss_severity"] is not None and str(r["cvss_severity"]) != "nan":
                    add_rel(_rel(
                        cve_id, "CVE", "assessed_severity", f"{r['cvss_severity']} (CVSS {r['cvss_score']})", "CVSS Signal",
                        sources_str,
                        f"{cve_id} recorded with {r['cvss_severity']} severity.",
                        timestamp=vuln_ts,
                        confidence="High",
                    ))

                if r["kev_status"] == 1:
                    add_rel(_rel(
                        cve_id, "CVE", "listed_in", "CISA KEV", "Exploit Catalog",
                        "CISA KEV",
                        f"{cve_id} ({vendor or 'Unknown vendor'} {product or ''}) is listed in CISA KEV (added {r['kev_date_added'] or 'unknown'}).",
                        timestamp=str(r["kev_date_added"] or vuln_ts),
                        confidence="High",
                    ))
                    if str(r["kev_ransomware_use"] or "").casefold() == "known":
                        add_rel(_rel(
                            cve_id, "CVE", "known_ransomware_use", "Ransomware Campaigns", "Threat Category",
                            "CISA KEV",
                            f"CISA KEV records known ransomware campaign use for {cve_id}.",
                            timestamp=str(r["kev_date_added"] or vuln_ts),
                            confidence="High",
                        ))
                if vendor:
                    for inv in matched_investigations:
                        org = str((inv.get("geo_json") or {}).get("org") or "")
                        if org and len(vendor) >= 4 and (vendor.casefold() in org.casefold() or org.casefold() in vendor.casefold()):
                            add_rel(_rel(
                                str(inv["indicator"]), inv["indicator_type"].upper(), "shares_vendor_org",
                                cve_id, "CVE",
                                "IPWhois + NVD/KEV",
                                f"Indicator org '{org}' matches vulnerability vendor '{vendor}'.",
                                timestamp=str(inv["created_at"]),
                                confidence="Medium",
                            ))

    # 5. Threat News
    matched_news: list[dict[str, Any]] = []
    if not news_df.empty:
        search_terms = {q_low, *(g.casefold() for g in related_groups if len(g) >= 4), *(c.casefold() for c in related_cves)}
        for _, r in news_df.iterrows():
            title = str(r["title"] or "")
            title_low = title.casefold()
            if any(tok in title_low for tok in search_terms if len(tok) >= 4):
                matched_news.append(r.to_dict())
                add_rel(_rel(
                    q, "Query", "mentioned_in_news", title, "Threat News",
                    str(r["publisher"] or r["source"]),
                    f"Article: {r['link']}",
                    timestamp=str(r["published_at"] or r["first_seen_at"]),
                    confidence="Medium",
                ))

    # 6. Alerts linked to any matched entity
    matched_alerts: list[dict[str, Any]] = []
    if not alerts_df.empty:
        search_refs = {q_low, *(c.casefold() for c in related_cves), *(g.casefold() for g in related_groups),
                       *(v.casefold() for v in related_victims), *(i.casefold() for i in related_ips),
                       *(d.casefold() for d in related_domains)}
        for _, r in alerts_df.iterrows():
            ref = str(r["related_ref"] or "").casefold()
            title = str(r["title"] or "").casefold()
            if (ref and ref in search_refs) or any(tok in title for tok in search_refs if len(tok) >= 4):
                matched_alerts.append(r.to_dict())
                add_rel(_rel(
                    str(r["related_ref"] or r["alert_type"]), "Entity", "triggered_alert",
                    str(r["title"]), f"Alert ({r['severity']})",
                    "RansomWatch Alert Engine",
                    str(r["message"]),
                    timestamp=str(r["created_at"]),
                    confidence="High",
                ))

    status = "matched" if relationships else "no_matching_records"
    status_message = (
        f"Found {len(relationships)} evidence-backed relationship(s) for '{q}'."
        if relationships
        else f"No matching records found for '{q}' across {sum(coverage.values()):,} stored intelligence records."
    )

    return {
        "query": q,
        "status": status,
        "status_message": status_message,
        "source_coverage": coverage,
        "relationships": relationships,
        "matched_entities": {
            "investigations": matched_investigations,
            "pcap_analyses": matched_pcaps,
            "vulnerabilities": matched_vulns,
            "victims": matched_victims,
            "groups": matched_groups,
            "news": matched_news,
            "alerts": matched_alerts,
        },
    }
