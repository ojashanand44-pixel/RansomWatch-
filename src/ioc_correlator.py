"""Evidence-based IOC Correlation Engine for RansomWatch 2.0.

Connects IPs, domains, CVEs, ransomware groups, reported victims, PCAP captures,
and threat alerts strictly from supporting evidence stored in SQLite.
Never invents relationships.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .database import Database


def _domain_from_url_or_host(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    if "://" in s:
        host = urlparse(s).hostname
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    return host.rstrip(".") if host else None


def _rel(
    source_entity: str,
    source_type: str,
    relation: str,
    target_entity: str,
    target_type: str,
    evidence_source: str,
    evidence: str,
) -> dict[str, str]:
    return {
        "source_entity": source_entity,
        "source_type": source_type,
        "relation": relation,
        "target_entity": target_entity,
        "target_type": target_type,
        "evidence_source": evidence_source,
        "evidence": evidence,
    }


def correlate_query(db: Database, query: str) -> dict[str, Any]:
    """Find evidence-backed relationships matching an IP, domain, CVE, group, or victim."""
    q = (query or "").strip()
    if not q:
        return {"query": "", "relationships": [], "matched_entities": {}}

    q_low = q.casefold()
    relationships: list[dict[str, str]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def add_rel(item: dict[str, str]) -> None:
        key = (item["source_entity"], item["relation"], item["target_entity"], item["evidence_source"])
        if key not in seen_keys:
            seen_keys.add(key)
            relationships.append(item)

    inv_df = db.investigations_df(limit=500)
    pcap_df = db.pcap_analyses_df(limit=200)
    vuln_df = db.vulnerabilities_df()
    victims_df = db.victims_df()
    groups_df = db.groups_df()
    alerts_df = db.alerts_df()

    # Track related indicators discovered from the initial query so we can link 1 hop cleanly.
    related_ips: set[str] = set()
    related_domains: set[str] = set()
    related_cves: set[str] = set()
    related_groups: set[str] = set()
    related_victims: set[str] = set()

    if re.fullmatch(r"CVE-\d{4}-\d{4,}", q, re.IGNORECASE):
        related_cves.add(q.upper())
    elif re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+", q):
        related_ips.add(q)
    elif "." in q and " " not in q:
        related_domains.add(q_low)

    # 1. Investigations (IPs <-> Domains via DNS, plus investigation risk findings)
    matched_investigations = []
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
                        f"Domain {ind} resolved to {ip} during investigation on {r['created_at']}.",
                    ))
                if dns.get("ptr"):
                    related_domains.add(ptr)
                    add_rel(_rel(
                        ind, "IP", "reverse_ptr", str(dns["ptr"]), "Domain",
                        "Reverse DNS (PTR)",
                        f"IP {ind} has PTR record {dns['ptr']}.",
                    ))
                add_rel(_rel(
                    ind, r["indicator_type"].upper(), "assessed_risk", f"{r['risk_level']} ({r['confidence']} conf.)", "Assessment",
                    ", ".join(r["sources_used"] or ["Investigation"]),
                    str(r["summary"]),
                ))

    # 2. PCAP analyses (IPs, DNS domains, suspicious ports, correlations)
    matched_pcaps = []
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
                    ))
                for dom in matched_doms:
                    related_domains.add(dom)
                    add_rel(_rel(
                        dom, "Domain", "queried_in_pcap", fname, "PCAP",
                        "PCAP DNS Extraction",
                        f"DNS query for '{dom}' observed in '{fname}'.",
                    ))
                for fnd in (r["findings_json"] or []):
                    if isinstance(fnd, dict) and any(
                        tok.casefold() in str(fnd.get("indicator", "")).casefold()
                        or tok.casefold() in str(fnd.get("details", "")).casefold()
                        for tok in [q, *matched_ips, *matched_doms] if tok
                    ):
                        add_rel(_rel(
                            str(fnd.get("indicator") or fname), "Network Finding", "flagged_in_pcap",
                            fname, "PCAP",
                            f"PCAP ({fnd.get('category', 'Pattern')})",
                            str(fnd.get("details") or ""),
                        ))
                # Link internal source IPs talking to matched external IPs
                for c in conns[:100]:
                    if isinstance(c, dict) and c.get("dst_ip") in matched_ips and c.get("src_ip"):
                        add_rel(_rel(
                            str(c["src_ip"]), "IP", f"connected_to ({c.get('protocol')}/{c.get('dst_port')})",
                            str(c["dst_ip"]), "IP",
                            f"PCAP ({fname})",
                            f"{c['packets']} packet(s), {c['bytes']} bytes to port {c.get('dst_port')}.",
                        ))

    # 3. Reported Victims & Ransomware Groups
    matched_victims = []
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
                ))
                if site_dom:
                    related_domains.add(site_dom)
                    add_rel(_rel(
                        v_name, "Victim", "reported_website", site_dom, "Domain",
                        str(r["source"]),
                        f"Reported victim record lists website '{site_dom}'.",
                    ))

    matched_groups = []
    if not groups_df.empty:
        for _, r in groups_df.iterrows():
            g_name = str(r["name"])
            g_slug = str(r["slug"])
            if q_low in g_name.casefold() or q_low in g_slug.casefold() or g_name in related_groups:
                matched_groups.append(r.to_dict())
                related_groups.add(g_name)

    # 4. Vulnerabilities (CVEs, CISA KEV ransomware flag, vendor/product correlation)
    matched_vulns = []
    if not vuln_df.empty:
        # Collect vendor/org tokens from matched investigations (RDAP/WHOIS/geo) if explicit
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
            vendor = str(r["vendor"] or "")
            product = str(r["product"] or "")
            desc = str(r["description"] or "")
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
                if r["kev_status"] == 1:
                    add_rel(_rel(
                        cve_id, "CVE", "listed_in", "CISA KEV", "Exploit Catalog",
                        "CISA KEV",
                        f"{cve_id} ({vendor or 'Unknown vendor'} {product or ''}) is listed in CISA KEV (added {r['kev_date_added'] or 'unknown'}).",
                    ))
                    if str(r["kev_ransomware_use"] or "").casefold() == "known":
                        add_rel(_rel(
                            cve_id, "CVE", "known_ransomware_use", "Ransomware Campaigns", "Threat Category",
                            "CISA KEV",
                            f"CISA KEV records known ransomware campaign use for {cve_id}.",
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
                            ))

    # 5. Alerts linked to any matched entity
    matched_alerts = []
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
                ))

    return {
        "query": q,
        "relationships": relationships,
        "matched_entities": {
            "investigations": matched_investigations,
            "pcap_analyses": matched_pcaps,
            "vulnerabilities": matched_vulns,
            "victims": matched_victims,
            "groups": matched_groups,
            "alerts": matched_alerts,
        },
    }
