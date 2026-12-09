"""Unit tests for the IOC Correlation Engine (src/ioc_correlator.py)."""
from __future__ import annotations

from src.ioc_correlator import correlate_query


def test_correlates_domain_ip_pcap_victim_group_and_alerts(db):
    db.insert_investigation({
        "indicator": "evil.example.com",
        "indicator_type": "domain",
        "risk_level": "High",
        "confidence": "High",
        "summary": "Corroborated malicious domain.",
        "dns": {"ipv4": ["93.184.216.34"], "ipv6": []},
        "sources_used": ["VirusTotal", "AlienVault OTX"],
    })
    db.insert_pcap_analysis({
        "filename": "capture1.pcap",
        "packet_count": 12,
        "unique_ips": ["10.0.0.5", "93.184.216.34"],
        "dns_queries": [{"domain": "evil.example.com", "count": 2}],
        "connections": [{"src_ip": "10.0.0.5", "dst_ip": "93.184.216.34", "protocol": "TCP", "src_port": 50000, "dst_port": 4444, "packets": 12, "bytes": 720}],
        "findings": [{"category": "Suspicious port/protocol", "severity": "High", "indicator": "93.184.216.34:4444", "details": "Reverse shell port"}],
    })
    db.upsert_victim({
        "name": "Target Hospital",
        "group_name": "Akira",
        "group_slug": "akira",
        "website": "https://evil.example.com",
        "discovered_at": "2026-12-05T00:00:00Z",
        "source": "Ransomwhere.org API",
    })
    db.insert_alert("victim:test1", "new_victim", "Low", "New reported victim: Target Hospital", "Claimed by Akira", "Akira")

    res = correlate_query(db, "evil.example.com")
    rels = res["relationships"]
    relations = {r["relation"] for r in rels}
    assert "resolves_to" in relations
    assert "observed_in_pcap" in relations
    assert "queried_in_pcap" in relations
    assert "claimed_by" in relations
    assert "triggered_alert" in relations
    assert all(r["evidence_source"] and r["evidence"] for r in rels)


def test_correlates_cve_kev_ransomware_without_inventing_links(db):
    db.upsert_vulnerability({
        "cve_id": "CVE-2024-7777",
        "vendor": "AcmeCorp",
        "product": "VPN",
        "cvss_score": 9.8,
        "cvss_severity": "CRITICAL",
        "kev_status": 1,
        "kev_date_added": "2026-12-01",
        "kev_ransomware_use": "Known",
        "sources": ["CISA KEV", "NVD CVE API v2"],
    })

    res = correlate_query(db, "CVE-2024-7777")
    rels = res["relationships"]
    assert any(r["relation"] == "known_ransomware_use" and r["evidence_source"] == "CISA KEV" for r in rels)

    # Unrelated query must return empty relationships (never invent connections)
    empty = correlate_query(db, "unrelated-indicator-xyz.example")
    assert empty["relationships"] == []
