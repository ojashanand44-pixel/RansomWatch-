"""Unit tests for the IOC Correlation Engine (src/ioc_correlator.py)."""
from __future__ import annotations

from src.ioc_correlator import correlate_query, get_source_health


def test_correlates_domain_url_ip_pcap_victim_group_news_and_alerts(db):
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
    db.upsert_group({"slug": "akira", "name": "Akira", "leak_site_count": 2, "source": "Ransomwhere.org API"})
    db.upsert_victim({
        "name": "Target Hospital",
        "group_name": "Akira",
        "group_slug": "akira",
        "website": "https://evil.example.com",
        "discovered_at": "2026-12-05T00:00:00Z",
        "source": "Ransomwhere.org API",
    })
    db.upsert_news({
        "link": "https://news.example.com/akira-report",
        "title": "Akira ransomware targets healthcare",
        "published_at": "2026-12-06T00:00:00Z",
        "publisher": "SecNews",
        "source": "Ransomwhere.org API",
    })
    db.insert_alert("victim:test1", "new_victim", "Low", "New reported victim: Target Hospital", "Claimed by Akira", "Akira")

    # Query with full URL must normalize cleanly to domain
    res = correlate_query(db, "https://EVIL.example.com/login")
    assert res["status"] == "matched"
    rels = res["relationships"]
    relations = {r["relation"] for r in rels}
    assert {"resolves_to", "observed_in_pcap", "queried_in_pcap", "claimed_by", "tracked_group", "mentioned_in_news", "triggered_alert"} <= relations
    assert all(r["evidence_source"] and r["evidence"] and r["timestamp"] and r["confidence"] for r in rels)


def test_correlates_non_kev_and_kev_cves_and_tracked_group_without_victims(db):
    db.upsert_vulnerability({
        "cve_id": "CVE-2026-8888",
        "vendor": "Contoso",
        "product": "WebPortal",
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "published_at": "2026-12-02T00:00:00Z",
        "kev_status": 0,
        "sources": ["NVD CVE API v2"],
    })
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
    db.upsert_group({"slug": "blackbasta", "name": "Black Basta", "leak_site_count": 1, "source": "Ransomwhere.org API"})

    res_non_kev = correlate_query(db, "CVE-2026-8888")
    assert res_non_kev["status"] == "matched"
    assert any(r["relation"] == "affects_product" and "Contoso WebPortal" in r["target_entity"] for r in res_non_kev["relationships"])

    res_kev = correlate_query(db, "CVE-2024-7777")
    assert any(r["relation"] == "known_ransomware_use" and r["evidence_source"] == "CISA KEV" for r in res_kev["relationships"])

    res_group = correlate_query(db, "blackbasta")
    assert res_group["status"] == "matched"
    assert any(r["relation"] == "tracked_group" for r in res_group["relationships"])

    # Unrelated query must return 0 relationships and 'no_matching_records'
    empty = correlate_query(db, "unrelated-indicator-xyz.example")
    assert empty["status"] == "no_matching_records"
    assert empty["relationships"] == []


def test_empty_database_and_invalid_and_error_states(db):
    inv = correlate_query(db, "   ")
    assert inv["status"] == "invalid_input"

    not_collected = correlate_query(db, "8.8.8.8")
    assert not_collected["status"] == "data_not_collected"
    assert "all tables are empty" in not_collected["status_message"].lower()
    assert not_collected["relationships"] == []

    class BrokenDB:
        def investigations_df(self, limit=500):
            raise RuntimeError("sqlite read failure")

    err = correlate_query(BrokenDB(), "8.8.8.8")
    assert err["status"] == "error"
    assert "sqlite read failure" in err["status_message"]


def test_provenance_labels_traceability_and_source_health(db):
    # Real/stored source vs explicit test source classification
    db.upsert_victim({
        "name": "Test Org",
        "group_name": "Akira",
        "group_slug": "akira",
        "source": "Mock Test Feed",
    })
    res = correlate_query(db, "Test Org")
    assert res["relationships"][0]["provenance"] == "TEST DATA"
    assert res["relationships"][0]["record_id"].startswith("victim:")

    # Source health without API keys or collected feeds
    health = get_source_health(db, api_keys={}, live_probe=False)
    by_name = {r["source"]: r for r in health}
    assert by_name["VirusTotal v3"]["provenance"] == "SOURCE UNAVAILABLE"
    assert "VIRUSTOTAL_API_KEY" in by_name["VirusTotal v3"]["api_status"]
    assert by_name["AbuseIPDB v2"]["provenance"] == "SOURCE UNAVAILABLE"
    assert by_name["CISA KEV"]["provenance"] == "SOURCE UNAVAILABLE"

    # Mocked live probe check
    class FakeResp:
        def __init__(self, code): self.status_code = code
    class FakeHttp:
        def get(self, url, **kw):
            return FakeResp(200 if "cisa.gov" in url or "rdap.org" in url else 503)

    probed = get_source_health(db, api_keys={}, live_probe=True, session=FakeHttp())
    probed_map = {r["source"]: r for r in probed}
    assert probed_map["CISA KEV"]["provenance"] == "LIVE SOURCE"
    assert probed_map["NVD CVE API v2"]["provenance"] == "SOURCE UNAVAILABLE"
    assert probed_map["RDAP (WHOIS)"]["provenance"] == "LIVE SOURCE"
