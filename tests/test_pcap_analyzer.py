"""Unit tests for defensive PCAP analyzer (src/pcap_analyzer.py)."""
from __future__ import annotations

import io

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from src.pcap_analyzer import PcapValidationError, analyze_pcap_bytes


def _dns_query_bytes(qname: str) -> bytes:
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
    return header + labels + b"\x00\x01\x00\x01"


def _build_pcap_bytes(tmp_path, packets: list) -> bytes:
    p = tmp_path / "fixture.pcap"
    wrpcap(str(p), packets)
    return p.read_bytes()


def test_analyze_pcap_extracts_ips_dns_connections_and_findings(db, tmp_path):
    # Seed a prior high-risk investigation so PCAP correlation finds it
    db.insert_investigation({
        "indicator": "93.184.216.34",
        "indicator_type": "ip",
        "risk_level": "High",
        "confidence": "High",
        "summary": "Corroborated malicious activity in prior investigation.",
    })

    eth = lambda: Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
    pkts = [
        eth() / IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=50001, dport=4444, flags="S"),
        eth() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=5353, dport=53) / Raw(_dns_query_bytes("beacon.example.com")),
    ]
    # Add 10 distinct destination ports to trigger port-scan pattern detection
    for p in range(8000, 8011):
        pkts.append(eth() / IP(src="10.0.0.9", dst="93.184.216.34") / TCP(sport=40000 + p, dport=p, flags="S"))

    res = analyze_pcap_bytes(_build_pcap_bytes(tmp_path, pkts), filename="sample.pcap", db=db)
    assert res["packet_count"] == len(pkts)
    assert "93.184.216.34" in res["public_destinations"]
    assert any(q["domain"] == "beacon.example.com" for q in res["dns_queries"])
    assert any(f["category"] == "Suspicious port/protocol" and "4444" in f["indicator"] for f in res["findings"])
    assert any(f["category"] == "Unusual pattern" and "11 distinct" in f["details"] for f in res["findings"])
    assert any(c["indicator"] == "93.184.216.34" and c["risk_level"] == "High" for c in res["correlations"])

    # Stored in SQLite
    df = db.pcap_analyses_df()
    assert len(df) == 1
    assert df.iloc[0]["filename"] == "sample.pcap"


def test_analyze_pcap_rejects_empty_oversized_and_corrupt():
    with pytest.raises(PcapValidationError, match="empty"):
        analyze_pcap_bytes(b"")

    with pytest.raises(PcapValidationError, match="safety limit"):
        analyze_pcap_bytes(b"x" * 100, max_bytes=50)

    with pytest.raises(PcapValidationError, match="Could not parse"):
        analyze_pcap_bytes(b"not a valid pcap capture file")
