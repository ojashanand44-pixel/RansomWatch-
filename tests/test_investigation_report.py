"""Unit tests for Investigation Report Generator (src/investigation_report.py)."""
from __future__ import annotations

import json

from src.investigation_report import (
    build_investigation_report,
    investigation_report_json,
    investigation_report_pdf,
)


def test_build_json_and_pdf_investigation_report():
    report = build_investigation_report(
        title="RansomWatch Case #1 — Suspicious Infrastructure",
        overview="Investigation of 93.184.216.34 and related PCAP capture.",
        investigations=[{
            "indicator": "93.184.216.34",
            "indicator_type": "ip",
            "risk_level": "High",
            "confidence": "High",
            "summary": "Multiple independent sources flagged malicious activity.",
            "evidence": [{"source": "VirusTotal", "status": "ok", "summary": "malicious=6", "url": "https://vt.example"}],
            "recommendations": ["Check firewall and DNS logs for 93.184.216.34."],
            "created_at": "2026-12-09T10:00:00Z",
        }],
        pcap_analyses=[{
            "filename": "trace.pcap",
            "packet_count": 20,
            "findings": [{"category": "Suspicious port/protocol", "severity": "High", "indicator": "93.184.216.34:4444", "details": "Outbound port 4444"}],
            "created_at": "2026-12-09T10:05:00Z",
        }],
        correlations=[{
            "source_entity": "93.184.216.34",
            "source_type": "IP",
            "relation": "observed_in_pcap",
            "target_entity": "trace.pcap",
            "target_type": "PCAP",
            "evidence_source": "PCAP Traffic Analysis",
            "evidence": "Observed in trace.pcap",
        }],
    )

    assert report["risk_assessment"] == "High"
    assert report["confidence_level"] == "High"
    assert "VirusTotal" in report["data_sources"]
    assert "PCAP Traffic Analysis" in report["data_sources"]

    raw_json = investigation_report_json(report)
    parsed = json.loads(raw_json)
    assert parsed["title"] == report["title"]
    assert len(parsed["indicators_investigated"]) == 2
    assert len(parsed["findings"]) >= 3

    pdf_bytes = investigation_report_pdf(report)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500
