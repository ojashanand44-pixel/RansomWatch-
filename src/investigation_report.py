"""Downloadable JSON and PDF investigation report generator for RansomWatch 2.0."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pdf_safe(text: Any) -> str:
    """Sanitize text for core PDF Helvetica font (replace non-Latin-1 punctuation cleanly)."""
    s = str(text or "")
    for src, dst in (("—", "-"), ("–", "-"), ("·", "|"), ("•", "*"), ("→", "->"), ("\u2018", "'"), ("\u2019", "'"), ("\u201c", '"'), ("\u201d", '"')):
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def build_investigation_report(
    *,
    title: str,
    overview: str,
    investigations: list[dict[str, Any]] | None = None,
    pcap_analyses: list[dict[str, Any]] | None = None,
    correlations: list[dict[str, str]] | None = None,
    risk_level: str | None = None,
    confidence: str | None = None,
    recommendations: list[str] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble a structured, evidence-backed investigation report dictionary."""
    invs = investigations or []
    pcaps = pcap_analyses or []
    corrs = correlations or []
    ts = generated_at or _utc_now_iso()

    indicators: list[dict[str, Any]] = []
    evidence_items: list[dict[str, Any]] = []
    sources: set[str] = set()
    rec_list: list[str] = list(recommendations or [])

    for inv in invs:
        indicators.append({
            "indicator": inv.get("indicator"),
            "type": inv.get("indicator_type"),
            "risk_level": inv.get("risk_level"),
            "confidence": inv.get("confidence"),
            "timestamp": inv.get("created_at"),
        })
        ev_list = inv.get("evidence") or inv.get("evidence_json") or []
        for ev in ev_list:
            if isinstance(ev, dict):
                sources.add(str(ev.get("source") or "Unknown"))
                evidence_items.append({
                    "indicator": inv.get("indicator"),
                    "source": ev.get("source"),
                    "status": ev.get("status"),
                    "summary": ev.get("summary"),
                    "url": ev.get("url") or "",
                })
        for r_item in (inv.get("recommendations") or inv.get("recommendations_json") or []):
            if r_item not in rec_list:
                rec_list.append(r_item)

    findings: list[dict[str, Any]] = []
    for inv in invs:
        findings.append({
            "subject": inv.get("indicator"),
            "category": "Indicator Investigation",
            "severity": inv.get("risk_level", "Unknown"),
            "details": inv.get("summary", ""),
        })

    for pc in pcaps:
        sources.add("PCAP Traffic Analysis")
        indicators.append({
            "indicator": pc.get("filename"),
            "type": "pcap",
            "packet_count": pc.get("packet_count", 0),
            "timestamp": pc.get("created_at"),
        })
        for fnd in (pc.get("findings") or pc.get("findings_json") or []):
            if isinstance(fnd, dict):
                findings.append({
                    "subject": fnd.get("indicator") or pc.get("filename"),
                    "category": fnd.get("category", "Network Traffic"),
                    "severity": fnd.get("severity", "Medium"),
                    "details": fnd.get("details", ""),
                })

    for c in corrs:
        sources.add(str(c.get("evidence_source") or "IOC Correlation"))
        findings.append({
            "subject": f"{c.get('source_entity')} -> {c.get('target_entity')}",
            "category": f"Correlation ({c.get('relation')})",
            "severity": "Info",
            "details": f"[{c.get('evidence_source')}] {c.get('evidence')}",
        })

    # Derive overall risk/confidence from included investigations if not explicitly passed
    rank = {"High": 3, "Medium": 2, "Low": 1, "Unknown": 0}
    if risk_level is None:
        if invs:
            risk_level = max((str(i.get("risk_level", "Unknown")) for i in invs), key=lambda x: rank.get(x, 0))
        elif any(f.get("severity") == "High" for f in findings):
            risk_level = "High"
        elif findings:
            risk_level = "Medium"
        else:
            risk_level = "Unknown"

    if confidence is None:
        if invs:
            confidence = max((str(i.get("confidence", "Low")) for i in invs), key=lambda x: rank.get(x, 0))
        else:
            confidence = "Medium" if findings else "Low"

    if not rec_list:
        rec_list = [
            "Review all correlated findings against internal firewall, DNS, and endpoint telemetry.",
            "Do not treat single-source or inconclusive detections as confirmed compromise without corroboration.",
        ]

    return {
        "title": title,
        "generated_at": ts,
        "overview": overview,
        "risk_assessment": risk_level,
        "confidence_level": confidence,
        "indicators_investigated": indicators,
        "findings": findings,
        "evidence": evidence_items,
        "correlations": corrs,
        "data_sources": sorted(sources),
        "recommended_defensive_actions": rec_list,
    }


def investigation_report_json(report: dict[str, Any]) -> str:
    """Serialize an investigation report to formatted JSON."""
    return json.dumps(report, indent=2, ensure_ascii=False)


def investigation_report_pdf(report: dict[str, Any]) -> bytes:
    """Render an investigation report to a clean multi-section PDF document."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def heading(text: str) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)

    def body_line(text: str) -> None:
        pdf.multi_cell(0, 5.5, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _pdf_safe(report.get("title") or "RansomWatch Investigation Report"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(0, 6, _pdf_safe(f"Generated (UTC): {report.get('generated_at')} | Risk: {report.get('risk_assessment')} | Confidence: {report.get('confidence_level')}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    heading("1. Investigation Overview")
    body_line(report.get("overview") or "")

    heading("2. Indicators Investigated")
    inds = report.get("indicators_investigated") or []
    if not inds:
        body_line("No indicators included.")
    else:
        for item in inds:
            body_line(f"- {item.get('indicator')} ({item.get('type')}) | Risk: {item.get('risk_level', 'n/a')} | Confidence: {item.get('confidence', 'n/a')} | Time: {item.get('timestamp', 'n/a')}")

    heading("3. Findings")
    findings = report.get("findings") or []
    if not findings:
        body_line("No findings recorded.")
    else:
        for fnd in findings[:60]:
            body_line(f"- [{fnd.get('severity')}] {fnd.get('category')} ({fnd.get('subject')}): {fnd.get('details')}")

    heading("4. Evidence & Data Sources")
    srcs = report.get("data_sources") or []
    body_line("Data sources: " + (", ".join(srcs) if srcs else "None"))
    for ev in (report.get("evidence") or [])[:50]:
        body_line(f"- {ev.get('indicator')} | {ev.get('source')} [{ev.get('status')}]: {ev.get('summary')}")

    heading("5. Recommended Defensive Actions")
    for rec in (report.get("recommended_defensive_actions") or []):
        body_line(f"- {rec}")

    return bytes(pdf.output())
