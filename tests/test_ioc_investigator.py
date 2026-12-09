"""Unit and database tests for IP & Domain Investigation (src/ioc_investigator.py)."""
from __future__ import annotations

import json
import socket

import pytest
import requests

from src.ioc_investigator import (
    IndicatorValidationError,
    classify_indicator,
    investigate_indicator,
)


class MockResp:
    def __init__(self, status_code: int = 200, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class ScriptedSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        res = self.handler(url, kwargs)
        if isinstance(res, Exception):
            raise res
        return res


def fake_dns(_host, _port, type=0):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
    ]


def fake_ptr(_ip):
    return ("host.example.com", [], ["93.184.216.34"])


# ------------------------------------------------------------------ validation
def test_classify_indicator_valid():
    assert classify_indicator("8.8.8.8") == ("8.8.8.8", "ip")
    assert classify_indicator("  EXAMPLE.COM. ") == ("example.com", "domain")


@pytest.mark.parametrize("bad", [
    "",
    "   ",
    "http://example.com",
    "example.com/path",
    "127.0.0.1",
    "10.0.0.5",
    "192.168.1.1",
    "169.254.169.254",
    "::1",
    "localhost",
    "printer.local",
    "not a domain",
])
def test_classify_indicator_rejects_invalid_and_private(bad):
    with pytest.raises(IndicatorValidationError):
        classify_indicator(bad)


# ------------------------------------------------------------------ multi-source IP investigation
def test_investigate_ip_corroborated_high_risk_and_persists(db):
    secret_vt = "super-secret-vt-key"
    secret_ab = "super-secret-ab-key"

    def handler(url, kwargs):
        if "rdap.org" in url:
            return MockResp(200, {
                "name": "BAD-NET",
                "country": "NL",
                "events": [{"eventAction": "registration", "eventDate": "2022-01-01T00:00:00Z"}],
            })
        if "ipwho.is" in url:
            return MockResp(200, {
                "success": True,
                "country": "Netherlands",
                "country_code": "NL",
                "city": "Amsterdam",
                "connection": {"asn": 64500, "org": "Example Host"},
            })
        if "virustotal.com" in url:
            assert kwargs["headers"]["x-apikey"] == secret_vt
            return MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 50}}}})
        if "abuseipdb.com" in url:
            assert kwargs["headers"]["Key"] == secret_ab
            return MockResp(200, {"data": {"abuseConfidenceScore": 90, "totalReports": 25, "isp": "Example Host"}})
        if "otx.alienvault.com" in url:
            return MockResp(200, {"pulse_info": {"count": 5}})
        raise AssertionError(url)

    res = investigate_indicator(
        "93.184.216.34",
        db=db,
        session=ScriptedSession(handler),
        api_keys={"virustotal": secret_vt, "abuseipdb": secret_ab},
        dns_resolver=fake_dns,
        ptr_resolver=fake_ptr,
    )
    assert res["indicator_type"] == "ip"
    assert res["risk_level"] == "High"
    assert res["confidence"] == "High"
    assert res["dns"]["ptr"] == "host.example.com"
    assert res["geo"]["asn"] == 64500
    assert res["whois"]["name"] == "BAD-NET"

    # Never expose API keys anywhere in returned result or SQLite
    serialized = json.dumps(res)
    assert secret_vt not in serialized
    assert secret_ab not in serialized

    df = db.investigations_df()
    assert len(df) == 1
    assert df.iloc[0]["indicator"] == "93.184.216.34"
    assert df.iloc[0]["risk_level"] == "High"


def test_single_inconclusive_hit_does_not_label_high_risk(db):
    def handler(url, _kwargs):
        if "rdap.org" in url:
            return MockResp(200, {"ldhName": "example.com"})
        if "virustotal.com" in url:
            return MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0, "harmless": 70}}}})
        if "otx.alienvault.com" in url:
            return MockResp(200, {"pulse_info": {"count": 0}})
        raise AssertionError(url)

    res = investigate_indicator(
        "example.com",
        db=db,
        session=ScriptedSession(handler),
        api_keys={"virustotal": "vt-token"},
        dns_resolver=fake_dns,
    )
    assert res["risk_level"] == "Low"
    assert res["confidence"] == "Low"
    assert "inconclusive" in res["summary"].lower()


def test_api_timeouts_and_rate_limits_handled_gracefully():
    def handler(url, _kwargs):
        if "rdap.org" in url:
            return requests.Timeout("rdap timed out")
        if "ipwho.is" in url:
            return MockResp(429, {})
        if "otx.alienvault.com" in url:
            return MockResp(403, {})
        raise AssertionError(url)

    res = investigate_indicator(
        "93.184.216.34",
        session=ScriptedSession(handler),
        api_keys={},
        ptr_resolver=fake_ptr,
    )
    assert res["risk_level"] == "Unknown"
    assert res["confidence"] == "Low"
    statuses = {e["source"]: e["status"] for e in res["evidence"]}
    assert statuses["VirusTotal"] == "not_configured"
    assert statuses["AbuseIPDB"] == "not_configured"
    assert statuses["AlienVault OTX"] == "error"
