"""Unit and smoke tests for src/website_scanner.py and the Website Security Scanner page."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests
import streamlit as st
from streamlit.testing.v1 import AppTest

import src.config
import src.website_scanner
from src.database import Database
from src.website_scanner import (
    MAX_RESPONSE_BYTES,
    SECURITY_HEADERS,
    URLValidationError,
    is_public_ip,
    resolve_public_dns,
    scan_website,
    validate_url,
)

APP = str(Path(__file__).resolve().parent.parent / "app.py")


# ------------------------------------------------------------------ fakes
def public_dns_resolver(ipv4: list[str] | None = None, ipv6: list[str] | None = None):
    ipv4 = ["93.184.216.34"] if ipv4 is None else ipv4
    ipv6 = ["2606:2800:220:1:248:1893:25c8:1946"] if ipv6 is None else ipv6

    def _resolve(_host, port, type=0):
        rows = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ipv4]
        rows += [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)) for ip in ipv6]
        return rows

    return _resolve


class FakeResponse:
    def __init__(self, status_code: int = 200, headers: dict[str, str] | None = None, chunks: list[bytes] | None = None):
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = chunks if chunks is not None else [b"<html>ok</html>"]
        self.closed = False

    def iter_content(self, chunk_size: int = 8192):
        for chunk in self._chunks:
            yield chunk

    def close(self):
        self.closed = True


class FakeHTTPSession:
    def __init__(self, response: FakeResponse | Exception):
        self.response = response
        self.calls: list[dict] = []

    def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def valid_tls_inspector(days_valid: int = 90):
    now = datetime.now(timezone.utc)
    nb = (now - timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")
    na = (now + timedelta(days=days_valid)).strftime("%b %d %H:%M:%S %Y GMT")

    def _inspect(hostname, _port, _timeout):
        return {
            "trusted": True,
            "protocol": "TLSv1.3",
            "subject": ((("commonName", hostname),),),
            "issuer": ((("commonName", "Example CA"),),),
            "notBefore": nb,
            "notAfter": na,
            "subjectAltName": (("DNS", hostname), ("DNS", f"www.{hostname}")),
        }

    return _inspect


# ------------------------------------------------------------------ URL & IP validation
def test_validate_url_accepts_public_http_and_https():
    url, host, port = validate_url("  https://example.com/path  ")
    assert url == "https://example.com/path"
    assert host == "example.com"
    assert port == 443

    url2, host2, port2 = validate_url("http://example.com:8080")
    assert url2 == "http://example.com:8080"
    assert host2 == "example.com"
    assert port2 == 8080


@pytest.mark.parametrize("bad_url", [
    "",
    "   ",
    "example.com",
    "ftp://example.com/file",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://user:pass@example.com",
    "https://",
])
def test_validate_url_rejects_invalid_schemes_and_malformed(bad_url):
    with pytest.raises(URLValidationError):
        validate_url(bad_url)


@pytest.mark.parametrize("blocked_target", [
    "http://localhost",
    "https://localhost:8443",
    "http://sub.localhost",
    "http://printer.local",
    "http://api.internal",
    "http://127.0.0.1",
    "http://10.0.0.1",
    "http://172.16.0.5",
    "http://192.168.1.1",
    "http://169.254.169.254",
    "http://0.0.0.0",
    "http://[::1]",
    "http://[::ffff:127.0.0.1]",
])
def test_validate_url_rejects_private_and_loopback_targets(blocked_target):
    with pytest.raises(URLValidationError):
        validate_url(blocked_target)


def test_is_public_ip():
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("2606:2800:220:1:248:1893:25c8:1946") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.1.2.3") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("::ffff:192.168.1.1") is False
    assert is_public_ip("not-an-ip") is False


def test_dns_resolution_rejects_private_resolved_ip():
    with pytest.raises(URLValidationError, match="non-public IP"):
        resolve_public_dns("rebind.example.com", 443, resolver=public_dns_resolver(ipv4=["127.0.0.1"], ipv6=[]))


def test_dns_resolution_error_handled_cleanly():
    def failing_resolver(_host, _port, type=0):
        raise socket.gaierror("Name or service not known")

    res = scan_website("https://nonexistent.example.invalid", dns_resolver=failing_resolver)
    assert res["status"] == "rejected"
    assert res["checks"][0]["status"] == "error"
    assert "DNS resolution failed" in res["checks"][0]["details"]


# ------------------------------------------------------------------ HTTP, redirects, timeouts, size limit
def test_redirects_are_disabled_and_not_followed():
    sess = FakeHTTPSession(FakeResponse(status_code=301, headers={"Location": "http://127.0.0.1/admin"}))
    res = scan_website(
        "https://example.com",
        session=sess,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(),
    )
    assert sess.calls[0]["allow_redirects"] is False
    conn = [c for c in res["checks"] if c["name"] == "HTTPS connection"][0]
    assert conn["status"] == "info"
    assert "not followed" in conn["details"].lower()


def test_request_timeout_is_reported():
    sess = FakeHTTPSession(requests.exceptions.Timeout("timed out"))
    res = scan_website(
        "https://example.com",
        session=sess,
        timeout=2.0,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(),
    )
    conn = [c for c in res["checks"] if c["name"] == "HTTPS connection"][0]
    assert conn["status"] == "error"
    assert "timed out" in conn["details"].lower()


def test_response_size_is_capped_and_closed():
    big_chunks = [b"a" * 32768, b"b" * 32768, b"c" * 32768, b"d" * 32768]
    resp = FakeResponse(status_code=200, headers={}, chunks=big_chunks)
    sess = FakeHTTPSession(resp)
    res = scan_website(
        "https://example.com",
        session=sess,
        max_bytes=MAX_RESPONSE_BYTES,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(),
    )
    assert res["status"] == "completed"
    assert sess.calls[0]["stream"] is True
    assert resp.closed is True


# ------------------------------------------------------------------ Security & server headers
def test_missing_security_headers_reported_as_warnings():
    sess = FakeHTTPSession(FakeResponse(status_code=200, headers={}))
    res = scan_website(
        "https://example.com",
        session=sess,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(),
    )
    header_checks = [c for c in res["checks"] if c["category"] == "Security Headers"]
    assert len(header_checks) == len(SECURITY_HEADERS)
    assert all(c["status"] == "warning" for c in header_checks)
    assert all(c.get("recommendation") for c in header_checks)


def test_present_security_headers_and_server_headers():
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "Server": "nginx",
        "X-Powered-By": "PHP/8.2",
    }
    sess = FakeHTTPSession(FakeResponse(status_code=200, headers=headers))
    res = scan_website(
        "https://example.com",
        session=sess,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(),
    )
    header_checks = [c for c in res["checks"] if c["category"] == "Security Headers"]
    assert all(c["status"] == "pass" for c in header_checks)
    assert any(c.get("observed_value") == "nosniff" for c in header_checks)

    server_checks = [c for c in res["checks"] if c["category"] == "Server Information"]
    assert len(server_checks) == 1
    assert server_checks[0]["status"] == "info"
    assert "nginx" in server_checks[0]["details"]
    assert "incomplete and can be inaccurate" in server_checks[0]["details"].lower()


# ------------------------------------------------------------------ SSL/TLS certificates
def test_invalid_certificate_handling():
    def bad_cert(_host, _port, _timeout):
        raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")

    sess = FakeHTTPSession(FakeResponse(status_code=200, headers={}))
    res = scan_website(
        "https://example.com",
        session=sess,
        dns_resolver=public_dns_resolver(),
        tls_inspector=bad_cert,
    )
    tls_checks = [c for c in res["checks"] if c["category"] == "SSL/TLS Certificate"]
    assert len(tls_checks) == 1
    assert tls_checks[0]["status"] == "error"
    assert "verification failed" in tls_checks[0]["details"].lower()


def test_expired_certificate_reported_as_error():
    sess = FakeHTTPSession(FakeResponse(status_code=200, headers={}))
    res = scan_website(
        "https://example.com",
        session=sess,
        dns_resolver=public_dns_resolver(),
        tls_inspector=valid_tls_inspector(days_valid=-5),
    )
    exp_checks = [c for c in res["checks"] if c["name"] == "Certificate validity & expiration"]
    assert len(exp_checks) == 1
    assert exp_checks[0]["status"] == "error"
    assert "expired" in exp_checks[0]["details"].lower()


# ------------------------------------------------------------------ Streamlit page integration
def test_scanner_page_renders_mocked_scan(tmp_path, monkeypatch):
    path = tmp_path / "scanner_smoke.db"
    monkeypatch.setattr(src.config, "DB_PATH", path)
    st.cache_resource.clear()
    db = Database(path)
    db.set_setting("auto_refresh_enabled", "false")

    def fake_scan(raw_url):
        return {
            "target": raw_url,
            "timestamp": "2026-12-09T08:00:00Z",
            "status": "completed",
            "checks": [
                {"category": "HTTPS", "name": "URL scheme", "status": "pass", "details": "Uses HTTPS."},
                {"category": "Security Headers", "name": "Content-Security-Policy", "status": "warning",
                 "details": "Missing.", "recommendation": "Add CSP."},
            ],
        }

    monkeypatch.setattr(src.website_scanner, "scan_website", fake_scan)

    at = AppTest.from_file(APP, default_timeout=60).run()
    at.sidebar.radio[0].set_value("Website Security Scanner").run()
    assert not at.exception
    assert at.title[0].value == "Website Security Scanner"

    at.text_input(key="scanner_url").set_value("https://example.com").run()
    at.button(key="scanner_submit").click().run()
    assert not at.exception
    rendered = " ".join(m.value for m in at.markdown)
    assert "https://example.com" in rendered
    assert "Content-Security-Policy" in rendered
