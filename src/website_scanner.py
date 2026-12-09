"""Defensive, non-invasive website security configuration scanner.

Performs ordinary public configuration checks on HTTP/HTTPS URLs:
- URL and public-IP validation (blocks loopback, private, link-local, reserved IPs)
- Public DNS resolution (IPv4 / IPv6 via standard getaddrinfo)
- HTTPS transport and HTTP response checks (no redirects followed, short timeout, capped body read)
- SSL/TLS certificate trust, validity period, expiration, and hostname inspection
- HTTP security header inspection
- Publicly disclosed server/technology header observation

This is a local defensive configuration checker, not a full vulnerability assessment tool.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

import requests

from .config import USER_AGENT

DEFAULT_TIMEOUT_SECONDS = 6.0
MAX_RESPONSE_BYTES = 65536  # 64 KB cap to avoid downloading large responses
MIN_SCAN_CHARS = 2048

BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")

SECURITY_HEADERS: list[dict[str, str]] = [
    {
        "name": "Strict-Transport-Security",
        "explanation": (
            "Tells browsers to connect to this site only over HTTPS for a specified duration, "
            "helping prevent protocol-downgrade attacks."
        ),
        "recommendation": (
            "Consider adding 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
            "once HTTPS is confirmed working across all subdomains."
        ),
    },
    {
        "name": "Content-Security-Policy",
        "explanation": (
            "Restricts which scripts, styles, and resources the browser may load, "
            "reducing the impact of cross-site scripting (XSS) and data injection."
        ),
        "recommendation": (
            "Consider defining a Content-Security-Policy tailored to your application's "
            "legitimate script, style, and media origins."
        ),
    },
    {
        "name": "X-Content-Type-Options",
        "explanation": (
            "Instructs browsers not to MIME-sniff responses away from the declared Content-Type."
        ),
        "recommendation": "Consider setting 'X-Content-Type-Options: nosniff'.",
    },
    {
        "name": "X-Frame-Options",
        "explanation": (
            "Controls whether the site may be embedded in an <iframe>, helping protect "
            "against clickjacking."
        ),
        "recommendation": (
            "Consider setting 'X-Frame-Options: DENY' or 'SAMEORIGIN' "
            "(or using CSP 'frame-ancestors')."
        ),
    },
    {
        "name": "Referrer-Policy",
        "explanation": (
            "Controls how much URL path information is sent in the Referer header when "
            "navigating away from the site."
        ),
        "recommendation": (
            "Consider setting 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
        ),
    },
    {
        "name": "Permissions-Policy",
        "explanation": (
            "Restricts which browser features (such as camera, microphone, or geolocation) "
            "the page and embedded frames may access."
        ),
        "recommendation": (
            "Consider adding a Permissions-Policy header to disable unused browser features."
        ),
    },
]

TECH_HEADER_NAMES = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "Via",
)


class URLValidationError(ValueError):
    """Raised when a target URL fails safety or format validation."""


@dataclass
class DNSResolution:
    hostname: str
    ipv4: list[str]
    ipv6: list[str]

    @property
    def all_ips(self) -> list[str]:
        return self.ipv4 + self.ipv6


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_check(
    category: str,
    name: str,
    status: str,
    details: str,
    observed_value: str | None = None,
    recommendation: str | None = None,
) -> dict[str, Any]:
    check: dict[str, Any] = {
        "category": category,
        "name": name,
        "status": status,
        "details": details,
    }
    if observed_value is not None:
        check["observed_value"] = observed_value
    if recommendation is not None:
        check["recommendation"] = recommendation
    return check


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot bypass checks.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return False
    return True


def validate_url(raw_url: str) -> tuple[str, str, int]:
    """Validate URL syntax, scheme, and hostname. Returns (normalized_url, hostname, port).

    Raises URLValidationError for invalid schemes, missing hosts, credentials,
    localhost/internal hostnames, or non-public literal IP addresses.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise URLValidationError("Please enter a URL (for example, https://example.com).")

    cleaned = raw_url.strip()
    if len(cleaned) > MIN_SCAN_CHARS:
        raise URLValidationError("URL is too long.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise URLValidationError(
            "Only http:// and https:// URLs are supported."
        )

    if parsed.username or parsed.password:
        raise URLValidationError("URLs with embedded credentials are not allowed.")

    hostname = parsed.hostname
    if not hostname:
        raise URLValidationError("The URL must include a valid hostname.")

    host_lower = hostname.lower().rstrip(".")
    if host_lower in BLOCKED_HOSTNAMES or any(host_lower.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise URLValidationError(
            f"Scanning local or internal hostnames ('{hostname}') is not permitted."
        )

    # Check if hostname is an IP literal.
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal and not is_public_ip(hostname):
        raise URLValidationError(
            f"Scanning non-public IP addresses ('{hostname}') is not permitted."
        )

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise URLValidationError(f"Invalid port in URL: {exc}") from exc

    return cleaned, hostname, port


def resolve_public_dns(
    hostname: str,
    port: int,
    resolver: Callable[..., list[Any]] | None = None,
) -> DNSResolution:
    """Resolve hostname via standard OS DNS (getaddrinfo) and reject any non-public IP.

    Note: A pre-request DNS check is a practical boundary against accidental internal
    targets, but it does not by itself eliminate DNS-rebinding risks between lookup
    and connection.
    """
    lookup = resolver or socket.getaddrinfo
    try:
        records = lookup(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLValidationError(f"DNS resolution failed for '{hostname}': {exc}") from exc
    except OSError as exc:
        raise URLValidationError(f"DNS lookup error for '{hostname}': {exc}") from exc

    ipv4: list[str] = []
    ipv6: list[str] = []
    for family, _, _, _, sockaddr in records:
        ip_str = sockaddr[0]
        # Strip IPv6 zone index if present (e.g., fe80::1%lo0)
        ip_clean = ip_str.split("%", 1)[0]
        if not is_public_ip(ip_clean):
            raise URLValidationError(
                f"Hostname '{hostname}' resolved to a non-public IP address ({ip_clean}), "
                "which is blocked for safety."
            )
        if family == socket.AF_INET and ip_clean not in ipv4:
            ipv4.append(ip_clean)
        elif family == socket.AF_INET6 and ip_clean not in ipv6:
            ipv6.append(ip_clean)

    if not ipv4 and not ipv6:
        raise URLValidationError(f"No public IP addresses were returned for '{hostname}'.")

    return DNSResolution(hostname=hostname, ipv4=ipv4, ipv6=ipv6)


def inspect_tls_certificate(
    hostname: str,
    port: int = 443,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Connect over TLS using system trust store and return certificate metadata."""
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            protocol = tls_sock.version()
    return {
        "trusted": True,
        "protocol": protocol,
        "subject": cert.get("subject", ()),
        "issuer": cert.get("issuer", ()),
        "notBefore": cert.get("notBefore"),
        "notAfter": cert.get("notAfter"),
        "subjectAltName": cert.get("subjectAltName", ()),
    }


def _parse_cert_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _extract_cert_hostnames(cert_info: dict[str, Any]) -> tuple[str | None, list[str]]:
    cn: str | None = None
    for rdn in cert_info.get("subject") or ():
        for key, value in rdn:
            if key == "commonName":
                cn = value
    sans = [
        value
        for kind, value in (cert_info.get("subjectAltName") or ())
        if kind == "DNS"
    ]
    return cn, sans


def _read_capped_response(resp: requests.Response, max_bytes: int = MAX_RESPONSE_BYTES) -> int:
    """Read at most max_bytes from a streaming response, then close it."""
    total = 0
    try:
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            total += len(chunk)
            if total >= max_bytes:
                break
    finally:
        resp.close()
    return min(total, max_bytes)


def _evaluate_tls(
    hostname: str,
    port: int,
    timeout: float,
    tls_inspector: Callable[[str, int, float], dict[str, Any]],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    try:
        cert = tls_inspector(hostname, port, timeout)
    except ssl.SSLCertVerificationError as exc:
        msg = getattr(exc, "verify_message", None) or str(exc)
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate trust",
            "error",
            f"Certificate verification failed: {msg}.",
            recommendation="Install a valid certificate issued by a trusted Certificate Authority for this hostname.",
        ))
        return checks
    except ssl.SSLError as exc:
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate inspection",
            "error",
            f"TLS handshake failed: {exc}.",
            recommendation="Verify TLS configuration and certificate chain on the server.",
        ))
        return checks
    except (socket.timeout, TimeoutError):
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate inspection",
            "error",
            f"TLS connection timed out after {timeout:.1f}s.",
        ))
        return checks
    except OSError as exc:
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate inspection",
            "error",
            f"Could not inspect TLS certificate: {exc}.",
        ))
        return checks

    protocol = cert.get("protocol") or "TLS"
    checks.append(_make_check(
        "SSL/TLS Certificate",
        "Certificate trust",
        "pass",
        f"Certificate is trusted by the system CA store ({protocol}). "
        "Note: a valid certificate confirms identity and transport encryption, not that the site is free of vulnerabilities.",
    ))

    not_before = _parse_cert_time(cert.get("notBefore"))
    not_after = _parse_cert_time(cert.get("notAfter"))
    if not_after is not None:
        now = datetime.now(timezone.utc)
        days_left = (not_after - now).days
        validity_str = (
            f"Valid from {not_before.strftime('%Y-%m-%d') if not_before else 'unknown'} "
            f"to {not_after.strftime('%Y-%m-%d')} UTC ({days_left} day(s) remaining)"
        )
        if days_left < 0:
            checks.append(_make_check(
                "SSL/TLS Certificate",
                "Certificate validity & expiration",
                "error",
                f"Certificate has expired ({validity_str}).",
                observed_value=cert.get("notAfter"),
                recommendation="Renew and deploy a fresh TLS certificate immediately.",
            ))
        elif days_left <= 30:
            checks.append(_make_check(
                "SSL/TLS Certificate",
                "Certificate validity & expiration",
                "warning",
                f"Certificate expires soon ({validity_str}).",
                observed_value=cert.get("notAfter"),
                recommendation="Schedule certificate renewal before expiration.",
            ))
        else:
            checks.append(_make_check(
                "SSL/TLS Certificate",
                "Certificate validity & expiration",
                "pass",
                validity_str + ".",
                observed_value=cert.get("notAfter"),
            ))
    else:
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate validity & expiration",
            "info",
            "Certificate validity dates were not available from the peer.",
        ))

    cn, sans = _extract_cert_hostnames(cert)
    if cn or sans:
        parts = []
        if cn:
            parts.append(f"CN={cn}")
        if sans:
            preview = ", ".join(sans[:6]) + (f" (+{len(sans) - 6} more)" if len(sans) > 6 else "")
            parts.append(f"SANs=[{preview}]")
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate hostnames",
            "info",
            "Certificate hostname information: " + "; ".join(parts) + ".",
            observed_value=", ".join(sans[:6]) if sans else cn,
        ))
    else:
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate hostnames",
            "info",
            "No Common Name or Subject Alternative Name entries were returned.",
        ))

    return checks


def _evaluate_headers(headers: Any) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    # Case-insensitive lookup across both requests CaseInsensitiveDict and plain dicts.
    lower_map = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    for spec in SECURITY_HEADERS:
        name = spec["name"]
        val = lower_map.get(name.lower())
        if val is not None and val.strip():
            checks.append(_make_check(
                "Security Headers",
                name,
                "pass",
                f"Present. {spec['explanation']}",
                observed_value=val.strip(),
            ))
        else:
            checks.append(_make_check(
                "Security Headers",
                name,
                "warning",
                f"Missing. {spec['explanation']} A missing header is a hardening opportunity, not a confirmed vulnerability.",
                recommendation=spec["recommendation"],
            ))
    return checks


def _evaluate_server_headers(headers: Any) -> list[dict[str, Any]]:
    lower_map = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    found: list[str] = []
    for hdr in TECH_HEADER_NAMES:
        val = lower_map.get(hdr.lower())
        if val is not None and val.strip():
            found.append(f"{hdr}: {val.strip()}")

    caveat = (
        "Note: Header-based technology identification is incomplete and can be inaccurate "
        "(headers may be omitted, modified, or reflect a CDN/reverse proxy)."
    )
    if found:
        return [_make_check(
            "Server Information",
            "Disclosed server & technology headers",
            "info",
            f"Observed public headers: {'; '.join(found)}. {caveat}",
            observed_value="; ".join(found),
        )]
    return [_make_check(
        "Server Information",
        "Disclosed server & technology headers",
        "info",
        f"No standard server or technology headers (Server, X-Powered-By, etc.) were disclosed. {caveat}",
    )]


def scan_website(
    raw_url: str,
    *,
    session: Any | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    dns_resolver: Callable[..., list[Any]] | None = None,
    tls_inspector: Callable[[str, int, float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run non-invasive security configuration checks on a public HTTP/HTTPS URL."""
    timestamp = _utc_now_iso()
    checks: list[dict[str, Any]] = []

    try:
        url, hostname, port = validate_url(raw_url)
    except URLValidationError as exc:
        return {
            "target": (raw_url or "").strip(),
            "timestamp": timestamp,
            "status": "rejected",
            "checks": [
                _make_check("Validation", "URL validation", "error", str(exc)),
            ],
        }

    # 1. Public DNS resolution
    try:
        dns = resolve_public_dns(hostname, port, resolver=dns_resolver)
    except URLValidationError as exc:
        return {
            "target": url,
            "timestamp": timestamp,
            "status": "rejected",
            "checks": [
                _make_check("DNS Information", "Public DNS resolution", "error", str(exc)),
            ],
        }

    checks.append(_make_check(
        "DNS Information",
        "IPv4 addresses",
        "info",
        f"Resolved {len(dns.ipv4)} public IPv4 address(es): {', '.join(dns.ipv4)}."
        if dns.ipv4 else "No public IPv4 (A) records returned.",
        observed_value=", ".join(dns.ipv4) if dns.ipv4 else "none",
    ))
    checks.append(_make_check(
        "DNS Information",
        "IPv6 addresses",
        "info",
        f"Resolved {len(dns.ipv6)} public IPv6 address(es): {', '.join(dns.ipv6)}."
        if dns.ipv6 else "No public IPv6 (AAAA) records returned.",
        observed_value=", ".join(dns.ipv6) if dns.ipv6 else "none",
    ))

    # 2. HTTPS scheme check
    scheme = urlparse(url).scheme.lower()
    uses_https = scheme == "https"
    if uses_https:
        checks.append(_make_check(
            "HTTPS",
            "URL scheme",
            "pass",
            "The submitted URL uses HTTPS.",
        ))
    else:
        checks.append(_make_check(
            "HTTPS",
            "URL scheme",
            "warning",
            "The submitted URL uses unencrypted HTTP rather than HTTPS.",
            recommendation="Serve the site over HTTPS and redirect HTTP traffic to HTTPS.",
        ))

    # 3. HTTP/HTTPS request (no redirects, short timeout, capped body read)
    http_session = session or requests.Session()
    resp: requests.Response | None = None
    try:
        resp = http_session.get(
            url,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        )
        _read_capped_response(resp, max_bytes=max_bytes)
    except requests.exceptions.SSLError as exc:
        checks.append(_make_check(
            "HTTPS",
            "HTTPS connection",
            "error",
            f"HTTPS connection failed due to an SSL/TLS error: {exc}.",
            recommendation="Check the server's TLS certificate chain and supported TLS versions.",
        ))
    except requests.exceptions.Timeout:
        checks.append(_make_check(
            "HTTPS",
            "HTTPS connection" if uses_https else "HTTP connection",
            "error",
            f"Request timed out after {timeout:.1f} seconds.",
        ))
    except requests.RequestException as exc:
        checks.append(_make_check(
            "HTTPS",
            "HTTPS connection" if uses_https else "HTTP connection",
            "error",
            f"Connection failed: {exc.__class__.__name__}: {exc}.",
        ))
    else:
        if 300 <= resp.status_code < 400:
            location = resp.headers.get("Location", "")
            loc_note = f" Target Location: {location}." if location else ""
            checks.append(_make_check(
                "HTTPS",
                "HTTPS connection" if uses_https else "HTTP connection",
                "info",
                f"Received HTTP {resp.status_code} redirect.{loc_note} "
                "Automatic redirects are disabled for safety and were not followed.",
                observed_value=f"HTTP {resp.status_code}" + (f" -> {location}" if location else ""),
            ))
        elif uses_https:
            checks.append(_make_check(
                "HTTPS",
                "HTTPS connection",
                "pass",
                f"HTTPS connection succeeded (HTTP {resp.status_code}).",
                observed_value=f"HTTP {resp.status_code}",
            ))
        else:
            checks.append(_make_check(
                "HTTPS",
                "HTTP connection",
                "info",
                f"HTTP connection returned status {resp.status_code}.",
                observed_value=f"HTTP {resp.status_code}",
            ))

    # 4. SSL/TLS certificate inspection (when target uses HTTPS)
    if uses_https:
        inspector = tls_inspector or inspect_tls_certificate
        checks.extend(_evaluate_tls(hostname, port, timeout, inspector))
    else:
        checks.append(_make_check(
            "SSL/TLS Certificate",
            "Certificate inspection",
            "info",
            "Skipped TLS certificate inspection because the submitted URL uses HTTP, not HTTPS.",
        ))

    # 5. Security headers & server information (if we got an HTTP response)
    if resp is not None:
        checks.extend(_evaluate_headers(resp.headers))
        checks.extend(_evaluate_server_headers(resp.headers))

    return {
        "target": url,
        "timestamp": timestamp,
        "status": "completed",
        "checks": checks,
    }
