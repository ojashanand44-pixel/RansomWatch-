"""Defensive PCAP / PCAPNG network traffic analyzer using Scapy.

Extracts IPs, DNS queries, connection tuples, suspicious ports/protocols,
unusual traffic patterns, and correlates extracted public indicators with
stored RansomWatch intelligence (never executes files or auto-blocks traffic).
"""
from __future__ import annotations

import io
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw
from scapy.utils import PcapNgReader, PcapReader

from .database import Database
from .website_scanner import is_public_ip

log = logging.getLogger("ransomwatch.pcap_analyzer")

MAX_PCAP_BYTES = 25 * 1024 * 1024  # 25 MB upload limit
MAX_PACKETS = 50000

SUSPICIOUS_PORTS: dict[int, str] = {
    21: "FTP (cleartext file transfer)",
    23: "Telnet (unencrypted remote shell)",
    135: "MSRPC (often abused for lateral movement)",
    139: "NetBIOS Session",
    445: "SMB (common ransomware/lateral movement vector)",
    1337: "Non-standard port 1337 (often used by C2/tools)",
    3389: "RDP (common initial access/lateral movement target)",
    4444: "Port 4444 (frequently associated with reverse shells)",
    5555: "Port 5555 (frequently associated with reverse shells/ADB)",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    6667: "IRC (legacy C2 channel)",
    9001: "Tor ORPort",
    9050: "Tor SOCKS proxy",
}


class PcapValidationError(ValueError):
    """Raised when an uploaded PCAP file is empty, oversized, or unreadable."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_dns_qname(payload: bytes) -> str | None:
    """Safely extract the first DNS question name from a wire-format DNS payload."""
    if len(payload) < 13:
        return None
    qdcount = int.from_bytes(payload[4:6], "big")
    if qdcount < 1:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:  # compressed pointer not expected in first question
            return None
        idx += 1
        if idx + length > len(payload):
            return None
        labels.append(payload[idx:idx + length].decode("utf-8", errors="replace"))
        idx += length
        if len(labels) > 64:
            return None
    domain = ".".join(labels).strip(".").lower()
    return domain or None


def _open_pcap_reader(raw_bytes: bytes):
    stream = io.BytesIO(raw_bytes)
    magic = raw_bytes[:4]
    # PCAPNG Section Header Block magic is 0x0A0D0D0A
    if magic == b"\x0a\x0d\x0d\x0a":
        return PcapNgReader(stream)
    return PcapReader(stream)


def analyze_pcap_bytes(
    raw_bytes: bytes,
    filename: str = "capture.pcap",
    *,
    db: Database | None = None,
    max_bytes: int = MAX_PCAP_BYTES,
    max_packets: int = MAX_PACKETS,
) -> dict[str, Any]:
    """Parse PCAP/PCAPNG bytes defensively and return structured traffic findings."""
    if not raw_bytes:
        raise PcapValidationError("The uploaded PCAP file is empty.")
    if len(raw_bytes) > max_bytes:
        raise PcapValidationError(f"PCAP file exceeds the {max_bytes // (1024 * 1024)} MB safety limit.")

    src_ips: Counter[str] = Counter()
    dst_ips: Counter[str] = Counter()
    dns_counter: Counter[str] = Counter()
    connections: dict[tuple[str, str, str, int | None, int | None], dict[str, Any]] = {}
    dst_ports_per_src_dst: dict[tuple[str, str], set[int]] = defaultdict(set)
    syn_only_counts: Counter[tuple[str, str]] = Counter()
    packet_count = 0

    try:
        reader = _open_pcap_reader(raw_bytes)
        with reader:
            for pkt in reader:
                if packet_count >= max_packets:
                    break
                packet_count += 1

                src_ip: str | None = None
                dst_ip: str | None = None
                if IP in pkt:
                    src_ip = str(pkt[IP].src)
                    dst_ip = str(pkt[IP].dst)
                elif IPv6 in pkt:
                    src_ip = str(pkt[IPv6].src)
                    dst_ip = str(pkt[IPv6].dst)

                if src_ip and dst_ip:
                    src_ips[src_ip] += 1
                    dst_ips[dst_ip] += 1

                    proto = "OTHER"
                    sport: int | None = None
                    dport: int | None = None
                    if TCP in pkt:
                        proto = "TCP"
                        sport = int(pkt[TCP].sport)
                        dport = int(pkt[TCP].dport)
                        dst_ports_per_src_dst[(src_ip, dst_ip)].add(dport)
                        flags = int(pkt[TCP].flags)
                        if (flags & 0x02) and not (flags & 0x10):  # SYN without ACK
                            syn_only_counts[(src_ip, dst_ip)] += 1
                    elif UDP in pkt:
                        proto = "UDP"
                        sport = int(pkt[UDP].sport)
                        dport = int(pkt[UDP].dport)
                        dst_ports_per_src_dst[(src_ip, dst_ip)].add(dport)
                    elif ICMP in pkt:
                        proto = "ICMP"

                    key = (src_ip, dst_ip, proto, sport, dport)
                    entry = connections.get(key)
                    if entry is None:
                        connections[key] = {
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "protocol": proto,
                            "src_port": sport,
                            "dst_port": dport,
                            "packets": 1,
                            "bytes": len(pkt),
                        }
                    else:
                        entry["packets"] += 1
                        entry["bytes"] += len(pkt)

                if (UDP in pkt and (int(pkt[UDP].dport) == 53 or int(pkt[UDP].sport) == 53)) and Raw in pkt:
                    qname = _extract_dns_qname(bytes(pkt[Raw].load))
                    if qname:
                        dns_counter[qname] += 1
    except PcapValidationError:
        raise
    except Exception as exc:
        raise PcapValidationError(f"Could not parse PCAP file '{filename}': {exc}") from exc

    if packet_count == 0:
        raise PcapValidationError("No packets were found in the uploaded PCAP file.")

    all_ips = sorted(set(src_ips.keys()) | set(dst_ips.keys()))
    public_dst_ips = sorted(ip for ip in dst_ips if is_public_ip(ip))
    dns_queries = [{"domain": dom, "count": cnt} for dom, cnt in dns_counter.most_common(200)]
    conn_list = sorted(connections.values(), key=lambda c: c["packets"], reverse=True)[:500]

    findings: list[dict[str, Any]] = []
    # 1. Suspicious ports & protocols
    seen_port_alerts: set[tuple[str, int]] = set()
    for conn in conn_list:
        dport = conn["dst_port"]
        if dport in SUSPICIOUS_PORTS and (conn["dst_ip"], dport) not in seen_port_alerts:
            seen_port_alerts.add((conn["dst_ip"], dport))
            sev = "High" if dport in (4444, 5555, 1337, 9001, 9050) else "Medium"
            findings.append({
                "category": "Suspicious port/protocol",
                "severity": sev,
                "indicator": f"{conn['dst_ip']}:{dport}",
                "details": f"{conn['src_ip']} -> {conn['dst_ip']}:{dport}/{conn['protocol']} ({SUSPICIOUS_PORTS[dport]}).",
            })

    # 2. Port-scan / high port fan-out pattern
    for (s_ip, d_ip), ports in dst_ports_per_src_dst.items():
        if len(ports) >= 10:
            findings.append({
                "category": "Unusual pattern",
                "severity": "Medium",
                "indicator": f"{s_ip} -> {d_ip}",
                "details": f"{s_ip} contacted {len(ports)} distinct destination ports on {d_ip} (possible scanning/probing).",
            })

    # 3. Repeated SYN-only probes
    for (s_ip, d_ip), cnt in syn_only_counts.items():
        if cnt >= 15:
            findings.append({
                "category": "Unusual pattern",
                "severity": "Medium",
                "indicator": f"{s_ip} -> {d_ip}",
                "details": f"{cnt} TCP SYN packets without ACK observed from {s_ip} to {d_ip}.",
            })

    # 4. Unusually long DNS queries (potential tunneling/exfiltration heuristic)
    for dom, cnt in dns_counter.items():
        if len(dom) >= 60:
            findings.append({
                "category": "Unusual DNS",
                "severity": "Medium",
                "indicator": dom[:80],
                "details": f"Long domain query ({len(dom)} chars, {cnt} packet(s)); review for DNS tunneling or DGA.",
            })

    # 5. Correlate with existing RansomWatch SQLite intelligence (if db provided)
    correlations: list[dict[str, Any]] = []
    if db is not None:
        inv_df = db.investigations_df(limit=500)
        if not inv_df.empty:
            inv_map = {str(r["indicator"]).lower(): r for _, r in inv_df.iterrows()}
            for ip in public_dst_ips:
                match = inv_map.get(ip.lower())
                if match is not None and match["risk_level"] in ("Medium", "High"):
                    correlations.append({
                        "indicator": ip,
                        "source": "Previous IOC Investigation",
                        "risk_level": match["risk_level"],
                        "evidence": match["summary"],
                    })
            for dom in dns_counter:
                match = inv_map.get(dom.lower())
                if match is not None and match["risk_level"] in ("Medium", "High"):
                    correlations.append({
                        "indicator": dom,
                        "source": "Previous IOC Investigation",
                        "risk_level": match["risk_level"],
                        "evidence": match["summary"],
                    })

        victims_df = db.victims_df()
        if not victims_df.empty and dns_counter:
            sites = victims_df["website"].dropna().astype(str).str.lower()
            for dom in dns_counter:
                hits = victims_df[sites.str.contains(dom, regex=False)]
                if not hits.empty:
                    grp = hits.iloc[0]["group_name"]
                    correlations.append({
                        "indicator": dom,
                        "source": "Reported Victim Feed",
                        "risk_level": "Info",
                        "evidence": f"Domain matches reported victim website ({hits.iloc[0]['name']}, group: {grp}).",
                    })

    result: dict[str, Any] = {
        "filename": filename,
        "packet_count": packet_count,
        "unique_ips": all_ips,
        "public_destinations": public_dst_ips,
        "src_ip_counts": [{"ip": ip, "packets": cnt} for ip, cnt in src_ips.most_common(100)],
        "dst_ip_counts": [{"ip": ip, "packets": cnt} for ip, cnt in dst_ips.most_common(100)],
        "dns_queries": dns_queries,
        "connections": conn_list,
        "findings": findings,
        "correlations": correlations,
        "created_at": _utc_now_iso(),
    }
    if db is not None:
        result["id"] = db.insert_pcap_analysis(result, now=result["created_at"])
    return result
