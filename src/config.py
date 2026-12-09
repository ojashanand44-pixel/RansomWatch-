"""Central configuration: endpoints, defaults and palette."""
from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("RANSOMWATCH_DB", PROJECT_ROOT / "data" / "ransomwatch.db"))

# Primary source: Ransomwhere.org public API (documented at https://ransomwhere.org/developers).
RANSOMWHERE_BASE_URL = "https://ransomwhere.org"
RANSOMWHERE_SOURCE = "Ransomwhere.org API"
# Optional history source: the upstream feed Ransomwhere.org itself is built on (free, no key).
RANSOMWARE_LIVE_BASE_URL = "https://api.ransomware.live/v2"
RANSOMWARE_LIVE_SOURCE = "ransomware.live API v2"

# Authoritative vulnerability intelligence sources (public, no key required).
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_KEV_SOURCE = "CISA KEV"
NVD_CVE_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CVE_SOURCE = "NVD CVE API v2"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
FIRST_EPSS_SOURCE = "FIRST EPSS API"

USER_AGENT = "RansomWatch/1.0 (defensive threat-intelligence research project)"

DEFAULT_SETTINGS: dict[str, str] = {
    "api_base_url": RANSOMWHERE_BASE_URL,
    "request_timeout_seconds": "15",
    "auto_refresh_enabled": "true",
    "refresh_interval_hours": "6",
    "stale_threshold_hours": "24",
    "emerging_window_days": "7",
    "emerging_min_reports": "3",
    "emerging_ratio_threshold": "2.0",
    "backfill_months": "3",
    "vuln_nvd_days_back": "7",
    "vuln_epss_change_threshold": "0.15",
}

# Minimum gap between automatic attempts so a failing API is not hammered.
MIN_RETRY_MINUTES = 10

PALETTE = {
    "bg": "#11110F",
    "bg2": "#20201C",
    "text": "#E9E5DA",
    "accent": "#D97745",
    "accent2": "#C5D36B",
    "border": "#34342E",
    "muted": "#8C8777",
}
CHART_COLORWAY = ["#D97745", "#C5D36B", "#8C8777", "#B5573A", "#8A9540", "#5F5B50", "#E9E5DA"]

DISCLAIMER = (
    "Entries are publicly reported attacker claims collected from public intelligence feeds. "
    "They are not independently verified breach confirmations, and counts reflect collected "
    "reports only, not the total number of ransomware incidents worldwide."
)
