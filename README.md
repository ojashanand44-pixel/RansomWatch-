# RansomWatch

**Ransomware dark-web threat intelligence and monitoring platform** built with Python, Streamlit, SQLite, Pandas and Plotly.

RansomWatch collects *publicly reported* ransomware leak-site claims from reputable public threat-intelligence APIs, stores them locally, detects newly reported victims, tracks groups, analyses trends and raises rule-based alerts. It never touches criminal infrastructure.

> **Reported claims, not confirmed breaches.** Every victim entry is an attacker claim published by a ransomware group and relayed by public aggregators. RansomWatch labels it as such throughout and never presents it as verified. Counts describe *collected public reports*, not the total number of ransomware incidents worldwide.

## Problem statement
Ransomware groups publish victim "claims" on leak sites. Analysts need a defensive, ethical way to follow that activity (who is being listed, by which group, in which sector and country, and how it is changing) without scraping criminal sites or handling stolen data.

## Objectives
- Collect public victim, group and news data through documented APIs, with validation and deduplication.
- Detect newly reported victims and new group records and alert once per event.
- Show activity by group, sector, country and time, and flag statistically unusual increases for analyst review.
- Persist everything in SQLite; the dashboard reads from the database and never calls an API per interaction.

## Features
| Section | What it does |
|---|---|
| Overview | Collected totals, 60-day activity, recent group activity, top sectors/countries, latest victims, related news, source-reported totals, freshness and failure banners |
| Victim Monitor | Search by name; filter by date, group, country, sector; newest first; record detail view; "added in latest run" filter |
| Ransomware Groups | Group table, profiles (source-supported fields only), search, activity filter, multi-group weekly comparison |
| Threat Analytics | Activity over time, top groups/sectors/countries, monthly comparison, emerging-activity indicator, sector-shift indicator; all driven by the filters |
| Vulnerability Intelligence | Authoritative CVE intelligence from CISA KEV, NVD CVE API v2, and FIRST EPSS API with separate prioritization signals and detail view |
| Threat Investigation | IP & domain reputation/DNS/RDAP lookup, offline PCAP traffic analysis, evidence-based IOC correlation, and JSON/PDF investigation reports |
| Threat Alerts | Persistent alert history, severity labels, filters, mark-as-reviewed, rule re-check |
| Intelligence Reports | CSV exports (all/filtered victims, groups, alerts) and a Markdown activity summary, each with source and timestamps |
| Website Security Scanner | Non-invasive public website configuration checker (HTTPS, TLS certificate, security headers, DNS, server headers) |
| Settings | Auto-refresh schedule, thresholds, historical backfill, data-source list, collection logs |

## Architecture
```
Public APIs --> collector.py --> normalizer.py --> database.py (SQLite) --> analytics / monitor / groups --> app.py (Streamlit)
                     |                                    ^
                     +--> alert_engine.py (rules) --------+
```
`app.py` only renders; all logic lives in `src/`.

| Module | Responsibility |
|---|---|
| `src/collector.py` | HTTP with timeout/retry, JSON validation, per-endpoint logging, backfill, CLI scheduler |
| `src/normalizer.py` | Field aliasing, date/country/sector cleaning, payload validation |
| `src/database.py` | Schema, upserts, duplicate prevention, settings, DataFrame reads |
| `src/alert_engine.py` | Alert rules and deduplication |
| `src/threat_analytics.py` | Time series, rankings, Poisson emerging indicator, sector shift |
| `src/victim_monitor.py`, `src/group_intelligence.py` | Filtering and group tables/profiles |
| `src/report_generator.py` | CSV exports and activity summary |
| `src/vuln_normalizer.py` | Normalizes CISA KEV, NVD CVE v2, and FIRST EPSS payloads without inventing missing fields |
| `src/vuln_collector.py` | Paginated, incremental vulnerability collector with rate-limit handling and sync logging |
| `src/ioc_investigator.py` | Public IP/domain validation, DNS/RDAP/geo lookup, and optional VirusTotal/AbuseIPDB/OTX enrichment |
| `src/pcap_analyzer.py` | Defensive offline PCAP/PCAPNG parser (IPs, DNS, connections, suspicious ports/patterns) |
| `src/ioc_correlator.py` | Evidence-backed correlation across IPs, domains, CVEs, victims, groups, PCAPs, and alerts |
| `src/investigation_report.py` | Downloadable JSON and PDF investigation report builder |
| `src/website_scanner.py` | Non-invasive HTTP/HTTPS, TLS, DNS, and security-header configuration checker |

**Flow:** refresh (manual, due auto-refresh, or CLI) -> fetch each endpoint -> validate shape -> normalise -> upsert (duplicates ignored, missing fields back-filled) -> log result -> run alert rules -> dashboard reads SQLite.

## Data sources
| Source | Endpoints used | Purpose |
|---|---|---|
| Ransomwhere.org public API (`https://ransomwhere.org/developers`), no key | `/api/stats`, `/api/victims`, `/api/groups`, `/api/news` | Primary feed. Data is cached server-side (victims 120 s, groups 30 min). |
| ransomware.live API v2 (`https://api.ransomware.live/v2`), no key | `/victims/<year>/<month>` | **Optional**, used only by "Backfill history". It is the upstream feed Ransomwhere.org is built on. |

Ransomwhere.org's `/api/victims` returns only the **latest 100** entries, so history grows with each collection. Use backfill to load earlier months. Please attribute the original sources if you reuse the data.

## Database design
`victims` (unique `victim_key` = hash of name + group + discovery day), `ransomware_groups` (unique slug), `threat_news` (unique link), `alerts` (unique `alert_key`, severity CHECK, reviewed flag), `collection_logs` (per-endpoint status, counts, error), `application_settings` (key/value). Indexes on date, group, country, sector, first-seen. The DB is created automatically at `data/ransomwatch.db` (override with `RANSOMWATCH_DB`).

Design choices: leak-site addresses are **not stored**, only counts; group "descriptions" come from the source or stay empty.

## Alerts
| Type | Rule | Severity |
|---|---|---|
| Newly reported victim | New record after the baseline load | Low |
| New group record | New slug in the group list | Medium |
| Increased group activity | Emerging indicator flagged | Medium / High |
| Sector targeting shift | Share moved >= 10 pp, >= 5 recent reports | Medium |
| Collection failure | Any endpoint fails | High |
| Stale feed | No successful victims collection within the threshold | Medium / High (>3x) |

The first-ever load raises a single baseline alert instead of one alert per historical record. Dedupe keys prevent repeats (per victim, per group, per group/sector per day, per failed log entry).

## Emerging-activity indicator
For each group, reports in the latest *N* days (default 7) are compared with the *N* days before. The earlier count + 0.5 is the expected rate, and the Poisson upper-tail p-value for the recent count is computed. A group is flagged only if recent >= 3, smoothed ratio >= 2.0 and p < 0.05 (High when p < 0.01 and ratio >= 3). This keeps ordinary fluctuation unflagged. A flag is a prompt for analyst review, never confirmation of a campaign.

## Installation (macOS)
```bash
cd RansomWatch
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
## Run
```bash
streamlit run app.py
```
Click **Collect now** in the sidebar for the first load. Optional unattended collection: `python -m src.collector --loop` (or schedule `python -m src.collector --once` with cron/launchd).

## Testing
```bash
python -m pytest -q
```
Tests use mocked API responses only and never need the network. They cover database init, inserts and persistence, duplicate detection, payload validation, API failures, alert generation and deduplication, analytics, CSV exports and a headless render of every page.

## Security considerations
Defensive only: no scraping of leak sites, no Tor, no stolen data, no network scanning. HTTPS requests with timeouts; responses are validated before storage; text is whitespace-cleaned and length-limited; HTML-escaped on display; only http(s) links are kept; all SQL is parameterised; no secrets in code.

## Data limitations
Aggregated claims may be incomplete, delayed, duplicated across groups or wrong. Sector and country are often missing (shown as "Not Classified" / blank and excluded from sector rankings). Dates are discovery dates, not attack dates. Trend indicators need history, so use backfill.

## Website Security Scanner
RansomWatch includes a **Website Security Scanner** page (`src/website_scanner.py`) for basic, non-invasive public website configuration checks. It is a local defensive configuration checker, **not** a full vulnerability assessment tool.

### What it checks
- **HTTPS**: Whether the submitted URL uses HTTPS and whether a single direct connection succeeds.
- **SSL/TLS Certificate**: System trust-store verification, validity dates, expiration status, and certificate hostname information (CN / SANs). A valid certificate confirms identity and transport encryption, not that the site is free of vulnerabilities.
- **HTTP Security Headers**: Presence, observed value, explanation, and hardening recommendations for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`. Missing headers are treated as hardening opportunities, not confirmed vulnerabilities.
- **DNS Information**: Public IPv4 (`A`) and IPv6 (`AAAA`) addresses via standard OS DNS lookup.
- **Server Information**: Publicly disclosed `Server` and technology headers when present, with the caveat that header-based identification is incomplete and can be inaccurate.

### How it works & safety boundaries
- Only accepts `http://` and `https://` URLs.
- Rejects `localhost`, `.local`/`.internal` hostnames, and private, loopback, link-local, reserved, multicast, or unspecified IP addresses—both in the URL and after DNS resolution. (Note: a pre-request DNS check is a practical boundary, not a complete defense against DNS rebinding.)
- Disables automatic redirects (`allow_redirects=False`), uses a short timeout (6 seconds), and caps response body reads at 64 KB.
- Never crawls links, scans ports, tests logins, or sends attack payloads.

### Safe usage & limitations
- Only scan websites you own or have explicit permission to assess.
- Do not expose this local tool as an unrestricted public scanning service.
- No numerical security score is generated; results are reported per check as `pass`, `warning`, `info`, or `error`.

### Running scanner tests
```bash
python -m pytest tests/test_website_scanner.py -q
```

## Vulnerability Intelligence Engine
RansomWatch includes a **Vulnerability Intelligence** module (`src/vuln_collector.py`, `src/vuln_normalizer.py`) stored in the `vulnerabilities` SQLite table.

### Authoritative Data Sources
- **CISA Known Exploited Vulnerabilities (KEV)**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **NVD CVE API v2**: `https://services.nvd.nist.gov/rest/json/cves/2.0` (supports pagination and incremental `lastModStartDate` updates)
- **FIRST EPSS API**: `https://api.first.org/data/v1/epss` (enriches stored CVEs with exploitation probability and percentile)

### Threat Prioritization & Data Integrity
- Missing values are stored as `NULL` and displayed as `Missing` (never invented or conflated with `0.0`).
- Prioritization signals are displayed separately: **CVSS severity**, **CISA KEV inclusion**, **FIRST EPSS probability**, **Publication date**, and **Data completeness**.
- **Disclaimer**: CVSS measures technical severity, not exploitation; EPSS estimates exploitation probability and does not prove exploitation.

### Vulnerability Alerts
Automatic deduplicated alerts are raised when:
- A new CISA KEV entry appears (`new_kev_entry`).
- A new `CRITICAL` vulnerability is collected (`new_critical_cve`).
- An existing vulnerability receives an important metadata or severity update (`vuln_important_update`).
- A stored CVE's EPSS probability shifts significantly (`epss_significant_change`).

### Usage & Testing
- Open the dashboard (`streamlit run app.py`), navigate to **Vulnerability Intelligence**, and click **Sync vulnerabilities**.
- Run the vulnerability intelligence tests (mocked API responses):
```bash
python -m pytest tests/test_vulnerability_intelligence.py -q
```

## RansomWatch 2.0 — Threat Investigation Capabilities
Open **Threat Investigation** in the sidebar to access:
- **IP & Domain Lookup** (`src/ioc_investigator.py`): Validates public IPs/domains (blocking private/loopback/local targets), checks DNS/PTR, RDAP, IP geolocation/ASN, and optional VirusTotal v3, AbuseIPDB v2, and AlienVault OTX APIs. Optional API keys can be configured via environment variables (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`) or Streamlit secrets and are never exposed in logs or UI.
- **PCAP Traffic** (`src/pcap_analyzer.py`): Parses uploaded `.pcap` / `.pcapng` captures offline using Scapy to extract IPs, DNS queries, connections, suspicious ports/patterns, and correlations with stored intelligence.
- **IOC Correlation** (`src/ioc_correlator.py`): Links IPs, domains, CVEs, ransomware groups, reported victims, PCAP findings, and alerts strictly from stored SQLite evidence.
- **Investigation Reports** (`src/investigation_report.py`): Exports structured JSON and PDF investigation reports containing overview, indicators, findings, evidence, risk/confidence levels, recommendations, and timestamps.

## Future improvements
Additional documented feeds (CISA advisories, abuse.ch indicators with a free key), a country choropleth, e-mail/webhook alert delivery, per-organisation watchlists, and confidence scoring across sources.
