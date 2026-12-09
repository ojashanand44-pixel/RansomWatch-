"""SQLite persistence layer for RansomWatch."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import pandas as pd

from .config import DB_PATH, DEFAULT_SETTINGS

SCHEMA = """
CREATE TABLE IF NOT EXISTS victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    victim_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    group_slug TEXT NOT NULL,
    country TEXT,
    sector TEXT,
    discovered_at TEXT,
    attack_date TEXT,
    website TEXT,
    description TEXT,
    source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_victims_discovered ON victims(discovered_at);
CREATE INDEX IF NOT EXISTS idx_victims_group ON victims(group_slug);
CREATE INDEX IF NOT EXISTS idx_victims_country ON victims(country);
CREATE INDEX IF NOT EXISTS idx_victims_sector ON victims(sector);
CREATE INDEX IF NOT EXISTS idx_victims_first_seen ON victims(first_seen_at);

CREATE TABLE IF NOT EXISTS ransomware_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT,
    leak_site_count INTEGER NOT NULL DEFAULT 0 CHECK (leak_site_count >= 0),
    leak_site_online_count INTEGER NOT NULL DEFAULT 0 CHECK (leak_site_online_count >= 0),
    profile_links TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_news (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    link TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    published_at TEXT,
    publisher TEXT,
    source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_news_published ON threat_news(published_at);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key TEXT NOT NULL UNIQUE,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    related_ref TEXT,
    created_at TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0, 1)),
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_reviewed ON alerts(reviewed);

CREATE TABLE IF NOT EXISTS collection_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    trigger_type TEXT NOT NULL,
    source TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed')),
    records_fetched INTEGER NOT NULL DEFAULT 0,
    records_new INTEGER NOT NULL DEFAULT 0,
    error_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_endpoint_status ON collection_logs(endpoint, status);

CREATE TABLE IF NOT EXISTS application_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL UNIQUE,
    description TEXT,
    vendor TEXT,
    product TEXT,
    cvss_score REAL,
    cvss_severity TEXT,
    cvss_version TEXT,
    published_at TEXT,
    last_modified_at TEXT,
    kev_status INTEGER NOT NULL DEFAULT 0 CHECK (kev_status IN (0, 1)),
    kev_date_added TEXT,
    kev_due_date TEXT,
    kev_ransomware_use TEXT,
    kev_name TEXT,
    epss_score REAL,
    epss_percentile REAL,
    epss_date TEXT,
    affected_versions TEXT NOT NULL DEFAULT '[]',
    source_links TEXT NOT NULL DEFAULT '[]',
    sources TEXT NOT NULL DEFAULT '[]',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vuln_published ON vulnerabilities(published_at);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(cvss_severity);
CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(kev_status);
CREATE INDEX IF NOT EXISTS idx_vuln_epss ON vulnerabilities(epss_score);

CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip', 'domain')),
    risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High', 'Unknown')),
    confidence TEXT NOT NULL CHECK (confidence IN ('Low', 'Medium', 'High')),
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    dns_json TEXT NOT NULL DEFAULT '{}',
    geo_json TEXT NOT NULL DEFAULT '{}',
    whois_json TEXT NOT NULL DEFAULT '{}',
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    sources_used TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_indicator ON investigations(indicator);
CREATE INDEX IF NOT EXISTS idx_inv_created ON investigations(created_at);

CREATE TABLE IF NOT EXISTS pcap_analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    unique_ips_json TEXT NOT NULL DEFAULT '[]',
    dns_queries_json TEXT NOT NULL DEFAULT '[]',
    connections_json TEXT NOT NULL DEFAULT '[]',
    findings_json TEXT NOT NULL DEFAULT '[]',
    correlations_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pcap_created ON pcap_analyses(created_at);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_victim_key(name: str, group_slug: str, discovered_at: str | None) -> str:
    """Stable identity for a victim claim: name + group + discovery day."""
    day = (discovered_at or "unknown")[:10]
    raw = f"{name.strip().casefold()}|{group_slug}|{day}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _merge_source_links(existing: list[dict[str, str]], incoming: list[dict[str, str]]) -> list[dict[str, str]]:
    """Merge advisory links without duplicating URLs."""
    seen: set[str] = set()
    merged: list[dict[str, str]] = []
    for item in [*existing, *incoming]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        merged.append({"label": str(item.get("label") or "Advisory"), "url": url})
    return merged[:20]


class Database:
    def __init__(self, path: str | Path = DB_PATH) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            # Safe migration for existing databases created before affected_versions was added.
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(vulnerabilities)").fetchall()}
            if "affected_versions" not in cols:
                conn.execute("ALTER TABLE vulnerabilities ADD COLUMN affected_versions TEXT NOT NULL DEFAULT '[]'")
            now = utc_now_iso()
            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO application_settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, value, now),
                )

    # ---- settings -------------------------------------------------------
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM application_settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: Any) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO application_settings (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (key, str(value), utc_now_iso()),
            )

    def get_float(self, key: str) -> float:
        try:
            return float(self.get_setting(key, DEFAULT_SETTINGS.get(key, "0")))
        except (TypeError, ValueError):
            return float(DEFAULT_SETTINGS[key])

    def get_int(self, key: str) -> int:
        return int(self.get_float(key))

    def get_bool(self, key: str) -> bool:
        return str(self.get_setting(key, "false")).lower() == "true"

    # ---- upserts --------------------------------------------------------
    def upsert_victim(self, rec: dict[str, Any], now: str | None = None) -> bool:
        """Insert a victim claim. Returns True if new, False if it already existed."""
        now = now or utc_now_iso()
        key = make_victim_key(rec["name"], rec["group_slug"], rec.get("discovered_at"))
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO victims (victim_key, name, group_name, group_slug, country, sector,
                       discovered_at, attack_date, website, description, source, first_seen_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(victim_key) DO NOTHING""",
                (key, rec["name"], rec["group_name"], rec["group_slug"], rec.get("country"),
                 rec.get("sector"), rec.get("discovered_at"), rec.get("attack_date"), rec.get("website"),
                 rec.get("description"), rec["source"], now, now),
            )
            if cur.rowcount == 1:
                return True
            # Existing record: refresh last_seen and fill fields that were previously missing.
            conn.execute(
                """UPDATE victims SET last_seen_at = ?,
                       country = COALESCE(country, ?), sector = COALESCE(sector, ?),
                       attack_date = COALESCE(attack_date, ?), website = COALESCE(website, ?),
                       description = COALESCE(description, ?)
                   WHERE victim_key = ?""",
                (now, rec.get("country"), rec.get("sector"), rec.get("attack_date"),
                 rec.get("website"), rec.get("description"), key),
            )
            return False

    def upsert_group(self, rec: dict[str, Any], now: str | None = None) -> bool:
        now = now or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO ransomware_groups (slug, name, description, leak_site_count,
                       leak_site_online_count, profile_links, source, first_seen_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING""",
                (rec["slug"], rec["name"], rec.get("description"), rec.get("leak_site_count", 0),
                 rec.get("leak_site_online_count", 0), json.dumps(rec.get("profile_links", [])),
                 rec["source"], now, now),
            )
            if cur.rowcount == 1:
                return True
            conn.execute(
                """UPDATE ransomware_groups SET name = ?, description = COALESCE(?, description),
                       leak_site_count = ?, leak_site_online_count = ?, profile_links = ?, last_seen_at = ?
                   WHERE slug = ?""",
                (rec["name"], rec.get("description"), rec.get("leak_site_count", 0),
                 rec.get("leak_site_online_count", 0), json.dumps(rec.get("profile_links", [])),
                 now, rec["slug"]),
            )
            return False

    def upsert_news(self, rec: dict[str, Any], now: str | None = None) -> bool:
        now = now or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO threat_news (link, title, published_at, publisher, source, first_seen_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(link) DO NOTHING""",
                (rec["link"], rec["title"], rec.get("published_at"), rec.get("publisher"),
                 rec["source"], now, now),
            )
            if cur.rowcount == 1:
                return True
            conn.execute("UPDATE threat_news SET last_seen_at = ? WHERE link = ?", (now, rec["link"]))
            return False

    def upsert_vulnerability(
        self,
        rec: dict[str, Any],
        now: str | None = None,
        epss_change_threshold: float = 0.15,
    ) -> dict[str, Any]:
        """Insert or merge a vulnerability record by cve_id without inventing missing values."""
        now = now or utc_now_iso()
        cve_id = rec["cve_id"].strip().upper()
        new_links = rec.get("source_links") or []
        new_sources = rec.get("sources") or ([rec["source"]] if rec.get("source") else [])
        new_versions = rec.get("affected_versions") or []
        kev_flag = 1 if rec.get("kev_status") else 0

        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id,)).fetchone()
            if existing is None:
                conn.execute(
                    """INSERT INTO vulnerabilities (
                           cve_id, description, vendor, product, cvss_score, cvss_severity, cvss_version,
                           published_at, last_modified_at, kev_status, kev_date_added, kev_due_date,
                           kev_ransomware_use, kev_name, epss_score, epss_percentile, epss_date,
                           affected_versions, source_links, sources, first_seen_at, last_seen_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        cve_id,
                        rec.get("description"),
                        rec.get("vendor"),
                        rec.get("product"),
                        rec.get("cvss_score"),
                        rec.get("cvss_severity"),
                        rec.get("cvss_version"),
                        rec.get("published_at"),
                        rec.get("last_modified_at"),
                        kev_flag,
                        rec.get("kev_date_added"),
                        rec.get("kev_due_date"),
                        rec.get("kev_ransomware_use"),
                        rec.get("kev_name"),
                        rec.get("epss_score"),
                        rec.get("epss_percentile"),
                        rec.get("epss_date"),
                        json.dumps(new_versions[:25]),
                        json.dumps(new_links),
                        json.dumps(sorted(set(new_sources))),
                        now,
                        now,
                    ),
                )
                return {
                    "cve_id": cve_id,
                    "is_new": True,
                    "kev_added": bool(kev_flag),
                    "new_critical": rec.get("cvss_severity") == "CRITICAL",
                    "important_update": False,
                    "epss_changed": False,
                    "prev_epss": None,
                    "new_epss": rec.get("epss_score"),
                    "epss_date": rec.get("epss_date"),
                    "last_modified_at": rec.get("last_modified_at"),
                    "cvss_severity": rec.get("cvss_severity"),
                    "cvss_score": rec.get("cvss_score"),
                    "vendor": rec.get("vendor"),
                    "product": rec.get("product"),
                    "kev_name": rec.get("kev_name"),
                }

            ex = dict(existing)
            merged_links = _merge_source_links(json.loads(ex.get("source_links") or "[]"), new_links)
            merged_sources = sorted(set(json.loads(ex.get("sources") or "[]")) | set(new_sources))
            merged_versions = list(dict.fromkeys([*json.loads(ex.get("affected_versions") or "[]"), *new_versions]))[:25]

            # Merge fields: prefer incoming non-None values for mutable metadata, preserve existing if incoming is None.
            merged_desc = rec.get("description") if rec.get("description") is not None else ex.get("description")
            merged_vendor = rec.get("vendor") if rec.get("vendor") is not None else ex.get("vendor")
            merged_product = rec.get("product") if rec.get("product") is not None else ex.get("product")
            merged_score = rec.get("cvss_score") if rec.get("cvss_score") is not None else ex.get("cvss_score")
            merged_sev = rec.get("cvss_severity") if rec.get("cvss_severity") is not None else ex.get("cvss_severity")
            merged_ver = rec.get("cvss_version") if rec.get("cvss_version") is not None else ex.get("cvss_version")
            merged_pub = rec.get("published_at") if rec.get("published_at") is not None else ex.get("published_at")
            merged_mod = rec.get("last_modified_at") if rec.get("last_modified_at") is not None else ex.get("last_modified_at")

            merged_kev = 1 if (ex.get("kev_status") == 1 or kev_flag == 1) else 0
            merged_kev_added = rec.get("kev_date_added") if rec.get("kev_date_added") is not None else ex.get("kev_date_added")
            merged_kev_due = rec.get("kev_due_date") if rec.get("kev_due_date") is not None else ex.get("kev_due_date")
            merged_kev_rw = rec.get("kev_ransomware_use") if rec.get("kev_ransomware_use") is not None else ex.get("kev_ransomware_use")
            merged_kev_name = rec.get("kev_name") if rec.get("kev_name") is not None else ex.get("kev_name")

            merged_epss = rec.get("epss_score") if rec.get("epss_score") is not None else ex.get("epss_score")
            merged_pct = rec.get("epss_percentile") if rec.get("epss_percentile") is not None else ex.get("epss_percentile")
            merged_epss_date = rec.get("epss_date") if rec.get("epss_date") is not None else ex.get("epss_date")

            kev_added = (ex.get("kev_status") == 0 and merged_kev == 1)
            prev_mod = ex.get("last_modified_at")
            prev_sev = ex.get("cvss_severity")
            prev_score = ex.get("cvss_score")
            important_update = bool(
                (prev_mod and merged_mod and merged_mod != prev_mod)
                or (prev_sev and merged_sev and merged_sev != prev_sev)
                or (prev_score is not None and merged_score is not None and abs(merged_score - prev_score) >= 1.0)
            )
            prev_epss = ex.get("epss_score")
            epss_changed = bool(
                prev_epss is not None
                and merged_epss is not None
                and abs(merged_epss - prev_epss) >= epss_change_threshold
            )

            conn.execute(
                """UPDATE vulnerabilities SET
                       description = ?, vendor = ?, product = ?, cvss_score = ?, cvss_severity = ?,
                       cvss_version = ?, published_at = ?, last_modified_at = ?, kev_status = ?,
                       kev_date_added = ?, kev_due_date = ?, kev_ransomware_use = ?, kev_name = ?,
                       epss_score = ?, epss_percentile = ?, epss_date = ?, affected_versions = ?, source_links = ?,
                       sources = ?, last_seen_at = ?
                   WHERE cve_id = ?""",
                (
                    merged_desc, merged_vendor, merged_product, merged_score, merged_sev,
                    merged_ver, merged_pub, merged_mod, merged_kev,
                    merged_kev_added, merged_kev_due, merged_kev_rw, merged_kev_name,
                    merged_epss, merged_pct, merged_epss_date, json.dumps(merged_versions), json.dumps(merged_links),
                    json.dumps(merged_sources), now, cve_id,
                ),
            )
            return {
                "cve_id": cve_id,
                "is_new": False,
                "kev_added": kev_added,
                "new_critical": (prev_sev is None and merged_sev == "CRITICAL"),
                "important_update": important_update,
                "epss_changed": epss_changed,
                "prev_epss": prev_epss,
                "new_epss": merged_epss,
                "epss_date": merged_epss_date,
                "last_modified_at": merged_mod,
                "cvss_severity": merged_sev,
                "cvss_score": merged_score,
                "vendor": merged_vendor,
                "product": merged_product,
                "kev_name": merged_kev_name,
            }

    # ---- alerts ---------------------------------------------------------
    def insert_alert(self, alert_key: str, alert_type: str, severity: str, title: str,
                     message: str, related_ref: str | None = None) -> bool:
        """Insert an alert unless one with the same key exists. Returns True if created."""
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO alerts (alert_key, alert_type, severity, title, message,
                       related_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(alert_key) DO NOTHING""",
                (alert_key, alert_type, severity, title, message, related_ref, utc_now_iso()),
            )
            return cur.rowcount == 1

    def mark_alerts_reviewed(self, ids: list[int] | None = None) -> int:
        """Mark the given alert ids (or every unreviewed alert if ids is None) as reviewed."""
        now = utc_now_iso()
        with self.connect() as conn:
            if ids is None:
                cur = conn.execute("UPDATE alerts SET reviewed = 1, reviewed_at = ? WHERE reviewed = 0", (now,))
            else:
                if not ids:
                    return 0
                marks = ",".join("?" for _ in ids)
                cur = conn.execute(
                    f"UPDATE alerts SET reviewed = 1, reviewed_at = ? WHERE reviewed = 0 AND id IN ({marks})",
                    [now, *[int(i) for i in ids]],
                )
            return cur.rowcount

    # ---- collection logs --------------------------------------------------
    def start_log(self, trigger_type: str, source: str, endpoint: str) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO collection_logs (started_at, trigger_type, source, endpoint, status) "
                "VALUES (?, ?, ?, ?, 'running')",
                (utc_now_iso(), trigger_type, source, endpoint),
            )
            return int(cur.lastrowid)

    def finish_log(self, log_id: int, status: str, fetched: int = 0, new: int = 0,
                   error: str | None = None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE collection_logs SET finished_at = ?, status = ?, records_fetched = ?, "
                "records_new = ?, error_message = ? WHERE id = ?",
                (utc_now_iso(), status, fetched, new, error, log_id),
            )

    def last_collection(self, status: str, endpoint: str | None = "victims") -> dict[str, Any] | None:
        sql = "SELECT * FROM collection_logs WHERE status = ?"
        params: list[Any] = [status]
        if endpoint:
            sql += " AND endpoint = ?"
            params.append(endpoint)
        sql += " ORDER BY id DESC LIMIT 1"
        with self.connect() as conn:
            row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def last_attempt_time(self) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT MAX(started_at) AS t FROM collection_logs").fetchone()
        return row["t"] if row else None

    # ---- reads ------------------------------------------------------------
    def count(self, table: str) -> int:
        if table not in {"victims", "ransomware_groups", "threat_news", "alerts", "collection_logs", "vulnerabilities", "investigations", "pcap_analyses"}:
            raise ValueError(f"Unknown table: {table}")
        with self.connect() as conn:
            return int(conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"])

    def _df(self, sql: str, params: tuple = ()) -> pd.DataFrame:
        with self.connect() as conn:
            return pd.read_sql_query(sql, conn, params=params)

    def victims_df(self) -> pd.DataFrame:
        df = self._df("SELECT * FROM victims ORDER BY discovered_at DESC, id DESC")
        df["discovered"] = pd.to_datetime(df["discovered_at"], utc=True, errors="coerce")
        df["first_seen"] = pd.to_datetime(df["first_seen_at"], utc=True, errors="coerce")
        return df

    def groups_df(self) -> pd.DataFrame:
        df = self._df("SELECT * FROM ransomware_groups ORDER BY name COLLATE NOCASE")
        df["profile_links"] = df["profile_links"].apply(lambda s: json.loads(s) if s else [])
        return df

    def news_df(self, limit: int = 20) -> pd.DataFrame:
        return self._df("SELECT * FROM threat_news ORDER BY published_at DESC, id DESC LIMIT ?", (limit,))

    def alerts_df(self) -> pd.DataFrame:
        return self._df("SELECT * FROM alerts ORDER BY created_at DESC, id DESC")

    def logs_df(self, limit: int = 200) -> pd.DataFrame:
        return self._df("SELECT * FROM collection_logs ORDER BY id DESC LIMIT ?", (limit,))

    def vulnerabilities_df(self) -> pd.DataFrame:
        df = self._df("SELECT * FROM vulnerabilities ORDER BY published_at DESC, id DESC")
        df["published"] = pd.to_datetime(df["published_at"], utc=True, errors="coerce")
        df["last_modified"] = pd.to_datetime(df["last_modified_at"], utc=True, errors="coerce")
        df["source_links"] = df["source_links"].apply(lambda s: json.loads(s) if s else [])
        df["sources"] = df["sources"].apply(lambda s: json.loads(s) if s else [])
        if "affected_versions" in df.columns:
            df["affected_versions"] = df["affected_versions"].apply(lambda s: json.loads(s) if s else [])
        return df

    def vulnerability_cves(self, limit: int = 500) -> list[str]:
        safe_limit = int(limit)
        if safe_limit <= 0:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT cve_id FROM vulnerabilities ORDER BY kev_status DESC, last_seen_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [r["cve_id"] for r in rows]

    # ---- investigations ---------------------------------------------------
    def insert_investigation(self, rec: dict[str, Any], now: str | None = None) -> int:
        now = now or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO investigations (
                       indicator, indicator_type, risk_level, confidence, summary,
                       evidence_json, dns_json, geo_json, whois_json,
                       recommendations_json, sources_used, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rec["indicator"],
                    rec["indicator_type"],
                    rec["risk_level"],
                    rec["confidence"],
                    rec["summary"],
                    json.dumps(rec.get("evidence", [])),
                    json.dumps(rec.get("dns", {})),
                    json.dumps(rec.get("geo", {})),
                    json.dumps(rec.get("whois", {})),
                    json.dumps(rec.get("recommendations", [])),
                    json.dumps(rec.get("sources_used", [])),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def investigations_df(self, limit: int = 100) -> pd.DataFrame:
        df = self._df("SELECT * FROM investigations ORDER BY created_at DESC, id DESC LIMIT ?", (int(limit),))
        for col, default in [
            ("evidence_json", []),
            ("dns_json", {}),
            ("geo_json", {}),
            ("whois_json", {}),
            ("recommendations_json", []),
            ("sources_used", []),
        ]:
            if col in df.columns:
                df[col] = df[col].apply(lambda s: json.loads(s) if s else default)
        return df

    def insert_pcap_analysis(self, rec: dict[str, Any], now: str | None = None) -> int:
        now = now or utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO pcap_analyses (
                       filename, packet_count, unique_ips_json, dns_queries_json,
                       connections_json, findings_json, correlations_json, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rec["filename"],
                    int(rec.get("packet_count") or 0),
                    json.dumps(rec.get("unique_ips", [])),
                    json.dumps(rec.get("dns_queries", [])),
                    json.dumps(rec.get("connections", [])),
                    json.dumps(rec.get("findings", [])),
                    json.dumps(rec.get("correlations", [])),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def pcap_analyses_df(self, limit: int = 50) -> pd.DataFrame:
        df = self._df("SELECT * FROM pcap_analyses ORDER BY created_at DESC, id DESC LIMIT ?", (int(limit),))
        for col in ("unique_ips_json", "dns_queries_json", "connections_json", "findings_json", "correlations_json"):
            if col in df.columns:
                df[col] = df[col].apply(lambda s: json.loads(s) if s else [])
        return df
