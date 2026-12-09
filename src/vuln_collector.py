"""Vulnerability Intelligence Collector: CISA KEV, NVD CVE API v2, and FIRST EPSS API.

Handles pagination, incremental updates, timeouts, HTTP rate limits (429/503),
deduplication via SQLite upserts, and per-source synchronization logging.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from . import alert_engine, vuln_normalizer as vn
from .config import (
    CISA_KEV_SOURCE,
    CISA_KEV_URL,
    FIRST_EPSS_SOURCE,
    FIRST_EPSS_URL,
    NVD_CVE_BASE_URL,
    NVD_CVE_SOURCE,
    USER_AGENT,
)
from .database import Database

log = logging.getLogger("ransomwatch.vuln_collector")


class VulnCollectionError(RuntimeError):
    """Network, HTTP, JSON, or payload validation failure while collecting vulnerability feeds."""


@dataclass
class VulnStepResult:
    endpoint: str
    source: str
    status: str = "failed"
    fetched: int = 0
    new: int = 0
    updated: int = 0
    error: str | None = None


@dataclass
class VulnCollectionResult:
    steps: list[VulnStepResult] = field(default_factory=list)
    alerts: dict[str, int] = field(default_factory=dict)

    @property
    def success(self) -> bool:
        return bool(self.steps) and all(s.status == "success" for s in self.steps)

    @property
    def any_success(self) -> bool:
        return any(s.status == "success" for s in self.steps)

    def errors(self) -> list[str]:
        return [f"{s.source}: {s.error}" for s in self.steps if s.error]


def _nvd_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class VulnCollector:
    def __init__(
        self,
        db: Database,
        session: Any | None = None,
        timeout: float | None = None,
        retries: int = 2,
        backoff_seconds: float = 2.0,
    ) -> None:
        self.db = db
        self.session = session or requests.Session()
        self.timeout = timeout if timeout is not None else max(db.get_float("request_timeout_seconds"), 15.0)
        self.retries = retries
        self.backoff = backoff_seconds

    def _get_json(self, url: str, params: dict[str, Any] | None = None) -> Any:
        last_error = "unknown error"
        for attempt in range(self.retries + 1):
            try:
                resp = self.session.get(
                    url,
                    params=params,
                    timeout=self.timeout,
                    headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                )
            except requests.RequestException as exc:
                last_error = f"Request failed: {exc.__class__.__name__}: {exc}"
            else:
                if resp.status_code == 200:
                    try:
                        return resp.json()
                    except (ValueError, json.JSONDecodeError) as exc:
                        raise VulnCollectionError(f"Response from {url} was not valid JSON ({exc})") from exc
                last_error = f"HTTP {resp.status_code} from {url}"
                if resp.status_code not in (429, 500, 502, 503, 504):
                    break
                retry_after = resp.headers.get("Retry-After") if hasattr(resp, "headers") else None
                if retry_after and str(retry_after).isdigit() and attempt < self.retries:
                    time.sleep(min(float(retry_after), 10.0))
                    continue
            if attempt < self.retries:
                time.sleep(self.backoff * (attempt + 1))
        raise VulnCollectionError(last_error)

    def collect_cisa_kev(self, trigger: str = "manual") -> tuple[VulnStepResult, list[dict[str, Any]]]:
        log_id = self.db.start_log(trigger, CISA_KEV_SOURCE, "cisa_kev")
        events: list[dict[str, Any]] = []
        threshold = self.db.get_float("vuln_epss_change_threshold")
        try:
            payload = self._get_json(CISA_KEV_URL)
            records = vn.normalize_cisa_kev_catalog(payload)
            new_count = 0
            upd_count = 0
            for rec in records:
                ev = self.db.upsert_vulnerability(rec, epss_change_threshold=threshold)
                events.append(ev)
                if ev["is_new"]:
                    new_count += 1
                elif ev["kev_added"] or ev["important_update"]:
                    upd_count += 1
            step = VulnStepResult(
                endpoint="cisa_kev",
                source=CISA_KEV_SOURCE,
                status="success",
                fetched=len(records),
                new=new_count,
                updated=upd_count,
            )
            self.db.finish_log(log_id, "success", step.fetched, step.new)
            return step, events
        except Exception as exc:
            err = str(exc)
            log.warning("CISA KEV collection failed: %s", err)
            self.db.finish_log(log_id, "failed", error=err[:500])
            alert_engine.collection_failure_alert(self.db, log_id, CISA_KEV_SOURCE, err)
            return VulnStepResult("cisa_kev", CISA_KEV_SOURCE, "failed", error=err), events

    def collect_nvd_cve(
        self,
        trigger: str = "manual",
        days_back: int | None = None,
        results_per_page: int = 100,
        max_pages: int = 3,
    ) -> tuple[VulnStepResult, list[dict[str, Any]]]:
        log_id = self.db.start_log(trigger, NVD_CVE_SOURCE, "nvd_cve")
        events: list[dict[str, Any]] = []
        threshold = self.db.get_float("vuln_epss_change_threshold")
        days = days_back if days_back is not None else max(self.db.get_int("vuln_nvd_days_back"), 1)
        now = datetime.now(timezone.utc)

        # Incremental update: if NVD was synced before, query by lastModStartDate with 1h overlap.
        last_ok = self.db.last_collection("success", "nvd_cve")
        base_params: dict[str, Any] = {"resultsPerPage": results_per_page}
        if last_ok and last_ok.get("finished_at"):
            last_dt = datetime.strptime(last_ok["finished_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            start_dt = max(last_dt - timedelta(hours=1), now - timedelta(days=30))
            base_params["lastModStartDate"] = _nvd_iso(start_dt)
            base_params["lastModEndDate"] = _nvd_iso(now)
        else:
            start_dt = now - timedelta(days=days)
            base_params["pubStartDate"] = _nvd_iso(start_dt)
            base_params["pubEndDate"] = _nvd_iso(now)

        try:
            fetched = 0
            new_count = 0
            upd_count = 0
            start_index = 0
            pages = 0

            while pages < max_pages:
                params = {**base_params, "startIndex": start_index}
                payload = self._get_json(NVD_CVE_BASE_URL, params=params)
                records, total_results = vn.normalize_nvd_cve_response(payload)
                fetched += len(records)
                for rec in records:
                    ev = self.db.upsert_vulnerability(rec, epss_change_threshold=threshold)
                    events.append(ev)
                    if ev["is_new"]:
                        new_count += 1
                    elif ev["important_update"] or ev["kev_added"]:
                        upd_count += 1

                pages += 1
                start_index += results_per_page
                if not records or start_index >= total_results:
                    break

            step = VulnStepResult(
                endpoint="nvd_cve",
                source=NVD_CVE_SOURCE,
                status="success",
                fetched=fetched,
                new=new_count,
                updated=upd_count,
            )
            self.db.finish_log(log_id, "success", step.fetched, step.new)
            return step, events
        except Exception as exc:
            err = str(exc)
            log.warning("NVD CVE collection failed: %s", err)
            self.db.finish_log(log_id, "failed", error=err[:500])
            alert_engine.collection_failure_alert(self.db, log_id, NVD_CVE_SOURCE, err)
            return VulnStepResult("nvd_cve", NVD_CVE_SOURCE, "failed", error=err), events

    def collect_first_epss(
        self,
        trigger: str = "manual",
        cve_ids: list[str] | None = None,
        batch_size: int = 100,
    ) -> tuple[VulnStepResult, list[dict[str, Any]]]:
        log_id = self.db.start_log(trigger, FIRST_EPSS_SOURCE, "first_epss")
        events: list[dict[str, Any]] = []
        threshold = self.db.get_float("vuln_epss_change_threshold")
        targets = cve_ids if cve_ids is not None else self.db.vulnerability_cves(limit=500)

        try:
            fetched = 0
            new_count = 0
            upd_count = 0

            if targets:
                for i in range(0, len(targets), batch_size):
                    batch = targets[i:i + batch_size]
                    payload = self._get_json(FIRST_EPSS_URL, params={"cve": ",".join(batch)})
                    records = vn.normalize_first_epss_response(payload)
                    fetched += len(records)
                    for rec in records:
                        ev = self.db.upsert_vulnerability(rec, epss_change_threshold=threshold)
                        events.append(ev)
                        if ev["is_new"]:
                            new_count += 1
                        elif ev["epss_changed"]:
                            upd_count += 1
            else:
                payload = self._get_json(FIRST_EPSS_URL, params={"limit": batch_size})
                records = vn.normalize_first_epss_response(payload)
                fetched += len(records)
                for rec in records:
                    ev = self.db.upsert_vulnerability(rec, epss_change_threshold=threshold)
                    events.append(ev)
                    if ev["is_new"]:
                        new_count += 1

            step = VulnStepResult(
                endpoint="first_epss",
                source=FIRST_EPSS_SOURCE,
                status="success",
                fetched=fetched,
                new=new_count,
                updated=upd_count,
            )
            self.db.finish_log(log_id, "success", step.fetched, step.new)
            return step, events
        except Exception as exc:
            err = str(exc)
            log.warning("FIRST EPSS collection failed: %s", err)
            self.db.finish_log(log_id, "failed", error=err[:500])
            alert_engine.collection_failure_alert(self.db, log_id, FIRST_EPSS_SOURCE, err)
            return VulnStepResult("first_epss", FIRST_EPSS_SOURCE, "failed", error=err), events

    def collect_all(self, trigger: str = "manual") -> VulnCollectionResult:
        """Run CISA KEV, NVD CVE API v2, and FIRST EPSS enrichment, then evaluate alerts."""
        result = VulnCollectionResult()
        all_events: list[dict[str, Any]] = []

        for fn in (self.collect_cisa_kev, self.collect_nvd_cve, self.collect_first_epss):
            step, events = fn(trigger)
            result.steps.append(step)
            all_events.extend(events)

        result.alerts = alert_engine.process_vulnerability_collection(self.db, all_events)
        return result
