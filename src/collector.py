"""Data collection engine: fetch, validate, normalise, store, then run alert rules.

Run from the command line for scheduled collection (cron / launchd):
    python -m src.collector --once
    python -m src.collector --loop --interval-hours 6
"""
from __future__ import annotations

import argparse
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import requests

from . import alert_engine, normalizer
from .config import (RANSOMWARE_LIVE_BASE_URL, RANSOMWARE_LIVE_SOURCE, RANSOMWHERE_SOURCE, USER_AGENT)
from .database import Database

log = logging.getLogger("ransomwatch.collector")


class CollectionError(RuntimeError):
    """Network, HTTP, JSON or validation failure while collecting from a source."""


@dataclass
class StepResult:
    endpoint: str
    status: str = "failed"
    fetched: int = 0
    new: int = 0
    skipped: int = 0
    error: str | None = None


@dataclass
class CollectionResult:
    steps: list[StepResult] = field(default_factory=list)
    alerts: dict[str, int] = field(default_factory=dict)
    baseline: bool = False

    @property
    def success(self) -> bool:
        return bool(self.steps) and all(s.status == "success" for s in self.steps)

    @property
    def any_success(self) -> bool:
        return any(s.status == "success" for s in self.steps)

    @property
    def new_victims(self) -> int:
        return sum(s.new for s in self.steps if s.endpoint == "victims")

    def errors(self) -> list[str]:
        return [f"{s.endpoint}: {s.error}" for s in self.steps if s.error]


class Collector:
    def __init__(self, db: Database, session: Any | None = None, base_url: str | None = None,
                 timeout: float | None = None, retries: int = 1, backoff_seconds: float = 2.0) -> None:
        self.db = db
        self.session = session or requests.Session()
        self.base_url = (base_url or db.get_setting("api_base_url") or "").rstrip("/")
        self.timeout = timeout if timeout is not None else db.get_float("request_timeout_seconds")
        self.retries = retries
        self.backoff = backoff_seconds

    # ---- HTTP -------------------------------------------------------------
    def _get_json(self, url: str) -> Any:
        last_error = "unknown error"
        for attempt in range(self.retries + 1):
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            except requests.RequestException as exc:
                last_error = f"Request failed: {exc.__class__.__name__}: {exc}"
            else:
                if resp.status_code == 200:
                    try:
                        return resp.json()
                    except (ValueError, json.JSONDecodeError) as exc:
                        raise CollectionError(f"Response from {url} was not valid JSON ({exc})") from exc
                last_error = f"HTTP {resp.status_code} from {url}"
                if resp.status_code < 500 and resp.status_code != 429:
                    break  # client errors will not fix themselves on retry
            if attempt < self.retries:
                time.sleep(self.backoff)
        raise CollectionError(last_error)

    # ---- step runner --------------------------------------------------------
    def _run_step(self, endpoint: str, source: str, trigger: str,
                  fn: Callable[[], StepResult]) -> StepResult:
        log_id = self.db.start_log(trigger, source, endpoint)
        try:
            step = fn()
            step.endpoint = endpoint
            step.status = "success"
            self.db.finish_log(log_id, "success", step.fetched, step.new)
        except (CollectionError, normalizer.ValidationError) as exc:
            step = StepResult(endpoint=endpoint, status="failed", error=str(exc))
            self.db.finish_log(log_id, "failed", error=str(exc))
            alert_engine.collection_failure_alert(self.db, log_id, endpoint, str(exc))
            log.warning("Collection step %s failed: %s", endpoint, exc)
        except Exception as exc:  # defensive: never let one step crash the whole run
            step = StepResult(endpoint=endpoint, status="failed", error=f"Unexpected error: {exc}")
            self.db.finish_log(log_id, "failed", error=step.error)
            alert_engine.collection_failure_alert(self.db, log_id, endpoint, step.error or "")
            log.exception("Unexpected failure in step %s", endpoint)
        return step

    # ---- record ingestion --------------------------------------------------------
    def _ingest_victims(self, records: list[Any], source: str, new_out: list[dict[str, Any]]) -> StepResult:
        step = StepResult(endpoint="victims", fetched=len(records))
        valid = 0
        for raw in records:
            rec = normalizer.normalize_victim(raw, source)
            if rec is None:
                step.skipped += 1
                continue
            valid += 1
            if self.db.upsert_victim(rec):
                step.new += 1
                new_out.append(rec)
        if records and valid == 0:
            raise normalizer.ValidationError("No valid victim records in response")
        return step

    def _victims_step(self, new_out: list[dict[str, Any]]) -> StepResult:
        payload = self._get_json(f"{self.base_url}/api/victims")
        return self._ingest_victims(normalizer.extract_list(payload, "victims", ("victims",)),
                                    RANSOMWHERE_SOURCE, new_out)

    def _groups_step(self, new_out: list[dict[str, Any]]) -> StepResult:
        payload = self._get_json(f"{self.base_url}/api/groups")
        records = normalizer.extract_list(payload, "groups", ("groups",))
        step = StepResult(endpoint="groups", fetched=len(records))
        valid = 0
        for raw in records:
            rec = normalizer.normalize_group(raw, RANSOMWHERE_SOURCE)
            if rec is None:
                step.skipped += 1
                continue
            valid += 1
            if self.db.upsert_group(rec):
                step.new += 1
                new_out.append(rec)
        if records and valid == 0:
            raise normalizer.ValidationError("No valid group records in response")
        return step

    def _news_step(self) -> StepResult:
        payload = self._get_json(f"{self.base_url}/api/news")
        records = normalizer.extract_list(payload, "news", ("news", "articles"))
        step = StepResult(endpoint="news", fetched=len(records))
        for raw in records:
            rec = normalizer.normalize_news(raw, RANSOMWHERE_SOURCE)
            if rec is None:
                step.skipped += 1
            elif self.db.upsert_news(rec):
                step.new += 1
        return step

    def _stats_step(self) -> StepResult:
        stats = normalizer.validate_stats(self._get_json(f"{self.base_url}/api/stats"))
        self.db.set_setting("source_stats", json.dumps(stats))
        return StepResult(endpoint="stats", fetched=1)

    # ---- public API -----------------------------------------------------------------
    def collect(self, trigger: str = "manual") -> CollectionResult:
        """Collect all Ransomwhere.org endpoints, then evaluate alert rules."""
        result = CollectionResult(baseline=self.db.count("victims") == 0)
        new_victims: list[dict[str, Any]] = []
        new_groups: list[dict[str, Any]] = []
        src = RANSOMWHERE_SOURCE
        result.steps.append(self._run_step("groups", src, trigger, lambda: self._groups_step(new_groups)))
        result.steps.append(self._run_step("victims", src, trigger, lambda: self._victims_step(new_victims)))
        result.steps.append(self._run_step("news", src, trigger, self._news_step))
        result.steps.append(self._run_step("stats", src, trigger, self._stats_step))
        if any(s.endpoint == "victims" and s.status == "success" for s in result.steps):
            result.alerts = alert_engine.process_collection(
                self.db, new_victims, new_groups, result.baseline, src)
        alert_engine.stale_feed_alert(self.db)
        return result

    def backfill_history(self, months: int, trigger: str = "backfill") -> CollectionResult:
        """Load past months from ransomware.live (the upstream feed). No per-victim alerts are raised."""
        result = CollectionResult()
        now = datetime.now(timezone.utc)
        year, month = now.year, now.month
        for _ in range(max(1, min(months, 24))):
            y, m = year, month
            endpoint = f"history/{y}-{m:02d}"

            def step_fn(y: int = y, m: int = m) -> StepResult:
                # The docs show /victims/<year>/<month> without saying whether the month is padded.
                try:
                    payload = self._get_json(f"{RANSOMWARE_LIVE_BASE_URL}/victims/{y}/{m:02d}")
                except CollectionError:
                    payload = self._get_json(f"{RANSOMWARE_LIVE_BASE_URL}/victims/{y}/{m}")
                records = normalizer.extract_list(payload, "history", ("victims",))
                return self._ingest_victims(records, RANSOMWARE_LIVE_SOURCE, [])

            result.steps.append(self._run_step(endpoint, RANSOMWARE_LIVE_SOURCE, trigger, step_fn))
            month -= 1
            if month == 0:
                year, month = year - 1, 12
        if result.any_success:
            alert_engine.activity_alerts(self.db)
        return result


def due_for_refresh(db: Database, now: datetime | None = None) -> bool:
    """True if auto-refresh is on, the interval has elapsed and the last attempt isn't too recent."""
    from .config import MIN_RETRY_MINUTES
    if not db.get_bool("auto_refresh_enabled"):
        return False
    now = now or datetime.now(timezone.utc)

    def age(ts: str | None) -> float:
        if not ts:
            return float("inf")
        return (now - datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds()

    last_ok = db.last_collection("success", "victims")
    since_success_h = age(last_ok["finished_at"] if last_ok else None) / 3600
    since_attempt_min = age(db.last_attempt_time()) / 60
    return since_success_h >= db.get_float("refresh_interval_hours") and since_attempt_min >= MIN_RETRY_MINUTES


def main() -> None:
    parser = argparse.ArgumentParser(description="RansomWatch collector")
    parser.add_argument("--once", action="store_true", help="run one collection and exit")
    parser.add_argument("--loop", action="store_true", help="collect repeatedly")
    parser.add_argument("--interval-hours", type=float, default=None)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    db = Database()
    while True:
        res = Collector(db).collect("scheduled" if args.loop else "cli")
        for s in res.steps:
            print(f"{s.endpoint:8} {s.status:8} fetched={s.fetched} new={s.new} {s.error or ''}")
        if not args.loop:
            break
        time.sleep((args.interval_hours or db.get_float("refresh_interval_hours")) * 3600)


if __name__ == "__main__":
    main()
