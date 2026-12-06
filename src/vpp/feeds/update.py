"""Download fresh NVD, KEV and EPSS data into a feed directory (``vpp update-feeds``).

What it downloads:

* **KEV**: the whole catalog (about 2 MB), with ``If-None-Match`` /
  ``If-Modified-Since`` so an unchanged catalog is not downloaded again.
* **NVD**: only CVEs for the products in your inventory, using the CVE API
  2.0 ``virtualMatchString`` filter, one product at a time. A product file
  younger than ``max_age`` is reused as is. An older one (up to 120 days, the
  API's limit for date ranges) is refreshed with a ``lastModStartDate`` /
  ``lastModEndDate`` query and merged. Anything older is fetched again in full.
  NVD allows 5 requests per 30 s without an API key and 50 with one, so the
  client waits 6 s (or 0.6 s with a key) between requests and backs off on
  HTTP 403/429/503.
* **EPSS**: scores for the CVEs found above, from the FIRST API in batches
  of 100, or the full daily CSV with ``full_epss=True`` (conditional GET).

Every file is parsed before it replaces the old one, so a bad download never
destroys a good cache.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from ..catalog import Identity
from ..cpe import escape_value
from .epss import parse_epss_csv, parse_epss_json
from .kev import parse_kev
from .nvd import parse_nvd_page

__all__ = ["EPSS_API_URL", "EPSS_CSV_URL", "KEV_URL", "NVD_URL", "FeedUpdater", "UpdateResult"]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
USER_AGENT = "vuln-patch-prioritizer/0.1"

NVD_PAGE_SIZE = 2000
NVD_MAX_RANGE_DAYS = 120
EPSS_BATCH = 100
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}


class UpdateError(RuntimeError):
    pass


@dataclass
class UpdateResult:
    kev: str = ""
    nvd: dict[str, str] = field(default_factory=dict)  # product -> "cached" | "incremental" | "full"
    epss: str = ""
    cves: int = 0
    warnings: list[str] = field(default_factory=list)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _nvd_time(value: dt.datetime) -> str:
    # NVD wants ISO-8601 with milliseconds and an offset.
    return value.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


@dataclass
class FeedUpdater:
    out_dir: Path
    client: httpx.Client
    api_key: str = ""
    max_age: dt.timedelta = dt.timedelta(hours=24)
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], dt.datetime] = _now
    max_retries: int = 4
    _last_nvd_call: float | None = field(default=None, init=False)

    # ------------------------------------------------------------------ http
    def _meta_path(self, path: Path) -> Path:
        return path.with_name(path.name + ".meta.json")

    def _read_meta(self, path: Path) -> dict[str, Any]:
        meta = self._meta_path(path)
        if not meta.is_file():
            return {}
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def _write_meta(self, path: Path, meta: dict[str, Any]) -> None:
        _atomic_write(self._meta_path(path), json.dumps(meta, indent=1).encode())

    def _request(
        self, url: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        delay = 6.0
        for attempt in range(self.max_retries + 1):
            resp = self.client.get(url, params=params, headers=headers or {})
            if resp.status_code not in RETRY_STATUSES or attempt == self.max_retries:
                return resp
            retry_after = resp.headers.get("Retry-After", "")
            wait = float(retry_after) if retry_after.isdigit() else delay
            self.sleep(min(wait, 60.0))
            delay *= 2
        raise AssertionError("unreachable")  # pragma: no cover

    def conditional_get(self, url: str, path: Path, validate: Callable[[bytes], None]) -> str:
        """Download ``url`` into ``path`` unless the server says it hasn't changed.

        Returns ``"not-modified"`` or ``"downloaded"``.
        """
        meta = self._read_meta(path) if path.is_file() else {}
        headers = {}
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
        resp = self._request(url, headers=headers)
        if resp.status_code == 304 and path.is_file():
            meta["checked"] = self.now().isoformat()
            self._write_meta(path, meta)
            return "not-modified"
        if resp.status_code != 200:
            raise UpdateError(f"GET {url} returned HTTP {resp.status_code}")
        validate(resp.content)
        _atomic_write(path, resp.content)
        self._write_meta(
            path,
            {
                "url": url,
                "etag": resp.headers.get("ETag", ""),
                "last_modified": resp.headers.get("Last-Modified", ""),
                "fetched": self.now().isoformat(),
                "checked": self.now().isoformat(),
            },
        )
        return "downloaded"

    # ------------------------------------------------------------------- KEV
    def update_kev(self) -> str:
        def validate(body: bytes) -> None:
            entries, _ = parse_kev(json.loads(body), [])
            if not entries:
                raise UpdateError("KEV download contained no entries")

        return self.conditional_get(KEV_URL, self.out_dir / "kev.json", validate)

    # ------------------------------------------------------------------- NVD
    def _nvd_wait(self) -> None:
        gap = 0.6 if self.api_key else 6.0
        if self._last_nvd_call is not None:
            elapsed = time.monotonic() - self._last_nvd_call
            if elapsed < gap:
                self.sleep(gap - elapsed)
        self._last_nvd_call = time.monotonic()

    def _nvd_pages(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        start, vulns, last = 0, [], {}
        while True:
            self._nvd_wait()
            resp = self._request(
                NVD_URL, params={**params, "resultsPerPage": NVD_PAGE_SIZE, "startIndex": start}, headers=headers
            )
            if resp.status_code != 200:
                raise UpdateError(f"NVD returned HTTP {resp.status_code} for {params}")
            doc = resp.json()
            parse_nvd_page(doc, [])  # validate shape before trusting it
            page = doc.get("vulnerabilities", [])
            vulns.extend(page)
            last = doc
            start += len(page)
            if not page or start >= int(doc.get("totalResults", 0)):
                break
        return [
            {
                **last,
                "vulnerabilities": vulns,
                "startIndex": 0,
                "resultsPerPage": len(vulns),
                "totalResults": len(vulns),
            }
        ]

    def update_nvd_product(self, ident: Identity) -> str:
        """Fetch (or refresh) the CVEs for one product. Returns how it was updated."""
        name = f"{ident.part}_{ident.vendor}_{ident.product}".replace("/", "_")
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)
        path = self.out_dir / "nvd" / f"{safe}.json"
        meta = self._read_meta(path) if path.is_file() else {}
        now = self.now()
        fetched = dt.datetime.fromisoformat(meta["fetched"]) if meta.get("fetched") else None
        match = f"cpe:2.3:{ident.part}:{escape_value(ident.vendor)}:{escape_value(ident.product)}"
        params: dict[str, Any] = {"virtualMatchString": match}
        mode = "full"
        if fetched is not None and path.is_file():
            age = now - fetched
            if age < self.max_age:
                return "cached"
            if age < dt.timedelta(days=NVD_MAX_RANGE_DAYS):
                params["lastModStartDate"] = _nvd_time(fetched - dt.timedelta(minutes=5))
                params["lastModEndDate"] = _nvd_time(now)
                mode = "incremental"
        doc = self._nvd_pages(params)[0]
        if mode == "incremental":
            old = json.loads(path.read_text(encoding="utf-8"))
            merged = {v["cve"]["id"]: v for v in old.get("vulnerabilities", []) if isinstance(v, dict) and "cve" in v}
            for v in doc["vulnerabilities"]:
                if isinstance(v, dict) and isinstance(v.get("cve"), dict) and "id" in v["cve"]:
                    merged[v["cve"]["id"]] = v
            doc = {
                **doc,
                "vulnerabilities": list(merged.values()),
                "totalResults": len(merged),
                "resultsPerPage": len(merged),
            }
        _atomic_write(path, json.dumps(doc).encode())
        self._write_meta(path, {"virtualMatchString": match, "fetched": now.isoformat()})
        return mode

    # ------------------------------------------------------------------ EPSS
    def update_epss_api(self, cve_ids: Iterable[str]) -> str:
        ids = sorted(set(cve_ids))
        rows: list[dict[str, Any]] = []
        for i in range(0, len(ids), EPSS_BATCH):
            batch = ids[i : i + EPSS_BATCH]
            resp = self._request(EPSS_API_URL, params={"cve": ",".join(batch)})
            if resp.status_code != 200:
                raise UpdateError(f"EPSS API returned HTTP {resp.status_code}")
            doc = resp.json()
            parse_epss_json(doc, [])
            rows.extend(doc["data"])
        out = {"status": "OK", "status-code": 200, "version": "1.0", "total": len(rows), "data": rows}
        _atomic_write(self.out_dir / "epss.json", json.dumps(out).encode())
        stale = self.out_dir / "epss.csv.gz"
        if stale.exists():
            stale.unlink()  # the loader prefers the CSV; don't let an old one shadow fresh API data
        return f"api ({len(rows)} scores)"

    def update_epss_csv(self) -> str:
        def validate(body: bytes) -> None:
            scores, _ = parse_epss_csv(gzip.decompress(body).decode("utf-8"), [])
            if not scores:
                raise UpdateError("EPSS CSV contained no scores")

        return self.conditional_get(EPSS_CSV_URL, self.out_dir / "epss.csv.gz", validate)

    # ------------------------------------------------------------------- all
    def run(self, identities: Iterable[Identity], *, full_epss: bool = False) -> UpdateResult:
        result = UpdateResult()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        result.kev = self.update_kev()
        seen: set[tuple[str, str, str]] = set()
        for ident in sorted(identities, key=lambda i: (i.part, i.vendor, i.product)):
            key = (ident.part, ident.vendor, ident.product)
            if key in seen:
                continue
            seen.add(key)
            try:
                result.nvd[f"{ident.vendor}:{ident.product}"] = self.update_nvd_product(ident)
            except (UpdateError, httpx.HTTPError, ValueError) as exc:
                result.warnings.append(f"NVD {ident.vendor}:{ident.product}: {exc}")
        cve_ids: set[str] = set()
        for path in (self.out_dir / "nvd").glob("*.json"):
            if path.name.endswith(".meta.json"):
                continue
            records, _ = parse_nvd_page(json.loads(path.read_text(encoding="utf-8")), result.warnings)
            cve_ids |= set(records)
        result.cves = len(cve_ids)
        result.epss = self.update_epss_csv() if full_epss else self.update_epss_api(cve_ids)
        label = {"label": f"Downloaded {self.now().date().isoformat()}", "retrieved": self.now().isoformat()}
        _atomic_write(self.out_dir / "snapshot.json", json.dumps(label, indent=1).encode())
        return result


def make_client(timeout: float = 60.0) -> httpx.Client:
    return httpx.Client(timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
