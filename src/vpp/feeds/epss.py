"""Parse FIRST EPSS scores from the daily CSV or from the API's JSON.

Daily CSV (``epss_scores-YYYY-mm-dd.csv.gz``)::

    #model_version:v2025.03.14,score_date:2026-12-04T12:55:00Z
    cve,epss,percentile
    CVE-1999-0001,0.01141,0.78010

API (``https://api.first.org/data/v1/epss?cve=...``)::

    {"status": "OK", "status-code": 200, "version": "1.0", "total": 1,
     "data": [{"cve": "CVE-2021-44228", "epss": "0.999990000",
               "percentile": "1.000000000", "date": "2026-12-04"}]}

EPSS is the probability (0-1) that a CVE is exploited in the next 30 days.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import math
import re
from typing import Any

from ..models import EpssScore

__all__ = ["EpssParseError", "parse_epss_csv", "parse_epss_json"]

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


class EpssParseError(ValueError):
    pass


def _prob(value: Any) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or not 0.0 <= f <= 1.0:
        return None
    return f


def _date(value: Any) -> dt.date | None:
    if not isinstance(value, str):
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def _add(out: dict[str, EpssScore], warnings: list[str], cve: Any, epss: Any, pct: Any, day: dt.date | None) -> None:
    cve_id = str(cve or "").strip()
    if not _CVE_ID.match(cve_id):
        warnings.append(f"EPSS: skipped row with invalid CVE id {cve!r}")
        return
    e, p = _prob(epss), _prob(pct)
    if e is None or p is None:
        warnings.append(f"EPSS: {cve_id} has out-of-range or non-numeric values ({epss!r}, {pct!r})")
        return
    out[cve_id] = EpssScore(cve_id, e, p, day)


def parse_epss_csv(text: str, warnings: list[str]) -> tuple[dict[str, EpssScore], dt.date | None]:
    """Parse the daily CSV (already decompressed). Returns ``(scores, score_date)``."""
    score_date: dt.date | None = None
    lines = text.splitlines()
    body_start = 0
    for i, line in enumerate(lines):
        if line.startswith("#"):
            m = _SCORE_DATE.search(line)
            if m:
                score_date = _date(m.group(1))
            body_start = i + 1
            continue
        break
    reader = csv.DictReader(io.StringIO("\n".join(lines[body_start:])))
    if not reader.fieldnames or not {"cve", "epss", "percentile"} <= {f.strip() for f in reader.fieldnames}:
        raise EpssParseError("EPSS CSV must have the header cve,epss,percentile")
    out: dict[str, EpssScore] = {}
    for row in reader:
        _add(out, warnings, row.get("cve"), row.get("epss"), row.get("percentile"), score_date)
    return out, score_date


def parse_epss_json(doc: Any, warnings: list[str]) -> tuple[dict[str, EpssScore], dt.date | None]:
    """Parse an EPSS API response. Returns ``(scores, newest score date)``."""
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise EpssParseError("EPSS JSON must be an object with a 'data' list")
    if str(doc.get("status", "OK")).upper() != "OK":
        raise EpssParseError(f"EPSS API returned status {doc.get('status')!r}")
    out: dict[str, EpssScore] = {}
    newest: dt.date | None = None
    for row in doc["data"]:
        if not isinstance(row, dict):
            warnings.append("EPSS: skipped a row that is not an object")
            continue
        day = _date(row.get("date"))
        if day and (newest is None or day > newest):
            newest = day
        _add(out, warnings, row.get("cve"), row.get("epss"), row.get("percentile"), day)
    return out, newest
