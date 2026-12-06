"""Parse NVD CVE API 2.0 responses.

The API returns pages shaped like::

    {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
     "format": "NVD_CVE", "version": "2.0", "timestamp": "...",
     "vulnerabilities": [{"cve": {"id": "CVE-...", "metrics": {...},
                                  "configurations": [...], ...}}]}

Feeds are messy and occasionally wrong, so each record is parsed on its own.
A malformed record produces a warning and is skipped; it never stops the
whole scan.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from typing import Any

from ..cpe import CPEError, parse_cpe
from ..models import ConfigNode, Configuration, CpeMatch, CveRecord, CvssScore

__all__ = ["NvdParseError", "parse_cve", "parse_nvd_page"]

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Preference order: newest CVSS version first, NVD's own ("Primary") score first.
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


class NvdParseError(ValueError):
    pass


def _date(value: Any) -> dt.date | None:
    if not isinstance(value, str) or len(value) < 10:
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def _pick_cvss(metrics: Any) -> CvssScore | None:
    """Pick one CVSS score: v3.1 > v3.0 > v4.0 > v2, Primary (NVD) before Secondary.

    v3.x is preferred over v4.0 because most of NVD's history and most
    organisations' SLA policies are written against v3 scores.
    """
    if not isinstance(metrics, dict):
        return None
    order = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
    for key in order:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        ranked = sorted(
            (e for e in entries if isinstance(e, dict)),
            key=lambda e: 0 if e.get("type") == "Primary" else 1,
        )
        for entry in ranked:
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
                continue
            severity = data.get("baseSeverity") or entry.get("baseSeverity") or _severity(float(score))
            return CvssScore(
                version=str(data.get("version", key[-2:])),
                base_score=float(score),
                severity=str(severity).upper(),
                vector=str(data.get("vectorString", "")),
                source=str(entry.get("source", "")),
            )
    return None


def _severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def _parse_match(raw: Any, warnings: list[str], cve_id: str) -> CpeMatch | None:
    if not isinstance(raw, dict):
        warnings.append(f"{cve_id}: cpeMatch entry is not an object")
        return None
    criteria = raw.get("criteria")
    if not isinstance(criteria, str):
        warnings.append(f"{cve_id}: cpeMatch without criteria")
        return None
    try:
        parse_cpe(criteria)
    except CPEError as exc:
        warnings.append(f"{cve_id}: skipped bad CPE {criteria!r} ({exc})")
        return None

    def bound(name: str) -> str | None:
        value = raw.get(name)
        return value.strip() if isinstance(value, str) and value.strip() else None

    return CpeMatch(
        criteria=criteria,
        vulnerable=bool(raw.get("vulnerable", True)),
        version_start_including=bound("versionStartIncluding"),
        version_start_excluding=bound("versionStartExcluding"),
        version_end_including=bound("versionEndIncluding"),
        version_end_excluding=bound("versionEndExcluding"),
    )


def _parse_configurations(raw: Any, warnings: list[str], cve_id: str) -> tuple[Configuration, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        warnings.append(f"{cve_id}: configurations is not a list")
        return ()
    configs: list[Configuration] = []
    for cfg in raw:
        if not isinstance(cfg, dict) or not isinstance(cfg.get("nodes"), list):
            warnings.append(f"{cve_id}: skipped configuration without nodes")
            continue
        nodes: list[ConfigNode] = []
        for node in cfg["nodes"]:
            if not isinstance(node, dict) or not isinstance(node.get("cpeMatch"), list):
                warnings.append(f"{cve_id}: skipped node without cpeMatch")
                continue
            matches = tuple(m for m in (_parse_match(x, warnings, cve_id) for x in node["cpeMatch"]) if m)
            if matches:
                nodes.append(
                    ConfigNode(
                        operator=str(node.get("operator", "OR")).upper(),
                        negate=bool(node.get("negate", False)),
                        matches=matches,
                    )
                )
        if nodes:
            configs.append(
                Configuration(
                    operator=str(cfg.get("operator", "OR")).upper(),
                    negate=bool(cfg.get("negate", False)),
                    nodes=tuple(nodes),
                )
            )
    return tuple(configs)


def parse_cve(raw: Any, warnings: list[str]) -> CveRecord | None:
    """Parse one ``vulnerabilities[]`` item (``{"cve": {...}}``) or a bare cve object."""
    if isinstance(raw, dict) and "cve" in raw:
        raw = raw["cve"]
    if not isinstance(raw, dict):
        warnings.append("NVD: skipped a record that is not an object")
        return None
    cve_id = raw.get("id")
    if not isinstance(cve_id, str) or not _CVE_ID.match(cve_id):
        warnings.append(f"NVD: skipped record with invalid id {cve_id!r}")
        return None
    status = raw.get("vulnStatus")
    if status == "Rejected":
        warnings.append(f"{cve_id}: rejected by NVD, ignored")
        return None

    description = ""
    descs = raw.get("descriptions")
    if isinstance(descs, list):
        for d in descs:
            if isinstance(d, dict) and d.get("lang") == "en" and isinstance(d.get("value"), str):
                description = d["value"].strip()
                break

    cwes: list[str] = []
    for w in raw.get("weaknesses") or []:
        if not isinstance(w, dict):
            continue
        for d in w.get("description") or []:
            if isinstance(d, dict) and isinstance(d.get("value"), str) and d["value"] not in cwes:
                cwes.append(d["value"])

    refs = tuple(
        r["url"] for r in (raw.get("references") or []) if isinstance(r, dict) and isinstance(r.get("url"), str)
    )

    return CveRecord(
        cve_id=cve_id,
        description=description,
        published=_date(raw.get("published")),
        last_modified=_date(raw.get("lastModified")),
        cvss=_pick_cvss(raw.get("metrics")),
        cwes=tuple(cwes),
        configurations=_parse_configurations(raw.get("configurations"), warnings, cve_id),
        references=refs,
        nvd_kev_added=_date(raw.get("cisaExploitAdd")),
    )


def parse_nvd_page(doc: Any, warnings: list[str]) -> tuple[dict[str, CveRecord], str]:
    """Parse one API 2.0 response. Returns ``(records by id, timestamp)``."""
    if not isinstance(doc, dict):
        raise NvdParseError("NVD document must be a JSON object")
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise NvdParseError("NVD document has no 'vulnerabilities' list")
    if doc.get("format") not in (None, "NVD_CVE"):
        warnings.append(f"NVD: unexpected format {doc.get('format')!r}")
    out: dict[str, CveRecord] = {}
    for item in vulns:
        rec = parse_cve(item, warnings)
        if rec:
            out[rec.cve_id] = rec
    return out, str(doc.get("timestamp", ""))


def merge_records(pages: Iterable[dict[str, CveRecord]]) -> dict[str, CveRecord]:
    """Merge pages, keeping the most recently modified copy of each CVE."""
    merged: dict[str, CveRecord] = {}
    for page in pages:
        for cve_id, rec in page.items():
            old = merged.get(cve_id)
            if old is None or (rec.last_modified or dt.date.min) >= (old.last_modified or dt.date.min):
                merged[cve_id] = rec
    return merged
