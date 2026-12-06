"""Parse CISA's Known Exploited Vulnerabilities (KEV) catalog JSON.

Shape (fields as published by CISA)::

    {"title": "CISA Catalog of Known Exploited Vulnerabilities",
     "catalogVersion": "2026.12.04", "dateReleased": "...", "count": 1814,
     "vulnerabilities": [{"cveID": "...", "vendorProject": "...", "product": "...",
        "vulnerabilityName": "...", "dateAdded": "YYYY-MM-DD",
        "shortDescription": "...", "requiredAction": "...", "dueDate": "YYYY-MM-DD",
        "knownRansomwareCampaignUse": "Known" | "Unknown", "notes": "...", "cwes": [...]}]}
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from ..models import KevEntry

__all__ = ["KevParseError", "parse_kev"]

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


class KevParseError(ValueError):
    pass


def _date(value: Any) -> dt.date | None:
    if not isinstance(value, str):
        return None
    try:
        return dt.date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def parse_kev(doc: Any, warnings: list[str]) -> tuple[dict[str, KevEntry], str]:
    """Return ``(entries by CVE id, catalogVersion)``. Bad entries are skipped with a warning."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise KevParseError("KEV document must be an object with a 'vulnerabilities' list")
    out: dict[str, KevEntry] = {}
    for i, raw in enumerate(doc["vulnerabilities"]):
        if not isinstance(raw, dict):
            warnings.append(f"KEV: entry {i} is not an object")
            continue
        cve_id = str(raw.get("cveID", "")).strip()
        if not _CVE_ID.match(cve_id):
            warnings.append(f"KEV: entry {i} has invalid cveID {raw.get('cveID')!r}")
            continue
        added = _date(raw.get("dateAdded"))
        if added is None:
            warnings.append(f"KEV: {cve_id} has no valid dateAdded, skipped")
            continue
        due = _date(raw.get("dueDate"))
        if raw.get("dueDate") and due is None:
            warnings.append(f"KEV: {cve_id} has an unreadable dueDate {raw.get('dueDate')!r}")
        out[cve_id] = KevEntry(
            cve_id=cve_id,
            vendor_project=str(raw.get("vendorProject", "")),
            product=str(raw.get("product", "")),
            name=str(raw.get("vulnerabilityName", "")),
            date_added=added,
            due_date=due,
            required_action=str(raw.get("requiredAction", "")),
            known_ransomware=str(raw.get("knownRansomwareCampaignUse", "Unknown")),
            short_description=str(raw.get("shortDescription", "")),
        )
    return out, str(doc.get("catalogVersion", ""))
