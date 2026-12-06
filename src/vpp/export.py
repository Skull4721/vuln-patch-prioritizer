"""CSV and JSON exports.

The CSVs are meant to be imported into a ticketing system or opened in
Excel, so every text cell is protected against CSV formula injection: a cell
that starts with ``=``, ``+``, ``-``, ``@``, tab or carriage return gets a
leading apostrophe. Inventory data is user-supplied, so a host named
``=HYPERLINK(...)`` must not turn into a live formula.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from .analysis import Report
from .grouping import patch_id_for
from .models import Finding, PatchGroup

__all__ = ["findings_csv", "patch_title", "patches_csv", "report_dict", "safe_cell"]

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")

FINDING_COLUMNS = (
    "priority",
    "priority_label",
    "due_date",
    "host",
    "os",
    "internet_facing",
    "business_criticality",
    "product",
    "installed_version",
    "upgrade_to",
    "cve",
    "kev",
    "kev_date_added",
    "kev_due_date",
    "epss",
    "epss_percentile",
    "cvss",
    "cvss_severity",
    "rule",
    "reason",
    "patch_id",
)

PATCH_COLUMNS = (
    "patch_id",
    "priority",
    "priority_label",
    "due_date",
    "title",
    "product",
    "host_count",
    "cve_count",
    "kev_cve_count",
    "internet_facing_hosts",
    "max_cvss",
    "max_epss",
    "hosts",
    "cves",
)


def safe_cell(value: Any) -> Any:
    """Neutralise spreadsheet formulas in text cells; leave numbers alone."""
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        # Plain negative numbers are safe and common in data; everything else is quoted.
        try:
            float(value)
        except ValueError:
            return "'" + value
    return value


def _write(columns: tuple[str, ...], rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(columns), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: safe_cell(row.get(k, "")) for k in columns})
    return buf.getvalue()


def _patch_id_for(f: Finding) -> str:
    return patch_id_for(f.match.patch_key)


def finding_row(f: Finding, upgrade_to: str = "") -> dict[str, Any]:
    item = f.match.item
    return {
        "priority": f.priority.name,
        "priority_label": f.priority.label,
        "due_date": f.due.isoformat(),
        "host": item.host,
        "os": item.os,
        "internet_facing": "yes" if item.internet_facing else "no",
        "business_criticality": item.business_criticality.label,
        "product": f.match.display or item.product,
        "installed_version": item.version,
        "upgrade_to": upgrade_to or f.match.fix_hint,
        "cve": f.cve_id,
        "kev": "yes" if f.kev else "no",
        "kev_date_added": f.kev.date_added.isoformat() if f.kev else "",
        "kev_due_date": f.kev.due_date.isoformat() if f.kev and f.kev.due_date else "",
        "epss": f"{f.epss.epss:.5f}" if f.epss else "",
        "epss_percentile": f"{f.epss.percentile:.5f}" if f.epss else "",
        "cvss": f"{f.cve.cvss.base_score:.1f}" if f.cve.cvss else "",
        "cvss_severity": f.cve.cvss.severity if f.cve.cvss else "",
        "rule": f.rule,
        "reason": f.reason,
        "patch_id": _patch_id_for(f),
    }


def patch_title(p: PatchGroup) -> str:
    hosts = len(p.targets)
    cves = len(p.cve_ids)
    kev = f", {p.kev_count} known exploited" if p.kev_count else ""
    return (
        f"Update {p.display_name} on {hosts} host{'s' if hosts != 1 else ''} "
        f"(fixes {cves} CVE{'s' if cves != 1 else ''}{kev})"
    )


def patch_row(p: PatchGroup) -> dict[str, Any]:
    return {
        "patch_id": p.patch_id,
        "priority": p.priority.name,
        "priority_label": p.priority.label,
        "due_date": p.due.isoformat(),
        "title": patch_title(p),
        "product": p.display_name,
        "host_count": len(p.targets),
        "cve_count": len(p.cve_ids),
        "kev_cve_count": p.kev_count,
        "internet_facing_hosts": p.internet_facing_hosts,
        "max_cvss": f"{p.max_cvss:.1f}" if p.max_cvss is not None else "",
        "max_epss": f"{p.max_epss:.5f}" if p.max_epss is not None else "",
        "hosts": "; ".join(f"{h} ({installed} -> {target})" for h, (installed, target) in p.targets.items()),
        "cves": "; ".join(p.cve_ids),
    }


def findings_csv(report: Report) -> str:
    targets = {(h, p.patch_id): t for p in report.patches for h, (_, t) in p.targets.items()}
    rows = []
    for f in report.findings:
        pid = _patch_id_for(f)
        rows.append(finding_row(f, targets.get((f.host, pid), "")))
    return _write(FINDING_COLUMNS, rows)


def patches_csv(report: Report) -> str:
    return _write(PATCH_COLUMNS, [patch_row(p) for p in report.patches])


def report_dict(report: Report) -> dict[str, Any]:
    """A JSON-serialisable summary, used by ``vpp scan --json`` and ``/api/report``."""
    feeds = report.feeds
    return {
        "generated_for": report.today.isoformat(),
        "feeds": {
            "snapshot_label": feeds.snapshot_label,
            "nvd_timestamp": feeds.nvd_timestamp,
            "kev_catalog_version": feeds.kev_catalog_version,
            "epss_date": feeds.epss_date.isoformat() if feeds.epss_date else None,
            "cves_loaded": len(feeds.cves),
        },
        "policy": {
            "epss_threshold": report.policy.epss_threshold,
            "critical_cvss": report.policy.critical_cvss,
            "high_cvss": report.policy.high_cvss,
            "medium_cvss": report.policy.medium_cvss,
            "sla_days": {p.name: d for p, d in report.policy.sla_days.items()},
        },
        "summary": {
            "hosts": len(report.hosts),
            "software_rows": report.software_count,
            "affected_hosts": len(report.affected_hosts),
            "findings": len(report.findings),
            "cves": len(report.cve_ids),
            "kev_cves": len(report.kev_cve_ids),
            "patches": len(report.patches),
            "findings_by_priority": {p.name: n for p, n in report.priority_counts().items()},
            "internet_facing_hosts_with_p1_p2": report.exposed_urgent_hosts,
        },
        "patches": [patch_row(p) for p in report.patches],
        "findings": [finding_row(f) for f in report.findings],
        "coverage": [
            {
                "host": c.item.host,
                "product": c.item.product,
                "version": c.item.version,
                "kind": c.kind,
                "detail": c.detail,
            }
            for c in report.coverage
        ],
        "warnings": {
            "inventory_errors": report.inventory_errors,
            "inventory": report.inventory_warnings,
            "feeds": feeds.warnings,
            "matching": report.match_warnings,
        },
    }
