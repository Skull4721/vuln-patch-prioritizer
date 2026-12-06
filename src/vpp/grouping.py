"""Turn CVE findings into a patch queue: one row per patch, not per CVE.

IT teams deploy patches, not CVEs. "Update Chrome on 14 machines" fixes
every Chrome CVE on those machines at once, so findings are grouped by the
product that needs updating (CPE vendor + product + edition, so Firefox and
Firefox ESR stay separate). Each group carries:

* the highest priority and earliest due date of its findings,
* per host: the installed version and the version to move to, which is the
  highest fixed version any of that host's findings require,
* counts used for ordering: KEV CVEs, internet-facing hosts, max EPSS.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from .models import Finding, PatchGroup
from .versions import InvalidVersion, Version, parse_version

__all__ = ["group_findings", "patch_id_for", "target_version"]


def patch_id_for(key: tuple[str, str, str]) -> str:
    """Stable, URL-safe id for a patch key, e.g. ``("mozilla", "firefox", "esr")`` -> ``mozilla-firefox-esr``."""
    text = "-".join(p for p in key if p)
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def target_version(findings: Iterable[Finding]) -> str:
    """The version a host must reach to clear all the given findings.

    ``">= X"`` when NVD gives an exclusive upper bound (the fixed version),
    ``"> X"`` when it only gives an inclusive one, otherwise a pointer to the
    vendor advisory.
    """
    best_key: tuple[Version, int] | None = None
    best_text = "see vendor advisory"
    for f in findings:
        m = f.match
        options: list[tuple[str, str, int]] = []
        if m.fixed_in:
            options.append((m.fixed_in, f">= {m.fixed_in}", 0))
        if m.cpe_match.version_end_including:
            options.append((m.cpe_match.version_end_including, f"> {m.cpe_match.version_end_including}", 1))
        for raw, rendered, strict in options:
            try:
                key = (parse_version(raw), strict)
            except InvalidVersion:
                continue
            if best_key is None or key > best_key:
                best_key, best_text = key, rendered
    return best_text


def group_findings(findings: Iterable[Finding]) -> list[PatchGroup]:
    by_key: dict[tuple[str, str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        by_key[f.match.patch_key].append(f)

    groups: list[PatchGroup] = []
    for key, items in by_key.items():
        vendor, product, _edition = key
        per_host: dict[str, list[Finding]] = defaultdict(list)
        for f in items:
            per_host[f.host].append(f)
        targets = {}
        for host, host_findings in per_host.items():
            installed = ", ".join(sorted({f.match.item.version for f in host_findings}))
            targets[host] = (installed, target_version(host_findings))
        cvss = [f.cve.cvss.base_score for f in items if f.cve.cvss]
        epss = [f.epss.epss for f in items if f.epss]
        display = items[0].match.display or product
        groups.append(
            PatchGroup(
                patch_id=patch_id_for(key),
                vendor=vendor,
                product=product,
                display_name=display,
                priority=min(f.priority for f in items),
                due=min(f.due for f in items),
                findings=sorted(items, key=lambda f: (f.priority, f.due, f.host, f.cve_id)),
                targets=dict(sorted(targets.items())),
                kev_count=len({f.cve_id for f in items if f.kev}),
                max_cvss=max(cvss) if cvss else None,
                max_epss=max(epss) if epss else None,
                internet_facing_hosts=len({f.host for f in items if f.match.item.internet_facing}),
            )
        )
    groups.sort(
        key=lambda g: (
            g.priority,
            g.due,
            -g.kev_count,
            -g.internet_facing_hosts,
            -len(g.targets),
            -(g.max_epss or 0.0),
            g.patch_id,
        )
    )
    return groups
