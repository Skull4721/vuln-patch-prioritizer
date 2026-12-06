"""Run a scan: inventory + feeds + policy -> :class:`Report`.

This is the only place that ties the pure pieces together. It does no I/O,
so the CLI, the web app and the tests all call the same function.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .grouping import group_findings
from .inventory import LoadedInventory
from .matching import Matcher, ResolvedItem, resolve_items
from .models import CoverageIssue, CveRecord, FeedBundle, Finding, Host, PatchGroup, Priority, SoftwareItem
from .policy import Policy, prioritize

__all__ = ["HostSummary", "Report", "scan"]


@dataclass(frozen=True)
class HostSummary:
    host: Host
    findings: int
    cves: int
    kev_cves: int
    worst: Priority | None
    next_due: dt.date | None
    patches: int
    software: int


@dataclass
class Report:
    today: dt.date
    policy: Policy
    feeds: FeedBundle
    hosts: dict[str, Host]
    software_count: int
    findings: list[Finding]
    patches: list[PatchGroup]
    coverage: list[CoverageIssue]
    inventory_errors: list[str] = field(default_factory=list)
    inventory_warnings: list[str] = field(default_factory=list)
    match_warnings: list[str] = field(default_factory=list)
    software_per_host: dict[str, int] = field(default_factory=dict)
    items: list[SoftwareItem] = field(default_factory=list)

    # ---- summaries used by the dashboard, the HTML report and the CLI ----
    def priority_counts(self, unit: str = "findings") -> dict[Priority, int]:
        counts: Counter[Priority] = Counter()
        if unit == "patches":
            counts.update(p.priority for p in self.patches)
        else:
            counts.update(f.priority for f in self.findings)
        return {p: counts.get(p, 0) for p in Priority}

    @property
    def cve_ids(self) -> list[str]:
        return sorted({f.cve_id for f in self.findings})

    @property
    def kev_cve_ids(self) -> list[str]:
        return sorted({f.cve_id for f in self.findings if f.kev})

    @property
    def affected_hosts(self) -> list[str]:
        return sorted({f.host for f in self.findings})

    @property
    def exposed_urgent_hosts(self) -> list[str]:
        """Internet-facing hosts with at least one P1 or P2 finding."""
        return sorted({f.host for f in self.findings if f.match.item.internet_facing and f.priority <= Priority.P2})

    @property
    def overdue_kev_findings(self) -> int:
        return sum(1 for f in self.findings if f.kev and f.kev.due_date and f.kev.due_date < self.today)

    def host_summaries(self) -> list[HostSummary]:
        by_host: dict[str, list[Finding]] = defaultdict(list)
        for f in self.findings:
            by_host[f.host].append(f)
        out = []
        for name, host in self.hosts.items():
            fs = by_host.get(name, [])
            out.append(
                HostSummary(
                    host=host,
                    findings=len(fs),
                    cves=len({f.cve_id for f in fs}),
                    kev_cves=len({f.cve_id for f in fs if f.kev}),
                    worst=min((f.priority for f in fs), default=None),
                    next_due=min((f.due for f in fs), default=None),
                    patches=len({f.match.patch_key for f in fs}),
                    software=self.software_per_host.get(name, 0),
                )
            )
        out.sort(key=lambda h: (h.worst or 99, h.next_due or dt.date.max, -h.findings, h.host.name))
        return out

    def findings_for_host(self, name: str) -> list[Finding]:
        return sorted((f for f in self.findings if f.host == name), key=lambda f: (f.priority, f.due, f.cve_id))

    def patches_for_host(self, name: str) -> list[PatchGroup]:
        return [p for p in self.patches if name in p.targets]

    def findings_for_cve(self, cve_id: str) -> list[Finding]:
        return sorted((f for f in self.findings if f.cve_id == cve_id), key=lambda f: (f.priority, f.host))

    def software_for_host(self, name: str) -> list[SoftwareItem]:
        return [i for i in self.items if i.host == name]

    def cve(self, cve_id: str) -> CveRecord | None:
        return self.feeds.cves.get(cve_id)

    def patch(self, patch_id: str) -> PatchGroup | None:
        return next((p for p in self.patches if p.patch_id == patch_id), None)


def scan(inventory: LoadedInventory, feeds: FeedBundle, policy: Policy, today: dt.date) -> Report:
    resolved, coverage = resolve_items(inventory.items)
    per_host: dict[str, list[ResolvedItem]] = defaultdict(list)
    for r in resolved:
        per_host[r.item.host].append(r)

    matcher = Matcher(feeds.cves)
    findings: list[Finding] = []
    for host in sorted(per_host):
        for m in matcher.match_host(per_host[host]):
            cve = feeds.cves[m.cve_id]
            findings.append(prioritize(m, cve, feeds.kev.get(m.cve_id), feeds.epss.get(m.cve_id), policy, today))
    findings.sort(key=lambda f: (f.priority, f.due, f.host, f.cve_id))

    report = Report(
        today=today,
        policy=policy,
        feeds=feeds,
        hosts=dict(sorted(inventory.hosts.items())),
        software_count=len(inventory.items),
        findings=findings,
        patches=group_findings(findings),
        coverage=sorted(coverage, key=lambda c: (c.kind, c.item.host, c.item.product)),
        inventory_errors=list(inventory.errors),
        inventory_warnings=list(inventory.warnings),
        match_warnings=list(matcher.warnings),
        software_per_host=dict(Counter(i.host for i in inventory.items)),
        items=list(inventory.items),
    )
    return report
