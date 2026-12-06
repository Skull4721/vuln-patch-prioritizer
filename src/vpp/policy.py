"""The prioritisation policy: which findings to patch first, by when, and why.

Rules are checked in order and the first one that fires decides the
priority. Every finding records the rule id and a plain-English reason, so a
reviewer can always answer "why is this P1?".

==  ========================  ==============================================  =========
#   rule id                   condition                                       priority
==  ========================  ==============================================  =========
1   ``kev``                   CVE is in CISA's KEV catalog                    P1
2   ``epss``                  EPSS >= ``epss_threshold`` (default 0.10)       P2
3   ``critical-exposed``      CVSS >= 9.0 on an internet-facing host          P2
4   ``critical-internal``     CVSS >= 9.0 on an internal host                 P3
5   ``high-important``        CVSS >= 7.0 and host is internet-facing or      P3
                              business criticality high/critical
6   ``high``                  CVSS >= 7.0                                     P4
7   ``medium-important``      CVSS >= 4.0 and host criticality high/critical  P4
8   ``unscored``              NVD has no CVSS score yet                       P4
9   ``low``                   everything else                                 P5
==  ========================  ==============================================  =========

SLA due dates are ``today + sla_days[priority]``: the clock starts when the
scan first sees the finding. For KEV findings, if CISA's ``dueDate`` is still
ahead and earlier than the SLA date, the CISA date is used instead. If the
CISA date has already passed, the normal P1 SLA applies and the reason says
the CISA deadline was missed, so nobody mistakes an old KEV entry for an
old, safe one.
"""

from __future__ import annotations

import datetime as dt
import math
from dataclasses import dataclass, field

from .models import Criticality, CveRecord, EpssScore, Finding, KevEntry, Match, Priority

__all__ = ["DEFAULT_SLA_DAYS", "Policy", "prioritize"]

DEFAULT_SLA_DAYS: dict[Priority, int] = {
    Priority.P1: 3,
    Priority.P2: 7,
    Priority.P3: 30,
    Priority.P4: 60,
    Priority.P5: 90,
}


@dataclass(frozen=True)
class Policy:
    epss_threshold: float = 0.10
    critical_cvss: float = 9.0
    high_cvss: float = 7.0
    medium_cvss: float = 4.0
    sla_days: dict[Priority, int] = field(default_factory=lambda: dict(DEFAULT_SLA_DAYS))

    def __post_init__(self) -> None:
        if not 0.0 <= self.epss_threshold <= 1.0:
            raise ValueError("epss_threshold must be between 0 and 1")
        if not self.medium_cvss <= self.high_cvss <= self.critical_cvss <= 10.0:
            raise ValueError("CVSS thresholds must satisfy medium <= high <= critical <= 10")
        missing = [p for p in Priority if p not in self.sla_days]
        if missing:
            raise ValueError(f"sla_days is missing {', '.join(p.name for p in missing)}")
        if any(d < 0 for d in self.sla_days.values()):
            raise ValueError("sla_days must not be negative")


def _pct(value: float) -> str:
    pct = value * 100
    if pct >= 99.95:
        # Truncate rather than round so 0.99999 reads 99.99%, not a certain-sounding 100.00%.
        return f"{math.floor(pct * 100) / 100:.2f}%"
    return f"{pct:.1f}%" if pct >= 1 else f"{pct:.2f}%"


def _score_context(cve: CveRecord, epss: EpssScore | None) -> str:
    parts = []
    if cve.cvss:
        parts.append(f"CVSS {cve.cvss.base_score:.1f} ({cve.cvss.severity.lower()})")
    else:
        parts.append("no CVSS score yet")
    if epss:
        parts.append(f"EPSS {_pct(epss.epss)}")
    return ", ".join(parts)


def _host_context(match: Match) -> str:
    item = match.item
    exposure = "internet-facing" if item.internet_facing else "internal"
    return f"{item.host} is {exposure} with {item.business_criticality.label} business criticality."


def prioritize(
    match: Match,
    cve: CveRecord,
    kev: KevEntry | None,
    epss: EpssScore | None,
    policy: Policy,
    today: dt.date,
) -> Finding:
    """Apply the policy to one match and return a :class:`Finding`."""
    item = match.item
    cvss = cve.cvss.base_score if cve.cvss else None
    important = item.business_criticality >= Criticality.HIGH
    context = f"{_score_context(cve, epss)}. {_host_context(match)}"

    def finding(priority: Priority, rule: str, why: str, due: dt.date | None = None) -> Finding:
        due_date = due if due is not None else today + dt.timedelta(days=policy.sla_days[priority])
        return Finding(match, cve, kev, epss, priority, due_date, f"{why} {context}", rule)

    if kev is not None:
        why = (
            f"Listed in CISA's Known Exploited Vulnerabilities catalog since {kev.date_added.isoformat()}: "
            "attackers are already using it."
        )
        if kev.known_ransomware.strip().lower() == "known":
            why += " CISA reports use in ransomware campaigns."
        sla_due = today + dt.timedelta(days=policy.sla_days[Priority.P1])
        due = sla_due
        if kev.due_date is not None:
            if kev.due_date < today:
                why += f" CISA's federal deadline ({kev.due_date.isoformat()}) has passed; treat this as overdue."
            else:
                due = min(sla_due, kev.due_date)
        return finding(Priority.P1, "kev", why, due)

    if epss is not None and epss.epss >= policy.epss_threshold:
        why = (
            f"EPSS estimates a {_pct(epss.epss)} chance of exploitation in the next 30 days "
            f"(policy threshold {_pct(policy.epss_threshold)})."
        )
        return finding(Priority.P2, "epss", why)

    if cvss is not None and cvss >= policy.critical_cvss:
        if item.internet_facing:
            return finding(Priority.P2, "critical-exposed", "Critical severity on a host reachable from the internet.")
        return finding(Priority.P3, "critical-internal", "Critical severity, but the host is not internet-facing.")

    if cvss is not None and cvss >= policy.high_cvss:
        if item.internet_facing or important:
            return finding(Priority.P3, "high-important", "High severity on an exposed or business-critical host.")
        return finding(Priority.P4, "high", "High severity on an internal, lower-criticality host.")

    if cvss is not None and cvss >= policy.medium_cvss and important:
        return finding(Priority.P4, "medium-important", "Medium severity on a business-critical host.")

    if cvss is None:
        return finding(Priority.P4, "unscored", "NVD has not scored this CVE yet, so it is not left at the bottom.")

    return finding(Priority.P5, "low", "Lower severity with no sign of active exploitation.")
