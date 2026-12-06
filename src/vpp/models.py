"""Plain data types shared by the parsers, the matcher, the policy and the UI."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Criticality(IntEnum):
    """How much the business depends on a host. Higher is more important."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Criticality:
        key = value.strip().upper()
        if key in cls.__members__:
            return cls[key]
        raise ValueError(f"business_criticality must be one of low/medium/high/critical, got {value!r}")

    @property
    def label(self) -> str:
        return self.name.lower()


class Priority(IntEnum):
    """Patch priority. Lower number = patch sooner."""

    P1 = 1
    P2 = 2
    P3 = 3
    P4 = 4
    P5 = 5

    @property
    def label(self) -> str:
        return _PRIORITY_LABELS[self]


_PRIORITY_LABELS = {
    Priority.P1: "Patch now",
    Priority.P2: "Urgent",
    Priority.P3: "High",
    Priority.P4: "Medium",
    Priority.P5: "Low",
}


@dataclass(frozen=True)
class SoftwareItem:
    """One row of the inventory: a product installed on a host."""

    host: str
    os: str
    vendor: str
    product: str
    version: str
    internet_facing: bool
    business_criticality: Criticality
    cpe: str = ""  # optional explicit CPE override from the inventory
    row: int = 0  # 1-based source row, for error messages


@dataclass(frozen=True)
class Host:
    name: str
    os: str
    internet_facing: bool
    business_criticality: Criticality


@dataclass(frozen=True)
class CvssScore:
    version: str  # "3.1", "3.0", "4.0" or "2.0"
    base_score: float
    severity: str
    vector: str
    source: str


class VersionBound(Enum):
    START_INCLUDING = "versionStartIncluding"
    START_EXCLUDING = "versionStartExcluding"
    END_INCLUDING = "versionEndIncluding"
    END_EXCLUDING = "versionEndExcluding"


@dataclass(frozen=True)
class CpeMatch:
    """One ``cpeMatch`` entry from an NVD configuration node."""

    criteria: str
    vulnerable: bool
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @property
    def has_range(self) -> bool:
        return any(
            (
                self.version_start_including,
                self.version_start_excluding,
                self.version_end_including,
                self.version_end_excluding,
            )
        )

    def describe_range(self) -> str:
        parts = []
        if self.version_start_including:
            parts.append(f">= {self.version_start_including}")
        if self.version_start_excluding:
            parts.append(f"> {self.version_start_excluding}")
        if self.version_end_excluding:
            parts.append(f"< {self.version_end_excluding}")
        if self.version_end_including:
            parts.append(f"<= {self.version_end_including}")
        return ", ".join(parts) if parts else "exact version in CPE"


@dataclass(frozen=True)
class ConfigNode:
    operator: str  # "OR" | "AND"
    negate: bool
    matches: tuple[CpeMatch, ...]


@dataclass(frozen=True)
class Configuration:
    operator: str  # "OR" | "AND" (how nodes combine)
    negate: bool
    nodes: tuple[ConfigNode, ...]


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    description: str
    published: dt.date | None
    last_modified: dt.date | None
    cvss: CvssScore | None
    cwes: tuple[str, ...]
    configurations: tuple[Configuration, ...]
    references: tuple[str, ...] = ()
    # KEV fields as embedded by NVD (the KEV feed is still the source of truth)
    nvd_kev_added: dt.date | None = None


@dataclass(frozen=True)
class KevEntry:
    cve_id: str
    vendor_project: str
    product: str
    name: str
    date_added: dt.date
    due_date: dt.date | None
    required_action: str
    known_ransomware: str
    short_description: str = ""


@dataclass(frozen=True)
class EpssScore:
    cve_id: str
    epss: float
    percentile: float
    date: dt.date | None


@dataclass
class FeedBundle:
    """Everything loaded from the vulnerability feeds, keyed by CVE id."""

    cves: dict[str, CveRecord] = field(default_factory=dict)
    kev: dict[str, KevEntry] = field(default_factory=dict)
    epss: dict[str, EpssScore] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    snapshot_label: str = ""
    kev_catalog_version: str = ""
    epss_date: dt.date | None = None
    nvd_timestamp: str = ""


@dataclass(frozen=True)
class Match:
    """A software item that falls inside a vulnerable cpeMatch."""

    item: SoftwareItem
    cve_id: str
    cpe_match: CpeMatch
    fixed_in: str | None  # minimum fixed version if the range tells us
    fix_hint: str  # human-readable upgrade instruction
    patch_key: tuple[str, str, str] = ("", "", "")  # (cpe vendor, cpe product, edition)
    display: str = ""  # product name for people, e.g. "Google Chrome"


@dataclass(frozen=True)
class Finding:
    """A prioritised match: one CVE on one product on one host."""

    match: Match
    cve: CveRecord
    kev: KevEntry | None
    epss: EpssScore | None
    priority: Priority
    due: dt.date
    reason: str
    rule: str  # short id of the policy rule that fired

    @property
    def host(self) -> str:
        return self.match.item.host

    @property
    def cve_id(self) -> str:
        return self.cve.cve_id


@dataclass
class PatchGroup:
    """One patch action ("upgrade X") and everything it fixes."""

    patch_id: str
    vendor: str
    product: str
    display_name: str
    priority: Priority
    due: dt.date
    findings: list[Finding]
    # host -> (installed version, version to upgrade to)
    targets: dict[str, tuple[str, str]]
    kev_count: int
    max_cvss: float | None
    max_epss: float | None
    internet_facing_hosts: int

    @property
    def cve_ids(self) -> list[str]:
        return sorted({f.cve_id for f in self.findings})

    @property
    def hosts(self) -> list[str]:
        return sorted(self.targets)


@dataclass(frozen=True)
class CoverageIssue:
    """Inventory rows we could not evaluate, so the report never hides gaps."""

    item: SoftwareItem
    kind: str  # "unmapped" | "bad_version" | "bad_cpe"
    detail: str
