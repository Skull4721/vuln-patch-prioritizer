"""Shared builders. Synthetic fixtures here use made-up CVE ids in the CVE-2099-* range."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from vpp.feeds import load_feeds
from vpp.inventory import load_inventory
from vpp.models import (
    ConfigNode,
    Configuration,
    CpeMatch,
    Criticality,
    CveRecord,
    CvssScore,
    EpssScore,
    KevEntry,
    SoftwareItem,
)

TODAY = dt.date(2026, 12, 5)
SAMPLE = Path(__file__).resolve().parent.parent / "src" / "vpp" / "data" / "sample" / "inventory.csv"


def item(
    product: str,
    version: str,
    vendor: str = "",
    host: str = "H1",
    facing: bool = False,
    crit: Criticality = Criticality.MEDIUM,
    cpe: str = "",
    row: int = 1,
) -> SoftwareItem:
    return SoftwareItem(host, "Test OS", vendor, product, version, facing, crit, cpe, row)


def cve(
    cve_id: str = "CVE-2099-0001",
    *matches: CpeMatch,
    score: float | None = 7.5,
    configs: tuple[Configuration, ...] | None = None,
) -> CveRecord:
    if configs is None:
        configs = (Configuration("OR", False, (ConfigNode("OR", False, tuple(matches)),)),)
    cvss = CvssScore("3.1", score, "HIGH", "CVSS:3.1/AV:N", "nvd@nist.gov") if score is not None else None
    return CveRecord(cve_id, "synthetic", dt.date(2099, 1, 1), dt.date(2099, 1, 2), cvss, (), configs)


def kev(
    cve_id: str = "CVE-2099-0001",
    added: str = "2026-11-01",
    due: str | None = "2026-11-22",
    ransomware: str = "Unknown",
) -> KevEntry:
    return KevEntry(
        cve_id,
        "V",
        "P",
        "Synthetic",
        dt.date.fromisoformat(added),
        dt.date.fromisoformat(due) if due else None,
        "Apply updates.",
        ransomware,
    )


def epss(cve_id: str = "CVE-2099-0001", score: float = 0.5) -> EpssScore:
    return EpssScore(cve_id, score, 0.9, TODAY)


@pytest.fixture(scope="session")
def snapshot():
    return load_feeds()


@pytest.fixture(scope="session")
def sample_inventory():
    return load_inventory(SAMPLE)


@pytest.fixture(scope="session")
def sample_report(snapshot, sample_inventory):
    from vpp.analysis import scan
    from vpp.policy import Policy

    return scan(sample_inventory, snapshot, Policy(), TODAY)
