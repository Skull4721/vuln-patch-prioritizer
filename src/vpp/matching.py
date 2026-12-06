"""Match inventory items against NVD configurations.

The matcher answers one question per (host, CVE): does any configuration of
the CVE evaluate to true for the software installed on this host, and if so,
which installed product is the vulnerable one?

NVD configurations are small boolean trees::

    configuration (operator AND/OR, negate)
      └── node (operator AND/OR, negate)
            └── cpeMatch (criteria CPE, vulnerable flag, optional version range)

A plain "app before version X" CVE is one configuration with one OR node.
"App on platform" CVEs use AND configurations where the platform entries
have ``vulnerable: false``: those must be present on the host, but they are
not what needs patching. Findings are only created for ``vulnerable: true``
entries.

Design choices (also in the README):

* Vendor and product must be equal; there is no fuzzy matching.
* Range bounds are compared with :mod:`vpp.versions`, using the full
  installed version string, so OpenSSH ``9.8p1`` is above ``9.8`` and
  PAN-OS ``10.2.7-h3`` is above ``10.2.7``.
* A cpeMatch with a concrete version and update (``pan-os:10.2.7:h3``) only
  matches that exact build. With update ``*`` it also matches suffixed
  builds of that version (``openssh:8.5:*`` matches ``8.5p1``).
* An unknown attribute in the inventory (language, target hardware) never
  blocks a match; a known one that differs does (Firefox ESR vs. Firefox).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from .catalog import Identity, resolve
from .cpe import ANY, CPE, NA, attribute_matches, parse_cpe
from .models import Configuration, CoverageIssue, CpeMatch, CveRecord, Match, SoftwareItem
from .versions import InvalidVersion, Version, parse_version

__all__ = [
    "Matcher",
    "ResolvedItem",
    "cpe_match_applies",
    "fix_for",
    "resolve_items",
    "version_in_range",
]


@dataclass(frozen=True)
class ResolvedItem:
    item: SoftwareItem
    identity: Identity
    version: Version


@lru_cache(maxsize=65536)
def _cpe(criteria: str) -> CPE:
    return parse_cpe(criteria)


@lru_cache(maxsize=65536)
def _ver(value: str) -> Version:
    return parse_version(value)


def resolve_items(items: Iterable[SoftwareItem]) -> tuple[list[ResolvedItem], list[CoverageIssue]]:
    """Map each inventory row to a CPE identity and a parsed version."""
    resolved: list[ResolvedItem] = []
    issues: list[CoverageIssue] = []
    for item in items:
        identity, note = resolve(item.vendor, item.product, item.cpe)
        if identity is None:
            kind = "bad_cpe" if note.startswith("invalid cpe") else "unmapped"
            issues.append(CoverageIssue(item, kind, note))
            continue
        try:
            version = _ver(item.version)
        except InvalidVersion as exc:
            issues.append(CoverageIssue(item, "bad_version", str(exc)))
            continue
        if identity.source == "derived":
            issues.append(CoverageIssue(item, "derived", note))
        resolved.append(ResolvedItem(item, identity, version))
    return resolved, issues


def version_in_range(version: Version, m: CpeMatch) -> bool:
    """Check ``version`` against the cpeMatch's start/end bounds.

    Raises :class:`InvalidVersion` if a bound in the feed is unreadable.
    """
    if m.version_start_including and version < _ver(m.version_start_including):
        return False
    if m.version_start_excluding and version <= _ver(m.version_start_excluding):
        return False
    if m.version_end_excluding and version >= _ver(m.version_end_excluding):
        return False
    return not (m.version_end_including and version > _ver(m.version_end_including))


def _exact_version_matches(crit: CPE, version: Version) -> bool:
    if "version" in crit.wildcards:
        return attribute_matches(crit.version, version.original.lower(), criteria_wildcard=True)
    if crit.update in (ANY,):
        base = _ver(crit.version)
        return version == base or version.startswith(base)
    if crit.update == NA:
        return version == _ver(crit.version)
    return version == _ver(f"{crit.version}-{crit.update}")


def cpe_match_applies(m: CpeMatch, r: ResolvedItem) -> bool:
    """Does this cpeMatch entry cover this installed product?"""
    crit = _cpe(m.criteria)
    ident = r.identity
    if crit.part != ANY and crit.part != ident.part:
        return False
    if (crit.vendor, crit.product) != (ident.vendor, ident.product):
        return False
    if not attribute_matches(crit.sw_edition, ident.sw_edition, criteria_wildcard="sw_edition" in crit.wildcards):
        return False
    if m.has_range:
        if crit.version not in (ANY, NA) and not _exact_version_matches(crit, r.version):
            return False
        return version_in_range(r.version, m)
    if crit.version == ANY:
        return True  # every version is listed as affected
    if crit.version == NA:
        return False
    return _exact_version_matches(crit, r.version)


def fix_for(m: CpeMatch, installed: str) -> tuple[str | None, str]:
    """Return ``(fixed_in, hint)`` for a matched cpeMatch entry."""
    if m.version_end_excluding:
        return m.version_end_excluding, f"Upgrade to {m.version_end_excluding} or later"
    if m.version_end_including:
        return None, f"Upgrade to a release newer than {m.version_end_including}"
    if m.has_range:
        return None, "No upper bound in NVD; follow the vendor advisory"
    crit = _cpe(m.criteria)
    if crit.version == ANY:
        return None, "All versions are listed as affected; apply the vendor's fix or mitigation"
    return None, f"Version {installed} is listed as affected; upgrade per the vendor advisory"


@dataclass
class Matcher:
    """Indexes CVEs by vendor/product so each host only checks relevant CVEs."""

    cves: dict[str, CveRecord]
    warnings: list[str] = field(default_factory=list)
    _index: dict[tuple[str, str], set[str]] = field(init=False, repr=False)
    _bad_bounds: set[tuple[str, str]] = field(init=False, repr=False, default_factory=set)

    def __post_init__(self) -> None:
        index: dict[tuple[str, str], set[str]] = defaultdict(set)
        for cve in self.cves.values():
            for cfg in cve.configurations:
                for node in cfg.nodes:
                    for m in node.matches:
                        if m.vulnerable:
                            index[_cpe(m.criteria).vendor_product].add(cve.cve_id)
        self._index = dict(index)

    def _applies(self, cve_id: str, m: CpeMatch, r: ResolvedItem) -> bool:
        try:
            return cpe_match_applies(m, r)
        except InvalidVersion as exc:
            key = (cve_id, m.criteria)
            if key not in self._bad_bounds:
                self._bad_bounds.add(key)
                self.warnings.append(f"{cve_id}: unreadable version bound in {m.criteria} ({exc}); entry ignored")
            return False

    def _evaluate(
        self, cve_id: str, cfg: Configuration, items: Sequence[ResolvedItem]
    ) -> list[tuple[CpeMatch, ResolvedItem]]:
        node_results: list[bool] = []
        hits: list[tuple[CpeMatch, ResolvedItem]] = []
        for node in cfg.nodes:
            per_match = []
            for m in node.matches:
                matched = [r for r in items if self._applies(cve_id, m, r)]
                per_match.append(bool(matched))
                if not node.negate and m.vulnerable:
                    hits.extend((m, r) for r in matched)
            ok = all(per_match) if node.operator == "AND" else any(per_match)
            node_results.append(not ok if node.negate else ok)
        sat = all(node_results) if cfg.operator == "AND" else any(node_results)
        if cfg.negate:
            sat = not sat
        return hits if sat else []

    def match_host(self, items: Sequence[ResolvedItem]) -> list[Match]:
        """All vulnerable (item, CVE) pairs for one host's resolved items."""
        candidates: set[str] = set()
        for r in items:
            candidates |= self._index.get(r.identity.key, set())
        best: dict[tuple[ResolvedItem, str], Match] = {}
        for cve_id in sorted(candidates):
            cve = self.cves[cve_id]
            for cfg in cve.configurations:
                for m, r in self._evaluate(cve_id, cfg, items):
                    fixed_in, hint = fix_for(m, r.item.version)
                    key = (r, cve_id)
                    current = best.get(key)
                    candidate = Match(
                        r.item,
                        cve_id,
                        m,
                        fixed_in,
                        hint,
                        patch_key=_patch_key(m, r),
                        display=r.identity.display or r.item.product,
                    )
                    if current is None or _better_fix(candidate, current):
                        best[key] = candidate
        return sorted(best.values(), key=lambda x: (x.item.row, x.cve_id))


def _patch_key(m: CpeMatch, r: ResolvedItem) -> tuple[str, str, str]:
    crit = _cpe(m.criteria)
    edition = crit.sw_edition if crit.sw_edition not in (ANY, NA) else ""
    if not edition and r.identity.sw_edition not in (ANY, NA):
        edition = r.identity.sw_edition
    return (crit.vendor, crit.product, edition)


def _better_fix(new: Match, old: Match) -> bool:
    """Prefer the entry that names a concrete fixed version (and the higher one)."""
    if new.fixed_in and not old.fixed_in:
        return True
    if new.fixed_in and old.fixed_in:
        try:
            return _ver(new.fixed_in) > _ver(old.fixed_in)
        except InvalidVersion:
            return False
    return False
