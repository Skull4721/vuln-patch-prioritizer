import datetime as dt

import pytest

from conftest import TODAY, cve, epss, item, kev
from vpp.grouping import group_findings, patch_id_for, target_version
from vpp.models import CpeMatch, Criticality, Match, Priority
from vpp.policy import DEFAULT_SLA_DAYS, Policy, prioritize

CRIT = "cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*"


def match(
    host="H1",
    facing=False,
    crit=Criticality.MEDIUM,
    version="1.0",
    fixed="2.0",
    cve_id="CVE-2099-0001",
    key=None,
    incl=None,
):
    m = CpeMatch(CRIT, True, version_end_excluding=fixed, version_end_including=incl)
    it = item("Agent", version, "Acme", host=host, facing=facing, crit=crit)
    return Match(it, cve_id, m, fixed, f"Upgrade to {fixed} or later", key or ("acme", "agent", ""), "Acme Agent")


def run(score=7.5, k=None, e=None, **kw):
    m = match(**kw)
    return prioritize(m, cve(m.cve_id, score=score), k, e, Policy(), TODAY)


# --- policy tiers ----------------------------------------------------------------
def test_kev_wins_over_everything():
    f = run(score=3.1, k=kev(), e=epss(score=0.001))
    assert f.priority is Priority.P1 and f.rule == "kev"
    assert "Known Exploited" in f.reason


def test_kev_due_date_in_future_and_sooner_than_sla():
    f = run(k=kev(added="2026-12-04", due="2026-12-06"))
    assert f.due == dt.date(2026, 12, 6)


def test_kev_due_date_later_than_sla_uses_sla():
    f = run(k=kev(added="2026-12-04", due="2026-12-25"))
    assert f.due == TODAY + dt.timedelta(days=3)


def test_kev_due_today_counts_as_not_passed():
    f = run(k=kev(due="2026-12-05"))
    assert f.due == TODAY
    assert "has passed" not in f.reason


def test_kev_overdue_says_so_and_uses_sla():
    f = run(k=kev(due="2023-10-04"))
    assert f.due == TODAY + dt.timedelta(days=3)
    assert "2023-10-04" in f.reason and "overdue" in f.reason


def test_kev_without_due_date():
    f = run(k=kev(due=None))
    assert f.due == TODAY + dt.timedelta(days=3)


def test_kev_ransomware_flag_in_reason():
    assert "ransomware" in run(k=kev(ransomware="Known")).reason
    assert "ransomware" not in run(k=kev(ransomware="Unknown")).reason


@pytest.mark.parametrize(("score", "expected"), [(0.10, Priority.P2), (0.0999, Priority.P4), (0.95, Priority.P2)])
def test_epss_threshold_is_inclusive(score, expected):
    f = run(score=7.5, e=epss(score=score))
    assert f.priority is expected


def test_epss_threshold_configurable():
    m = match()
    f = prioritize(m, cve(m.cve_id, score=5.0), None, epss(score=0.05), Policy(epss_threshold=0.05), TODAY)
    assert f.priority is Priority.P2 and f.rule == "epss"


@pytest.mark.parametrize(
    ("score", "facing", "crit", "rule", "priority"),
    [
        (9.8, True, Criticality.LOW, "critical-exposed", Priority.P2),
        (9.0, False, Criticality.LOW, "critical-internal", Priority.P3),
        (8.9, True, Criticality.LOW, "high-important", Priority.P3),
        (7.0, False, Criticality.HIGH, "high-important", Priority.P3),
        (7.0, False, Criticality.CRITICAL, "high-important", Priority.P3),
        (7.0, False, Criticality.MEDIUM, "high", Priority.P4),
        (6.9, False, Criticality.HIGH, "medium-important", Priority.P4),
        (4.0, False, Criticality.CRITICAL, "medium-important", Priority.P4),
        (6.9, True, Criticality.MEDIUM, "low", Priority.P5),
        (3.9, False, Criticality.CRITICAL, "low", Priority.P5),
        (None, False, Criticality.LOW, "unscored", Priority.P4),
    ],
)
def test_cvss_tiers(score, facing, crit, rule, priority):
    f = run(score=score, facing=facing, crit=crit, e=epss(score=0.01))
    assert (f.rule, f.priority) == (rule, priority)
    assert f.due == TODAY + dt.timedelta(days=DEFAULT_SLA_DAYS[priority])


def test_reason_mentions_scores_and_host_context():
    f = run(score=9.8, facing=True, e=epss(score=0.0123))
    assert "CVSS 9.8 (high)" in f.reason  # severity comes from the record
    assert "EPSS 1.2%" in f.reason
    assert "internet-facing" in f.reason


def test_sla_math_across_year_end():
    m = match()
    f = prioritize(m, cve(m.cve_id, score=2.0), None, None, Policy(), dt.date(2026, 12, 30))
    assert f.due == dt.date(2027, 3, 30)  # 90 days


def test_sla_math_leap_year():
    m = match()
    f = prioritize(m, cve(m.cve_id, score=9.8), None, None, Policy(), dt.date(2028, 2, 25))
    assert f.due == dt.date(2028, 3, 26)  # 30 days, through Feb 29


@pytest.mark.parametrize(
    "kwargs",
    [
        {"epss_threshold": 1.5},
        {"epss_threshold": -0.1},
        {"high_cvss": 9.5},
        {"critical_cvss": 11},
        {"sla_days": {Priority.P1: 1}},
        {"sla_days": dict.fromkeys(Priority, -1)},
    ],
)
def test_policy_validation(kwargs):
    with pytest.raises(ValueError):
        Policy(**kwargs)


def test_epss_percent_formatting_extremes():
    assert "EPSS 99.99%" in run(e=epss(score=0.99999)).reason  # truncated, not rounded to 100%
    assert "EPSS 100.00%" in run(e=epss(score=1.0)).reason
    assert "EPSS 0.52%" in run(e=epss(score=0.0052)).reason


# --- grouping ----------------------------------------------------------------------
def finding(**kw):
    m = match(**{k: v for k, v in kw.items() if k not in ("score", "k", "e")})
    return prioritize(m, cve(m.cve_id, score=kw.get("score", 7.5)), kw.get("k"), kw.get("e"), Policy(), TODAY)


def test_one_patch_fixes_many_cves_on_many_hosts():
    fs = [
        finding(host="A", cve_id="CVE-2099-0001", fixed="2.0"),
        finding(host="A", cve_id="CVE-2099-0002", fixed="2.5", k=kev("CVE-2099-0002")),
        finding(host="B", cve_id="CVE-2099-0001", fixed="2.0", facing=True),
    ]
    [g] = group_findings(fs)
    assert g.cve_ids == ["CVE-2099-0001", "CVE-2099-0002"]
    assert g.hosts == ["A", "B"]
    assert g.targets["A"] == ("1.0", ">= 2.5")  # highest fixed version this host needs
    assert g.targets["B"] == ("1.0", ">= 2.0")
    assert g.priority is Priority.P1 and g.kev_count == 1
    assert g.internet_facing_hosts == 1
    assert g.due == min(f.due for f in fs)
    assert g.patch_id == "acme-agent"


def test_editions_are_separate_patches():
    fs = [finding(key=("mozilla", "firefox", "")), finding(key=("mozilla", "firefox", "esr"))]
    ids = sorted(g.patch_id for g in group_findings(fs))
    assert ids == ["mozilla-firefox", "mozilla-firefox-esr"]


def test_queue_order():
    fs = [
        finding(key=("a", "low", ""), score=2.0),
        finding(key=("b", "kev-few", ""), k=kev()),
        finding(key=("c", "kev-exposed", ""), k=kev(), facing=True),
        finding(key=("d", "urgent", ""), e=epss(score=0.9)),
    ]
    assert [g.product for g in group_findings(fs)] == ["kev-exposed", "kev-few", "urgent", "low"]


def test_queue_order_more_hosts_first_when_tied():
    fs = [
        finding(key=("a", "one", ""), host="A"),
        finding(key=("b", "two", ""), host="A"),
        finding(key=("b", "two", ""), host="B"),
    ]
    assert [g.product for g in group_findings(fs)] == ["two", "one"]


def test_target_version_rules():
    exclusive = finding(fixed="2.0")
    inclusive = finding(fixed=None, incl="2.0")
    assert target_version([exclusive]) == ">= 2.0"
    assert target_version([inclusive]) == "> 2.0"
    assert target_version([exclusive, inclusive]) == "> 2.0"  # > 2.0 is the stricter of the two
    assert target_version([finding(fixed="3.0"), inclusive]) == ">= 3.0"
    assert target_version([finding(fixed=None)]) == "see vendor advisory"
    assert target_version([finding(fixed="not-a-version!")]) == "see vendor advisory"


def test_patch_id_for():
    assert patch_id_for(("veeam", "veeam_backup_&_replication", "")) == "veeam-veeam-backup-replication"
    assert patch_id_for(("notepad-plus-plus", "notepad++", "")) == "notepad-plus-plus-notepad"


def test_empty_grouping():
    assert group_findings([]) == []
