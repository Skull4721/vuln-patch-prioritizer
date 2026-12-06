"""End-to-end checks on the bundled 40-host sample and the real-data snapshot."""

import datetime as dt

from conftest import TODAY
from vpp.export import findings_csv, patches_csv, report_dict, safe_cell
from vpp.models import Priority


def hits(report, host):
    return {f.cve_id for f in report.findings if f.host == host}


def test_headline_numbers(sample_report):
    r = sample_report
    assert len(r.patches) == 21
    assert len(r.cve_ids) == 16
    assert len(r.kev_cve_ids) == 11
    assert r.patches[0].priority is Priority.P1


def test_known_true_positives(sample_report):
    r = sample_report
    assert "CVE-2024-3400" in hits(r, "FW-DC01")  # PAN-OS 10.2.7-h3 is an exact listed build
    assert "CVE-2024-21762" in hits(r, "FW-EDGE01")  # FortiOS 7.2.5 < 7.2.7
    assert "CVE-2021-44228" in hits(r, "SRV-APP01")  # Log4j 2.14.1
    assert "CVE-2024-6387" in hits(r, "SRV-APP01")  # OpenSSH 9.6p1
    assert "CVE-2023-0286" in hits(r, "SRV-LEGACY01")  # OpenSSL 1.0.2k
    assert {"CVE-2024-38063", "CVE-2024-38193"} <= hits(r, "WS-ACCT-01")
    assert "CVE-2024-38063" in hits(r, "WS-OPS-05")  # 21H2 has its own bound
    assert "CVE-2024-38193" not in hits(r, "WS-OPS-05")  # 21H2 isn't listed for this CVE


def test_known_true_negatives(sample_report):
    r = sample_report
    assert hits(r, "FW-BRANCH01") == set()  # FortiOS 7.4.4 >= 7.4.3
    assert hits(r, "SW-CORE01") == set()  # no Cisco CVE in snapshot
    assert hits(r, "SRV-DC01") == set()  # patched build
    assert hits(r, "SRV-BKP01") == {"CVE-2024-40711"}  # Windows build equals the fixed one
    assert "CVE-2023-0286" not in hits(r, "SRV-APP01")  # OpenSSL 1.1.1w is fixed
    assert "CVE-2024-6387" not in hits(r, "SRV-WIKI01")  # OpenSSH 8.2p1 below 8.6
    assert "CVE-2024-6387" not in hits(r, "SRV-LEGACY01")  # 7.4p1
    assert "CVE-2021-44228" not in hits(r, "SRV-LEGACY01")  # Log4j 1.x
    assert "CVE-2024-31497" not in hits(r, "WS-IT-02")  # PuTTY 0.81 fixed
    assert "CVE-2024-31497" not in hits(r, "WS-IT-03")  # PuTTY 0.67 predates bug
    assert "CVE-2024-9680" not in hits(r, "WS-OPS-02")  # Firefox ESR 128.3.1 fixed
    assert "CVE-2023-4863" not in hits(r, "WS-SALES-02")  # Chrome exactly on fixed build
    for host in ("WS-IT-01", "WS-IT-02"):  # Chrome Remote Desktop is not Chrome
        assert not any(f.match.item.product == "Chrome Remote Desktop" for f in r.findings if f.host == host)


def test_coverage_reports_unmapped_and_bad_versions(sample_report):
    kinds = {(c.kind, c.item.host) for c in sample_report.coverage}
    assert ("bad_version", "WS-KIOSK-01") in kinds
    assert any(k == "derived" for k, _ in kinds)


def test_host_and_cve_views(sample_report):
    r = sample_report
    summaries = r.host_summaries()
    assert len(summaries) == 40
    assert summaries[0].worst is Priority.P1
    clean = [s for s in summaries if s.worst is None]
    assert clean and all(s.findings == 0 for s in clean)
    assert r.findings_for_host("FW-DC01")[0].cve_id == "CVE-2024-3400"
    assert r.patches_for_host("FW-DC01")[0].patch_id == "paloaltonetworks-pan-os"
    assert len(r.software_for_host("SRV-APP01")) == 5
    assert r.findings_for_cve("CVE-2024-3400")[0].host == "FW-DC01"
    assert r.cve("CVE-2024-3400") is not None and r.patch("nope") is None
    assert r.overdue_kev_findings > 0
    assert set(r.exposed_urgent_hosts) >= {"FW-DC01", "FW-EDGE01", "SRV-WEB01"}
    assert sum(r.priority_counts("patches").values()) == len(r.patches)


def test_kev_findings_are_due_within_sla(sample_report):
    for f in sample_report.findings:
        if f.kev:
            assert f.due == TODAY + dt.timedelta(days=3)  # all snapshot KEV dates are in the past
            assert "overdue" in f.reason


def test_exports(sample_report):
    fcsv = findings_csv(sample_report).splitlines()
    assert fcsv[0].startswith("priority,priority_label,due_date,host")
    assert len(fcsv) == len(sample_report.findings) + 1
    pcsv = patches_csv(sample_report).splitlines()
    assert len(pcsv) == len(sample_report.patches) + 1
    d = report_dict(sample_report)
    assert d["summary"]["patches"] == 21 and d["feeds"]["cves_loaded"] == 16


def test_csv_formula_injection_is_neutralised():
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_cell("+cmd") == "'+cmd"
    assert safe_cell("-1.5") == "-1.5"
    assert safe_cell("normal") == "normal"
    assert safe_cell(3) == 3
