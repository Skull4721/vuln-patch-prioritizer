import datetime as dt
import gzip
import json

import pytest

from vpp.feeds import FeedError, load_feeds
from vpp.feeds.epss import EpssParseError, parse_epss_csv, parse_epss_json
from vpp.feeds.kev import KevParseError, parse_kev
from vpp.feeds.nvd import NvdParseError, merge_records, parse_cve, parse_nvd_page


def nvd_cve(cve_id="CVE-2099-0001", **extra):
    base = {
        "id": cve_id,
        "published": "2099-01-01T00:00:00.000",
        "lastModified": "2099-01-02T00:00:00.000",
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": " Example. "}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "other",
                    "type": "Secondary",
                    "cvssData": {"version": "3.1", "baseScore": 5.0, "vectorString": "S"},
                },
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": "P"},
                },
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}, {"lang": "en", "value": "CWE-787"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "2.0",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [{"url": "https://example.invalid/a"}, {"nope": 1}],
    }
    base.update(extra)
    return {"cve": base}


# --- NVD ---------------------------------------------------------------------------
def test_parse_nvd_full_record():
    w: list[str] = []
    rec = parse_cve(nvd_cve(cisaExploitAdd="2099-02-01"), w)
    assert rec is not None and not w
    assert rec.description == "Example."
    assert rec.cvss.base_score == 9.8 and rec.cvss.source == "nvd@nist.gov"  # Primary preferred
    assert rec.cvss.severity == "CRITICAL"  # derived when baseSeverity is missing
    assert rec.cwes == ("CWE-787",)
    assert rec.published == dt.date(2099, 1, 1)
    assert rec.nvd_kev_added == dt.date(2099, 2, 1)
    assert rec.references == ("https://example.invalid/a",)
    m = rec.configurations[0].nodes[0].matches[0]
    assert m.version_end_excluding == "2.0" and m.vulnerable


def test_cvss_version_preference_and_fallbacks():
    w: list[str] = []
    v31_and_v40 = {
        "cvssMetricV40": [
            {"type": "Primary", "cvssData": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH"}}
        ],
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 7.8, "baseSeverity": "HIGH"}}
        ],
    }
    assert parse_cve(nvd_cve(metrics=v31_and_v40), w).cvss.base_score == 7.8
    only_v2 = {
        "cvssMetricV2": [
            {"type": "Primary", "baseSeverity": "MEDIUM", "cvssData": {"version": "2.0", "baseScore": 5.0}}
        ]
    }
    assert parse_cve(nvd_cve(metrics=only_v2), w).cvss.severity == "MEDIUM"
    broken = {
        "cvssMetricV31": [{"cvssData": {"baseScore": "9.8"}}, {"cvssData": {"baseScore": 42}}, "x", {"cvssData": None}]
    }
    assert parse_cve(nvd_cve(metrics=broken), w).cvss is None
    assert parse_cve(nvd_cve(metrics="nope"), w).cvss is None
    assert parse_cve(nvd_cve(metrics={}), w).cvss is None


@pytest.mark.parametrize(
    ("score", "sev"), [(0.0, "NONE"), (3.9, "LOW"), (4.0, "MEDIUM"), (7.0, "HIGH"), (9.0, "CRITICAL")]
)
def test_derived_severity(score, sev):
    metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]}
    assert parse_cve(nvd_cve(metrics=metrics), []).cvss.severity == sev


def test_malformed_records_are_skipped_with_warnings():
    doc = {
        "format": "NVD_CVE",
        "timestamp": "2099-01-01T00:00:00",
        "vulnerabilities": [
            nvd_cve("CVE-2099-0001"),
            nvd_cve("not-a-cve"),
            {"cve": {"id": None}},
            "string record",
            nvd_cve("CVE-2099-0002", vulnStatus="Rejected"),
            nvd_cve("CVE-2099-0003", configurations="oops"),
            nvd_cve(
                "CVE-2099-0004",
                configurations=[
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:/a:bad"},
                                    {"vulnerable": True},
                                    "x",
                                    {"criteria": "cpe:2.3:a:v:q:1.0"},
                                ]
                            }
                        ]
                    },
                    {"nodes": "x"},
                    {"nodes": [{"cpeMatch": "x"}]},
                    {"nodes": [{"cpeMatch": [{"criteria": "cpe:/a:only:bad"}]}]},
                ],
            ),
            nvd_cve("CVE-2099-0005", published="garbage", lastModified=None, weaknesses=["x", {"description": ["y"]}]),
        ],
    }
    w: list[str] = []
    records, ts = parse_nvd_page(doc, w)
    assert sorted(records) == ["CVE-2099-0001", "CVE-2099-0003", "CVE-2099-0004", "CVE-2099-0005"]
    assert ts == "2099-01-01T00:00:00"
    assert records["CVE-2099-0003"].configurations == ()
    assert len(records["CVE-2099-0004"].configurations) == 1
    assert records["CVE-2099-0005"].published is None and records["CVE-2099-0005"].cwes == ()
    joined = " ".join(w)
    for needle in (
        "invalid id",
        "not an object",
        "rejected",
        "configurations is not a list",
        "bad CPE",
        "without criteria",
        "without nodes",
        "without cpeMatch",
    ):
        assert needle in joined


def test_nvd_document_shape_errors():
    with pytest.raises(NvdParseError):
        parse_nvd_page([], [])
    with pytest.raises(NvdParseError):
        parse_nvd_page({"vulnerabilities": "x"}, [])
    w: list[str] = []
    parse_nvd_page({"format": "OTHER", "vulnerabilities": []}, w)
    assert "unexpected format" in w[0]


def test_merge_keeps_newest():
    w: list[str] = []
    old = parse_cve(nvd_cve(lastModified="2099-01-01T00:00:00"), w)
    new = parse_cve(nvd_cve(lastModified="2099-06-01T00:00:00", descriptions=[{"lang": "en", "value": "new"}]), w)
    merged = merge_records([{old.cve_id: new}, {old.cve_id: old}])
    assert merged[old.cve_id].description == "new"


# --- KEV ---------------------------------------------------------------------------
def kev_entry(**kw):
    e = {
        "cveID": "CVE-2099-0001",
        "vendorProject": "V",
        "product": "P",
        "vulnerabilityName": "N",
        "dateAdded": "2099-01-01",
        "shortDescription": "d",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2099-01-22",
        "knownRansomwareCampaignUse": "Known",
        "notes": "",
        "cwes": ["CWE-20"],
    }
    e.update(kw)
    return e


def test_parse_kev():
    w: list[str] = []
    entries, version = parse_kev({"catalogVersion": "2099.01.01", "vulnerabilities": [kev_entry()]}, w)
    e = entries["CVE-2099-0001"]
    assert version == "2099.01.01" and not w
    assert e.due_date == dt.date(2099, 1, 22) and e.known_ransomware == "Known"


def test_kev_malformed_entries():
    w: list[str] = []
    entries, _ = parse_kev(
        {
            "vulnerabilities": [
                "x",
                kev_entry(cveID="CVE-1"),
                kev_entry(cveID="CVE-2099-0002", dateAdded="soon"),
                kev_entry(cveID="CVE-2099-0003", dueDate="31/12/2099"),
                kev_entry(cveID=" CVE-2099-0004 ", dueDate=None),
            ]
        },
        w,
    )
    assert sorted(entries) == ["CVE-2099-0003", "CVE-2099-0004"]
    assert entries["CVE-2099-0003"].due_date is None
    assert len(w) == 4
    with pytest.raises(KevParseError):
        parse_kev({"title": "no list"}, [])


# --- EPSS --------------------------------------------------------------------------
CSV = """#model_version:v2025.03.14,score_date:2026-12-04T12:55:00Z
cve,epss,percentile
CVE-2099-0001,0.91,0.99
CVE-2099-0002,1.5,0.99
CVE-2099-0003,abc,0.5
bad-id,0.1,0.1
CVE-2099-0004,0.00012,0.01
"""


def test_parse_epss_csv():
    w: list[str] = []
    scores, day = parse_epss_csv(CSV, w)
    assert day == dt.date(2026, 12, 4)
    assert sorted(scores) == ["CVE-2099-0001", "CVE-2099-0004"]
    assert scores["CVE-2099-0001"].epss == pytest.approx(0.91)
    assert len(w) == 3


def test_epss_csv_without_comment_and_bad_header():
    scores, day = parse_epss_csv("cve,epss,percentile\nCVE-2099-0001,0.1,0.2\n", [])
    assert day is None and len(scores) == 1
    with pytest.raises(EpssParseError):
        parse_epss_csv("id,score\nCVE-2099-0001,0.1\n", [])


def test_parse_epss_json():
    w: list[str] = []
    doc = {
        "status": "OK",
        "data": [
            {"cve": "CVE-2099-0001", "epss": "0.999990000", "percentile": "1.000000000", "date": "2026-12-04"},
            {"cve": "CVE-2099-0002", "epss": "0.2", "percentile": "0.9", "date": "2026-11-01"},
            {"cve": "CVE-2099-0003", "epss": "nan", "percentile": "0.9"},
            "x",
        ],
    }
    scores, newest = parse_epss_json(doc, w)
    assert newest == dt.date(2026, 12, 4)
    assert scores["CVE-2099-0002"].date == dt.date(2026, 11, 1)
    assert len(scores) == 2 and len(w) == 2
    with pytest.raises(EpssParseError):
        parse_epss_json({"status": "ERROR", "data": []}, [])
    with pytest.raises(EpssParseError):
        parse_epss_json({"status": "OK"}, [])


# --- feed directory ----------------------------------------------------------------
def test_bundled_snapshot_loads_cleanly(snapshot):
    assert len(snapshot.cves) == 16
    assert len(snapshot.kev) == 11
    assert len(snapshot.epss) == 16
    assert snapshot.warnings == []
    assert snapshot.kev_catalog_version == "2026.12.04"
    assert snapshot.epss_date == dt.date(2026, 12, 4)
    assert "snapshot" in snapshot.snapshot_label.lower()
    # every KEV entry in the snapshot agrees with NVD's embedded KEV date
    for cve_id, entry in snapshot.kev.items():
        assert snapshot.cves[cve_id].nvd_kev_added == entry.date_added


def test_load_feeds_directory_variants(tmp_path):
    (tmp_path / "nvd").mkdir()
    page = {"format": "NVD_CVE", "timestamp": "t1", "vulnerabilities": [nvd_cve()]}
    (tmp_path / "nvd" / "a.json").write_text(json.dumps(page))
    (tmp_path / "nvd" / "a.json.meta.json").write_text("{}")  # cache metadata is ignored
    (tmp_path / "nvd" / "broken.json").write_text("{not json")
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [kev_entry()]}))
    (tmp_path / "epss.csv.gz").write_bytes(gzip.compress(CSV.encode()))
    (tmp_path / "snapshot.json").write_text(json.dumps({"label": "test"}))
    b = load_feeds(tmp_path)
    assert list(b.cves) == ["CVE-2099-0001"]
    assert "CVE-2099-0001" in b.kev and "CVE-2099-0001" in b.epss
    assert b.snapshot_label == "test" and b.nvd_timestamp == "t1"
    assert any("broken.json" in w for w in b.warnings)


def test_load_feeds_missing_pieces(tmp_path):
    b = load_feeds(tmp_path)
    joined = " ".join(b.warnings)
    assert "no CVE records" in joined and "kev.json not found" in joined and "no EPSS" in joined
    (tmp_path / "kev.json").write_text("[]")
    (tmp_path / "epss.csv").write_text("nope\n")
    (tmp_path / "epss.json").write_text(
        json.dumps({"status": "OK", "data": [{"cve": "CVE-2099-0009", "epss": 0.3, "percentile": 0.5}]})
    )
    (tmp_path / "snapshot.json").write_text("{bad")
    b = load_feeds(tmp_path)
    assert "CVE-2099-0009" in b.epss  # falls back to the JSON when the CSV is unusable
    assert any(w.startswith("KEV:") for w in b.warnings)
    assert any("snapshot.json" in w for w in b.warnings)


def test_load_feeds_bad_epss_json(tmp_path):
    (tmp_path / "epss.json").write_text(json.dumps({"status": "OK"}))
    assert any("epss.json" in w for w in load_feeds(tmp_path).warnings)


def test_load_feeds_missing_dir(tmp_path):
    with pytest.raises(FeedError):
        load_feeds(tmp_path / "nope")
