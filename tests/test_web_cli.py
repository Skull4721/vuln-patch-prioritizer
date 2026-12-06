import json

import pytest
from fastapi.testclient import TestClient

from conftest import SAMPLE
from vpp.cli import main
from vpp.render import render_report_html
from vpp.web import create_app, report_from_env


@pytest.fixture(scope="module")
def client(sample_report):
    return TestClient(create_app(lambda: sample_report))


@pytest.mark.parametrize(
    ("path", "needle"),
    [
        ("/", "What to patch first"),
        ("/patches", "Patch queue"),
        ("/patches/paloaltonetworks-pan-os", "FW-DC01"),
        ("/hosts", "WS-ACCT-01"),
        ("/hosts/SRV-APP01", "Log4j"),
        ("/hosts/WS-KIOSK-01", "bad_version"),
        ("/cves", "CVE-2024-3400"),
        ("/cves/cve-2021-44228", "Known exploited"),
        ("/coverage", "Zoom Workplace"),
    ],
)
def test_pages(client, path, needle):
    resp = client.get(path)
    assert resp.status_code == 200
    assert needle in resp.text
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", ["/patches/nope", "/hosts/NOPE", "/cves/CVE-1999-0001", "/cves/<script>"])
def test_not_found(client, path):
    resp = client.get(path)
    assert resp.status_code == 404
    assert "<script>" not in resp.text


def test_exports_and_api(client):
    resp = client.get("/export/patches.csv")
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    assert client.get("/export/findings.csv").text.startswith("priority,")
    assert client.get("/api/report").json()["summary"]["hosts"] == 40
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/static/style.css").status_code == 200


def test_html_is_escaped(tmp_path):
    inv = tmp_path / "inv.csv"
    inv.write_text(
        "host,os,vendor,product,version,internet_facing,business_criticality\n"
        "<script>x</script>,Win,Google LLC,Google Chrome,116.0.5845.141,no,low\n"
    )
    report = report_from_env({"VPP_INVENTORY": str(inv), "VPP_TODAY": "2026-12-05"})
    c = TestClient(create_app(lambda: report))
    assert "<script>x</script>" not in c.get("/hosts").text
    assert "<script>x</script>" not in render_report_html(report)


def test_report_from_env_defaults():
    r = report_from_env({"VPP_TODAY": "2026-12-05", "VPP_EPSS_THRESHOLD": "0.5"})
    assert len(r.hosts) == 40 and r.policy.epss_threshold == 0.5


def test_cli_demo_writes_outputs(tmp_path, capsys):
    out = tmp_path / "r.html"
    rc = main(
        [
            "demo",
            "--today",
            "2026-12-05",
            "--out",
            str(out),
            "--csv",
            str(tmp_path / "f.csv"),
            "--patches-csv",
            str(tmp_path / "p.csv"),
            "--json",
            str(tmp_path / "r.json"),
            "--top",
            "3",
        ]
    )
    assert rc == 0
    text = capsys.readouterr().out
    assert "21 patches" in text and "more (see the report)" in text
    assert "Patch priority report" in out.read_text()
    assert json.loads((tmp_path / "r.json").read_text())["summary"]["kev_cves"] == 11


def test_cli_scan_fail_on(tmp_path):
    assert main(["scan", str(SAMPLE), "--today", "2026-12-05", "--fail-on", "P1"]) == 2
    clean = tmp_path / "clean.csv"
    clean.write_text("host,os,vendor,product,version\nA,Win,Google,Chrome,999.0\n")
    assert main(["scan", str(clean), "--fail-on", "p5"]) == 0


def test_cli_errors(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "missing.csv")]) == 1
    assert main(["scan", str(SAMPLE), "--feeds", str(tmp_path / "nofeeds")]) == 1
    bad = tmp_path / "bad.csv"
    bad.write_text("host,os,vendor,product,version\nA,Win,Google,Chrome,\n")
    assert main(["scan", str(bad)]) == 0
    assert "inventory: row 2" in capsys.readouterr().err
    for args in (
        ["scan", "x", "--today", "12/05/2026"],
        ["scan", "x", "--epss-threshold", "2"],
        ["scan", "x", "--epss-threshold", "abc"],
        ["scan", "x", "--fail-on", "P9"],
    ):
        with pytest.raises(SystemExit):
            main(args)


def test_cli_update_feeds_uses_updater(tmp_path, monkeypatch, capsys):
    import vpp.feeds.update as upd

    seen = {}

    class FakeUpdater:
        def __init__(self, out_dir, client, api_key="", max_age=None):
            seen["api_key"] = api_key

        def run(self, identities, full_epss=False):
            seen["n"] = len(list(identities))
            return upd.UpdateResult(
                kev="downloaded", nvd={"google:chrome": "full"}, epss="api (1 scores)", cves=1, warnings=["w"]
            )

    monkeypatch.setattr(upd, "FeedUpdater", FakeUpdater)
    monkeypatch.setenv("NVD_API_KEY", "test-key")
    assert main(["update-feeds", "--out", str(tmp_path)]) == 0
    assert seen["api_key"] == "test-key" and seen["n"] > 0
    assert "NVD google:chrome: full" in capsys.readouterr().out
    assert main(["update-feeds", "--inventory", str(tmp_path / "missing.csv")]) == 1
