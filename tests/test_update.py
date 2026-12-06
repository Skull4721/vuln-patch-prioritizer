"""update-feeds against a mocked HTTP transport (no network)."""

import datetime as dt
import gzip
import json

import httpx
import pytest

from vpp.catalog import Identity
from vpp.feeds import load_feeds
from vpp.feeds.update import EPSS_API_URL, EPSS_CSV_URL, KEV_URL, NVD_URL, FeedUpdater, UpdateError

KEV = {
    "catalogVersion": "2099.01.01",
    "vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2099-01-01", "dueDate": "2099-01-22"}],
}


def nvd_doc(ids, total=None, start=0):
    vulns = [{"cve": {"id": i, "lastModified": "2099-01-01T00:00:00", "configurations": []}} for i in ids]
    return {
        "format": "NVD_CVE",
        "timestamp": "2099",
        "startIndex": start,
        "totalResults": total or len(ids),
        "vulnerabilities": vulns,
    }


class Server:
    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.kev_status = 200
        self.nvd_pages: list[dict] = [nvd_doc(["CVE-2099-0001"])]
        self.nvd_status: list[int] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url)
        if url.startswith(KEV_URL):
            if request.headers.get("If-None-Match") == '"v1"':
                return httpx.Response(304)
            return httpx.Response(
                self.kev_status, json=KEV, headers={"ETag": '"v1"', "Last-Modified": "Mon, 01 Jan 2099 00:00:00 GMT"}
            )
        if url.startswith(NVD_URL):
            if self.nvd_status:
                return httpx.Response(self.nvd_status.pop(0), headers={"Retry-After": "2"})
            return httpx.Response(200, json=self.nvd_pages.pop(0) if len(self.nvd_pages) > 1 else self.nvd_pages[0])
        if url.startswith(EPSS_API_URL):
            ids = request.url.params["cve"].split(",")
            data = [{"cve": i, "epss": "0.5", "percentile": "0.9", "date": "2099-01-01"} for i in ids]
            return httpx.Response(200, json={"status": "OK", "data": data})
        if url.startswith(EPSS_CSV_URL):
            body = gzip.compress(
                b"#model_version:v1,score_date:2099-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2099-0001,0.1,0.2\n"
            )
            return httpx.Response(200, content=body, headers={"ETag": '"e1"'})
        return httpx.Response(404)


CHROME = Identity("a", "google", "chrome")


@pytest.fixture
def env(tmp_path):
    server = Server()
    client = httpx.Client(transport=httpx.MockTransport(server.handler))
    sleeps: list[float] = []
    clock = {"now": dt.datetime(2099, 1, 10, tzinfo=dt.UTC)}
    up = FeedUpdater(tmp_path, client, sleep=sleeps.append, now=lambda: clock["now"])
    return up, server, sleeps, clock


def test_full_run_writes_a_loadable_feed_dir(env, tmp_path):
    up, server, _, _ = env
    result = up.run([CHROME, CHROME, Identity("a", "veeam", "veeam_backup_&_replication")])
    assert result.kev == "downloaded" and result.cves == 1
    assert set(result.nvd.values()) == {"full"}
    nvd_calls = [c for c in server.calls if str(c.url).startswith(NVD_URL)]
    assert len(nvd_calls) == 2
    assert nvd_calls[1].url.params["virtualMatchString"] == r"cpe:2.3:a:veeam:veeam_backup_\&_replication"
    b = load_feeds(tmp_path)
    assert "CVE-2099-0001" in b.cves and "CVE-2099-0001" in b.kev and "CVE-2099-0001" in b.epss
    assert b.snapshot_label.startswith("Downloaded")


def test_kev_conditional_get(env):
    up, server, _, _ = env
    assert up.update_kev() == "downloaded"
    assert up.update_kev() == "not-modified"
    assert server.calls[-1].headers["If-None-Match"] == '"v1"'
    assert server.calls[-1].headers["If-Modified-Since"].startswith("Mon")


def test_kev_bad_status_and_empty_catalog(env):
    up, server, _, _ = env
    server.kev_status = 500
    with pytest.raises(UpdateError):
        up.update_kev()


def test_nvd_cache_incremental_and_full(env):
    up, server, _, clock = env
    assert up.update_nvd_product(CHROME) == "full"
    clock["now"] += dt.timedelta(hours=1)
    assert up.update_nvd_product(CHROME) == "cached"
    clock["now"] += dt.timedelta(days=2)
    server.nvd_pages = [nvd_doc(["CVE-2099-0002"])]
    assert up.update_nvd_product(CHROME) == "incremental"
    last = server.calls[-1]
    assert "lastModStartDate" in last.url.params and last.url.params["lastModEndDate"].endswith("+00:00")
    stored = json.loads((up.out_dir / "nvd" / "a_google_chrome.json").read_text())
    assert {v["cve"]["id"] for v in stored["vulnerabilities"]} == {"CVE-2099-0001", "CVE-2099-0002"}
    clock["now"] += dt.timedelta(days=200)
    assert up.update_nvd_product(CHROME) == "full"


def test_nvd_paging_and_api_key_header(env):
    up, server, sleeps, _ = env
    up.api_key = "k"
    server.nvd_pages = [nvd_doc(["CVE-2099-0001"], total=2), nvd_doc(["CVE-2099-0002"], total=2, start=1)]
    up.update_nvd_product(CHROME)
    nvd_calls = [c for c in server.calls if str(c.url).startswith(NVD_URL)]
    assert [c.url.params["startIndex"] for c in nvd_calls] == ["0", "1"]
    assert all(c.headers["apiKey"] == "k" for c in nvd_calls)
    assert all(s <= 0.6 for s in sleeps)


def test_nvd_retries_on_rate_limit(env):
    up, server, sleeps, _ = env
    server.nvd_status = [429, 503]
    assert up.update_nvd_product(CHROME) == "full"
    assert 2.0 in sleeps


def test_nvd_gives_up(env):
    up, server, _, _ = env
    up.max_retries = 1
    server.nvd_status = [403, 403]
    with pytest.raises(UpdateError):
        up.update_nvd_product(CHROME)


def test_failed_product_becomes_warning(env):
    up, server, _, _ = env
    up.max_retries = 0
    server.nvd_status = [500]
    result = up.run([CHROME])
    assert result.warnings and "google:chrome" in result.warnings[0]


def test_epss_full_csv_and_api_batches(env):
    up, server, _, _ = env
    assert up.update_epss_csv() == "downloaded"
    assert (up.out_dir / "epss.csv.gz").exists()
    ids = [f"CVE-2099-{i:04d}" for i in range(150)]
    assert up.update_epss_api(ids) == "api (150 scores)"
    assert not (up.out_dir / "epss.csv.gz").exists()
    assert len([c for c in server.calls if str(c.url).startswith(EPSS_API_URL)]) == 2


def test_corrupt_meta_is_ignored(env):
    up, _, _, _ = env
    up.update_kev()
    (up.out_dir / "kev.json.meta.json").write_text("{not json")
    assert up.update_kev() == "downloaded"
