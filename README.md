# vuln-patch-prioritizer

[![CI](https://github.com/Skull4721/vuln-patch-prioritizer/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/vuln-patch-prioritizer/actions/workflows/ci.yml)

A small IT team can't patch everything at once. This tool reads the software inventory of a fleet of
computers and answers the question the team actually has on Monday morning: **what do we patch first,
by when, and why?**

It matches the inventory against real vulnerability data (NVD CVE records, CISA's Known Exploited
Vulnerabilities catalog and FIRST's EPSS scores), applies a written-down policy, and produces a
**patch queue**: one line per patch ("Update Google Chrome on 10 hosts, fixes 1 CVE, 1 known exploited"),
not a wall of CVE numbers.

![Overview](docs/overview.png)

## The four terms, in plain English

| Term | What it is | Who publishes it | How this tool uses it |
|---|---|---|---|
| **CVE** | An ID for one specific, publicly known security bug, e.g. `CVE-2021-44228` (Log4Shell). | MITRE / CVE program; NVD adds analysis | The unit of a finding. |
| **CVSS** | A 0-10 severity score: how bad it would be *if* someone exploited the bug. 9.0+ is "critical". | NVD and vendors | Tie-breaker tiers when there is no stronger signal. |
| **EPSS** | A 0-100% estimate of how likely the bug is to be exploited *in the next 30 days*, updated daily. | FIRST.org | "Likely to be attacked soon" bumps a finding to Urgent. |
| **KEV** | CISA's list of bugs that attackers are *already* exploiting, with a federal due date. | CISA | Anything on this list goes to the top. |

CVSS says how bad the damage could be. EPSS and KEV say how likely the damage is. Most CVEs with a high
CVSS score are never exploited, which is why sorting by CVSS alone sends teams after the wrong patches.

## Features

- **Inventory in, patch queue out.** CSV or JSON inventory (host, OS, vendor, product, version,
  internet-facing, business criticality, optional CPE override).
- **Careful matching.** CPE 2.3 parsing (including escaped names like `notepad\+\+`) and NVD version
  ranges (`versionStartIncluding`, `versionEndExcluding`, ...), with a version comparer that handles
  Windows builds (`10.0.19045.3803`), OpenSSL letters (`1.1.1w`, `1.0.2zg`), OpenSSH (`9.6p1`), PAN-OS
  hotfixes (`10.2.7-h3`), pre-releases (`2.0-beta9`), dates and epochs.
- **Transparent policy.** Every finding gets a priority (P1-P5), an SLA due date and a plain-English
  reason that names the rule that fired.
- **Grouped by patch.** "One patch fixes N CVEs on M hosts", with the installed and target version per host.
- **Honest about gaps.** Inventory rows that couldn't be mapped or whose version couldn't be read are
  listed on a Coverage page instead of being silently dropped.
- **Interfaces:** CLI, a self-contained HTML report, a FastAPI + Jinja dashboard, CSV exports for
  ticketing (formula-injection safe), and a JSON API.
- **`vpp update-feeds`** downloads current data with caching, `ETag`/`If-Modified-Since`, NVD
  incremental updates and NVD API-key support.

## Quick start (under 5 minutes)

Needs Python 3.11+ (CI uses 3.12).

**Mac / Linux**

```bash
git clone https://github.com/Skull4721/vuln-patch-prioritizer.git
cd vuln-patch-prioritizer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e . --no-deps

vpp demo --today 2026-12-05 --out report.html --patches-csv patches.csv
vpp serve            # http://127.0.0.1:8118
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/Skull4721/vuln-patch-prioritizer.git
cd vuln-patch-prioritizer
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e . --no-deps

vpp demo --today 2026-12-05 --out report.html --patches-csv patches.csv
vpp serve            # http://127.0.0.1:8118
```

`vpp demo` scans the bundled 40-host sample inventory (`src/vpp/data/sample/inventory.csv`) against the
bundled data snapshot. `--today` pins the policy date so the output matches this README; leave it off to
use the real date. The dashboard has no login and binds to `127.0.0.1`; it is meant to run locally.

### Commands

```text
vpp scan inventory.csv --out report.html          # HTML report
     [--csv findings.csv] [--patches-csv patches.csv] [--json result.json]
     [--feeds DIR] [--today YYYY-MM-DD] [--epss-threshold 0.10] [--fail-on P1]
vpp demo [same options]                           # scan the bundled sample
vpp update-feeds --inventory inventory.csv --out feeds/ [--max-age-hours 24] [--full-epss]
vpp serve [--inventory FILE] [--feeds DIR] [--today DATE] [--port 8118]
```

`--fail-on P1` makes `scan` exit with code 2 when any P1 finding exists, so it can gate a pipeline or a
scheduled task.

### Using your own data

1. Export your inventory to CSV with the columns
   `host,os,vendor,product,version,internet_facing,business_criticality` (optional `cpe`).
2. On a machine with internet access, set `NVD_API_KEY` (free, optional but much faster) and run
   `vpp update-feeds --inventory inventory.csv --out feeds/`.
3. `vpp scan inventory.csv --feeds feeds/ --out report.html`.

## The policy

Rules are checked top to bottom; the first that matches decides the priority. SLA clocks start on the
scan date. Thresholds and SLA days live in `Policy` (`src/vpp/policy.py`); the EPSS threshold is also a
CLI flag.

| Priority | SLA | Rule |
|---|---|---|
| **P1 Patch now** | 3 days, or CISA's KEV due date if sooner | CVE is in CISA's KEV catalog |
| **P2 Urgent** | 7 days | EPSS >= 10%, **or** CVSS >= 9.0 on an internet-facing host |
| **P3 High** | 30 days | CVSS >= 9.0 internal, **or** CVSS >= 7.0 on an internet-facing or high/critical host |
| **P4 Medium** | 60 days | other CVSS >= 7.0, CVSS >= 4.0 on a high/critical host, **or** NVD hasn't scored it yet |
| **P5 Low** | 90 days | everything else |

If a KEV entry's federal due date has already passed, the finding gets the normal 3-day P1 SLA and its
reason says the CISA deadline was missed. An unscored CVE goes to P4 instead of P5 so it isn't buried
just because NVD is behind.

The patch queue is sorted by priority, then due date, then number of KEV CVEs, internet-facing hosts,
hosts affected and highest EPSS.

## Sample results

With the bundled sample (40 hosts: 28 Windows workstations, 8 servers, 4 network devices; 131 software
rows) and `--today 2026-12-05`:

- **84 findings** across **16 CVEs** (11 of them in KEV) on 31 of 40 hosts, collapsed into **21 patches**.
- Findings by priority: P1 55, P2 24, P3 1, P4 4, P5 0.
- The top of the queue is the four internet-facing devices: PAN-OS on the firewall (CVE-2024-3400),
  Confluence (CVE-2023-22515), Apache httpd 2.4.49 (CVE-2021-41773) and FortiOS (CVE-2024-21762).
- The largest single patch is the Windows 10 22H2 cumulative update: 11 hosts, 2 CVEs.
- 11 inventory rows show up on the Coverage page: one Chrome install with version `unknown`, and Zoom
  and Acrobat rows whose CPE names were derived from the vendor/product text and need a person to confirm.

The sample is built to include traps that a naive matcher gets wrong, and the tests check each one:
Chrome Remote Desktop is not Chrome; log4net and Log4j 1.x are not Log4j 2; Firefox ESR 128.3.1 is
patched even though it is below the rapid-release fix 131.0.2; OpenSSH `9.8p1` is fixed while `9.6p1` is
not; OpenSSL `1.1.1w` is fixed while `1.0.2k` is not; a Windows 10 **21H2** machine is judged by the 21H2
build bound, not the 22H2 one; a Chrome install exactly on the fixed build is clean.

| Patch queue | Host view | CVE detail |
|---|---|---|
| ![Patch queue](docs/patch-queue.png) | ![Host view](docs/host.png) | ![CVE detail](docs/cve.png) |

## Data freshness: read this before trusting the output

The bundled snapshot (`src/vpp/data/snapshot/`) is a **small, hand-trimmed copy of real data, checked on
2026-12-05**. It covers 16 CVEs for the products in the sample inventory. It is enough to demo and test
the tool; it is **not** enough to assess a real network, which needs `vpp update-feeds`.

What is real and what is trimmed (also in `snapshot.json`):

- Every CVE ID, publish date, CVSS score and vector, CWE, version range, KEV added/due date and EPSS value
  was read from the NVD CVE API 2.0, the KEV fields NVD carries from CISA, and the FIRST EPSS API.
- `cpeMatch` lists are trimmed to the products in the sample (for example the Debian/Fedora entries of
  CVE-2023-4863 are dropped, and only PAN-OS 10.2.x entries are kept for CVE-2024-3400). Descriptions are
  abridged and NVD bookkeeping fields are removed.
- KEV `knownRansomwareCampaignUse` was not verified for the snapshot and is `Unknown` for every entry;
  KEV vendor/product labels and one `requiredAction` text are paraphrased.
- EPSS changes every day. Each EPSS row keeps the date it was scored for.

Every page of the dashboard and the HTML report shows the snapshot label, the NVD timestamp, the KEV
catalog version and the EPSS date.

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        INV[Inventory CSV/JSON]
        FEEDS[Feed directory<br/>nvd/*.json, kev.json, epss.csv.gz/json]
    end
    UPD[vpp update-feeds<br/>NVD API 2.0, CISA KEV, FIRST EPSS] -->|conditional GET, cache| FEEDS
    INV --> LOADI[inventory.py<br/>validate rows]
    FEEDS --> LOADF[feeds/*<br/>parse, skip bad records]
    LOADI --> RES[catalog.py<br/>name to CPE identity]
    RES --> MATCH[matching.py<br/>CPE + version ranges<br/>+ AND/OR configs]
    LOADF --> MATCH
    MATCH --> POL[policy.py<br/>priority, SLA, reason]
    POL --> GRP[grouping.py<br/>patch queue]
    GRP --> REP[analysis.Report]
    REP --> CLI[CLI summary]
    REP --> HTML[HTML report]
    REP --> WEB[FastAPI dashboard]
    REP --> CSV[CSV / JSON export]
```

Everything from `inventory.py` to `grouping.py` is pure Python with no I/O, so it is tested directly with
in-memory objects. `analysis.scan()` is the one function that ties it together; the CLI, the web app and
the tests all call it.

| Module | Job |
|---|---|
| `versions.py` | Parse and compare version strings |
| `cpe.py` | CPE 2.3 formatted-string parsing, escaping and attribute matching |
| `catalog.py` | Map inventory names ("Google Chrome", "Windows 10 Enterprise 22H2") to CPE vendor/product |
| `matching.py` | Evaluate NVD configurations against a host's software |
| `policy.py` | The prioritisation rules |
| `grouping.py` | Findings to patches, target version per host |
| `feeds/` | NVD / KEV / EPSS parsers, directory loader, downloader |
| `web.py`, `templates/` | Dashboard |
| `export.py`, `render.py` | CSV/JSON export, HTML report |

## Testing

```bash
pytest --cov=vpp          # 327 tests, 98% line+branch coverage (measured locally)
ruff check . && ruff format --check .
```

What the tests cover:

- **Versions** (about 80 cases): Windows builds, leading zeros, OpenSSL letter suffixes across `z`/`za`,
  OpenSSH `pN`, PAN-OS `-hN`, pre-release ordering, dates, epochs, Java `8u381`, invalid input.
- **CPE**: escaping, short forms, invalid strings, wildcard attributes, round trips.
- **Matching**: every bound type, exact/update matching, editions, AND/OR/negated configurations, and the
  false-positive traps listed above.
- **Policy**: each tier at its boundary, KEV due-date handling, SLA math across year end and a leap day,
  with a fixed "today".
- **Feeds**: real-format NVD/KEV/EPSS parsing, including malformed records, bad dates, out-of-range EPSS,
  rejected CVEs and broken files in a feed directory.
- **update-feeds**: against a mocked HTTP server: 304 handling, paging, API-key header, retry on 429/503,
  incremental vs. full NVD refresh, EPSS batching. No network is used.
- **Web / CLI**: every page, 404s, HTML escaping of hostile host names, CSV formula injection, exit codes.

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.11+ |
| Web | FastAPI, Uvicorn, Jinja2 |
| Data feeds | NVD CVE data, CISA KEV catalog, FIRST EPSS scores |
| Matching | CPE-based software matching |
| Quality | pytest + coverage, Ruff |
| CI | GitHub Actions |

## Project layout

```text
src/vpp/        Inventory loading, CPE matching, scoring policy and web app
src/vpp/feeds/  NVD, CISA KEV and FIRST EPSS feed parsers
docs/           Screenshots
tests/          pytest suite
```

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Test**: Lint; Test; Demo scan smoke test

## Design decisions and trade-offs

- **No fuzzy name matching.** Product names are mapped through an explicit alias table plus Windows
  patterns. Fuzzy matching is how "Chrome Remote Desktop" gets flagged for Chrome bugs. The cost: unknown
  products need a `cpe` column or an alias entry. Unknown products get a *derived* CPE name and are listed
  on the Coverage page so nobody assumes they were checked properly.
- **Unknown attributes don't block a match; known, different ones do.** If the inventory doesn't say which
  Firefox edition it is, both Firefox entries apply. If it says ESR, the rapid-release bound doesn't.
- **Version comparison is custom, not `packaging.version`.** PEP 440 rejects `1.1.1w`, `9.6p1` and
  `10.2.7-h3`, which are exactly the versions that matter here.
- **CVSS v3.1 is preferred over v4.0** when both exist, NVD's own (Primary) score first. Most SLA
  policies are still written against v3.
- **Patch target = the highest fixed version a host needs**, so one ticket clears every CVE in the group.
- **Scan once at start-up** in the web app. The data changes daily at most, so there is no database.
  Restart `vpp serve` (or re-run `scan`) after `update-feeds`.
- **`update-feeds` only pulls NVD data for products in the inventory** (`virtualMatchString`), instead of
  mirroring all of NVD (over 300k CVEs). Faster and lighter; a new product needs a re-run.

## Limitations

- The bundled snapshot covers 16 CVEs. Results on a real network are only meaningful after `update-feeds`.
- `update-feeds` was **not run against the live APIs from the build environment** (outbound downloads were
  blocked there). It is tested against a mocked HTTP server built from the documented formats, and the
  snapshot data was read from the live APIs another way. Expect to fix small surprises on first real use.
- Linux distro packages are matched as upstream versions. Ubuntu's `openssh 8.9p1-3ubuntu0.10` contains
  backported fixes the upstream version number doesn't show, so distro hosts can show false positives.
  Using distro security data (USN, DSA, RHSA / OVAL) would fix this.
- Windows is matched by build number (`10.0.19045.xxxx`), which covers cumulative updates. Office,
  .NET and other Microsoft products are not mapped yet.
- NVD analysis lags; CVEs without `configurations` can't be matched by any CPE-based tool.
- The policy is one reasonable default, not a standard. Change the thresholds to match your organisation.
- The dashboard has no authentication. Run it locally or behind your own access control.

## Ideas for later

- Distro advisory feeds (Ubuntu USN, Debian DSA, Red Hat OVAL) to remove backport false positives.
- Read inventories straight from Intune, PDQ, Lansweeper or osquery exports.
- Track findings between scans (first seen, fixed, SLA breached) in SQLite.
- Create tickets directly in Jira / Freshservice / GitHub Issues from the patch queue.
- A policy file (YAML) instead of code constants, and CVSS v4 support in the tiers.

## License

MIT
