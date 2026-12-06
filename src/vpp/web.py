"""FastAPI dashboard: patch queue, host view, CVE detail, coverage and CSV exports.

The app scans once at start-up and serves the result. Configuration comes
from environment variables so it works the same under ``vpp serve`` and
under a plain ``uvicorn``:

* ``VPP_INVENTORY``  inventory CSV/JSON (default: bundled 40-host sample)
* ``VPP_FEEDS``      feed directory (default: bundled snapshot)
* ``VPP_TODAY``      policy date as YYYY-MM-DD (default: today)
* ``VPP_EPSS_THRESHOLD``  EPSS threshold for P2 (default 0.10)
"""

from __future__ import annotations

import datetime as dt
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .analysis import Report, scan
from .export import findings_csv, patches_csv, report_dict
from .feeds import load_feeds
from .inventory import load_inventory
from .policy import Policy
from .render import STATIC_DIR, make_env

__all__ = ["SAMPLE_INVENTORY", "create_app", "report_from_env"]

SAMPLE_INVENTORY = Path(__file__).resolve().parent / "data" / "sample" / "inventory.csv"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def report_from_env(env: dict[str, str] | None = None) -> Report:
    env = dict(os.environ if env is None else env)
    inventory = load_inventory(env.get("VPP_INVENTORY") or SAMPLE_INVENTORY)
    feeds = load_feeds(env.get("VPP_FEEDS") or None)
    today = dt.date.fromisoformat(env["VPP_TODAY"]) if env.get("VPP_TODAY") else dt.date.today()
    policy = Policy(epss_threshold=float(env.get("VPP_EPSS_THRESHOLD", "0.10")))
    return scan(inventory, feeds, policy, today)


def create_app(load_report: Callable[[], Report] = report_from_env) -> FastAPI:
    report = load_report()
    app = FastAPI(title="vuln-patch-prioritizer", docs_url="/api/docs", redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(env=make_env())

    def page(request: Request, name: str, nav: str, status: int = 200, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, {"r": report, "nav": nav, **ctx}, status_code=status)

    def not_found(request: Request, message: str) -> HTMLResponse:
        return page(request, "error.html", "", status=404, message=message)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[[Request], Any]) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request) -> HTMLResponse:
        return page(request, "overview.html", "overview")

    @app.get("/patches", response_class=HTMLResponse)
    def patches(request: Request) -> HTMLResponse:
        return page(request, "patches.html", "patches")

    @app.get("/patches/{patch_id}", response_class=HTMLResponse)
    def patch_detail(request: Request, patch_id: str) -> HTMLResponse:
        p = report.patch(patch_id)
        if p is None:
            return not_found(request, "No patch with that id in this report.")
        return page(request, "patch.html", "patches", p=p)

    @app.get("/hosts", response_class=HTMLResponse)
    def hosts(request: Request) -> HTMLResponse:
        return page(request, "hosts.html", "hosts", summaries=report.host_summaries())

    @app.get("/hosts/{name}", response_class=HTMLResponse)
    def host_detail(request: Request, name: str) -> HTMLResponse:
        h = report.hosts.get(name)
        if h is None:
            return not_found(request, "No host with that name in the inventory.")
        findings = report.findings_for_host(name)
        issues = {c.item.row: c for c in report.coverage if c.item.host == name}
        return page(
            request,
            "host.html",
            "hosts",
            h=h,
            findings=findings,
            patches=report.patches_for_host(name),
            software=report.software_for_host(name),
            issues=issues,
            affected_rows={f.match.item.row for f in findings},
        )

    @app.get("/cves", response_class=HTMLResponse)
    def cves(request: Request) -> HTMLResponse:
        rows = []
        for cve_id in report.cve_ids:
            fs = report.findings_for_cve(cve_id)
            rows.append(
                {
                    "cve": report.feeds.cves[cve_id],
                    "worst": min(f.priority for f in fs),
                    "kev": report.feeds.kev.get(cve_id),
                    "epss": report.feeds.epss.get(cve_id),
                    "hosts": len({f.host for f in fs}),
                }
            )
        rows.sort(key=lambda x: (x["worst"], -x["hosts"], x["cve"].cve_id))
        return page(request, "cves.html", "cves", rows=rows)

    @app.get("/cves/{cve_id}", response_class=HTMLResponse)
    def cve_detail(request: Request, cve_id: str) -> HTMLResponse:
        cve_id = cve_id.upper()
        c = report.cve(cve_id) if _CVE_RE.match(cve_id) else None
        if c is None:
            return not_found(request, "That CVE is not in the loaded feeds.")
        return page(
            request,
            "cve.html",
            "cves",
            c=c,
            kev=report.feeds.kev.get(cve_id),
            epss=report.feeds.epss.get(cve_id),
            findings=report.findings_for_cve(cve_id),
        )

    @app.get("/coverage", response_class=HTMLResponse)
    def coverage(request: Request) -> HTMLResponse:
        return page(request, "coverage.html", "coverage")

    def csv_response(body: str, filename: str) -> Response:
        return Response(
            body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/export/findings.csv")
    def export_findings() -> Response:
        return csv_response(findings_csv(report), f"findings-{report.today}.csv")

    @app.get("/export/patches.csv")
    def export_patches() -> Response:
        return csv_response(patches_csv(report), f"patches-{report.today}.csv")

    @app.get("/api/report")
    def api_report() -> JSONResponse:
        return JSONResponse(report_dict(report))

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "findings": len(report.findings), "cves_loaded": len(report.feeds.cves)}

    return app
