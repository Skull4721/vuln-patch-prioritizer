"""Command-line interface.

vpp scan inventory.csv --out report.html --csv findings.csv
vpp demo --out report.html
vpp update-feeds --inventory inventory.csv --out feeds/
vpp serve --inventory inventory.csv --feeds feeds/ --port 8118
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import Report, scan
from .export import findings_csv, patch_title, patches_csv, report_dict
from .feeds import FeedError, load_feeds
from .inventory import InventoryError, load_inventory
from .models import Priority
from .policy import Policy

SAMPLE_INVENTORY = Path(__file__).resolve().parent / "data" / "sample" / "inventory.csv"
EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2


def _date(value: str) -> dt.date:
    try:
        return dt.date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected YYYY-MM-DD, got {value!r}") from exc


def _probability(value: str) -> float:
    try:
        f = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a number between 0 and 1") from exc
    if not 0 <= f <= 1:
        raise argparse.ArgumentTypeError("expected a number between 0 and 1")
    return f


def _priority(value: str) -> Priority:
    try:
        return Priority[value.upper()]
    except KeyError as exc:
        raise argparse.ArgumentTypeError("expected P1..P5") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vpp", description="Decide what to patch first, and why.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def scan_options(p: argparse.ArgumentParser) -> None:
        p.add_argument("--feeds", type=Path, help="feed directory (default: bundled snapshot)")
        p.add_argument("--out", type=Path, help="write a self-contained HTML report here")
        p.add_argument("--csv", type=Path, help="write findings CSV (one row per CVE per host) here")
        p.add_argument("--patches-csv", type=Path, help="write patch queue CSV (one row per patch) here")
        p.add_argument("--json", type=Path, help="write the full result as JSON here")
        p.add_argument("--today", type=_date, default=None, help="policy date YYYY-MM-DD (default: today)")
        p.add_argument("--epss-threshold", type=_probability, default=0.10, help="EPSS for P2 (default 0.10)")
        p.add_argument("--fail-on", type=_priority, help="exit 2 if any finding is at this priority or higher")
        p.add_argument("--top", type=int, default=15, help="patches to print (default 15)")

    p_scan = sub.add_parser("scan", help="scan an inventory CSV/JSON")
    p_scan.add_argument("inventory", type=Path)
    scan_options(p_scan)

    p_demo = sub.add_parser("demo", help="scan the bundled 40-host sample inventory")
    scan_options(p_demo)

    p_upd = sub.add_parser("update-feeds", help="download current NVD, KEV and EPSS data")
    p_upd.add_argument("--inventory", type=Path, default=SAMPLE_INVENTORY, help="products to fetch NVD data for")
    p_upd.add_argument("--out", type=Path, default=Path("feeds"), help="feed directory to write (default ./feeds)")
    p_upd.add_argument("--max-age-hours", type=float, default=24.0, help="reuse NVD product files younger than this")
    p_upd.add_argument("--full-epss", action="store_true", help="download the full daily EPSS CSV instead of the API")

    p_srv = sub.add_parser("serve", help="run the web dashboard")
    p_srv.add_argument("--inventory", type=Path, help="inventory CSV/JSON (default: bundled sample)")
    p_srv.add_argument("--feeds", type=Path, help="feed directory (default: bundled snapshot)")
    p_srv.add_argument("--today", type=_date, default=None)
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8118)
    return parser


def _print_summary(report: Report, top: int) -> None:
    counts = report.priority_counts()
    print(f"Scanned {len(report.hosts)} hosts / {report.software_count} software rows on {report.today}.")
    print(
        f"{len(report.findings)} findings, {len(report.cve_ids)} CVEs "
        f"({len(report.kev_cve_ids)} known exploited), {len(report.patches)} patches."
    )
    print("Findings by priority: " + ", ".join(f"{p.name} {counts[p]}" for p in Priority))
    if report.patches:
        print("\nPatch queue:")
        for i, p in enumerate(report.patches[:top], 1):
            print(f"{i:>3}. [{p.priority.name}] due {p.due}  {patch_title(p)}")
        if len(report.patches) > top:
            print(f"     ... {len(report.patches) - top} more (see the report)")
    gaps = len(report.coverage) + len(report.inventory_errors)
    if gaps:
        print(f"\n{gaps} inventory rows need attention (unmapped, unreadable or invalid); see the report.")
    for w in report.feeds.warnings:
        print(f"warning: {w}", file=sys.stderr)
    if report.feeds.snapshot_label:
        print(f"\nFeeds: {report.feeds.snapshot_label}")


def _run_scan(args: argparse.Namespace, inventory_path: Path) -> int:
    try:
        inventory = load_inventory(inventory_path)
        feeds = load_feeds(args.feeds)
    except (InventoryError, FeedError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    for err in inventory.errors:
        print(f"inventory: {err}", file=sys.stderr)
    report = scan(inventory, feeds, Policy(epss_threshold=args.epss_threshold), args.today or dt.date.today())
    _print_summary(report, args.top)

    from .render import render_report_html  # jinja import only when needed

    outputs = {
        args.out: lambda: render_report_html(report),
        args.csv: lambda: findings_csv(report),
        args.patches_csv: lambda: patches_csv(report),
        args.json: lambda: json.dumps(report_dict(report), indent=2),
    }
    for path, render in outputs.items():
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render(), encoding="utf-8")
            print(f"wrote {path}")
    if args.fail_on and any(f.priority <= args.fail_on for f in report.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def _run_update(args: argparse.Namespace) -> int:
    from .feeds.update import FeedUpdater, UpdateError, make_client
    from .matching import resolve_items

    try:
        inventory = load_inventory(args.inventory)
    except InventoryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    resolved, _ = resolve_items(inventory.items)
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if not api_key:
        print("NVD_API_KEY is not set: NVD allows 5 requests per 30 s without a key, so this will be slow.")
    with make_client() as client:
        updater = FeedUpdater(args.out, client, api_key=api_key, max_age=dt.timedelta(hours=args.max_age_hours))
        try:
            result = updater.run([r.identity for r in resolved], full_epss=args.full_epss)
        except (UpdateError, OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    print(f"KEV: {result.kev}")
    for product, mode in sorted(result.nvd.items()):
        print(f"NVD {product}: {mode}")
    print(f"EPSS: {result.epss}")
    print(f"{result.cves} CVEs available in {args.out}")
    for w in result.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return EXIT_OK


def _run_serve(args: argparse.Namespace) -> int:  # pragma: no cover - starts a server
    import uvicorn

    if args.inventory:
        os.environ["VPP_INVENTORY"] = str(args.inventory)
    if args.feeds:
        os.environ["VPP_FEEDS"] = str(args.feeds)
    if args.today:
        os.environ["VPP_TODAY"] = args.today.isoformat()
    from .web import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _run_scan(args, args.inventory)
    if args.command == "demo":
        return _run_scan(args, SAMPLE_INVENTORY)
    if args.command == "update-feeds":
        return _run_update(args)
    return _run_serve(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
