"""Load a feed directory from disk into a :class:`FeedBundle`.

Directory layout (the same for the bundled snapshot and for ``vpp update-feeds``)::

    <feeds>/
        nvd/*.json          NVD CVE API 2.0 response pages
        kev.json            CISA KEV catalog
        epss.csv[.gz]       FIRST EPSS daily CSV   (or)
        epss.json           FIRST EPSS API response
        snapshot.json       optional: {"label": "...", "notes": "..."}
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from ..models import FeedBundle
from .epss import EpssParseError, parse_epss_csv, parse_epss_json
from .kev import KevParseError, parse_kev
from .nvd import NvdParseError, merge_records, parse_nvd_page

__all__ = ["FeedError", "default_snapshot_dir", "load_feeds"]


class FeedError(RuntimeError):
    pass


def default_snapshot_dir() -> Path:
    """The small hand-curated snapshot shipped inside the package."""
    return Path(__file__).resolve().parent.parent / "data" / "snapshot"


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise FeedError(f"{path.name}: invalid JSON ({exc})") from exc


def load_feeds(directory: Path | str | None = None) -> FeedBundle:
    root = Path(directory) if directory else default_snapshot_dir()
    if not root.is_dir():
        raise FeedError(f"feed directory not found: {root}")
    bundle = FeedBundle()
    warnings = bundle.warnings

    nvd_dir = root / "nvd"
    pages = []
    timestamps = []
    nvd_files = (
        sorted(p for p in nvd_dir.glob("*.json") if not p.name.endswith(".meta.json")) if nvd_dir.is_dir() else []
    )
    for path in nvd_files:
        try:
            records, ts = parse_nvd_page(_read_json(path), warnings)
        except (FeedError, NvdParseError) as exc:
            warnings.append(f"NVD: {path.name} skipped: {exc}")
            continue
        pages.append(records)
        if ts:
            timestamps.append(ts)
    bundle.cves = merge_records(pages)
    bundle.nvd_timestamp = max(timestamps) if timestamps else ""
    if not bundle.cves:
        warnings.append("NVD: no CVE records loaded; nothing can be matched")

    kev_path = root / "kev.json"
    if kev_path.is_file():
        try:
            bundle.kev, bundle.kev_catalog_version = parse_kev(_read_json(kev_path), warnings)
        except (FeedError, KevParseError) as exc:
            warnings.append(f"KEV: {exc}")
    else:
        warnings.append("KEV: kev.json not found; KEV-based priorities are off")

    epss_loaded = False
    for name in ("epss.csv.gz", "epss.csv"):
        path = root / name
        if path.is_file():
            raw = path.read_bytes()
            text = gzip.decompress(raw).decode("utf-8") if name.endswith(".gz") else raw.decode("utf-8")
            try:
                bundle.epss, bundle.epss_date = parse_epss_csv(text, warnings)
                epss_loaded = True
            except EpssParseError as exc:
                warnings.append(f"EPSS: {name}: {exc}")
            break
    if not epss_loaded and (root / "epss.json").is_file():
        try:
            bundle.epss, bundle.epss_date = parse_epss_json(_read_json(root / "epss.json"), warnings)
            epss_loaded = True
        except (FeedError, EpssParseError) as exc:
            warnings.append(f"EPSS: epss.json: {exc}")
    if not epss_loaded:
        warnings.append("EPSS: no EPSS data loaded; EPSS-based priorities are off")

    meta = root / "snapshot.json"
    if meta.is_file():
        try:
            data = _read_json(meta)
            if isinstance(data, dict):
                bundle.snapshot_label = str(data.get("label", ""))
        except FeedError as exc:
            warnings.append(str(exc))
    return bundle
