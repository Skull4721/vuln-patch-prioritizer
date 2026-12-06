"""Load a software inventory from CSV or JSON.

Columns / keys (case-insensitive, surrounding spaces ignored):

=====================  ========  ==========================================
column                 required  example
=====================  ========  ==========================================
host                   yes       ``WS-ACCT-01``
os                     yes       ``Windows 10 22H2``
vendor                 yes*      ``Google LLC``
product                yes       ``Google Chrome``
version                yes       ``116.0.5845.141``
internet_facing        no        ``yes`` / ``no`` / ``true`` / ``false`` (default no)
business_criticality   no        ``low`` / ``medium`` / ``high`` / ``critical`` (default medium)
cpe                    no        ``cpe:2.3:a:putty:putty`` (overrides name mapping)
=====================  ========  ==========================================

\\* vendor may be empty when ``cpe`` is given.

Rows with errors are reported, not silently dropped, and do not stop the
load. If the same host appears with different ``internet_facing`` or
``business_criticality`` values, the riskier value wins and a warning says so.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .models import Criticality, Host, SoftwareItem

__all__ = ["InventoryError", "LoadedInventory", "load_inventory", "parse_inventory_text"]

_TRUE = {"yes", "y", "true", "1", "t"}
_FALSE = {"no", "n", "false", "0", "f", ""}
_REQUIRED = ("host", "os", "product", "version")
MAX_ROWS = 100_000


class InventoryError(ValueError):
    """The file as a whole could not be read (bad JSON, missing columns, ...)."""


@dataclass
class LoadedInventory:
    items: list[SoftwareItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def hosts(self) -> dict[str, Host]:
        out: dict[str, Host] = {}
        for item in self.items:
            out.setdefault(item.host, Host(item.host, item.os, item.internet_facing, item.business_criticality))
        return out


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"internet_facing must be yes/no, got {value!r}")


def _row_to_item(row: dict[str, Any], rownum: int) -> SoftwareItem:
    data = {str(k).strip().lower(): ("" if v is None else v) for k, v in row.items() if k is not None}
    for key in _REQUIRED:
        if not str(data.get(key, "")).strip():
            raise ValueError(f"missing {key}")
    cpe = str(data.get("cpe", "")).strip()
    vendor = str(data.get("vendor", "")).strip()
    if not vendor and not cpe:
        raise ValueError("missing vendor (or a cpe override)")
    crit_raw = str(data.get("business_criticality", "") or "medium")
    return SoftwareItem(
        host=str(data["host"]).strip(),
        os=str(data["os"]).strip(),
        vendor=vendor,
        product=str(data["product"]).strip(),
        version=str(data["version"]).strip(),
        internet_facing=_parse_bool(data.get("internet_facing", "")),
        business_criticality=Criticality.parse(crit_raw),
        cpe=cpe,
        row=rownum,
    )


def _harmonise_hosts(items: list[SoftwareItem], warnings: list[str]) -> list[SoftwareItem]:
    """Make host-level attributes consistent across a host's rows (riskier value wins)."""
    facing: dict[str, bool] = {}
    crit: dict[str, Criticality] = {}
    for it in items:
        facing[it.host] = facing.get(it.host, False) or it.internet_facing
        crit[it.host] = max(crit.get(it.host, Criticality.LOW), it.business_criticality)
    out = []
    reported: set[str] = set()
    for it in items:
        if (it.internet_facing, it.business_criticality) != (facing[it.host], crit[it.host]):
            if it.host not in reported:
                warnings.append(
                    f"host {it.host}: rows disagree on internet_facing/business_criticality; "
                    f"using internet_facing={'yes' if facing[it.host] else 'no'}, "
                    f"business_criticality={crit[it.host].label}"
                )
                reported.add(it.host)
            it = replace(it, internet_facing=facing[it.host], business_criticality=crit[it.host])
        out.append(it)
    return out


def _load_rows(rows: list[dict[str, Any]], first_row: int) -> LoadedInventory:
    result = LoadedInventory()
    if len(rows) > MAX_ROWS:
        raise InventoryError(f"inventory has {len(rows)} rows; the limit is {MAX_ROWS}")
    seen: set[tuple[str, str, str, str]] = set()
    for i, row in enumerate(rows):
        rownum = first_row + i
        if not isinstance(row, dict):
            result.errors.append(f"row {rownum}: not an object")
            continue
        if not any(str(v).strip() for v in row.values() if v is not None):
            continue  # blank line
        try:
            item = _row_to_item(row, rownum)
        except ValueError as exc:
            result.errors.append(f"row {rownum}: {exc}")
            continue
        key = (item.host.lower(), item.vendor.lower(), item.product.lower(), item.version)
        if key in seen:
            result.warnings.append(f"row {rownum}: duplicate of an earlier row for {item.host} / {item.product}")
            continue
        seen.add(key)
        result.items.append(item)
    result.items = _harmonise_hosts(result.items, result.warnings)
    return result


def parse_inventory_text(text: str, fmt: str) -> LoadedInventory:
    """Parse inventory text. ``fmt`` is ``"csv"`` or ``"json"``."""
    text = text.lstrip("﻿")  # Excel likes to add a BOM
    if fmt == "json":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InventoryError(f"invalid JSON: {exc}") from exc
        rows = doc.get("items") if isinstance(doc, dict) else doc
        if not isinstance(rows, list):
            raise InventoryError('JSON inventory must be a list of rows or {"items": [...]}')
        return _load_rows(rows, first_row=1)
    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        headers = {h.strip().lower() for h in (reader.fieldnames or [])}
        missing = [h for h in (*_REQUIRED, "vendor") if h not in headers]
        if missing:
            raise InventoryError(f"CSV is missing columns: {', '.join(missing)}")
        return _load_rows(list(reader), first_row=2)  # row 1 is the header
    raise InventoryError(f"unknown inventory format {fmt!r}")


def load_inventory(path: Path | str) -> LoadedInventory:
    p = Path(path)
    suffix = p.suffix.lower()
    fmt = "json" if suffix == ".json" else "csv"
    try:
        text = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise InventoryError(f"inventory file not found: {p}") from exc
    return parse_inventory_text(text, fmt)
