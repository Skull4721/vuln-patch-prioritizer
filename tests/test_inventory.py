import json

import pytest

from vpp.inventory import InventoryError, load_inventory, parse_inventory_text
from vpp.models import Criticality

HEADER = "host,os,vendor,product,version,internet_facing,business_criticality\n"


def test_sample_inventory(sample_inventory):
    assert len(sample_inventory.hosts) == 40
    assert sample_inventory.errors == [] and sample_inventory.warnings == []
    oses = {h.os for h in sample_inventory.hosts.values()}
    assert {"FortiOS", "PAN-OS", "Cisco IOS XE"} <= oses


def test_csv_parsing_values_and_bom():
    text = "﻿" + HEADER + "A,Win,Google,Chrome,1.0,Yes,HIGH\nB,Win,Google,Chrome,1.0,,\n"
    inv = parse_inventory_text(text, "csv")
    a, b = inv.items
    assert a.internet_facing is True and a.business_criticality is Criticality.HIGH and a.row == 2
    assert b.internet_facing is False and b.business_criticality is Criticality.MEDIUM


def test_row_errors_are_reported_not_fatal():
    text = HEADER + "\n".join(
        [
            "A,Win,Google,Chrome,1.0,maybe,high",
            "B,Win,Google,Chrome,,no,high",
            "C,Win,Google,Chrome,1.0,no,urgent",
            "D,Win,,Thing,1.0,no,low",
            ",,,,,,",
            "E,Win,Google,Chrome,1.0,no,low",
        ]
    )
    inv = parse_inventory_text(text, "csv")
    assert [i.host for i in inv.items] == ["E"]
    assert len(inv.errors) == 4
    assert "row 2" in inv.errors[0] and "row 3" in inv.errors[1]


def test_duplicates_and_host_harmonisation():
    text = (
        HEADER
        + "A,Win,Google,Chrome,1.0,no,low\nA,Win,Google,Chrome,1.0,no,low\nA,Win,Mozilla,Firefox,2.0,yes,critical\n"
    )
    inv = parse_inventory_text(text, "csv")
    assert len(inv.items) == 2
    assert all(i.internet_facing and i.business_criticality is Criticality.CRITICAL for i in inv.items)
    assert any("duplicate" in w for w in inv.warnings)
    assert any("disagree" in w for w in inv.warnings)


def test_missing_columns():
    with pytest.raises(InventoryError, match="missing columns"):
        parse_inventory_text("host,product\nA,B\n", "csv")


def test_json_formats():
    rows = [
        {
            "host": "A",
            "os": "Win",
            "vendor": "",
            "product": "x",
            "version": "1",
            "cpe": "cpe:2.3:a:v:p",
            "internet_facing": True,
        }
    ]
    assert len(parse_inventory_text(json.dumps(rows), "json").items) == 1
    assert len(parse_inventory_text(json.dumps({"items": rows + ["bad"]}), "json").errors) == 1
    with pytest.raises(InventoryError):
        parse_inventory_text("{", "json")
    with pytest.raises(InventoryError):
        parse_inventory_text('{"rows": []}', "json")
    with pytest.raises(InventoryError):
        parse_inventory_text("", "xml")


def test_load_inventory_files(tmp_path):
    p = tmp_path / "inv.json"
    p.write_text(json.dumps([{"host": "A", "os": "o", "vendor": "Google", "product": "Chrome", "version": "1"}]))
    assert len(load_inventory(p).items) == 1
    with pytest.raises(InventoryError, match="not found"):
        load_inventory(tmp_path / "missing.csv")


def test_row_limit(monkeypatch):
    import vpp.inventory as inv

    monkeypatch.setattr(inv, "MAX_ROWS", 1)
    with pytest.raises(InventoryError, match="limit"):
        parse_inventory_text(HEADER + "A,W,G,C,1,no,low\nB,W,G,C,1,no,low\n", "csv")
