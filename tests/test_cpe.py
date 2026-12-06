import pytest

from vpp.cpe import ANY, NA, CPEError, attribute_matches, escape_value, parse_cpe


def test_parse_basic():
    c = parse_cpe("cpe:2.3:a:google:chrome:116.0.5845.141:*:*:*:*:*:*:*")
    assert (c.part, c.vendor, c.product, c.version) == ("a", "google", "chrome", "116.0.5845.141")
    assert c.update == ANY and c.other == ANY
    assert c.vendor_product == ("google", "chrome")


def test_parse_escaped_plus_and_ampersand():
    npp = parse_cpe(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*")
    assert npp.product == "notepad++"
    veeam = parse_cpe(r"cpe:2.3:a:veeam:veeam_backup_\&_replication:*:*:*:*:*:*:*:*")
    assert veeam.product == "veeam_backup_&_replication"


def test_escaped_colon_does_not_split():
    c = parse_cpe(r"cpe:2.3:a:vendor:prod\:uct:1.0")
    assert c.product == "prod:uct"
    assert c.version == "1.0"


def test_update_and_edition_fields():
    c = parse_cpe("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:h3:*:*:*:*:*:*")
    assert c.update == "h3"
    ff = parse_cpe("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*")
    assert ff.sw_edition == "esr"
    plain = parse_cpe("cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*")
    assert plain.sw_edition == NA


def test_short_form_pads_with_any():
    c = parse_cpe("cpe:2.3:a:putty:putty")
    assert c.version == ANY and c.target_hw == ANY


def test_values_are_lowercased():
    assert parse_cpe("cpe:2.3:a:Google:Chrome:1.0").vendor == "google"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "cpe:/a:google:chrome:1.0",  # CPE 2.2 URI binding
        "cpe:2.3:x:google:chrome:1.0",  # bad part
        "cpe:2.3:a:*:chrome:1.0",  # vendor ANY
        "cpe:2.3:a:google:-:1.0",  # product NA
        "cpe:2.3:a:goo*:chrome:1.0",  # wildcard vendor
        "cpe:2.3:a::chrome:1.0",  # empty vendor
        "cpe:2.3:a:google:chrome:1:2:3:4:5:6:7:8:9",  # too many fields
        "cpe:2.3:a:google:chrome\\",  # dangling escape
    ],
)
def test_invalid(bad):
    with pytest.raises(CPEError):
        parse_cpe(bad)


def test_non_string():
    with pytest.raises(CPEError):
        parse_cpe(None)  # type: ignore[arg-type]


def test_roundtrip_to_uri():
    raw = r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.5.6:-:*:*:*:*:*:*"
    assert parse_cpe(raw).to_uri() == raw
    wild = "cpe:2.3:a:v:p:8.5*:*:*:*:*:*:*:*"
    assert parse_cpe(wild).to_uri() == wild


def test_escape_value():
    assert escape_value("notepad++") == r"notepad\+\+"
    assert escape_value("veeam_backup_&_replication") == r"veeam_backup_\&_replication"
    assert escape_value("pan-os") == "pan-os"


@pytest.mark.parametrize(
    ("criteria", "target", "expected"),
    [
        (ANY, "esr", True),
        ("esr", ANY, True),
        (NA, NA, True),
        (NA, "esr", False),
        ("esr", NA, False),
        ("esr", "esr", True),
        ("esr", "enterprise", False),
    ],
)
def test_attribute_matches(criteria, target, expected):
    assert attribute_matches(criteria, target) is expected


def test_wildcard_attribute():
    c = parse_cpe("cpe:2.3:a:v:p:*:*:*:*:x64*:*:*:*")
    assert "sw_edition" in c.wildcards
    assert attribute_matches(c.sw_edition, "x64_pro", criteria_wildcard=True)
    assert not attribute_matches(c.sw_edition, "x86", criteria_wildcard=True)
    single = parse_cpe("cpe:2.3:a:v:p:*:*:*:*:v?:*:*:*")
    assert attribute_matches(single.sw_edition, "v2", criteria_wildcard=True)
    assert not attribute_matches(single.sw_edition, "v22", criteria_wildcard=True)


def test_escaped_star_is_literal_inside_wildcard_value():
    c = parse_cpe(r"cpe:2.3:a:v:p:*:*:*:*:a\*b*:*:*:*")
    assert attribute_matches(c.sw_edition, "a*bc", criteria_wildcard=True)
    assert not attribute_matches(c.sw_edition, "axbc", criteria_wildcard=True)
