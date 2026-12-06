import pytest

from vpp.catalog import normalise_name, resolve


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        ("Google LLC", "Google Chrome", ("a", "google", "chrome", "*")),
        ("Google", "Chrome", ("a", "google", "chrome", "*")),
        ("Google LLC", "Chrome Remote Desktop", ("a", "google", "chrome_remote_desktop", "*")),
        ("Microsoft Corporation", "Microsoft Edge", ("a", "microsoft", "edge_chromium", "*")),
        ("Mozilla", "Mozilla Firefox", ("a", "mozilla", "firefox", "-")),
        ("Mozilla Corporation", "Mozilla Firefox ESR", ("a", "mozilla", "firefox", "esr")),
        ("Igor Pavlov", "7-Zip", ("a", "7-zip", "7-zip", "*")),
        ("win.rar GmbH", "WinRAR", ("a", "rarlab", "winrar", "*")),
        ("Notepad++ Team", "Notepad++", ("a", "notepad-plus-plus", "notepad++", "*")),
        ("Simon Tatham", "PuTTY", ("a", "putty", "putty", "*")),
        ("The Apache Software Foundation", "Apache Log4j", ("a", "apache", "log4j", "*")),
        ("Apache Software Foundation", "Apache log4net", ("a", "apache", "log4net", "*")),
        ("Apache Software Foundation", "Apache HTTP Server", ("a", "apache", "http_server", "*")),
        ("OpenBSD", "OpenSSH", ("a", "openbsd", "openssh", "*")),
        ("Fortinet, Inc.", "FortiOS", ("o", "fortinet", "fortios", "*")),
        ("Palo Alto Networks", "PAN-OS", ("o", "paloaltonetworks", "pan-os", "*")),
        ("Veeam Software", "Veeam Backup & Replication", ("a", "veeam", "veeam_backup_&_replication", "*")),
        ("Atlassian Pty Ltd", "Confluence Server", ("a", "atlassian", "confluence_server", "*")),
        ("", "Google Chrome", ("a", "google", "chrome", "*")),
    ],
)
def test_aliases(vendor, product, expected):
    ident, note = resolve(vendor, product)
    assert ident is not None, note
    assert (ident.part, ident.vendor, ident.product, ident.sw_edition) == expected
    assert ident.source == "alias"


@pytest.mark.parametrize(
    ("product", "cpe_product"),
    [
        ("Windows 10 Enterprise 22H2", "windows_10_22h2"),
        ("Microsoft Windows 10 Pro 21H2", "windows_10_21h2"),
        ("Windows 11 Enterprise 23H2", "windows_11_23h2"),
        ("Windows 11 Pro 22H2", "windows_11_22h2"),
        ("Windows Server 2019 Standard", "windows_server_2019"),
        ("Microsoft Windows Server 2022 Datacenter", "windows_server_2022"),
    ],
)
def test_windows_names(product, cpe_product):
    ident, _ = resolve("Microsoft Corporation", product)
    assert ident is not None
    assert (ident.part, ident.vendor, ident.product, ident.source) == ("o", "microsoft", cpe_product, "windows")


def test_windows_without_release_is_unmapped():
    ident, note = resolve("Microsoft", "Windows 10 Pro")
    assert ident is None
    assert "22H2" in note


def test_vendor_mismatch_is_not_mapped():
    ident, note = resolve("Waterfox Ltd", "Firefox")
    assert ident is None
    assert "vendor mismatch" in note


def test_vendor_prefix_is_stripped():
    ident, _ = resolve("Atlassian", "Atlassian Confluence Data Center")
    assert ident is not None and ident.product == "confluence_data_center"


def test_derived_mapping_for_unknown_products():
    ident, note = resolve("Zoom Video Communications, Inc.", "Zoom Workplace")
    assert ident is not None
    assert (ident.vendor, ident.product, ident.source) == ("zoom_video_communications", "zoom_workplace", "derived")
    assert "confirm" in note


def test_unknown_product_without_vendor():
    ident, note = resolve("", "SomeTool")
    assert ident is None and "no vendor" in note


def test_empty_product():
    assert resolve("x", "  ")[0] is None


def test_cpe_override_wins():
    ident, _ = resolve("Anything", "Whatever", "cpe:2.3:a:zoom:workplace")
    assert ident is not None
    assert (ident.vendor, ident.product, ident.source) == ("zoom", "workplace", "cpe")


def test_bad_cpe_override():
    ident, note = resolve("Zoom", "Zoom", "cpe:/a:zoom:zoom")
    assert ident is None and note.startswith("invalid cpe")


def test_normalise_name():
    assert normalise_name("  Notepad++  (64-bit) ") == "notepad++ 64-bit"
    assert normalise_name("Veeam Backup & Replication") == "veeam backup and replication"
