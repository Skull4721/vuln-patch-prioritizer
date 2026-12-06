"""Map free-text inventory names ("Google Chrome", "Google LLC") to CPE identities.

Inventory tools report display names; NVD speaks CPE. This module bridges
the two with an explicit alias table instead of fuzzy matching, because a
fuzzy match is how "Chrome Remote Desktop" ends up flagged for Chrome bugs.

Resolution order for each inventory row:

1. An explicit ``cpe`` column in the inventory always wins.
2. Windows names are recognised by pattern ("Windows 10 Enterprise 22H2",
   "Windows Server 2022 Standard").
3. The alias table below, keyed on the normalised product name. If the alias
   lists expected vendors and the inventory vendor is a different one, the
   row is *not* mapped: a "Firefox" from an unknown vendor is a different
   product as far as we can tell.
4. Otherwise the vendor and product are turned into CPE-style slugs
   (``"Zoom Video Communications" / "Zoom Workplace"`` becomes
   ``zoom_video_communications:zoom_workplace``). These "derived" mappings
   are listed in the coverage report so a person can confirm or override
   them with a ``cpe`` column.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .cpe import ANY, CPE, NA, CPEError, parse_cpe

__all__ = ["Identity", "normalise_name", "resolve"]


@dataclass(frozen=True)
class Identity:
    part: str
    vendor: str
    product: str
    sw_edition: str = ANY
    source: str = "alias"  # "cpe" | "windows" | "alias" | "derived"
    display: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.vendor, self.product)


@dataclass(frozen=True)
class _Alias:
    part: str
    vendor: str
    product: str
    names: tuple[str, ...]
    vendors: tuple[str, ...] = ()
    sw_edition: str = ANY
    display: str = ""


_COMPANY_SUFFIXES = re.compile(
    r"\b(the|inc|llc|ltd|pty|gmbh|corp|corporation|co|company|limited|plc|sa|ag|bv|software|foundation|project|team)\b"
)


def normalise_name(value: str) -> str:
    """Lower-case, drop punctuation except ``+``/``-``, collapse spaces."""
    text = value.lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9+\-. ]", " ", text)
    text = text.replace(".", " ")
    return re.sub(r"\s+", " ", text).strip()


def _normalise_vendor(value: str) -> str:
    text = _COMPANY_SUFFIXES.sub(" ", normalise_name(value))
    return re.sub(r"\s+", " ", text).strip()


# Keep this table small and explicit. Each entry was checked against the CPE
# vendor/product names that NVD uses for the product.
_ALIASES: tuple[_Alias, ...] = (
    _Alias("a", "google", "chrome", ("google chrome", "chrome"), ("google",), display="Google Chrome"),
    _Alias(
        "a",
        "google",
        "chrome_remote_desktop",
        ("chrome remote desktop", "google chrome remote desktop"),
        ("google",),
        display="Chrome Remote Desktop",
    ),
    _Alias(
        "a",
        "microsoft",
        "edge_chromium",
        ("microsoft edge", "edge", "microsoft edge chromium"),
        ("microsoft",),
        display="Microsoft Edge",
    ),
    _Alias(
        "a",
        "mozilla",
        "firefox",
        ("mozilla firefox", "firefox"),
        ("mozilla",),
        sw_edition=NA,
        display="Mozilla Firefox",
    ),
    _Alias(
        "a",
        "mozilla",
        "firefox",
        ("mozilla firefox esr", "firefox esr"),
        ("mozilla",),
        sw_edition="esr",
        display="Mozilla Firefox ESR",
    ),
    _Alias("a", "mozilla", "thunderbird", ("mozilla thunderbird", "thunderbird"), ("mozilla",)),
    _Alias("a", "7-zip", "7-zip", ("7-zip", "7zip", "7 zip"), ("igor pavlov", "7-zip"), display="7-Zip"),
    _Alias("a", "rarlab", "winrar", ("winrar",), ("win rar", "rarlab", "win rar gmbh"), display="WinRAR"),
    _Alias(
        "a",
        "notepad-plus-plus",
        "notepad++",
        ("notepad++",),
        ("notepad++", "don ho", "notepad-plus-plus"),
        display="Notepad++",
    ),
    _Alias("a", "putty", "putty", ("putty",), ("simon tatham", "putty"), display="PuTTY"),
    _Alias("a", "openssl", "openssl", ("openssl",), ("openssl",), display="OpenSSL"),
    _Alias("a", "openbsd", "openssh", ("openssh", "openssh server", "openssh-server"), ("openbsd", "openssh")),
    _Alias(
        "a",
        "apache",
        "http_server",
        ("apache http server", "apache httpd", "httpd", "apache2"),
        ("apache",),
        display="Apache HTTP Server",
    ),
    _Alias("a", "apache", "log4j", ("apache log4j", "log4j", "log4j-core", "log4j2"), ("apache",), display="Log4j"),
    _Alias("a", "apache", "log4net", ("apache log4net", "log4net"), ("apache",), display="log4net"),
    _Alias("a", "apache", "tomcat", ("apache tomcat", "tomcat"), ("apache",), display="Apache Tomcat"),
    _Alias("o", "fortinet", "fortios", ("fortios", "fortigate fortios"), ("fortinet",), display="FortiOS"),
    _Alias(
        "o",
        "paloaltonetworks",
        "pan-os",
        ("pan-os", "panos", "palo alto pan-os"),
        ("palo alto networks", "paloaltonetworks"),
        display="PAN-OS",
    ),
    _Alias("o", "cisco", "ios_xe", ("cisco ios xe", "ios xe"), ("cisco", "cisco systems"), display="Cisco IOS XE"),
    _Alias(
        "a",
        "veeam",
        "veeam_backup_&_replication",
        ("veeam backup and replication", "veeam backup replication"),
        ("veeam",),
        display="Veeam Backup & Replication",
    ),
    _Alias(
        "a",
        "atlassian",
        "confluence_server",
        ("confluence server", "atlassian confluence server", "confluence"),
        ("atlassian",),
        display="Confluence Server",
    ),
    _Alias(
        "a",
        "atlassian",
        "confluence_data_center",
        ("confluence data center", "atlassian confluence data center"),
        ("atlassian",),
        display="Confluence Data Center",
    ),
    _Alias("a", "webmproject", "libwebp", ("libwebp",), ("google", "webmproject"), display="libwebp"),
)

_BY_NAME: dict[str, list[_Alias]] = {}
for _alias in _ALIASES:
    for _name in _alias.names:
        _BY_NAME.setdefault(normalise_name(_name), []).append(_alias)

_WINDOWS_CLIENT = re.compile(r"^(?:microsoft )?windows (10|11)\b.*?\b(\d{2}h\d)\b")
_WINDOWS_SERVER = re.compile(r"^(?:microsoft )?windows server (2016|2019|2022|2025)\b")


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9+\-]+", "_", normalise_name(value)).strip("_")


def resolve(vendor: str, product: str, cpe: str = "") -> tuple[Identity | None, str]:
    """Return ``(identity, note)``. ``identity`` is None when the row can't be mapped."""
    if cpe.strip():
        try:
            parsed: CPE = parse_cpe(cpe)
        except CPEError as exc:
            return None, f"invalid cpe override: {exc}"
        return (
            Identity(parsed.part, parsed.vendor, parsed.product, parsed.sw_edition, "cpe", product),
            "",
        )

    name = normalise_name(product)
    vendor_norm = _normalise_vendor(vendor) if vendor.strip() else ""
    if not name:
        return None, "empty product name"

    m = _WINDOWS_CLIENT.match(name)
    if m:
        cpe_product = f"windows_{m.group(1)}_{m.group(2)}"
        return Identity("o", "microsoft", cpe_product, ANY, "windows", product), ""
    m = _WINDOWS_SERVER.match(name)
    if m:
        return Identity("o", "microsoft", f"windows_server_{m.group(1)}", ANY, "windows", product), ""
    if name.startswith(("windows", "microsoft windows")):
        return None, "Windows name without a feature-update release (e.g. 22H2); add a cpe column"

    # Also try the product name with the vendor name stripped from the front.
    candidates = [name]
    if vendor_norm and name.startswith(vendor_norm + " "):
        candidates.append(name[len(vendor_norm) + 1 :])
    for candidate in candidates:
        aliases = _BY_NAME.get(candidate)
        if not aliases:
            continue
        for alias in aliases:
            if not vendor_norm or not alias.vendors or vendor_norm in {_normalise_vendor(v) for v in alias.vendors}:
                return (
                    Identity(
                        alias.part, alias.vendor, alias.product, alias.sw_edition, "alias", alias.display or product
                    ),
                    "",
                )
        expected = ", ".join(sorted({v for a in aliases for v in a.vendors}))
        return None, f"vendor mismatch: {product!r} is expected from {expected}, inventory says {vendor!r}"

    if not vendor_norm:
        return None, "no vendor given and product not in alias table"
    vendor_slug = _slug(vendor_norm)
    product_slug = _slug(name)
    if not vendor_slug or not product_slug:
        return None, "could not build a CPE name"
    return (
        Identity("a", vendor_slug, product_slug, ANY, "derived", product),
        f"derived CPE name {vendor_slug}:{product_slug}; confirm it or add a cpe column",
    )
