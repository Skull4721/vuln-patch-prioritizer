"""CPE 2.3 formatted-string parsing and attribute matching.

A CPE 2.3 name looks like::

    cpe:2.3:a:google:chrome:116.0.5845.141:*:*:*:*:*:*:*
            | |      |      |              |
            | vendor product version        update ... (11 attributes after "cpe:2.3")
            part (a = application, o = operating system, h = hardware)

Special values: ``*`` means ANY, ``-`` means NA ("not applicable"). Inside a
value, a backslash escapes the next character, so NVD writes Notepad++ as
``notepad\\+\\+`` and "Veeam Backup & Replication" as
``veeam_backup_\\&_replication``. Unescaped ``*`` and ``?`` inside a value
are wildcards.

Matching rules used by this tool (a simplification of NIST IR 7696 that is
safe for inventory data, where many attributes are simply unknown):

* ``vendor`` and ``product`` must be known on both sides and equal (after
  unescaping, case-insensitive). There is no fuzzy matching: "chrome" never
  matches "chrome_remote_desktop" and "openssl" never matches "pyopenssl".
* For every other attribute: criteria ANY matches anything, a target value
  of ANY (unknown) matches anything, NA matches only NA, and two concrete
  values must be equal (or match the criteria's wildcard pattern).

``version`` and ``update`` are not compared here; see :mod:`vpp.matching`,
which compares them as versions rather than as text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["ANY", "CPE", "NA", "CPEError", "attribute_matches", "escape_value", "parse_cpe"]

ANY = "*"
NA = "-"

FIELDS: tuple[str, ...] = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)
_PARTS = frozenset({"a", "o", "h", ANY})


class CPEError(ValueError):
    """Raised for strings that are not valid CPE 2.3 formatted strings."""


@dataclass(frozen=True)
class CPE:
    """A parsed CPE 2.3 name. Values are unescaped and lower-cased.

    ``ANY`` and ``NA`` keep their special spelling. ``wildcards`` lists the
    attributes whose value contains an unescaped ``*`` or ``?``.
    """

    part: str
    vendor: str
    product: str
    version: str = ANY
    update: str = ANY
    edition: str = ANY
    language: str = ANY
    sw_edition: str = ANY
    target_sw: str = ANY
    target_hw: str = ANY
    other: str = ANY
    wildcards: frozenset[str] = frozenset()

    def to_uri(self) -> str:
        """Re-create the formatted string (escaping special characters)."""
        values = []
        for name in FIELDS:
            v = getattr(self, name)
            values.append(v if v in (ANY, NA) or name in self.wildcards else escape_value(v))
        return "cpe:2.3:" + ":".join(values)

    @property
    def vendor_product(self) -> tuple[str, str]:
        return (self.vendor, self.product)


_SPECIAL = re.compile(r"([^A-Za-z0-9_.\-])")


def escape_value(value: str) -> str:
    """Escape a plain value for use in a CPE formatted string."""
    return _SPECIAL.sub(r"\\\1", value)


def _split(cpe: str) -> list[str]:
    """Split on unescaped colons, keeping escape sequences intact."""
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    while i < len(cpe):
        ch = cpe[i]
        if ch == "\\":
            if i + 1 >= len(cpe):
                raise CPEError(f"dangling escape at end of CPE: {cpe!r}")
            buf.append(cpe[i : i + 2])
            i += 2
            continue
        if ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _unescape(raw: str) -> tuple[str, bool]:
    """Return the unescaped value and whether it has unescaped wildcards."""
    out: list[str] = []
    wildcard = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\":
            out.append(raw[i + 1])
            i += 2
            continue
        if ch in "*?":
            wildcard = True
        out.append(ch)
        i += 1
    return "".join(out), wildcard


def parse_cpe(cpe: str) -> CPE:
    """Parse a CPE 2.3 formatted string such as ``cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*``.

    Trailing attributes may be omitted (they default to ANY), which is
    convenient for inventory overrides like ``cpe:2.3:a:putty:putty``.
    """
    if not isinstance(cpe, str):
        raise CPEError("CPE must be a string")
    text = cpe.strip()
    if not text.lower().startswith("cpe:2.3:"):
        raise CPEError(f"not a CPE 2.3 formatted string: {cpe!r}")
    values = _split(text[len("cpe:2.3:") :])
    if len(values) > len(FIELDS):
        raise CPEError(f"too many attributes ({len(values)}) in {cpe!r}")
    values += [ANY] * (len(FIELDS) - len(values))
    parsed: dict[str, str] = {}
    wildcards: set[str] = set()
    for name, raw in zip(FIELDS, values, strict=True):
        if raw == "":
            raise CPEError(f"empty {name} attribute in {cpe!r}")
        if raw in (ANY, NA):
            parsed[name] = raw
            continue
        value, has_wildcard = _unescape(raw)
        if has_wildcard:
            # Keep the escaped form so the matcher can tell "\\*" from "*".
            wildcards.add(name)
            value = raw
        parsed[name] = value.lower()
    if parsed["part"] not in _PARTS:
        raise CPEError(f"part must be a, o, h or *, got {parsed['part']!r} in {cpe!r}")
    for name in ("vendor", "product"):
        if parsed[name] in (ANY, NA) or name in wildcards:
            raise CPEError(f"{name} must be a concrete value in {cpe!r}")
    return CPE(**parsed, wildcards=frozenset(wildcards))


def _wildcard_regex(pattern: str) -> re.Pattern[str]:
    """Translate an escaped CPE value with ``*``/``?`` wildcards to a regex."""
    body: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            body.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        body.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("^" + "".join(body) + "$")


def attribute_matches(criteria: str, target: str, *, criteria_wildcard: bool = False) -> bool:
    """Compare one non-version attribute (see module docstring for rules)."""
    if criteria == ANY or target == ANY:
        return True
    if criteria == NA or target == NA:
        return criteria == target
    if criteria_wildcard:
        return bool(_wildcard_regex(criteria).match(target))
    return criteria == target
