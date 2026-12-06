"""Version parsing and comparison for real-world software version strings.

Vendors do not agree on a version format, and NVD version ranges are compared
against whatever the inventory reports. This module turns a version string
into a list of typed tokens and compares token lists with a small set of
documented rules:

* Numbers compare numerically: ``10.0.19045.3803 < 10.0.19045.4780`` and
  ``24.08 < 24.09`` (leading zeros are ignored).
* Missing numeric parts count as zero: ``1.0 == 1.0.0``.
* Letters directly after a number are a post-release suffix, as in OpenSSL
  ``1.1.1w`` or OpenSSH ``9.6p1``: ``1.1.1 < 1.1.1a < 1.1.1w < 1.1.1za``.
* Known pre-release words sort *before* the release:
  ``2.0-dev < 2.0-alpha1 < 2.0-beta9 < 2.0-rc1 < 2.0``.
* ``final``, ``ga`` and ``release`` mean "the release itself": ``2.0.final == 2.0``.
* Dates written as ``2024-01-15`` or ``2024.01.15`` compare like numbers, which
  is the same as comparing them by date.
* An optional Debian-style epoch (``1:2.3``) is compared first.
* A leading ``v`` is ignored: ``v1.2 == 1.2``.

Anything that is not made of digits, letters and the separators ``. - _ + ~``
raises :class:`InvalidVersion`, so a bad inventory value is reported instead
of being silently matched (or silently ignored).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import total_ordering

__all__ = ["InvalidVersion", "Version", "compare_versions", "parse_version"]

# Pre-release words, lowest first. Their position in this tuple is their rank.
_PRE_RELEASE: tuple[str, ...] = ("dev", "snapshot", "alpha", "beta", "pre", "preview", "rc")
# Words that mean "this is the release" and therefore compare as nothing.
_RELEASE_WORDS: frozenset[str] = frozenset({"final", "ga", "release", "stable"})

_ALLOWED = re.compile(r"^[0-9A-Za-z.\-_+~]+$")
_TOKEN = re.compile(r"\d+|[a-z]+")
_EPOCH = re.compile(r"^(\d+):(.+)$")

# Token kinds. Order matters: when two tokens of different kinds meet at the
# same position, the lower kind sorts first.
_PRE = 0  # pre-release word ("beta")
_END = 1  # end of version (virtual padding)
_POST = 2  # post-release letters ("w", "p", "h")
_NUM = 3  # number


class InvalidVersion(ValueError):
    """Raised when a version string cannot be parsed."""


@dataclass(frozen=True)
class _Token:
    kind: int
    num: int = 0
    text: str = ""

    def key(self) -> tuple[int, int, str]:
        return (self.kind, self.num, self.text)


def _classify(raw: str) -> _Token | None:
    if raw.isdigit():
        return _Token(_NUM, num=int(raw))
    word = raw
    if word in _RELEASE_WORDS:
        return None
    if word in _PRE_RELEASE:
        return _Token(_PRE, num=_PRE_RELEASE.index(word))
    return _Token(_POST, text=raw)


@total_ordering
@dataclass(frozen=True)
class Version:
    """A parsed, comparable version. Build one with :func:`parse_version`."""

    original: str
    epoch: int = 0
    tokens: tuple[_Token, ...] = field(default=(), repr=False)

    def _cmp(self, other: Version) -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        a, b = self.tokens, other.tokens
        for i in range(max(len(a), len(b))):
            ta = a[i] if i < len(a) else _pad_for(b[i])
            tb = b[i] if i < len(b) else _pad_for(a[i])
            ka, kb = ta.key(), tb.key()
            if ka != kb:
                return -1 if ka < kb else 1
        return 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._cmp(other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._cmp(other) < 0

    def __hash__(self) -> int:
        # Equal versions must hash equally, so hash the normalised form with
        # trailing zero numbers removed (1.0 == 1.0.0).
        tokens = list(self.tokens)
        while tokens and tokens[-1].kind == _NUM and tokens[-1].num == 0:
            tokens.pop()
        return hash((self.epoch, tuple(t.key() for t in tokens)))

    def __str__(self) -> str:
        return self.original

    def startswith(self, prefix: Version) -> bool:
        """True if ``prefix``'s tokens are the start of this version's tokens.

        Used for CPE entries such as ``openssh:8.5:*`` where any update of
        8.5 (``8.5p1``) should match, while ``8.5.1`` should not.
        """
        if self.epoch != prefix.epoch or len(prefix.tokens) > len(self.tokens):
            return False
        if self.tokens[: len(prefix.tokens)] != prefix.tokens:
            return False
        rest = self.tokens[len(prefix.tokens) :]
        return not rest or rest[0].kind in (_PRE, _POST)


def _pad_for(token: _Token) -> _Token:
    """The virtual token used when one version is shorter than the other.

    Against a number the padding is ``0`` so that ``1.0 == 1.0.0``; against
    letters it is the "end of version" marker, which sorts above pre-release
    words and below post-release letters.
    """
    if token.kind == _NUM:
        return _Token(_NUM, num=0)
    return _Token(_END)


def parse_version(value: str) -> Version:
    """Parse ``value`` into a :class:`Version`.

    Raises :class:`InvalidVersion` for empty strings, CPE wildcards and
    strings with characters that never appear in real version numbers.
    """
    if not isinstance(value, str):
        raise InvalidVersion(f"version must be a string, got {type(value).__name__}")
    text = value.strip()
    if text in ("", "*", "-"):
        raise InvalidVersion(f"not a concrete version: {value!r}")
    epoch = 0
    m = _EPOCH.match(text)
    if m:
        epoch = int(m.group(1))
        text = m.group(2)
    if not _ALLOWED.match(text):
        raise InvalidVersion(f"unsupported characters in version: {value!r}")
    lowered = text.lower()
    if lowered.startswith("v") and len(lowered) > 1 and lowered[1].isdigit():
        lowered = lowered[1:]
    raw_tokens = _TOKEN.findall(lowered)
    if not raw_tokens or not any(t.isdigit() for t in raw_tokens):
        raise InvalidVersion(f"version has no numeric part: {value!r}")
    tokens = tuple(t for t in (_classify(r) for r in raw_tokens) if t is not None)
    return Version(original=value.strip(), epoch=epoch, tokens=tokens)


def compare_versions(a: str, b: str) -> int:
    """Return -1, 0 or 1 like the classic ``cmp``. Both inputs are parsed."""
    va, vb = parse_version(a), parse_version(b)
    if va == vb:
        return 0
    return -1 if va < vb else 1
