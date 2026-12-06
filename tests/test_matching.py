"""Range matching, configuration logic and false-positive traps."""

import pytest

from conftest import cve, item
from vpp.matching import Matcher, ResolvedItem, cpe_match_applies, fix_for, resolve_items, version_in_range
from vpp.models import ConfigNode, Configuration, CpeMatch
from vpp.versions import parse_version


def resolved(product, version, vendor="", cpe="", host="H1", row=1):
    items, issues = resolve_items([item(product, version, vendor, host=host, cpe=cpe, row=row)])
    assert not [i for i in issues if i.kind != "derived"], issues
    return items[0]


def applies(criteria, product, version, vendor="", cpe="", **bounds):
    m = CpeMatch(criteria, True, **bounds)
    return cpe_match_applies(m, resolved(product, version, vendor, cpe))


CHROME = "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"


# --- version ranges ----------------------------------------------------------------
@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("116.0.5845.141", True),
        ("116.0.5845.186", True),
        ("116.0.5845.187", False),  # exclusive end bound
        ("116.0.5845.188", False),
        ("131.0.6778.86", False),
        ("99.0", True),
    ],
)
def test_end_excluding(version, expected):
    assert applies(CHROME, "Google Chrome", version, "Google", version_end_excluding="116.0.5845.187") is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [("0.67", False), ("0.68", True), ("0.80", True), ("0.81", False)],
)
def test_start_including_end_excluding(version, expected):
    crit = "cpe:2.3:a:putty:putty:*:*:*:*:*:*:*:*"
    assert (
        applies(crit, "PuTTY", version, "Simon Tatham", version_start_including="0.68", version_end_excluding="0.81")
        is expected
    )


@pytest.mark.parametrize(
    ("version", "expected"), [("8.5.4", True), ("8.5.6", True), ("8.5.7", False), ("8.6.9", False)]
)
def test_end_including(version, expected):
    crit = r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*"
    assert applies(crit, "Notepad++", version, "Notepad++ Team", version_end_including="8.5.6") is expected


@pytest.mark.parametrize(("version", "expected"), [("2.0", False), ("2.0.1", True), ("2.5", True), ("3.0", True)])
def test_start_excluding(version, expected):
    crit = "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"
    assert applies(crit, "x", version, cpe="cpe:2.3:a:v:p", version_start_excluding="2.0") is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.0.2k", True),
        ("1.0.2zf", True),
        ("1.0.2zg", False),
        ("1.1.0l", False),  # 1.1.0 branch not listed in this cpeMatch set
        ("1.1.1", True),
        ("1.1.1f", True),
        ("1.1.1s", True),
        ("1.1.1t", False),
        ("1.1.1w", False),
        ("3.0.2", True),
        ("3.0.8", False),
        ("3.0.13", False),
    ],
)
def test_openssl_letter_versions_across_branches(version, expected):
    branches = [("1.0.2", "1.0.2zg"), ("1.1.1", "1.1.1t"), ("3.0.0", "3.0.8")]
    r = resolved("OpenSSL", version, "OpenSSL Project")
    hits = [
        cpe_match_applies(
            CpeMatch(
                "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", True, version_start_including=s, version_end_excluding=e
            ),
            r,
        )
        for s, e in branches
    ]
    assert any(hits) is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("10.0.19045.3803", True),
        ("10.0.19045.4779", True),
        ("10.0.19045.4780", False),
        ("10.0.19045.5131", False),
    ],
)
def test_windows_build_numbers(version, expected):
    crit = "cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*"
    assert (
        applies(crit, "Windows 10 Enterprise 22H2", version, "Microsoft", version_end_excluding="10.0.19045.4780")
        is expected
    )


def test_windows_release_mismatch_is_not_matched():
    # A 21H2 machine must not be judged by the 22H2 build bound, even though its build is lower.
    crit = "cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*"
    assert not applies(
        crit, "Windows 10 Enterprise 21H2", "10.0.19044.3086", "Microsoft", version_end_excluding="10.0.19045.4780"
    )


# --- update field / exact versions -------------------------------------------------
@pytest.mark.parametrize(
    ("criteria", "installed", "expected"),
    [
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:h3:*:*:*:*:*:*", "10.2.7-h3", True),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:h3:*:*:*:*:*:*", "10.2.7-h6", False),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:h3:*:*:*:*:*:*", "10.2.7", False),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:-:*:*:*:*:*:*", "10.2.7", True),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:-:*:*:*:*:*:*", "10.2.7-h3", False),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:*:*:*:*:*:*:*", "10.2.7-h3", True),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:*:*:*:*:*:*:*", "10.2.70", False),
        ("cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:*:*:*:*:*:*:*", "10.2.7.1", False),
    ],
)
def test_pan_os_hotfix_matching(criteria, installed, expected):
    assert applies(criteria, "PAN-OS", installed, "Palo Alto Networks") is expected


@pytest.mark.parametrize(
    ("criteria", "installed", "expected"),
    [
        ("cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*", "8.5p1", True),
        ("cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*", "8.5p2", False),
        ("cpe:2.3:a:openbsd:openssh:8.6:-:*:*:*:*:*:*", "8.6", True),
        ("cpe:2.3:a:openbsd:openssh:8.6:-:*:*:*:*:*:*", "8.6p1", False),
        ("cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*", "2.0-beta9", True),
        ("cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*", "2.0", False),
        ("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "2.4.49", True),
        ("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "2.4.50", False),
    ],
)
def test_exact_versions_with_update(criteria, installed, expected):
    names = {
        "openssh": ("OpenSSH", "OpenBSD"),
        "log4j": ("Apache Log4j", "Apache"),
        "http_server": ("Apache HTTP Server", "Apache"),
    }
    product, vendor = next(v for k, v in names.items() if f":{k}:" in criteria)
    assert applies(criteria, product, installed, vendor) is expected


def test_openssh_regresshion_range_uses_suffix():
    crit = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    rng = {"version_start_including": "8.6", "version_end_including": "9.8"}
    assert applies(crit, "OpenSSH", "9.6p1", "OpenBSD", **rng)
    assert applies(crit, "OpenSSH", "8.9p1", "OpenBSD", **rng)
    assert not applies(crit, "OpenSSH", "9.8p1", "OpenBSD", **rng)  # the fixed portable release
    assert not applies(crit, "OpenSSH", "8.2p1", "OpenBSD", **rng)
    assert not applies(crit, "OpenSSH", "7.4p1", "OpenBSD", **rng)


def test_range_with_concrete_version_requires_both():
    m = CpeMatch("cpe:2.3:a:v:p:2.0:*:*:*:*:*:*:*", True, version_end_excluding="3.0")
    assert cpe_match_applies(m, resolved("x", "2.0", cpe="cpe:2.3:a:v:p"))
    assert not cpe_match_applies(m, resolved("x", "2.5", cpe="cpe:2.3:a:v:p"))


def test_any_version_matches_and_na_does_not():
    assert applies("cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", "x", "1.0", cpe="cpe:2.3:a:v:p")
    assert not applies("cpe:2.3:a:v:p:-:*:*:*:*:*:*:*", "x", "1.0", cpe="cpe:2.3:a:v:p")


def test_version_wildcard_criteria():
    assert applies("cpe:2.3:a:v:p:8.5*:*:*:*:*:*:*:*", "x", "8.5p1", cpe="cpe:2.3:a:v:p")
    assert not applies("cpe:2.3:a:v:p:8.5*:*:*:*:*:*:*:*", "x", "8.6", cpe="cpe:2.3:a:v:p")


# --- false-positive traps ----------------------------------------------------------
def test_trap_chrome_remote_desktop_is_not_chrome():
    assert not applies(
        CHROME, "Chrome Remote Desktop", "114.0.5735.38", "Google LLC", version_end_excluding="116.0.5845.187"
    )


def test_trap_log4net_and_log4j1():
    crit = "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"
    assert not applies(
        crit, "Apache log4net", "2.0.10", "Apache", version_start_including="2.0.1", version_end_excluding="2.3.1"
    )
    assert not applies(
        crit, "Apache Log4j", "1.2.17", "Apache", version_start_including="2.0.1", version_end_excluding="2.3.1"
    )
    assert applies(
        crit, "Apache Log4j", "2.1", "Apache", version_start_including="2.0.1", version_end_excluding="2.3.1"
    )


def test_trap_same_product_name_different_vendor():
    crit = "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*"
    assert not applies(crit, "x", "100.0", cpe="cpe:2.3:a:waterfox:firefox", version_end_excluding="131.0.2")


def test_trap_pyopenssl_is_not_openssl():
    crit = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"
    assert not applies(
        crit, "pyOpenSSL", "1.1.1", "pyca", version_start_including="1.1.1", version_end_excluding="1.1.1t"
    )


def test_trap_part_mismatch():
    # An application CPE with the same vendor/product as an OS CPE must not match.
    assert not applies(
        "cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*", "FortiOS", "7.2.5", "Fortinet", version_end_excluding="7.2.7"
    )
    assert applies(
        "cpe:2.3:*:fortinet:fortios:*:*:*:*:*:*:*:*", "FortiOS", "7.2.5", "Fortinet", version_end_excluding="7.2.7"
    )


@pytest.mark.parametrize(
    ("product", "version", "expected"),
    [
        ("Mozilla Firefox ESR", "115.15.0", True),
        ("Mozilla Firefox ESR", "128.3.1", False),
        ("Mozilla Firefox", "115.15.0", False),  # a non-ESR build is judged by the non-ESR entry
    ],
)
def test_trap_esr_edition(product, version, expected):
    esr = "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*"
    assert applies(esr, product, version, "Mozilla", version_end_excluding="115.16.1") is expected


def test_esr_install_not_judged_by_rapid_release_bound():
    rapid = "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*"
    # 128.3.1 ESR is below the 131.0.2 rapid-release fix, but it is patched ESR.
    assert not applies(rapid, "Mozilla Firefox ESR", "128.3.1", "Mozilla", version_end_excluding="131.0.2")
    assert applies(rapid, "Mozilla Firefox", "128.0.3", "Mozilla", version_end_excluding="131.0.2")


def test_unknown_edition_in_inventory_still_matches():
    # Inventory said only "Firefox" via a cpe without edition: unknown attributes don't block.
    rapid = "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*"
    assert applies(rapid, "x", "128.0", cpe="cpe:2.3:a:mozilla:firefox", version_end_excluding="131.0.2")


# --- helpers -----------------------------------------------------------------------
def test_version_in_range_bad_bound_raises():
    from vpp.versions import InvalidVersion

    with pytest.raises(InvalidVersion):
        version_in_range(parse_version("1.0"), CpeMatch("cpe:2.3:a:v:p:*", True, version_end_excluding="n/a"))


def test_fix_for_variants():
    assert fix_for(CpeMatch("cpe:2.3:a:v:p:*", True, version_end_excluding="2.0"), "1.0") == (
        "2.0",
        "Upgrade to 2.0 or later",
    )
    fixed, hint = fix_for(CpeMatch("cpe:2.3:a:v:p:*", True, version_end_including="2.0"), "1.0")
    assert fixed is None and "newer than 2.0" in hint
    assert "No upper bound" in fix_for(CpeMatch("cpe:2.3:a:v:p:*", True, version_start_including="2.0"), "3")[1]
    assert "All versions" in fix_for(CpeMatch("cpe:2.3:a:v:p:*", True), "3")[1]
    assert "listed as affected" in fix_for(CpeMatch("cpe:2.3:a:v:p:2.4.49", True), "2.4.49")[1]


def test_resolve_items_reports_problems():
    items = [
        item("Google Chrome", "unknown", "Google", row=2),
        item("Firefox", "1.0", "Waterfox Ltd", row=3),
        item("Thing", "1.0", "Acme", row=4),
        item("x", "1.0", cpe="cpe:/bad", row=5),
    ]
    good, issues = resolve_items(items)
    kinds = sorted(i.kind for i in issues)
    assert kinds == ["bad_cpe", "bad_version", "derived", "unmapped"]
    assert [r.item.row for r in good] == [4]


# --- configurations ----------------------------------------------------------------
def _node(*matches, operator="OR", negate=False):
    return ConfigNode(operator, negate, tuple(matches))


APP = CpeMatch("cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", True, version_end_excluding="2.0")
PLATFORM = CpeMatch("cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*", False)


def _host(*rows: ResolvedItem):
    return list(rows)


def test_and_configuration_requires_platform():
    rec = cve("CVE-2099-0100", configs=(Configuration("AND", False, (_node(APP), _node(PLATFORM))),))
    matcher = Matcher({rec.cve_id: rec})
    agent = resolved("x", "1.5", cpe="cpe:2.3:a:acme:agent", row=1)
    win = resolved("Windows Server 2019 Standard", "10.0.17763.1", "Microsoft", row=2)
    assert matcher.match_host(_host(agent)) == []
    found = matcher.match_host(_host(agent, win))
    assert [(m.item.row, m.cve_id) for m in found] == [(1, "CVE-2099-0100")]  # only the vulnerable entry


def test_negated_node():
    rec = cve("CVE-2099-0101", configs=(Configuration("AND", False, (_node(APP), _node(PLATFORM, negate=True))),))
    matcher = Matcher({rec.cve_id: rec})
    agent = resolved("x", "1.5", cpe="cpe:2.3:a:acme:agent", row=1)
    win = resolved("Windows Server 2019 Standard", "10.0.17763.1", "Microsoft", row=2)
    assert len(matcher.match_host(_host(agent))) == 1
    assert matcher.match_host(_host(agent, win)) == []


def test_negated_configuration_and_and_node():
    both = _node(APP, CpeMatch("cpe:2.3:a:acme:helper:*:*:*:*:*:*:*:*", True), operator="AND")
    rec = cve("CVE-2099-0102", configs=(Configuration("OR", False, (both,)),))
    matcher = Matcher({rec.cve_id: rec})
    agent = resolved("x", "1.5", cpe="cpe:2.3:a:acme:agent", row=1)
    helper = resolved("y", "9", cpe="cpe:2.3:a:acme:helper", row=2)
    assert matcher.match_host(_host(agent)) == []
    assert len(matcher.match_host(_host(agent, helper))) == 2

    neg = cve("CVE-2099-0103", configs=(Configuration("OR", True, (_node(APP),)),))
    assert Matcher({neg.cve_id: neg}).match_host(_host(agent)) == []


def test_matcher_prefers_entry_with_fixed_version():
    rec = cve(
        "CVE-2099-0104",
        CpeMatch("cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", True, version_end_including="1.9"),
        CpeMatch("cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", True, version_end_excluding="2.0"),
        CpeMatch("cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", True, version_end_excluding="2.1"),
    )
    found = Matcher({rec.cve_id: rec}).match_host([resolved("x", "1.5", cpe="cpe:2.3:a:acme:agent")])
    assert len(found) == 1 and found[0].fixed_in == "2.1"


def test_matcher_warns_once_on_bad_bound_and_skips_it():
    bad = CpeMatch("cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", True, version_end_excluding="see advisory")
    rec = cve("CVE-2099-0105", bad)
    matcher = Matcher({rec.cve_id: rec})
    r = resolved("x", "1.5", cpe="cpe:2.3:a:acme:agent")
    assert matcher.match_host([r]) == []
    assert matcher.match_host([r]) == []
    assert len(matcher.warnings) == 1


def test_matcher_ignores_unrelated_products():
    rec = cve("CVE-2099-0106", APP)
    assert Matcher({rec.cve_id: rec}).match_host([resolved("Google Chrome", "1.0", "Google")]) == []


def test_patch_key_uses_edition():
    rec = cve(
        "CVE-2099-0107", CpeMatch("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", True, version_end_excluding="115.16.1")
    )
    found = Matcher({rec.cve_id: rec}).match_host([resolved("Mozilla Firefox ESR", "115.15.0", "Mozilla")])
    assert found[0].patch_key == ("mozilla", "firefox", "esr")
    assert found[0].display == "Mozilla Firefox ESR"
