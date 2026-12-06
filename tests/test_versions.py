import pytest

from vpp.versions import InvalidVersion, compare_versions, parse_version

LESS_THAN = [
    # plain numeric / semver-ish
    ("1.0", "1.1"),
    ("1.9", "1.10"),
    ("1.2.3", "1.2.10"),
    ("0.80", "0.81"),
    ("2.3.0", "2.12.2"),
    ("9", "10"),
    ("1.0.0", "1.0.1"),
    ("v1.2.3", "1.2.4"),
    # Windows build numbers
    ("10.0.19045.3803", "10.0.19045.4780"),
    ("10.0.19045.999", "10.0.19045.4780"),
    ("10.0.17763.5936", "10.0.17763.6189"),
    ("10.0.20348.2582", "10.0.20348.2655"),
    ("10.0.19044.9999", "10.0.19045.0"),
    ("10.0.22621.4037", "10.0.22631.3880"),
    # Chrome / Edge style
    ("116.0.5845.141", "116.0.5845.187"),
    ("115.0.5790.171", "116.0.5845.187"),
    ("116.0.1938.69", "116.0.1938.81"),
    # leading zeros
    ("24.08", "24.09"),
    ("23.01", "24.09"),
    ("19.00", "23.01"),
    ("24.004.20220", "24.005.20307"),
    # four-part vendor builds
    ("12.1.2.56", "12.2.0.334"),
    ("12.0.0.1419", "12.0.0.1420"),
    # OpenSSL letters
    ("1.1.1", "1.1.1a"),
    ("1.1.1f", "1.1.1t"),
    ("1.1.1t", "1.1.1w"),
    ("1.1.1w", "1.1.2"),
    ("1.0.2k", "1.0.2zg"),
    ("1.0.2u", "1.0.2zg"),
    ("1.0.2z", "1.0.2za"),
    ("1.0.2zf", "1.0.2zg"),
    ("1.1.1w", "3.0.0"),
    # OpenSSH portable
    ("8.9p1", "9.8"),
    ("9.6p1", "9.8"),
    ("9.8", "9.8p1"),
    ("9.8p1", "9.8p2"),
    ("9.6p1", "9.6.1"),
    ("8.5", "8.5p1"),
    # hotfix suffixes (PAN-OS)
    ("10.2.7", "10.2.7-h1"),
    ("10.2.7-h3", "10.2.7-h6"),
    ("10.2.7-h6", "10.2.7-h16"),
    ("10.2.7-h16", "10.2.8"),
    # pre-releases sort before the release
    ("2.0-beta9", "2.0"),
    ("2.0-alpha1", "2.0-beta1"),
    ("2.0-beta9", "2.0-rc1"),
    ("2.0-rc1", "2.0-rc2"),
    ("2.0-rc2", "2.0"),
    ("2.0-dev", "2.0-alpha"),
    ("2.0-beta9", "2.0.1"),
    ("1.0~rc1", "1.0"),
    ("3.0.0-preview1", "3.0.0-rc1"),
    # dates
    ("2023-12-31", "2024-01-01"),
    ("2024.01.15", "2024.02.01"),
    ("20240115", "20240201"),
    ("2023.2", "2023.10"),
    # epochs
    ("1:1.0", "2:0.1"),
    ("9.9", "1:0.1"),
    # Java-ish
    ("8u381", "8u391"),
    ("1.8.0_381", "1.8.0_391"),
]

EQUAL = [
    ("1.0", "1.0.0"),
    ("1.0.0.0", "1"),
    ("v2.4.49", "2.4.49"),
    ("24.09", "24.9"),
    ("2.0.final", "2.0"),
    ("2.0-GA", "2.0"),
    ("1.1.1W", "1.1.1w"),
    ("10.2.7-h3", "10.2.7h3"),
    ("10.2.7-h3", "10.2.7.h3"),
    ("2.0-beta9", "2.0beta9"),
    ("0:1.2", "1.2"),
    (" 1.2 ", "1.2"),
]


@pytest.mark.parametrize(("lo", "hi"), LESS_THAN)
def test_ordering(lo, hi):
    assert parse_version(lo) < parse_version(hi)
    assert parse_version(hi) > parse_version(lo)
    assert compare_versions(lo, hi) == -1
    assert compare_versions(hi, lo) == 1


@pytest.mark.parametrize(("a", "b"), EQUAL)
def test_equality_and_hash(a, b):
    va, vb = parse_version(a), parse_version(b)
    assert va == vb
    assert hash(va) == hash(vb)
    assert compare_versions(a, b) == 0


@pytest.mark.parametrize("bad", ["", "   ", "*", "-", "unknown", "latest", "1.0 build 5", "1.0/2", "1,2", "1.0;rm"])
def test_invalid_versions(bad):
    with pytest.raises(InvalidVersion):
        parse_version(bad)


def test_non_string_rejected():
    with pytest.raises(InvalidVersion):
        parse_version(1.0)  # type: ignore[arg-type]


def test_sorting_a_mixed_list():
    versions = ["1.1.1w", "1.1.1", "1.1.0l", "3.0.2", "1.1.1t", "1.1.1a", "3.0.13", "1.0.2zg"]
    ordered = sorted(versions, key=parse_version)
    assert ordered == ["1.0.2zg", "1.1.0l", "1.1.1", "1.1.1a", "1.1.1t", "1.1.1w", "3.0.2", "3.0.13"]


def test_startswith_prefix_rules():
    assert parse_version("8.5p1").startswith(parse_version("8.5"))
    assert parse_version("2.0-beta9").startswith(parse_version("2.0"))
    assert parse_version("8.5").startswith(parse_version("8.5"))
    assert not parse_version("8.5.1").startswith(parse_version("8.5"))
    assert not parse_version("8.50").startswith(parse_version("8.5"))
    assert not parse_version("8.5").startswith(parse_version("8.5.1"))
    assert not parse_version("1:8.5p1").startswith(parse_version("8.5"))


def test_str_and_comparison_with_other_types():
    v = parse_version(" 1.2.3 ")
    assert str(v) == "1.2.3"
    assert (v == "1.2.3") is False
    with pytest.raises(TypeError):
        _ = v < "1.2.4"  # type: ignore[operator]


def test_dict_keys_merge_equal_versions():
    d = {parse_version("1.0"): "a"}
    d[parse_version("1.0.0")] = "b"
    assert len(d) == 1
