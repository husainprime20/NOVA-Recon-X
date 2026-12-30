import pytest

from modules.dns_intelligence.spf import parse_spf


def test_valid_spf_record():
    result = parse_spf("v=spf1 include:mail.example.com -all")

    assert result.valid
    assert result.lookup_terms == 1
    assert result.all_count == 1
    assert result.all_is_last


def test_invalid_version_is_rejected():
    result = parse_spf("v=spf10 -all")

    assert not result.valid
    assert "missing or invalid SPF version" in result.errors


def test_missing_all_is_valid_syntax():
    result = parse_spf("v=spf1 ip4:192.0.2.1")

    assert result.valid
    assert result.errors == ()
    assert result.all_count == 0
    assert not result.all_is_last


def test_multiple_all_mechanisms_are_reported():
    result = parse_spf("v=spf1 -all +all")

    assert not result.valid
    assert "multiple all mechanisms" in result.errors


def test_all_not_last_is_reported():
    result = parse_spf("v=spf1 -all ip4:192.0.2.1")

    assert not result.valid
    assert "all mechanism is not the final mechanism" in result.errors


@pytest.mark.parametrize(
    "mechanism",
    [
        "ip4:192.0.2.0/24",
        "ip6:2001:db8::/32",
        "a",
        "mx",
        "ptr",
        "include:mail.example.com",
        "exists:check.example.com",
    ],
)
def test_valid_mechanisms(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert result.valid


@pytest.mark.parametrize(
    "mechanism",
    [
        "ip4:invalid",
        "ip6:192.0.2.1",
        "include:",
        "exists:",
        "unknown:value",
    ],
)
def test_invalid_mechanisms(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert not result.valid


def test_lookup_terms_are_counted():
    result = parse_spf(
        "v=spf1 a mx ptr exists:check.example.com "
        "include:mail.example.com redirect=_spf.example.com -all"
    )

    assert result.lookup_terms == 6


def test_duplicate_mechanism_is_reported():
    result = parse_spf("v=spf1 ip4:192.0.2.1 ip4:192.0.2.1 -all")

    assert not result.valid
    assert any("duplicate mechanism" in error for error in result.errors)


def test_duplicate_modifier_is_reported():
    result = parse_spf(
        "v=spf1 redirect=a.example.com redirect=b.example.com -all"
    )

    assert not result.valid
    assert "duplicate modifier: redirect" in result.errors


def test_invalid_redirect_domain_is_reported():
    result = parse_spf("v=spf1 redirect= -all")

    assert not result.valid

@pytest.mark.parametrize(
    "mechanism",
    [
        "a/24",
        "a//64",
        "mx/24",
        "mx//64",
        "a:mail.example.com/24",
        "mx:mail.example.com//64",
    ],
)
def test_valid_a_mx_cidr_syntax(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert result.valid, result.errors


@pytest.mark.parametrize(
    "mechanism",
    [
        "a/33",
        "a//129",
        "mx/99",
        "mx//200",
    ],
)
def test_invalid_a_mx_cidr_syntax(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert not result.valid

@pytest.mark.parametrize(
    "mechanism",
    [
        "a/24/64",
        "mx/24/64",
        "a:mail.example.com/24/64",
        "mx:mail.example.com/32/128",
    ],
)
def test_valid_combined_a_mx_cidr_syntax(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert result.valid, result.errors


@pytest.mark.parametrize(
    "mechanism",
    [
        "a/33/129",
        "mx/24/129",
        "a/33/64",
    ],
)
def test_invalid_combined_a_mx_cidr_syntax(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert not result.valid

@pytest.mark.parametrize(
    "mechanism",
    [
        "a/24/129",
        "a/33/64",
        "mx/24/129",
        "mx/33/128",
        "a/24/64/8",
        "a///64",
        "mx/24//64",
        "a/",
        "a//",
        "a/24/",
        "mx//129",
    ],
)
def test_invalid_malformed_a_mx_cidr_syntax(mechanism):
    result = parse_spf(f"v=spf1 {mechanism} -all")

    assert not result.valid, f"Unexpectedly accepted: {mechanism}"

@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 include:%{d}.example.net -all",
        "v=spf1 exists:%{i}._spf.example.com -all",
        "v=spf1 a:%{d} -all",
        "v=spf1 mx:%{o} -all",
        "v=spf1 redirect=%{d}.example.org",
        "v=spf1 exp=%{d}.example.org -all",
        "v=spf1 include:%{ir}.%{v}._spf.example.net -all",
        "v=spf1 include:%{d2}.example.net -all",
       "v=spf1 include:%{d129}.example.net -all",
       "v=spf1 include:%{d0001}.example.net -all",
       "v=spf1 include:%{d2r}.example.net -all",
       "v=spf1 include:%{d2.-}.example.net -all",
    ],
)
def test_valid_spf_domain_macros(record):
    result = parse_spf(record)

    assert result.valid, result.errors


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 include:%{x}.example.net -all",
        "v=spf1 include:%{d.example.net -all",
         "v=spf1 include:%{99}.example.net -all",
       "v=spf1 include:%{c}.example.net -all",
       "v=spf1 include:%{r}.example.net -all",
       "v=spf1 include:%{t}.example.net -all",
        "v=spf1 redirect=%{x}.example.net -all",
    ],
)
def test_invalid_spf_domain_macros(record):
    result = parse_spf(record)

    assert not result.valid
