import pytest

from modules.dns_intelligence.dmarc import parse_dmarc


@pytest.mark.parametrize(
    "record",
    [
        "v=DMARC1",
        "v=DMARC1; p=none",
        "v=DMARC1; p=quarantine",
        "v=DMARC1; p=reject",
        "v=DMARC1; p=reject; sp=quarantine; np=reject",
        "v=DMARC1; p=reject; adkim=s; aspf=r",
        "v=DMARC1; p=reject; psd=y; t=n",
        "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
        "v=DMARC1; p=reject; ruf=mailto:reports@example.com",
        "v=DMARC1; p=reject; fo=1:d:s",
        "v=DMARC1; p=reject; future=value",
        "v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@example.com",
    ],
)
def test_valid_dmarc_records(record):
    result = parse_dmarc(record)

    assert result.valid, result.errors


def test_missing_policy_defaults_to_none():
    result = parse_dmarc("v=DMARC1")

    assert result.valid
    assert result.effective_policy == "none"


@pytest.mark.parametrize(
    "record",
    [
        "",
        "   ",
        "p=reject; v=DMARC1",
        "v=dmarc1; p=reject",
        "V=DMARC1; p=reject",
        "v=DMARC1; p=invalid",
        "v=DMARC1; p=reject; sp=invalid",
        "v=DMARC1; p=reject; np=invalid",
        "v=DMARC1; p=reject; adkim=invalid",
        "v=DMARC1; p=reject; aspf=invalid",
        "v=DMARC1; p=reject; psd=invalid",
        "v=DMARC1; p=reject; t=invalid",
        "v=DMARC1; p=reject; fo=x",
        "v=DMARC1; p=reject; fo=0:1",
        "v=DMARC1; p=reject; fo=1:1",
        "v=DMARC1; p=reject; rua=",
        "v=DMARC1; p=reject; rua=not-a-uri",
        "v=DMARC1; p=reject; rua=mailto:a@example.com,",
        "v=DMARC1; p=reject; rua=mailto:a@example.com,,mailto:b@example.com",
        "v=DMARC1; p=reject; rua=mailto:a%ZZ@example.com",
        "v=DMARC1; p=reject;; sp=none",
        "v=DMARC1; p=reject; unknown tag=value",
    ],
)
def test_invalid_dmarc_records(record):
    result = parse_dmarc(record)

    assert not result.valid, record


def test_duplicate_tags_are_reported():
    result = parse_dmarc("v=DMARC1; p=reject; p=none")

    assert not result.valid
    assert result.duplicates == ["p"]


def test_tag_names_are_case_insensitive():
    result = parse_dmarc("v=DMARC1; P=reject; SP=quarantine")

    assert result.valid
    assert result.tags["p"] == "reject"
    assert result.tags["sp"] == "quarantine"


def test_unknown_tags_are_preserved_separately():
    result = parse_dmarc(
        "v=DMARC1; p=reject; future=value; another=example"
    )

    assert result.valid
    assert result.unknown_tags == ["another", "future"]
    assert "future" not in result.tags


def test_duplicate_unknown_tags_are_reported():
    result = parse_dmarc(
        "v=DMARC1; p=reject; future=one; future=two"
    )

    assert not result.valid
    assert result.duplicates == ["future"]


def test_policy_is_case_sensitive():
    result = parse_dmarc("v=DMARC1; p=REJECT")

    assert not result.valid


def test_trailing_semicolon_is_accepted():
    result = parse_dmarc("v=DMARC1; p=reject;")

    assert result.valid, result.errors


def test_failure_options_reject_duplicate_values():
    result = parse_dmarc("v=DMARC1; p=reject; fo=d:d")

    assert not result.valid


def test_failure_options_accept_valid_combination():
    result = parse_dmarc("v=DMARC1; p=reject; fo=1:d:s")

    assert result.valid, result.errors


def test_historic_pct_tag_is_treated_as_unknown():
    result = parse_dmarc("v=DMARC1; p=reject; pct=50")

    assert result.valid
    assert result.unknown_tags == ["pct"]

@pytest.mark.parametrize(
    "record",
    [
        "v=DMARC1; p=reject; sp=quarantine; np=none; psd=y",
        "v=DMARC1; psd=y; np=none; p=reject; sp=quarantine",
        "v=DMARC1; p=reject; fo=0:d:s",
        "v=DMARC1; p=reject; fo=d:s",
        "v=DMARC1; p=reject; fo=s:0:d",
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.com!10m",
        "v=DMARC1; p=reject; rua=https://reports.example/dmarc",
    ],
)
def test_rfc9989_valid_records(record):
    result = parse_dmarc(record)
    assert result.valid, result.errors


@pytest.mark.parametrize(
    "record",
    [
        "v=DMARC1; p=reject; fo=d:d",
        "v=DMARC1; p=reject; fo=s:s",
        "v=DMARC1; p=reject; fo=0:1",
        "v=DMARC1; p=reject; fo=x",
        "v=DMARC1; p=reject; rua=mailto:a b@example.com",
        "v=DMARC1; p=reject; rua=mailto:a@example.com,not-a-uri",
    ],
)
def test_rfc9989_invalid_records(record):
    result = parse_dmarc(record)
    assert not result.valid, result.errors


def test_historic_tags_are_retained_as_unrecognized():
    result = parse_dmarc(
        "v=DMARC1; p=reject; pct=50; rf=afrf; ri=86400"
    )

    assert result.valid
    assert result.unknown_tags == ["pct", "rf", "ri"]


def test_tag_order_is_not_restricted_after_version():
    result = parse_dmarc(
        "v=DMARC1; psd=y; np=reject; sp=quarantine; p=reject"
    )

    assert result.valid, result.errors


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:a%21b@example.com",
        "mailto:dmarc@example.com!10m",
        "https://reports.example/dmarc%21reports",
        "https://reports.example/dmarc%2Creports",
    ],
)
def test_reporting_uri_encoded_reserved_characters(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert result.valid, result.errors


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:a!b@example.com",
        "https://reports.example/dmarc!reports",
    ],
)
def test_reporting_uri_rejects_unencoded_exclamation(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert not result.valid, result.errors

@pytest.mark.parametrize(
    "uri",
    [
        "mailto:dmarc@example.com!1k",
        "mailto:dmarc@example.com!10m",
        "mailto:dmarc@example.com!100g",
    ],
)
def test_reporting_uri_legacy_size_suffix(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert result.valid, result.errors


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:dmarc@example.com!abc",
        "mailto:dmarc@example.com!10m!20m",
        "mailto:dmarc@example.com!",
        "mailto:dmarc@example.com!10x",
        "mailto:dmarc@example.com%ZZ",
        "mailto:",
        "https://",
    ],
)
def test_reporting_uri_rejects_malformed_forms(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert not result.valid, result.errors


def test_reporting_uri_rejects_empty_list_entry():
    result = parse_dmarc(
        "v=DMARC1; p=reject; rua=mailto:a@example.com,"
    )
    assert not result.valid

@pytest.mark.parametrize(
    "uri",
    [
        "mailto:dmarc@example.com!1k",
        "mailto:dmarc@example.com!10m",
        "mailto:dmarc@example.com!100g",
        "mailto:dmarc@example.com!1t",
    ],
)
def test_reporting_uri_all_obsolete_size_units(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert result.valid, result.errors


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:dmarc@example.com!10K",
        "mailto:dmarc@example.com!10M",
        "mailto:dmarc@example.com!10G",
        "mailto:dmarc@example.com!10T",
    ],
)
def test_reporting_uri_rejects_uppercase_size_units(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert not result.valid, result.errors

@pytest.mark.parametrize(
    "uri",
    [
        "https://reports.example/path with space",
        "https://reports.example/path[invalid]",
        "https://reports.example/path|invalid",
        "https://reports.example:99999/report",
        "https:///missing-host",
        "mailto:@example.com",
        "mailto:user@",
    ],
)
def test_reporting_uri_rejects_invalid_uri_components(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert not result.valid, result.errors


@pytest.mark.parametrize(
    "uri",
    [
        "https://reports.example:443/dmarc",
        "https://reports.example/path?format=xml",
        "mailto:dmarc@example.com?subject=DMARC",
        "mailto:reports+security@example.com",
    ],
)
def test_reporting_uri_accepts_valid_uri_components(uri):
    result = parse_dmarc(f"v=DMARC1; p=reject; rua={uri}")
    assert result.valid, result.errors


def test_missing_policy_is_valid_and_defaults_to_none():
    result = parse_dmarc("v=DMARC1; adkim=s")

    assert result.valid
    assert result.effective_policy == "none"
