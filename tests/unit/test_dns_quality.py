import pytest

from core.evidence.models import Severity
from core.evidence.models import Evidence
from modules.dns_intelligence.collector import (
    DNSCollection,
    DNSQueryError,
)
from modules.dns_intelligence.quality import analyze_dns_quality


def add_txt(collection, owner, value):
    collection.observations.append(Evidence(
        id=f"test-{len(collection.observations)}",
        category="dns.record",
        title="TXT record",
        description="Test record",
        target=collection.target,
        source="test",
        metadata={
            "owner": owner,
            "record_type": "TXT",
            "value": value,
        },
    ))


def codes(collection):
    return {
        item.metadata["finding_code"]
        for item in analyze_dns_quality(collection)
    }


def test_valid_spf_and_dmarc_have_no_quality_findings():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "example.com", '"v=spf1 include:mail.example.com -all"')
    add_txt(collection, "_dmarc.example.com", '"v=DMARC1; p=reject; pct=100"')

    assert analyze_dns_quality(collection) == []


def test_spf_lookup_limit_is_detected():
    collection = DNSCollection(target="example.com")
    mechanisms = " ".join(
        f"include:m{i}.example.com" for i in range(11)
    )
    add_txt(collection, "example.com", f'"v=spf1 {mechanisms} -all"')

    assert "spf_lookup_limit_exceeded" in codes(collection)


def test_spf_redirect_counts_as_lookup_term():
    collection = DNSCollection(target="example.com")
    mechanisms = " ".join(
        f"include:m{i}.example.com" for i in range(10)
    )
    add_txt(
        collection,
        "example.com",
        f'"v=spf1 {mechanisms} redirect=_spf.example.net"',
    )

    assert "spf_lookup_limit_exceeded" in codes(collection)


def test_spf_missing_all_mechanism_is_reported():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "example.com", '"v=spf1 ip4:192.0.2.0/24"')

    assert "spf_all_missing" in codes(collection)


def test_spf_multiple_all_mechanisms_are_reported():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "example.com", '"v=spf1 -all +all"')

    assert "spf_all_multiple" in codes(collection)


def test_spf_neutral_all_is_reported():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "example.com", '"v=spf1 ?all"')

    assert "spf_neutral_all" in codes(collection)


def test_dmarc_invalid_policy_is_reported():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "_dmarc.example.com", '"v=DMARC1; p=invalid"')

    assert "dmarc_invalid_policy" in codes(collection)


def test_dmarc_duplicate_tags_are_reported():
    collection = DNSCollection(target="example.com")
    add_txt(
        collection,
        "_dmarc.example.com",
        '"v=DMARC1; p=reject; p=none"',
    )

    assert "dmarc_duplicate_tags" in codes(collection)


def test_dmarc_pct_is_treated_as_an_unknown_tag():
    from modules.dns_intelligence.dmarc import parse_dmarc

    record = "v=DMARC1; p=reject; pct=abc"
    collection = DNSCollection(target="example.com")
    add_txt(collection, "_dmarc.example.com", f'"{record}"')

    parsed = parse_dmarc(record)
    assert "pct" in parsed.unknown_tags
    assert "dmarc_invalid_pct" not in codes(collection)
    assert "dmarc_malformed" not in codes(collection)


def test_dmarc_policy_tag_is_optional():
    collection = DNSCollection(target="example.com")
    add_txt(
        collection,
        "_dmarc.example.com",
        '"v=DMARC1; adkim=s"',
    )

    assert analyze_dns_quality(collection) == []


def test_dmarc_invalid_subdomain_policy_is_reported():
    collection = DNSCollection(target="example.com")
    add_txt(
        collection,
        "_dmarc.example.com",
        '"v=DMARC1; p=reject; sp=invalid"',
    )

    assert "dmarc_invalid_sp" in codes(collection)


def test_dns_timeout_does_not_create_quality_findings():
    collection = DNSCollection(target="example.com")
    collection.errors.extend([
        DNSQueryError("example.com", "TXT", "Timeout", "Timed out"),
        DNSQueryError("_dmarc.example.com", "TXT", "Timeout", "Timed out"),
    ])

    assert analyze_dns_quality(collection) == []


def test_nxdomain_allows_missing_policy_analysis():
    collection = DNSCollection(target="example.com")
    collection.errors.append(
        DNSQueryError(
            "_dmarc.example.com",
            "TXT",
            "NXDOMAIN",
            "Name does not exist",
        )
    )

    assert "dmarc_invalid_policy" not in codes(collection)


def test_quality_findings_have_consistent_evidence_metadata():
    collection = DNSCollection(target="example.com")
    add_txt(collection, "example.com", '"v=spf1 ?all"')

    finding = analyze_dns_quality(collection)[0]

    assert finding.category == "dns.quality"
    assert finding.source == "nova.dns.quality"
    assert finding.confidence == 0.99
    assert finding.severity == Severity.LOW
