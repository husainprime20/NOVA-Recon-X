import pytest

from core.evidence.models import Severity
from modules.dns_intelligence.collector import (
    DNSCollection,
    DNSQueryError,
)
from modules.dns_intelligence.posture import analyze_email_security


def add_record(collection, owner, record_type, value):
    from core.evidence.models import Evidence

    collection.observations.append(Evidence(
        id=f"test-{len(collection.observations)}",
        category="dns.record",
        title="Test record",
        description="Test DNS observation",
        target=collection.target,
        source="test",
        metadata={
            "owner": owner,
            "record_type": record_type,
            "value": value,
        },
    ))


def codes(collection):
    return {
        item.metadata["finding_code"]
        for item in analyze_email_security(collection)
    }


def test_missing_spf_and_dmarc_are_reported():
    collection = DNSCollection(target="example.com")

    assert codes(collection) == {
        "spf_missing",
        "dmarc_missing",
    }


def test_valid_spf_and_enforcing_dmarc_produce_no_findings():
    collection = DNSCollection(target="example.com")
    add_record(
        collection,
        "example.com.",
        "TXT",
        '"v=spf1 include:mail.example.com -all"',
    )
    add_record(
        collection,
        "_dmarc.example.com.",
        "TXT",
        '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"',
    )

    assert analyze_email_security(collection) == []


def test_multiple_spf_records_are_detected():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "TXT", '"v=spf1 -all"')
    add_record(collection, "example.com", "TXT", '"v=spf1 ~all"')

    assert "spf_multiple" in codes(collection)


def test_permissive_spf_all_is_detected():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "TXT", '"v=spf1 +all"')

    findings = analyze_email_security(collection)
    finding = next(
        item for item in findings
        if item.metadata["finding_code"] == "spf_permissive_all"
    )

    assert finding.severity == Severity.HIGH


def test_dmarc_monitoring_policy_is_detected():
    collection = DNSCollection(target="example.com")
    add_record(
        collection,
        "_dmarc.example.com",
        "TXT",
        '"v=DMARC1; p=none"',
    )

    assert "dmarc_monitor_only" in codes(collection)


def test_dns_errors_do_not_create_false_missing_findings():
    collection = DNSCollection(target="example.com")
    collection.errors.extend([
        DNSQueryError(
            "example.com", "TXT", "Timeout", "Timed out"
        ),
        DNSQueryError(
            "_dmarc.example.com", "TXT", "Timeout", "Timed out"
        ),
    ])

    assert analyze_email_security(collection) == []


def test_txt_chunks_are_joined_for_spf_detection():
    collection = DNSCollection(target="example.com")
    add_record(
        collection,
        "example.com",
        "TXT",
        '"v=spf1 include:mail.example.com" "-all"',
    )

    assert "spf_missing" not in codes(collection)


def test_analysis_does_not_modify_dns_observations():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "TXT", '"v=spf1 -all"')

    before = list(collection.observations)
    analyze_email_security(collection)

    assert collection.observations == before


def test_dmarc_nxdomain_is_reported_as_missing():
    collection = DNSCollection(target="example.com")
    collection.errors.append(DNSQueryError(
        "_dmarc.example.com",
        "TXT",
        "NXDOMAIN",
        "Name does not exist",
    ))

    assert "dmarc_missing" in codes(collection)


def test_timeout_still_suppresses_missing_dmarc_finding():
    collection = DNSCollection(target="example.com")
    collection.errors.append(DNSQueryError(
        "_dmarc.example.com",
        "TXT",
        "Timeout",
        "Query timed out",
    ))

    assert "dmarc_missing" not in codes(collection)
