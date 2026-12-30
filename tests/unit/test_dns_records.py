from core.evidence.models import Evidence, Severity
from modules.dns_intelligence.collector import (
    DNSCollection,
    DNSQueryError,
)
from modules.dns_intelligence.records import analyze_dns_records


def add_record(collection, owner, record_type, value):
    collection.observations.append(Evidence(
        id=f"test-{len(collection.observations)}",
        category="dns.record",
        title="DNS record",
        description="Test record",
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
        for item in analyze_dns_records(collection)
    }


def test_missing_mx_is_informational():
    collection = DNSCollection(target="example.com")

    finding = next(
        item for item in analyze_dns_records(collection)
        if item.metadata["finding_code"] == "mx_missing"
    )

    assert finding.severity == Severity.INFO


def test_mx_records_are_not_flagged_as_missing():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com.", "MX", "10 mail.example.com.")
    add_record(collection, "example.com.", "MX", "20 backup.example.com.")

    assert "mx_missing" not in codes(collection)


def test_conflicting_mx_priorities_are_detected():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "MX", "10 mail.example.com.")
    add_record(collection, "example.com", "MX", "20 mail.example.com.")

    assert "mx_priority_conflict" in codes(collection)


def test_distinct_mx_priorities_are_valid():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "MX", "10 mail.example.com.")
    add_record(collection, "example.com", "MX", "20 backup.example.com.")

    assert "mx_priority_conflict" not in codes(collection)


def test_mx_timeout_does_not_create_missing_finding():
    collection = DNSCollection(target="example.com")
    collection.errors.append(
        DNSQueryError("example.com", "MX", "Timeout", "Timed out")
    )

    assert "mx_missing" not in codes(collection)


def test_caa_absence_is_informational():
    collection = DNSCollection(target="example.com")

    finding = next(
        item for item in analyze_dns_records(collection)
        if item.metadata["finding_code"] == "caa_not_observed"
    )

    assert finding.severity == Severity.INFO


def test_caa_issue_policy_is_recognized():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "CAA", '0 issue "letsencrypt.org"')

    assert "caa_issue_not_observed" not in codes(collection)
    assert "caa_not_observed" not in codes(collection)


def test_caa_issuewild_and_iodef_are_supported():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "CAA", '0 issue "ca.example"')
    add_record(collection, "example.com", "CAA", '0 issuewild "ca.example"')
    add_record(collection, "example.com", "CAA", '0 iodef "mailto:admin@example.com"')

    assert "caa_malformed" not in codes(collection)


def test_caa_timeout_does_not_create_absence_finding():
    collection = DNSCollection(target="example.com")
    collection.errors.append(
        DNSQueryError("example.com", "CAA", "Timeout", "Timed out")
    )

    assert "caa_not_observed" not in codes(collection)


def test_unknown_caa_tag_is_reported():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "CAA", '0 custom "value"')

    assert "caa_unknown_tag" in codes(collection)


def test_duplicate_dns_observations_are_detected():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "A", "192.0.2.10")
    add_record(collection, "example.com.", "A", "192.0.2.10")

    assert "dns_duplicate_observation" in codes(collection)


def test_distinct_dns_records_are_not_duplicates():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "A", "192.0.2.10")
    add_record(collection, "example.com", "A", "192.0.2.11")

    assert "dns_duplicate_observation" not in codes(collection)


def test_duplicate_findings_have_evidence_metadata():
    collection = DNSCollection(target="example.com")
    add_record(collection, "example.com", "A", "192.0.2.10")
    add_record(collection, "example.com", "A", "192.0.2.10")

    finding = next(
        item for item in analyze_dns_records(collection)
        if item.metadata["finding_code"] == "dns_duplicate_observation"
    )

    assert finding.category == "dns.records"
    assert finding.source == "nova.dns.records"
    assert finding.confidence == 0.99
