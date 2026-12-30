import pytest

from modules.domain_intelligence.profile import build_domain_profile
from modules.dns_intelligence.collector import DNSCollection


class EmptyCollector:
    async def collect(self, target):
        return DNSCollection(target=target)


@pytest.mark.asyncio
async def test_domain_profile_summary():
    profile = await build_domain_profile(
        "example.com",
        collector=EmptyCollector(),
    )

    assert profile.domain == "example.com"
    assert profile.summary["dns_records"] == 0
    assert profile.summary["status"] == "no_records_observed"

def test_domain_profile_exposes_email_security_findings():
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSQueryError

    collection = DNSCollection(target="example.com")

    collection.observations.append(Evidence(
        id="test-spf",
        category="dns.record",
        title="TXT record",
        description="SPF record",
        target="example.com",
        source="test",
        metadata={
            "owner": "example.com.",
            "record_type": "TXT",
            "value": '"v=spf1 +all"',
        },
    ))

    collection.errors.append(DNSQueryError(
        "_dmarc.example.com",
        "TXT",
        "NXDOMAIN",
        "Name does not exist",
    ))

    from modules.domain_intelligence.profile import DomainProfile

    profile = DomainProfile(
        domain="example.com",
        dns=collection,
    )

    findings = profile.email_security_findings
    finding_codes = {
        item.metadata["finding_code"]
        for item in findings
    }

    assert "spf_permissive_all" in finding_codes
    assert "dmarc_missing" in finding_codes
    assert profile.summary["email_security_findings"] == len(findings)

def test_domain_profile_unifies_all_dns_analyzers():
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import (
        DNSCollection,
        DNSQueryError,
    )
    from modules.domain_intelligence.profile import DomainProfile

    collection = DNSCollection(target="example.com")

    collection.observations.append(Evidence(
        id="test-spf-unified",
        category="dns.record",
        title="TXT record",
        description="SPF record",
        target="example.com",
        source="test",
        metadata={
            "owner": "example.com.",
            "record_type": "TXT",
            "value": '"v=spf1 +all"',
        },
    ))

    collection.errors.append(DNSQueryError(
        "_dmarc.example.com",
        "TXT",
        "NXDOMAIN",
        "Name does not exist",
    ))

    profile = DomainProfile(
        domain="example.com",
        dns=collection,
    )

    assert profile.email_security_findings
    assert isinstance(profile.dns_quality_findings, list)
    assert isinstance(profile.dns_record_findings, list)

    expected_total = (
        len(profile.email_security_findings)
        + len(profile.dns_quality_findings)
        + len(profile.dns_record_findings)
    )

    assert len(profile.all_findings) == expected_total

    summary = profile.summary

    assert summary["findings_total"] == expected_total
    assert summary["email_security_findings"] == len(
        profile.email_security_findings
    )
    assert summary["dns_quality_findings"] == len(
        profile.dns_quality_findings
    )
    assert summary["dns_record_findings"] == len(
        profile.dns_record_findings
    )
    assert sum(
        summary["findings_by_severity"].values()
    ) == expected_total
