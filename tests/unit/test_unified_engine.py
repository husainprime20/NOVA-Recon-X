import pytest

from core.intelligence.assets import AssetType
from core.orchestration.scope import AssessmentScope
from core.orchestration.unified import normalize_target


def test_normalize_domain():
    target, kind = normalize_target("Example.COM.")
    assert target == "example.com"
    assert kind == AssetType.DOMAIN


def test_normalize_ipv4():
    target, kind = normalize_target("8.8.8.8")
    assert target == "8.8.8.8"
    assert kind == AssetType.IPV4


def test_normalize_ipv6():
    target, kind = normalize_target("2001:4860:4860::8888")
    assert kind == AssetType.IPV6


@pytest.mark.parametrize("target", [
    "",
    "https://example.com",
    "example.com/path",
    "user@example.com",
    "localhost",
    "127.0.0.1",
    "192.168.1.1",
    "10.0.0.1",
])
def test_reject_invalid_or_non_public_targets(target):
    with pytest.raises(ValueError):
        normalize_target(target)


def test_scope_requires_authorization():
    scope = AssessmentScope(
        target="example.com",
        authorized=False,
        owner_or_reference="test",
    )
    with pytest.raises(PermissionError):
        scope.validate()

@pytest.mark.asyncio
async def test_domain_assessment_integrates_and_persists_dns_findings(
    tmp_path,
    monkeypatch,
):
    from core.evidence.models import Evidence
    from core.orchestration.unified import UnifiedAssessmentEngine
    from database.repository import Repository
    from modules.dns_intelligence.collector import (
        DNSCollection,
        DNSQueryError,
    )

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)

            collection.observations.append(Evidence(
                id="integration-spf-observation",
                category="dns.record",
                title="TXT record",
                description="Observed SPF record",
                target=target,
                source="test",
                metadata={
                    "owner": f"{target}.",
                    "record_type": "TXT",
                    "value": '"v=spf1 +all include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example include:k.example"',
                },
            ))

            collection.errors.append(DNSQueryError(
                f"_dmarc.{target}",
                "TXT",
                "NXDOMAIN",
                "DMARC record does not exist",
            ))

            return collection

    async def fake_domain_lookup(target, authorized):
        return None

    async def fake_ct_discovery(target, authorized):
        return []

    async def fake_inspect_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult

        return TLSResult(
            host=host,
            port=port,
            tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256",
            issuer="CN=Example CA",
            subject="CN=example.com",
            san_names=["example.com"],
            not_before="Jan  1 00:00:00 2020 GMT",
            not_after="Jan  1 00:00:00 2030 GMT",
            days_remaining=365,
            certificate_expired=False,
        )

    async def fake_inspect_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment

        return HeaderAssessment(
            url=url,
            status_code=200,
            present={},
            missing=[],
        )

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain",
        fake_domain_lookup,
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct",
        fake_ct_discovery,
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls",
        fake_inspect_tls,
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers",
        fake_inspect_headers,
    )

    repository = Repository(tmp_path / "integration.db")

    engine = UnifiedAssessmentEngine(
        repository=repository,
        dns_collector=FakeDNSCollector(),
    )

    result = await engine.run(AssessmentScope(
        target="example.com",
        authorized=True,
        owner_or_reference="authorized integration test",
    ))

    assert result["status"] == "completed"
    assert result["domain_profile"] is not None

    categories = {
        finding["category"]
        for finding in result["findings"]
    }

    assert "dns.record" in categories
    assert "dns.email_security" in categories
    assert "dns.quality" in categories
    assert "dns.records" in categories

    finding_ids = [
        finding["id"]
        for finding in result["findings"]
    ]

    assert len(finding_ids) == len(set(finding_ids))

    assert (
        result["domain_profile"]["findings_total"]
        > 0
    )

    persisted = repository.list_evidence(
        result["assessment_id"]
    )

    assert len(persisted) == result["finding_count"]

    persisted_categories = {
        item["category"]
        for item in persisted
    }

    assert "dns.email_security" in persisted_categories
    assert "dns.quality" in persisted_categories
    assert "dns.records" in persisted_categories

    assert repository.verify_audit_chain()
