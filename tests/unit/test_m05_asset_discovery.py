import asyncio
import ipaddress
import sqlite3

import pytest
from core.evidence.models import Evidence, Severity
from core.intelligence.assets import Asset, AssetType
from core.intelligence.correlation import AssetRelationship, correlate_assets
from core.orchestration.scope import AssessmentScope
from core.orchestration.unified import (
    UnifiedAssessmentEngine,
    _collection_evidence,
    normalize_target,
)
from database.repository import Repository
from modules.asset_discovery import (
    build_relationships_from_evidence,
    classify_asset,
    discover_subdomains_ct,
    enrich_dns,
    normalize_hostname,
    validate_domain_boundary,
)


def test_normalize_hostname():
    assert normalize_hostname("Example.COM.") == "example.com"
    assert normalize_hostname("  SUB.Example.com  ") == "sub.example.com"
    assert normalize_hostname("UPPER") == "upper"


def test_validate_domain_boundary_valid():
    assert validate_domain_boundary("example.com", "example.com") is True
    assert validate_domain_boundary("sub.example.com", "example.com") is True
    assert validate_domain_boundary("a.b.example.com", "example.com") is True


def test_validate_domain_boundary_rejects_out_of_scope():
    assert validate_domain_boundary("evil.com", "example.com") is False
    assert validate_domain_boundary("notexample.com", "example.com") is False
    assert validate_domain_boundary("example.com.evil.com", "example.com") is False
    assert validate_domain_boundary("", "example.com") is False
    assert validate_domain_boundary("example.com", "") is False


def test_ipv4_normalization():
    asset = Asset(type=AssetType.IPV4, value="  8.8.8.8  ")
    assert asset.value == "8.8.8.8"
    asset2 = Asset(type=AssetType.IPV4, value="8.8.8.8")
    assert asset.id == asset2.id


def test_ipv6_normalization():
    asset = Asset(type=AssetType.IPV6, value="2001:DB8::1")
    assert asset.value == "2001:db8::1"


def test_ipv4_rejects_version_mismatch():
    with pytest.raises(Exception):
        Asset(type=AssetType.IPV4, value="2001:db8::1")


def test_subdomain_asset_dedup():
    a = Asset(type=AssetType.SUBDOMAIN, value="Sub.Example.com.")
    b = Asset(type=AssetType.SUBDOMAIN, value="sub.example.com")
    assert a.id == b.id


def test_invalid_hostname_rejected():
    with pytest.raises(Exception):
        Asset(type=AssetType.DOMAIN, value="not-a-domain")
    with pytest.raises(Exception):
        Asset(type=AssetType.DOMAIN, value="example.com." + "a" * 300)


def test_domain_boundary_out_of_scope():
    assert validate_domain_boundary("evil.example.com", "example.com") is True
    assert validate_domain_boundary("evil.com", "example.com") is False


def test_normalize_hostname_empty():
    assert normalize_hostname("") == ""
    assert normalize_hostname("  ") == ""


# --- Area (A): subdomain discovery via CT with domain-boundary validation,
# dedup, provenance, graceful source failure, no unauthorized brute-force ---


@pytest.mark.asyncio
async def test_discover_subdomains_ct_requires_authorization():
    """CT discovery must refuse when not explicitly authorized."""
    with pytest.raises(PermissionError):
        await discover_subdomains_ct("example.com", authorized=False)


@pytest.mark.asyncio
async def test_discover_subdomains_ct_rejects_invalid_limits():
    for bad_limit in (0, -1, 2001):
        with pytest.raises(ValueError):
            await discover_subdomains_ct(
                "example.com", authorized=True, limit=bad_limit
            )


@pytest.mark.asyncio
async def test_discover_subdomains_ct_rejects_invalid_timeouts():
    for bad_timeout in (0, -5, 31.0):
        with pytest.raises(ValueError):
            await discover_subdomains_ct(
                "example.com", authorized=True, timeout=bad_timeout
            )


@pytest.mark.asyncio
async def test_discover_subdomains_ct_rejects_invalid_domain():
    for bad_domain in ("", "localhost", "*.example.com", "notadomain"):
        with pytest.raises(ValueError):
            await discover_subdomains_ct(
                bad_domain, authorized=True, limit=10
            )


@pytest.mark.asyncio
async def test_discover_subdomains_ct_returns_deduped_sorted_subdomains(monkeypatch):
    async def fake_discover(domain, *, authorized, timeout, limit):
        return ["b.example.com", "a.example.com", "A.EXAMPLE.COM.", "b.example.com"]

    monkeypatch.setattr(
        "modules.subdomain_discovery.ct.discover_from_ct", fake_discover
    )

    result = await discover_subdomains_ct(
        "example.com", authorized=True, limit=100
    )

    assert result == ["a.example.com", "b.example.com"]


@pytest.mark.asyncio
async def test_discover_subdomains_ct_rejects_out_of_scope_results(monkeypatch):
    """Subdomains outside the base domain boundary are excluded."""
    async def fake_discover(domain, *, authorized, timeout, limit):
        return ["a.example.com", "evil.com", "example.com.evil.com"]

    monkeypatch.setattr(
        "modules.subdomain_discovery.ct.discover_from_ct", fake_discover
    )

    result = await discover_subdomains_ct("example.com", authorized=True)
    assert result == ["a.example.com"]


@pytest.mark.asyncio
async def test_discover_subdomains_ct_graceful_source_failure(monkeypatch):
    """A failing CT source raises rather than returning brute-forced data."""
    async def fake_discover(domain, *, authorized, timeout, limit):
        raise ConnectionError("CT source unreachable")

    monkeypatch.setattr(
        "modules.subdomain_discovery.ct.discover_from_ct", fake_discover
    )

    with pytest.raises(ConnectionError):
        await discover_subdomains_ct("example.com", authorized=True)


# --- Area (B): DNS enrichment (A, AAAA, CNAME, MX, NS, TXT, SPF/DMARC) ---


class _FakeObservation:
    def __init__(self, record_type, value, metadata=None):
        self.record_type = record_type
        self.value = value
        self.metadata = metadata or {
            "record_type": record_type,
            "value": value,
        }

    def model_dump(self, mode="json"):
        return {"metadata": self.metadata}


class _FakeCollection:
    def __init__(self, target, observations=None, errors=None):
        self.target = target
        self.observations = observations or []
        self.errors = errors or []

    @property
    def record_count(self):
        return len(self.observations)

    @property
    def successful(self):
        return self.record_count > 0


class _FakeDNSCollector:
    def __init__(self, target, observations=None, errors=None):
        self.target = target
        self.collection = _FakeCollection(
            target, observations or [], errors or []
        )

    async def collect(self, target):
        return self.collection


@pytest.mark.asyncio
async def test_enrich_dns_returns_a_aaaa_cname_mx_ns_txt_dmarc(monkeypatch):
    observations = [
        _FakeObservation("A", "8.8.8.8"),
        _FakeObservation("AAAA", "2001:db8::1"),
        _FakeObservation("CNAME", "alias.example.com."),
        _FakeObservation("MX", "10 mail.example.com"),
        _FakeObservation("NS", "ns1.example.com"),
        _FakeObservation("TXT", '"v=spf1 -all"'),
        _FakeObservation("TXT", '"v=DMARC1; p=reject;"'),
    ]
    collector = _FakeDNSCollector("example.com", observations=observations)

    import modules.dns_intelligence.collector as dns_mod

    monkeypatch.setattr(dns_mod, "DNSCollector", lambda **kw: collector)

    result = await enrich_dns("example.com")

    assert result["target"] == "example.com"
    types = {o["metadata"]["record_type"] for o in result["observations"]}
    assert types == {"A", "AAAA", "CNAME", "MX", "NS", "TXT"}
    assert result["record_count"] == 7


@pytest.mark.asyncio
async def test_enrich_dns_records_errors(monkeypatch):
    from modules.dns_intelligence.collector import DNSQueryError

    collection = _FakeCollection("example.com")
    collection.errors.append(
        DNSQueryError("_dmarc.example.com", "TXT", "NXDOMAIN", "no DMARC")
    )
    collector = _FakeDNSCollector(
        "example.com", observations=collection.observations, errors=collection.errors
    )

    import modules.dns_intelligence.collector as dns_mod

    monkeypatch.setattr(dns_mod, "DNSCollector", lambda **kw: collector)

    result = await enrich_dns("example.com")
    assert any(err["error_type"] == "NXDOMAIN" for err in result["errors"])


# --- Area (C): IP asset identification associating resolved IPs with domains,
# IPv4/IPv6, duplicate IP detection, no intrusive scans ---


@pytest.mark.asyncio
async def test_ip_asset_identification_from_a_records(monkeypatch, tmp_path):
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    repository = Repository(tmp_path / "ip_identification.db")

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-1",
                    category="dns.record",
                    title="A record",
                    description="A record",
                    target=target,
                    source="dns",
                    metadata={
                        "record_type": "A",
                        "value": "8.8.8.8",
                    },
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    engine = UnifiedAssessmentEngine(
        repository=repository, dns_collector=FakeDNSCollector()
    )

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult

        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    result = await engine.run(AssessmentScope(
        target="example.com", authorized=True, owner_or_reference="ref"
    ))

    assets = repository.list_assets()
    ip_assets = [a for a in assets if a["type"] in ("ipv4", "ipv6")]
    assert len(ip_assets) >= 1
    assert any(a["value"] == "8.8.8.8" for a in ip_assets)


@pytest.mark.asyncio
async def test_duplicate_ip_detection_across_assessments(tmp_path, monkeypatch):
    """Repeated assessments with the same resolved IP deduplicate via upsert."""
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    repository = Repository(tmp_path / "dup_ip.db")

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-dup",
                    category="dns.record",
                    title="A record",
                    description="A record",
                    target=target,
                    source="dns",
                    metadata={"record_type": "A", "value": "8.8.8.50"},
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult
        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    for _ in range(2):
        engine = UnifiedAssessmentEngine(repository=repository, dns_collector=FakeDNSCollector())
        await engine.run(AssessmentScope(
            target="example.com", authorized=True, owner_or_reference="ref"
        ))

    assets = repository.list_assets()
    ip_assets = [a for a in assets if a["type"] == "ipv4" and a["value"] == "8.8.8.50"]
    assert len(ip_assets) == 1, "duplicate IP must not create duplicate rows"


@pytest.mark.asyncio
async def test_private_loopback_ip_not_treated_as_public_asset(tmp_path, monkeypatch):
    """Private/loopback/link-local/resolved non-global IPs must be skipped."""
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    repository = Repository(tmp_path / "private_ip.db")
    engine = UnifiedAssessmentEngine(repository=repository)

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-private",
                    category="dns.record",
                    title="A record",
                    description="A record",
                    target=target,
                    source="dns",
                    metadata={"record_type": "A", "value": "127.0.0.1"},
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult
        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    result = await engine.run(AssessmentScope(
        target="example.com", authorized=True, owner_or_reference="ref"
    ))

    assets = repository.list_assets()
    loopback_assets = [
        a for a in assets if a["type"] == "ipv4" and a["value"] == "127.0.0.1"
    ]
    assert loopback_assets == []


# --- Area (D): evidence-based asset classification ---
# root domain, subdomain, IPv4, IPv6, mail infra, name server,
# CDN/hosting only with reliable evidence — no invented fingerprints ---


def test_classify_asset_root_domain():
    asset = classify_asset("example.com", AssetType.DOMAIN)
    assert asset.type == AssetType.DOMAIN
    assert asset.value == "example.com"


def test_classify_asset_subdomain():
    asset = classify_asset("sub.example.com", AssetType.SUBDOMAIN)
    assert asset.type == AssetType.SUBDOMAIN
    assert asset.value == "sub.example.com"


def test_classify_asset_ipv4():
    asset = classify_asset("8.8.8.100", AssetType.IPV4)
    assert asset.type == AssetType.IPV4
    assert asset.value == "8.8.8.100"


def test_classify_asset_ipv6():
    asset = classify_asset("2001:db8::42", AssetType.IPV6)
    assert asset.type == AssetType.IPV6
    assert asset.value == "2001:db8::42"


def test_classify_asset_mail_infrastructure_from_evidence():
    ev = Evidence(
        id="ev-mx",
        category="dns.email_security",
        title="MX record",
        description="MX record identifies mail exchanger",
        target="example.com",
        source="dns",
        metadata={"record_type": "MX", "value": "mail.example.com"},
        severity=Severity.INFO,
        confidence=0.9,
    )
    asset = classify_asset(
        "mail.example.com", AssetType.DOMAIN, evidence=[ev]
    )
    assert asset.attributes.get("mail_infrastructure") is True


def test_classify_asset_name_server_from_evidence():
    ev = Evidence(
        id="ev-ns",
        category="dns.records",
        title="NS record",
        description="NS record identifies name server",
        target="example.com",
        source="dns",
        metadata={"record_type": "NS", "value": "ns1.example.com"},
        severity=Severity.INFO,
        confidence=0.9,
    )
    asset = classify_asset(
        "ns1.example.com", AssetType.DOMAIN, evidence=[ev]
    )
    assert asset.attributes.get("name_server") is True


def test_classify_asset_no_invented_fingerprints():
    """Without reliable evidence, no CDN/hosting/tech fingerprints are invented."""
    asset = classify_asset("example.com", AssetType.DOMAIN)
    assert asset.attributes == {}
    # Hosting/CDN classification must not appear without observed evidence
    assert "cdn" not in asset.attributes
    assert "hosting" not in asset.attributes


# --- Area (E): asset relationships ---
# domains↔subdomains, domains↔IPs, domains↔mail servers,
# domains↔name servers, domains↔CNAME targets ---


def test_relationships_domain_to_subdomain():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    sub = Asset(type=AssetType.SUBDOMAIN, value="sub.example.com")
    ev = Evidence(
        id="ev-sub",
        category="asset.subdomain_of",
        title="Subdomain discovered",
        description="CT subdomain discovery",
        target="example.com",
        source="certificate_transparency",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [sub.id],
        },
        severity=Severity.INFO,
        confidence=0.9,
    )
    rels = correlate_assets([root, sub], [ev])
    assert any(
        r.relationship == "asset.subdomain_of"
        and r.source_asset_id == root.id
        and r.target_asset_id == sub.id
        for r in rels
    )


def test_relationships_domain_to_ip():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    ip = Asset(type=AssetType.IPV4, value="8.8.8.8")
    ev = Evidence(
        id="ev-ip",
        category="asset.resolves_to",
        title="Domain resolves to IP",
        description="DNS A record",
        target="example.com",
        source="dns_enrichment",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [ip.id],
        },
        severity=Severity.INFO,
        confidence=0.95,
    )
    rels = correlate_assets([root, ip], [ev])
    assert any(
        r.relationship == "asset.resolves_to"
        and r.source_asset_id == root.id
        and r.target_asset_id == ip.id
        for r in rels
    )


def test_relationships_domain_to_mail_server():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    mail = Asset(type=AssetType.DOMAIN, value="mail.example.com",
                 attributes={"mail_infrastructure": True})
    ev = Evidence(
        id="ev-mx-rel",
        category="asset.mail_server",
        title="Mail server observed",
        description="MX record",
        target="example.com",
        source="dns_enrichment",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [mail.id],
        },
        severity=Severity.INFO,
        confidence=0.9,
    )
    rels = correlate_assets([root, mail], [ev])
    assert any(
        r.relationship == "asset.mail_server"
        and r.source_asset_id == root.id
        and r.target_asset_id == mail.id
        for r in rels
    )


def test_relationships_domain_to_name_server():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    ns = Asset(type=AssetType.DOMAIN, value="ns1.example.com",
               attributes={"name_server": True})
    ev = Evidence(
        id="ev-ns-rel",
        category="asset.name_server",
        title="Name server observed",
        description="NS record",
        target="example.com",
        source="dns_enrichment",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [ns.id],
        },
        severity=Severity.INFO,
        confidence=0.9,
    )
    rels = correlate_assets([root, ns], [ev])
    assert any(
        r.relationship == "asset.name_server"
        and r.source_asset_id == root.id
        and r.target_asset_id == ns.id
        for r in rels
    )


def test_relationships_domain_to_cname_target():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    cname = Asset(type=AssetType.DOMAIN, value="alias.example.com",
                  attributes={"cname_target": True})
    ev = Evidence(
        id="ev-cname",
        category="asset.cname_target",
        title="CNAME target observed",
        description="CNAME record",
        target="example.com",
        source="dns_enrichment",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [cname.id],
        },
        severity=Severity.INFO,
        confidence=0.9,
    )
    rels = correlate_assets([root, cname], [ev])
    assert any(
        r.relationship == "asset.cname_target"
        and r.source_asset_id == root.id
        and r.target_asset_id == cname.id
        for r in rels
    )


def test_relationships_skip_unknown_and_self_references():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    ev = Evidence(
        id="ev-bad",
        category="asset.resolves_to",
        title="bad",
        description="bad",
        target="example.com",
        source="dns",
        metadata={
            "asset_id": "unknown-asset-id",
            "related_asset_ids": ["unknown-asset-id", root.id],
        },
        severity=Severity.INFO,
        confidence=0.5,
    )
    rels = correlate_assets([root], [ev])
    assert rels == []


def test_build_relationships_from_evidence_delegates_to_correlate_assets():
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    sub = Asset(type=AssetType.SUBDOMAIN, value="sub.example.com")
    ev = Evidence(
        id="ev-del",
        category="asset.subdomain_of",
        title="Subdomain",
        description="CT",
        target="example.com",
        source="certificate_transparency",
        metadata={
            "asset_id": root.id,
            "related_asset_ids": [sub.id],
        },
        severity=Severity.INFO,
        confidence=0.9,
    )
    rels = build_relationships_from_evidence([root, sub], [ev])
    assert len(rels) == 1
    assert isinstance(rels[0], AssetRelationship)


# --- Area (F): asset inventory persistence ---
# avoiding duplicates, tracking first/last-seen if supported by schema,
# preserving discovery source/evidence, DB failures without corruption,
# never delete existing DB data, safe backward-compatible migrations only ---


def test_upsert_asset_avoids_duplicates(tmp_path):
    repository = Repository(tmp_path / "dedup.db")
    asset = Asset(
        type=AssetType.DOMAIN, value="example.com",
        source="ct", confidence=0.9
    )
    repository.upsert_asset(asset)
    repository.upsert_asset(asset)

    assets = repository.list_assets()
    matching = [a for a in assets if a["id"] == asset.id]
    assert len(matching) == 1


def test_upsert_asset_tracks_confidence_max_and_source(tmp_path):
    repository = Repository(tmp_path / "confidence.db")
    asset = Asset(
        type=AssetType.DOMAIN, value="example.com",
        source="ct", confidence=0.6
    )
    repository.upsert_asset(asset)
    asset2 = Asset(
        type=AssetType.DOMAIN, value="example.com",
        source="dns", confidence=0.9
    )
    repository.upsert_asset(asset2)

    assets = repository.list_assets()
    assert len(assets) == 1
    assert assets[0]["confidence"] == 0.9
    assert assets[0]["source"] == "dns"


def test_relationship_persistence_uses_insert_or_ignore_no_duplicates(tmp_path):
    repository = Repository(tmp_path / "rel_ignore.db")
    root = Asset(type=AssetType.DOMAIN, value="example.com")
    sub = Asset(type=AssetType.SUBDOMAIN, value="sub.example.com")
    repository.upsert_asset(root)
    repository.upsert_asset(sub)

    rel = AssetRelationship(
        source_asset_id=root.id,
        target_asset_id=sub.id,
        relationship="asset.subdomain_of",
        evidence_id="ev-1",
        confidence=0.9,
    )
    repository.add_relationship(rel)
    repository.add_relationship(rel)

    relationships = repository.list_relationships()
    matching = [
        r for r in relationships
        if r["source_asset_id"] == root.id and r["target_asset_id"] == sub.id
    ]
    assert len(matching) == 1


def test_persistence_never_deletes_existing_data(tmp_path):
    repository = Repository(tmp_path / "nodelete.db")
    asset = Asset(type=AssetType.DOMAIN, value="example.com",
                  source="ct", confidence=0.9)
    repository.upsert_asset(asset)
    before = repository.list_assets()

    repository.upsert_asset(
        Asset(type=AssetType.IPV4, value="8.8.8.8",
              source="dns", confidence=0.95)
    )
    after = repository.list_assets()

    assert any(a["id"] == asset.id for a in after)
    assert len(after) == len(before) + 1


def test_schema_has_no_first_last_seen_columns():
    """Schema compatibility: Repository does not add first_seen/last_seen
    without a justified backward-compatible migration."""
    cols = {col["name"] for col in Repository().connect().execute(
        "PRAGMA table_info(assets)"
    ).fetchall()}
    assert "first_seen" not in cols
    assert "last_seen" not in cols


# --- Risk / finding-count consistency (item #2) ---


def test_assess_risk_finding_count_consistency():
    from core.risk.advanced import assess_risk

    findings = [
        Evidence(
            id="f1", category="dns.record", title="A",
            description="A", target="example.com", source="dns",
            severity=Severity.INFO, confidence=1.0,
        ),
    ]
    risk = assess_risk(findings)
    assert risk.finding_count == len(findings) == 1


def test_assess_risk_empty_findings():
    from core.risk.advanced import assess_risk
    risk = assess_risk([])
    assert risk.finding_count == 0
    assert risk.score == 0.0
    assert risk.level == "informational"


# --- Security / scope enforcement (item #6) ---


def test_normalize_target_rejects_private_loopback_reserved_ips():
    for target in ("127.0.0.1", "10.0.0.1", "192.168.1.1",
                   "169.254.1.1", "::1", "fc00::1"):
        with pytest.raises(ValueError):
            normalize_target(target)


def test_normalize_target_rejects_urls():
    for target in ("https://example.com", "http://example.com/path",
                   "user@example.com"):
        with pytest.raises(ValueError):
            normalize_target(target)


def test_assessment_scope_requires_authorization():
    scope = AssessmentScope(
        target="example.com", authorized=False,
        owner_or_reference="ref",
    )
    with pytest.raises(PermissionError):
        scope.validate()


@pytest.mark.asyncio
async def test_unauthorized_assessment_cannot_execute_discovery(tmp_path):
    repository = Repository(tmp_path / "unauth.db")
    engine = UnifiedAssessmentEngine(repository=repository)
    scope = AssessmentScope(
        target="example.com", authorized=False, owner_or_reference="ref"
    )
    with pytest.raises(PermissionError):
        await engine.run(scope)


@pytest.mark.asyncio
async def test_out_of_scope_discovered_hostnames_rejected(monkeypatch):
    """Discover_subdomains_ct must filter out-of-scope hostnames."""
    async def fake_discover(domain, *, authorized, timeout, limit):
        return ["a.example.com", "evil.com", "notrelated.example.org"]

    monkeypatch.setattr(
        "modules.subdomain_discovery.ct.discover_from_ct", fake_discover
    )

    result = await discover_subdomains_ct("example.com", authorized=True)
    assert result == ["a.example.com"]


# --- Relationship persistence failure handling (item #4) ---


class _FailingRepository(Repository):
    """Repository that raises on add_relationship to simulate DB failure."""

    def __init__(self, *a, fail_on_call=1, **kw):
        super().__init__(*a, **kw)
        self._fail_on_call = fail_on_call
        self._calls = 0

    def add_relationship(self, relationship):
        self._calls += 1
        if self._calls >= self._fail_on_call:
            raise sqlite3.Error("database is locked")
        return super().add_relationship(relationship)


import sqlite3


@pytest.mark.asyncio
async def test_relationship_persistence_failure_tracks_error_not_silent(
    tmp_path, monkeypatch
):
    """Relationship persistence failures are tracked and reported, not
    silently discarded. Assessment status must not be 'completed' when
    required persistence fails."""
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    repository = _FailingRepository(tmp_path / "rel_fail.db", fail_on_call=1)

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-fail",
                    category="dns.record",
                    title="A record",
                    description="DNS A record",
                    target=target,
                    source="dns",
                    metadata={"record_type": "A", "value": "8.8.8.70"},
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult
        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    engine = UnifiedAssessmentEngine(repository=repository)
    result = await engine.run(AssessmentScope(
        target="example.com", authorized=True, owner_or_reference="ref"
    ))

    # Asset persistence still worked despite relationship failure
    assets = repository.list_assets()
    assert len(assets) >= 1

    # Error was tracked rather than silently discarded
    error_types = {e.get("error_type") for e in result.get("errors", [])}
    assert "PersistenceError" in error_types or "PersistenceError" in str(result.get("errors", []))
    assert result["status"] != "completed"


@pytest.mark.asyncio
async def test_cancellation_propagates_through_relationship_persistence(
    tmp_path, monkeypatch
):
    """Cancellation during relationship persistence must be re-raised,
    not swallowed."""
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    class CancellingRepository(Repository):
        def add_relationship(self, relationship):
            raise asyncio.CancelledError()

    repository = CancellingRepository(tmp_path / "cancel.db")

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-cancel",
                    category="dns.record",
                    title="A record",
                    description="DNS A record",
                    target=target,
                    source="dns",
                    metadata={"record_type": "A", "value": "8.8.8.80"},
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult
        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    engine = UnifiedAssessmentEngine(repository=repository)
    with pytest.raises(asyncio.CancelledError):
        await engine.run(AssessmentScope(
            target="example.com", authorized=True, owner_or_reference="ref"
        ))


# --- Error sanitization: no sensitive DB internals leaked ---


@pytest.mark.asyncio
async def test_relationship_error_sanitizes_message(tmp_path, monkeypatch):
    """Persistence error messages must not expose database internals."""
    from core.evidence.models import Evidence
    from modules.dns_intelligence.collector import DNSCollection

    repository = _FailingRepository(tmp_path / "sanitize.db", fail_on_call=1)

    class FakeDNSCollector:
        async def collect(self, target):
            collection = DNSCollection(target=target)
            collection.observations.append(
                Evidence(
                    id="dns-a-san",
                    category="dns.record",
                    title="A record",
                    description="DNS A record",
                    target=target,
                    source="dns",
                    metadata={"record_type": "A", "value": "8.8.8.90"},
                    severity=Severity.INFO,
                    confidence=0.9,
                )
            )
            return collection

    async def fake_lookup_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    async def fake_tls(host, port=443, *, authorized=False, timeout=5.0):
        from modules.tls_analysis.inspector import TLSResult
        return TLSResult(
            host=host, port=port, tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256", issuer="CN=CA",
            subject="CN=example.com", san_names=["example.com"],
            not_before="Jan 1 00:00:00 2020 GMT",
            not_after="Jan 1 00:00:00 2030 GMT", days_remaining=365,
            certificate_expired=False,
        )

    async def fake_headers(url, *, authorized=False, timeout=8.0):
        from modules.web_assessment.headers import HeaderAssessment
        return HeaderAssessment(url=url, status_code=200, present={}, missing=[])

    monkeypatch.setattr(
        "core.orchestration.unified.lookup_domain", fake_lookup_domain
    )
    monkeypatch.setattr(
        "core.orchestration.unified.discover_from_ct", fake_ct
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_tls
    )
    monkeypatch.setattr(
        "core.orchestration.unified.inspect_headers", fake_headers
    )

    engine = UnifiedAssessmentEngine(repository=repository)
    result = await engine.run(AssessmentScope(
        target="example.com", authorized=True, owner_or_reference="ref"
    ))

    errors_text = str(result.get("errors", []))
    assert "database is locked" not in errors_text
    assert "sqlite3" not in errors_text
    assert "PersistenceError" in errors_text or "withheld" in errors_text
