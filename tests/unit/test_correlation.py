from core.evidence.models import Evidence, Severity
from core.intelligence.assets import Asset, AssetType
from core.intelligence.correlation import correlate_assets


def test_only_explicit_relationships_are_created():
    a = Asset(type=AssetType.DOMAIN, value="example.com")
    b = Asset(type=AssetType.IPV4, value="192.0.2.1")

    finding = Evidence(
        id="e-1",
        category="resolves_to",
        title="DNS observation",
        description="Explicit relationship",
        target="example.com",
        source="test",
        severity=Severity.INFO,
        confidence=0.95,
        metadata={
            "asset_id": a.id,
            "related_asset_ids": [b.id],
        },
    )

    links = correlate_assets([a, b], [finding])
    assert len(links) == 1
    assert links[0].target_asset_id == b.id