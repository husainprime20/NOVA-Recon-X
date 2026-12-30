from pydantic import BaseModel

from core.evidence.models import Evidence
from core.intelligence.assets import Asset


class AssetRelationship(BaseModel):
    source_asset_id: str
    target_asset_id: str
    relationship: str
    evidence_id: str
    confidence: float


def correlate_assets(
    assets: list[Asset],
    evidence: list[Evidence],
) -> list[AssetRelationship]:
    """Create only relationships explicitly supported by evidence metadata."""
    known = {asset.id for asset in assets}
    relationships: list[AssetRelationship] = []

    for item in evidence:
        related = item.metadata.get("related_asset_ids", [])
        if not isinstance(related, list):
            continue

        source_id = item.metadata.get("asset_id")
        if not isinstance(source_id, str) or source_id not in known:
            continue

        for target_id in related:
            if not isinstance(target_id, str):
                continue
            if target_id not in known or target_id == source_id:
                continue

            relationships.append(
                AssetRelationship(
                    source_asset_id=source_id,
                    target_asset_id=target_id,
                    relationship=item.category,
                    evidence_id=item.id,
                    confidence=item.confidence,
                )
            )

    return relationships