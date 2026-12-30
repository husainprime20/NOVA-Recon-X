from __future__ import annotations

import logging
from typing import Any

from core.evidence.models import Evidence
from core.intelligence.assets import Asset, AssetType
from core.intelligence.correlation import correlate_assets

logger = logging.getLogger("nova.asset_discovery")

# Maximum number of subdomains to return from CT discovery
DEFAULT_SUBDOMAIN_LIMIT = 500


def normalize_hostname(value: str) -> str:
    """Normalize a hostname: strip, lowercase, rstrip dot."""
    value = value.strip().lower().rstrip(".")
    return value


def validate_domain_boundary(domain: str, base_domain: str) -> bool:
    """Validate that domain is within the allowed base_domain boundary.

    Prevents unrelated-domain inclusion by ensuring the domain either
    equals the base_domain or ends with '.' + base_domain.
    """
    if not domain or not base_domain:
        return False

    base = base_domain.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")

    if "." not in d or "." not in base:
        return False

    # Must be equal to or a subdomain of base
    if d == base:
        return True

    # Must end with '.' + base. endswith("." + base) already enforces the
    # label boundary, so any non-equal match ending with "." + base is a
    # genuine subdomain (e.g. "sub.example.com", "a.b.example.com").
    return d.endswith("." + base)


async def discover_subdomains_ct(
    domain: str,
    *,
    authorized: bool = False,
    timeout: float = 12.0,
    limit: int = DEFAULT_SUBDOMAIN_LIMIT,
) -> list[str]:
    """Discover subdomains via certificate transparency logs.

    Requires explicit authorization. Validates the domain and limits.
    Returns a sorted, unique list of normalized subdomain names.
    """
    if authorized is not True:
        raise PermissionError("Explicit authorization required for CT discovery")

    if not 1 <= limit <= 2000:
        raise ValueError("Invalid result limit: must be 1-2000")

    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout: must be >0 and <=30")

    domain = domain.strip().lower().rstrip(".")

    if not domain or "." not in domain or "*" in domain:
        raise ValueError("Invalid base domain")

    # Use the existing discover_from_ct from modules.subdomain_discovery.ct
    from modules.subdomain_discovery.ct import discover_from_ct as _discover_from_ct

    names = await _discover_from_ct(domain, authorized=True, timeout=timeout, limit=limit)

    # Normalize and deduplicate
    normalized: set[str] = set()
    for name in names:
        normalized_name = normalize_hostname(name)
        if validate_domain_boundary(normalized_name, domain):
            normalized.add(normalized_name)

    return sorted(normalized)


async def enrich_dns(
    target: str,
    *,
    timeout: float = 4.0,
    lifetime: float = 8.0,
    concurrency: int = 4,
) -> dict[str, Any]:
    """Enrich a domain/subdomain with DNS records.

    Reuses the existing DNSCollector and existing DNS analysis parsers.
    Returns observations, errors, and derived findings.
    """
    from modules.dns_intelligence.collector import DNSCollector

    collector = DNSCollector(timeout=timeout, lifetime=lifetime, concurrency=concurrency)
    collection = await collector.collect(target)

    result: dict[str, Any] = {
        "target": collection.target,
        "observations": [obs.model_dump(mode="json") for obs in collection.observations],
        "errors": [
            {
                "name": err.name,
                "record_type": err.record_type,
                "error_type": err.error_type,
                "message": err.message,
            }
            for err in collection.errors
        ],
        "record_count": collection.record_count,
        "successful": collection.successful,
    }

    return result


def classify_asset(value: str, asset_type: AssetType, evidence: list[Evidence] | None = None) -> Asset:
    """Classify an asset based on its value and optional evidence.

    Evidence-based classification: technology/infrastructure fingerprints
    are derived from actual observed data, not invented.
    """
    asset = Asset(type=asset_type, value=value)

    if evidence:
        # Collect reliable evidence tags for classification
        categories: set[str] = set()
        for ev in evidence:
            cats = ev.category.split(".") if "." in ev.category else []
            for c in cats:
                categories.add(c)

        # Build attributes from evidence metadata
        attributes: dict[str, object] = {}
        for ev in evidence:
            md = ev.metadata or {}
            for key, val in md.items():
                if key not in attributes:
                    attributes[key] = val

        # Add classification based on observed data
        if asset_type == AssetType.DOMAIN and categories:
            attributes["dns_observed"] = True
            # Check for mail-related evidence
            if any(c == "email_security" for c in categories):
                attributes["mail_infrastructure"] = True
            if any(c == "records" for c in categories):
                # MX/NS/CAA/etc were observed
                if any(
                    str(ev.metadata.get("record_type", "")).upper() == "NS"
                    for ev in evidence
                ):
                    attributes["name_server"] = True

        if asset_type in (AssetType.IPV4, AssetType.IPV6) and categories:
            attributes["dns_observed"] = True

        asset.attributes = attributes

    return asset


def build_relationships_from_evidence(
    assets: list[Asset],
    evidence: list[Evidence],
) -> list[Any]:
    """Build AssetRelationship entries from evidence metadata.

Uses the existing correlate_assets mechanism, which reads
``metadata["asset_id"]`` and ``metadata["related_asset_ids"]``.
"""
    return correlate_assets(assets, evidence)


__all__ = [
    "build_relationships_from_evidence",
    "classify_asset",
    "discover_subdomains_ct",
    "enrich_dns",
    "normalize_hostname",
    "validate_domain_boundary",
]