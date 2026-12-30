from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from core.evidence.models import Evidence, Severity
from core.intelligence.assets import Asset, AssetType
from core.orchestration.runner import (
    AssessmentResult,
    AssessmentRunner,
)
from core.orchestration.scope import AssessmentScope
from core.risk.advanced import assess_risk
from database.repository import Repository
from modules.dns_intelligence.collector import DNSCollector
from modules.domain_intelligence.profile import DomainProfile
from modules.domain_intelligence.rdap import (
    lookup_domain,
    validate_domain,
)
from modules.ip_intelligence import rdap as _ip_rdap  # noqa: F401
# Expose lookup_ip as a module-level function so it can be patched (regression tests)
lookup_ip = _ip_rdap.lookup_ip  # type: ignore[assignment]

from modules.subdomain_discovery.ct import discover_from_ct
from modules.tls_analysis.inspector import inspect_tls
from modules.vulnerability_intelligence import (
    match_vulnerabilities,
)
from modules.web_assessment.headers import inspect_headers


def normalize_target(target: str) -> tuple[str, AssetType]:
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Assessment target is required.")

    target = target.strip()

    if "://" in target or "/" in target or "@" in target:
        raise ValueError("Supply a domain or IP address, not a URL.")

    try:
        address = ipaddress.ip_address(target)
        if not address.is_global:
            raise ValueError(
                "Private, loopback and reserved IPs are not allowed."
            )
        asset_type = (
            AssetType.IPV4 if address.version == 4 else AssetType.IPV6
        )
        return str(address), asset_type
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise

    return validate_domain(target), AssetType.DOMAIN


def _collection_evidence(
    category: str,
    title: str,
    description: str,
    target: str,
    source: str,
    metadata: dict,
    severity: Severity = Severity.INFO,
    confidence: float = 0.95,
    assessment_id: str | None = None,
) -> Evidence:
    material = json.dumps(
        {
            "category": category,
            "target": target,
            "source": source,
            "metadata": metadata,
            "assessment_id": assessment_id or "",
        },
        sort_keys=True,
        default=str,
    )
    evidence_id = hashlib.sha256(material.encode()).hexdigest()[:24]

    return Evidence(
        id=evidence_id,
        category=category,
        title=title,
        description=description,
        target=target,
        source=source,
        severity=severity,
        confidence=confidence,
        metadata=metadata,
    )


class _DomainCheck:
    name = "dns_intelligence"

    def __init__(self, collector: Any, assessment_id: str | None = None):
        self.collector = collector
        self.assessment_id = assessment_id
        self.collection: Any = None
        self.profile: Any = None

    async def execute(self, target: str) -> list[Evidence]:
        self.collection = await self.collector.collect(target)
        self.profile = DomainProfile(domain=target, dns=self.collection)
        findings: list[Evidence] = list(self.collection.observations)
        findings.extend(self.profile.all_findings)
        if self.assessment_id:
            import hashlib
            for f in findings:
                f.id = hashlib.sha256(
                    (self.assessment_id + "|" + f.id).encode()
                ).hexdigest()[:24]
        return findings


class _RegistrationCheck:
    def __init__(self, kind: str, lookup: Any, assessment_id: str | None = None):
        self.name = "domain_rdap" if kind == "domain" else f"{kind}_rdap"
        self.kind = kind
        self.lookup = lookup
        self.assessment_id = assessment_id

    async def execute(self, target: str) -> list[Evidence]:
        registration = await self.lookup(target, authorized=True)
        if registration is None:
            return []
        metadata = asdict(registration)
        return [
            _collection_evidence(
                category=f"{self.kind}.registration",
                title=f"{self.kind.title()} registration information collected",
                description="RDAP returned registration information.",
                target=target,
                source=registration.source,
                metadata=metadata,
                assessment_id=self.assessment_id,
            )
        ]


class _SubdomainCheck:
    name = "certificate_transparency"

    def __init__(self, discovery: Any):
        self.discovery = discovery
        self.subdomains: list[str] = []

    async def execute(self, target: str) -> list[Evidence]:
        names = await self.discovery(target, authorized=True)
        self.subdomains = list(names) if names else []
        return []


class _IpCheck:
    name = "ip_rdap"

    def __init__(self, lookup: Any = None, assessment_id: str | None = None):
        self.lookup = lookup
        self.assessment_id = assessment_id

    async def execute(self, target: str) -> list[Evidence]:
        lookup = self.lookup if self.lookup is not None else lookup_ip
        registration = await lookup(target, authorized=True)
        if registration is None:
            return []
        metadata = asdict(registration)
        evidence = _collection_evidence(
            category="ip.registration",
            title="IP registration information collected",
            description="RDAP returned IP network registration information.",
            target=target,
            source=registration.source,
            metadata=metadata,
            assessment_id=self.assessment_id,
        )
        return [evidence]


class _TlsCheck:
    name = "tls_analysis"

    def __init__(self, assessment_id: str | None = None):
        self.assessment_id = assessment_id

    async def execute(self, target: str) -> list[Evidence]:
        result = await inspect_tls(target, authorized=True, timeout=5.0)
        metadata = {
            "host": result.host,
            "port": result.port,
            "tls_version": result.tls_version,
            "cipher": result.cipher,
            "issuer": result.issuer,
            "subject": result.subject,
            "san_names": result.san_names,
            "not_before": result.not_before,
            "not_after": result.not_after,
            "days_remaining": result.days_remaining,
            "certificate_expired": result.certificate_expired,
        }
        findings: list[Evidence] = []
        severity = (
            Severity.HIGH if result.certificate_expired else Severity.INFO
        )
        findings.append(
            _collection_evidence(
                category="tls.certificate",
                title="TLS certificate information collected",
                description="TLS inspection returned certificate details.",
                target=target,
                source="tls",
                metadata=metadata,
                severity=severity,
                assessment_id=self.assessment_id,
            )
        )
        if result.certificate_expired:
            findings.append(
                _collection_evidence(
                    category="tls.certificate_expired",
                    title="TLS certificate expired",
                    description="The TLS certificate has expired.",
                    target=target,
                    source="tls",
                    metadata=metadata,
                    severity=Severity.HIGH,
                    assessment_id=self.assessment_id,
                )
            )
        elif (
            result.days_remaining is not None
            and result.days_remaining <= 30
        ):
            findings.append(
                _collection_evidence(
                    category="tls.certificate_expiring",
                    title="TLS certificate expiring soon",
                    description=(
                        f"Certificate expires in {result.days_remaining} days."
                    ),
                    target=target,
                    source="tls",
                    metadata=metadata,
                    severity=Severity.MEDIUM,
                    assessment_id=self.assessment_id,
                )
            )
        return findings


class _WebCheck:
    name = "web_security_headers"

    def __init__(self, assessment_id: str | None = None):
        self.assessment_id = assessment_id

    async def execute(self, target: str) -> list[Evidence]:
        url = f"https://{target}"
        result = await inspect_headers(url, authorized=True, timeout=8.0)
        metadata = {
            "url": result.url,
            "status_code": result.status_code,
            "present": result.present,
            "missing": result.missing,
        }
        findings: list[Evidence] = []
        findings.append(
            _collection_evidence(
                category="web.security_headers",
                title="Web security headers assessed",
                description="HTTP security headers evaluated.",
                target=target,
                source="web",
                metadata=metadata,
                severity=Severity.INFO if not result.missing else Severity.MEDIUM,
                assessment_id=self.assessment_id,
            )
        )
        for missing in result.missing:
            findings.append(
                _collection_evidence(
                    category=f"web.missing_header.{missing}",
                    title=f"Missing security header: {missing}",
                    description=f"Response is missing {missing}.",
                    target=target,
                    source="web",
                    metadata=metadata,
                    severity=Severity.MEDIUM,
                    assessment_id=self.assessment_id,
                )
            )
        return findings


class _VulnCheck:
    name = "vulnerability_intelligence"

    def __init__(self, assessment_id: str | None = None, records=None, asset_software=None):
        self.assessment_id = assessment_id
        self.records = records or []
        self.asset_software = asset_software or []

    async def execute(self, target: str) -> list[Evidence]:
        matches = match_vulnerabilities(self.records, self.asset_software)
        findings: list[Evidence] = []
        for m in matches:
            findings.append(
                _collection_evidence(
                    category=f"vuln.{m.match_type}",
                    title=f"{m.record.cve_id}: {m.record.title}",
                    description=m.record.description,
                    target=target,
                    source="vulnerability_intelligence",
                    metadata={
                        "cve_id": m.record.cve_id,
                        "severity": m.record.severity,
                        "cvss": m.record.cvss.model_dump() if m.record.cvss else None,
                        "match_type": m.match_type,
                        "confidence": m.confidence,
                        "reason": m.reason,
                        "asset_identifier": m.asset_identifier,
                        "references": m.record.references,
                    },
                    severity=_severity_from_str(m.record.severity),
                    assessment_id=self.assessment_id,
                )
            )
        return findings


def _severity_from_str(value: str) -> Severity:
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    return mapping.get(value.lower(), Severity.INFO)


class UnifiedAssessmentEngine:
    def __init__(
        self,
        repository: Repository | None = None,
        dns_collector: DNSCollector | None = None,
        runner: AssessmentRunner | None = None,
    ):
        self.repository = repository or Repository()
        self.dns_collector = dns_collector or DNSCollector()
        self.runner = runner or AssessmentRunner()

    async def _checks(self, target: str, asset_type: AssetType, assessment_id: str | None = None) -> list[Any]:
        if asset_type == AssetType.DOMAIN:
            return [
                _DomainCheck(collector=self.dns_collector, assessment_id=assessment_id),
                _RegistrationCheck(
                    kind="domain",
                    lookup=lookup_domain,
                    assessment_id=assessment_id,
                ),
                _SubdomainCheck(discovery=discover_from_ct),
                _TlsCheck(assessment_id=assessment_id),
                _WebCheck(assessment_id=assessment_id),
                _VulnCheck(assessment_id=assessment_id),
            ]

        return [_IpCheck(assessment_id=assessment_id)]

    async def run(self, scope: AssessmentScope) -> dict:
        scope.validate()

        if not scope.owner_or_reference.strip():
            raise ValueError("An authorization reference is required.")

        target, asset_type = normalize_target(scope.target)
        assessment_id = str(uuid.uuid4())

        self.repository.initialize()
        self.repository.create_assessment(assessment_id, target)

        assets: list[Asset] = []
        root_asset = Asset(
            type=asset_type,
            value=target,
            source="assessment",
        )
        assets.append(root_asset)

        domain_profile_summary = None
        completed_at = datetime.now(UTC).isoformat()

        try:
            checks = await self._checks(target, asset_type, assessment_id)
            domain_check = checks[0] if (
                asset_type == AssetType.DOMAIN
            ) else None
            subdomain_check = checks[2] if (
                asset_type == AssetType.DOMAIN
                and len(checks) >= 3
            ) else None

            result: AssessmentResult = await self.runner.run(scope, checks)

            findings: list[Evidence] = []
            seen_ids: set[str] = set()
            for finding in result.findings:
                if finding.id in seen_ids:
                    continue
                seen_ids.add(finding.id)
                findings.append(finding)

            errors: list[dict] = [
                {
                    "collector": error.check,
                    "error_type": error.error_type,
                    "message": "Assessment check failed; details withheld.",
                }
                for error in result.errors
            ]

            if domain_check is not None and getattr(
                domain_check, "collection", None
            ) is not None:
                collection = domain_check.collection
                for err in getattr(collection, "errors", []) or []:
                    errors.append(
                        {
                            "collector": "dns",
                            "error_type": getattr(
                                err, "error_type", type(err).__name__
                            ),
                            "message": getattr(err, "message", str(err)),
                        }
                    )
                if getattr(domain_check, "profile", None) is not None:
                    domain_profile_summary = (
                        domain_check.profile.summary
                    )

            if subdomain_check is not None:
                for name in getattr(
                    subdomain_check, "subdomains", []
                ):
                    assets.append(
                        Asset(
                            type=AssetType.SUBDOMAIN,
                            value=name,
                            source="certificate_transparency",
                            confidence=0.9,
                        )
                    )

            # M05: IP asset identification from DNS A/AAAA records
            # and evidence-based classification of mail/NS/CNAME targets.
            relationship_evidence: list[Evidence] = []

            if domain_check is not None and getattr(
                domain_check, "collection", None
            ) is not None:
                collection = domain_check.collection
                root_id = root_asset.id

                # IP assets from A/AAAA records
                seen_ips: set[str] = set()
                for obs in getattr(collection, "observations", []) or []:
                    md = getattr(obs, "metadata", {}) or {}
                    rtype = str(md.get("record_type", "")).upper()
                    value = str(md.get("value", "")).strip()
                    if rtype not in ("A", "AAAA"):
                        continue
                    if not value:
                        continue
                    try:
                        import ipaddress

                        parsed = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    if not parsed.is_global:
                        continue
                    ip_type = (
                        AssetType.IPV4
                        if parsed.version == 4
                        else AssetType.IPV6
                    )
                    canonical = str(parsed)
                    if canonical in seen_ips:
                        continue
                    seen_ips.add(canonical)
                    ip_asset = Asset(
                        type=ip_type,
                        value=canonical,
                        source="dns_enrichment",
                        confidence=0.95,
                    )
                    assets.append(ip_asset)
                    rel_ev = _collection_evidence(
                        category="asset.resolves_to",
                        title="Domain resolves to IP",
                        description="DNS A/AAAA record associates domain with IP.",
                        target=target,
                        source="dns_enrichment",
                        metadata={
                            "asset_id": root_id,
                            "related_asset_ids": [ip_asset.id],
                        },
                        assessment_id=assessment_id,
                    )
                    relationship_evidence.append(rel_ev)

                # CNAME targets
                seen_cnames: set[str] = set()
                for obs in getattr(collection, "observations", []) or []:
                    md = getattr(obs, "metadata", {}) or {}
                    rtype = str(md.get("record_type", "")).upper()
                    if rtype != "CNAME":
                        continue
                    value = str(md.get("value", "")).strip().rstrip(".").lower()
                    if not value or value in seen_cnames:
                        continue
                    seen_cnames.add(value)
                    if "." not in value:
                        continue
                    cname_asset = Asset(
                        type=AssetType.DOMAIN,
                        value=value,
                        source="dns_enrichment",
                        confidence=0.9,
                        attributes={"cname_target": True},
                    )
                    assets.append(cname_asset)
                    rel_ev = _collection_evidence(
                        category="asset.cname_target",
                        title="CNAME target observed",
                        description="DNS CNAME record points to target.",
                        target=target,
                        source="dns_enrichment",
                        metadata={
                            "asset_id": root_id,
                            "related_asset_ids": [cname_asset.id],
                        },
                        assessment_id=assessment_id,
                    )
                    relationship_evidence.append(rel_ev)

                # MX mail servers
                seen_mx: set[str] = set()
                for obs in getattr(collection, "observations", []) or []:
                    md = getattr(obs, "metadata", {}) or {}
                    rtype = str(md.get("record_type", "")).upper()
                    if rtype != "MX":
                        continue
                    raw = str(md.get("value", "")).strip()
                    parts = raw.split()
                    if len(parts) < 2:
                        continue
                    exchange = parts[1].rstrip(".").lower()
                    if not exchange or exchange in seen_mx:
                        continue
                    seen_mx.add(exchange)
                    if "." not in exchange:
                        continue
                    mx_asset = Asset(
                        type=AssetType.DOMAIN,
                        value=exchange,
                        source="dns_enrichment",
                        confidence=0.9,
                        attributes={"mail_infrastructure": True},
                    )
                    assets.append(mx_asset)
                    rel_ev = _collection_evidence(
                        category="asset.mail_server",
                        title="Mail server observed",
                        description="DNS MX record identifies mail exchanger.",
                        target=target,
                        source="dns_enrichment",
                        metadata={
                            "asset_id": root_id,
                            "related_asset_ids": [mx_asset.id],
                        },
                        assessment_id=assessment_id,
                    )
                    relationship_evidence.append(rel_ev)

                # NS name servers
                seen_ns: set[str] = set()
                for obs in getattr(collection, "observations", []) or []:
                    md = getattr(obs, "metadata", {}) or {}
                    rtype = str(md.get("record_type", "")).upper()
                    if rtype != "NS":
                        continue
                    ns = str(md.get("value", "")).strip().rstrip(".").lower()
                    if not ns or ns in seen_ns:
                        continue
                    seen_ns.add(ns)
                    if "." not in ns:
                        continue
                    ns_asset = Asset(
                        type=AssetType.DOMAIN,
                        value=ns,
                        source="dns_enrichment",
                        confidence=0.9,
                        attributes={"name_server": True},
                    )
                    assets.append(ns_asset)
                    rel_ev = _collection_evidence(
                        category="asset.name_server",
                        title="Name server observed",
                        description="DNS NS record identifies authoritative name server.",
                        target=target,
                        source="dns_enrichment",
                        metadata={
                            "asset_id": root_id,
                            "related_asset_ids": [ns_asset.id],
                        },
                        assessment_id=assessment_id,
                    )
                    relationship_evidence.append(rel_ev)

                # Domain -> subdomain relationships
                for a in assets:
                    if a.type == AssetType.SUBDOMAIN:
                        rel_ev = _collection_evidence(
                            category="asset.subdomain_of",
                            title="Subdomain discovered",
                            description="Certificate transparency subdomain discovery.",
                            target=target,
                            source="certificate_transparency",
                            metadata={
                                "asset_id": root_id,
                                "related_asset_ids": [a.id],
                            },
                            assessment_id=assessment_id,
                        )
                        relationship_evidence.append(rel_ev)

            # Deduplicate assets by id
            unique_assets: list[Asset] = []
            seen_asset_ids: set[str] = set()
            for a in assets:
                if a.id in seen_asset_ids:
                    continue
                seen_asset_ids.add(a.id)
                unique_assets.append(a)
            assets = unique_assets

            # Build relationships from relationship evidence
            from core.intelligence.correlation import correlate_assets

            relationships = correlate_assets(assets, relationship_evidence)

            # M05: persist asset relationship evidence so relationship rows
            # have backing evidence records.
            findings.extend(relationship_evidence)

            risk = assess_risk(findings)

            for asset in assets:
                self.repository.upsert_asset(asset)

            for finding in findings:
                self.repository.add_evidence(
                    finding,
                    assessment_id,
                )

            # Persist relationships. Assets must be persisted first so that
            # foreign-key constraints are satisfied (relationships reference
            # asset IDs). Relationship persistence failures are tracked and
            # reported rather than silently discarded: a single relationship
            # failure does not abort the remaining relationships or the
            # assessment, but the assessment must not report "completed" when
            # required persistence fails. Error details are sanitized so no
            # database internals leak to the caller.
            relationship_errors: list[dict] = []
            for rel in relationships:
                try:
                    self.repository.add_relationship(rel)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    relationship_errors.append(
                        {
                            "collector": "asset_relationships",
                            "error_type": "PersistenceError",
                            "message": (
                                "Asset relationship persistence failed; "
                                "details withheld."
                            ),
                        }
                    )

            all_errors = list(errors) + relationship_errors

            # Status determination excludes DNS collection informational errors
            # (e.g., NXDOMAIN for a missing DMARC record): these are expected
            # DNS outcomes, not assessment failures. Relationship persistence
            # errors and check failures do affect status.
            status_errors = list(result.errors) + relationship_errors

            if not status_errors:
                status = "completed"
            elif findings:
                status = "partial"
            else:
                status = "failed"

            self.repository.finish_assessment(
                assessment_id,
                status,
            )

            self.repository.append_audit_event(
                f"assessment.{status}",
                {
                    "assessment_id": assessment_id,
                    "target": target,
                    "owner_or_reference": scope.owner_or_reference,
                    "finding_count": len(findings),
                    "error_count": len(all_errors),
                },
            )

            completed_at = datetime.now(UTC).isoformat()

            return {
                "assessment_id": assessment_id,
                "target": target,
                "status": status,
                "completed_at": completed_at,
                "asset_count": len(assets),
                "finding_count": len(findings),
                "error_count": len(all_errors),
                "domain_profile": domain_profile_summary,
                "risk": risk.model_dump(),
                "errors": all_errors,
                "findings": [
                    item.model_dump(mode="json")
                    for item in findings
                ],
            }

        except asyncio.CancelledError:
            try:
                self.repository.finish_assessment(
                    assessment_id, "cancelled"
                )
            except Exception:
                pass
            try:
                self.repository.append_audit_event(
                    "assessment.cancelled",
                    {
                        "assessment_id": assessment_id,
                        "target": target,
                    },
                )
            except Exception:
                pass
            raise

        except Exception:
            try:
                self.repository.finish_assessment(
                    assessment_id, "failed"
                )
            except Exception:
                pass
            try:
                self.repository.append_audit_event(
                    "assessment.failed",
                    {
                        "assessment_id": assessment_id,
                        "target": target,
                    },
                )
            except Exception:
                pass
            raise
