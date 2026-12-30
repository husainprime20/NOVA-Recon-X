from __future__ import annotations

import hashlib
import re

from core.evidence.models import Evidence, Severity
from modules.dns_intelligence.collector import DNSCollection


def _normalize_name(value: str) -> str:
    return value.rstrip(".").lower()


def _txt_value(value: str) -> str:
    """Convert DNS presentation-format TXT data into a logical string."""
    chunks = re.findall(r'"((?:\\.|[^"\\])*)"', value)

    if chunks:
        return "".join(
            re.sub(r"\\(.)", r"\1", chunk)
            for chunk in chunks
        )

    return value.strip().strip('"')


def _record_values(
    collection: DNSCollection,
    owner: str,
    record_type: str,
) -> list[str]:
    expected_owner = _normalize_name(owner)
    values = []

    for item in collection.observations:
        metadata = item.metadata

        if metadata.get("record_type") != record_type:
            continue

        actual_owner = _normalize_name(
            str(metadata.get("owner", ""))
        )

        if actual_owner != expected_owner:
            continue

        values.append(
            _txt_value(str(metadata.get("value", "")))
        )

    return values


def _query_failed(
    collection: DNSCollection,
    owner: str,
    record_type: str,
) -> bool:
    expected_owner = _normalize_name(owner)

    return any(
        error.record_type == record_type
        and _normalize_name(error.name) == expected_owner
        and error.error_type != "NXDOMAIN"
        for error in collection.errors
    )


def _finding(
    collection: DNSCollection,
    code: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: float,
    metadata: dict[str, object] | None = None,
) -> Evidence:
    details = {
        "finding_code": code,
        **(metadata or {}),
    }

    material = (
        f"{collection.target}|dns.email_security|{code}|{details}"
    ).encode("utf-8")

    return Evidence(
        id=hashlib.sha256(material).hexdigest()[:24],
        category="dns.email_security",
        title=title,
        description=description,
        target=collection.target,
        source="nova.dns.posture",
        severity=severity,
        confidence=confidence,
        metadata=details,
    )


def analyze_email_security(
    collection: DNSCollection,
) -> list[Evidence]:
    """Analyze SPF and DMARC observations without performing network queries."""

    domain = collection.target
    dmarc_owner = f"_dmarc.{domain}"
    findings: list[Evidence] = []

    # SPF analysis
    if not _query_failed(collection, domain, "TXT"):
        txt_records = _record_values(collection, domain, "TXT")
        spf_records = [
            value for value in txt_records
            if value.strip().lower().startswith("v=spf1")
        ]

        if not spf_records:
            findings.append(_finding(
                collection,
                "spf_missing",
                "SPF record not observed",
                "No SPF TXT record was observed in the completed DNS query.",
                Severity.MEDIUM,
                0.95,
            ))

        elif len(spf_records) > 1:
            findings.append(_finding(
                collection,
                "spf_multiple",
                "Multiple SPF records observed",
                "Multiple SPF records were returned. This can cause SPF evaluation errors.",
                Severity.HIGH,
                0.99,
                {"record_count": len(spf_records)},
            ))

        for record in spf_records:
            mechanisms = record.lower().split()

            if "+all" in mechanisms:
                findings.append(_finding(
                    collection,
                    "spf_permissive_all",
                    "SPF uses a permissive +all mechanism",
                    "The SPF record ends with or contains +all, which authorizes all senders.",
                    Severity.HIGH,
                    0.99,
                    {"record": record},
                ))

    # DMARC analysis
    if not _query_failed(collection, dmarc_owner, "TXT"):
        txt_records = _record_values(
            collection,
            dmarc_owner,
            "TXT",
        )

        dmarc_records = [
            value for value in txt_records
            if value.strip().lower().startswith("v=dmarc1")
        ]

        if not dmarc_records:
            findings.append(_finding(
                collection,
                "dmarc_missing",
                "DMARC record not observed",
                "No DMARC TXT record was observed in the completed DNS query.",
                Severity.MEDIUM,
                0.95,
            ))

        elif len(dmarc_records) > 1:
            findings.append(_finding(
                collection,
                "dmarc_multiple",
                "Multiple DMARC records observed",
                "Multiple DMARC records were returned for the policy name.",
                Severity.HIGH,
                0.99,
                {"record_count": len(dmarc_records)},
            ))

        for record in dmarc_records:
            tags: dict[str, str] = {}

            for part in record.split(";"):
                if "=" not in part:
                    continue

                key, value = part.split("=", 1)
                tags[key.strip().lower()] = value.strip().lower()

            policy = tags.get("p")

            if policy == "none":
                findings.append(_finding(
                    collection,
                    "dmarc_monitor_only",
                    "DMARC policy is monitoring-only",
                    "The DMARC policy is p=none. It requests monitoring rather than quarantine or rejection.",
                    Severity.LOW,
                    0.99,
                    {"policy": policy},
                ))

    return findings
