from __future__ import annotations

import hashlib

from core.evidence.models import Evidence, Severity
from modules.dns_intelligence.collector import DNSCollection


def _owner(value: str) -> str:
    return value.rstrip(".").lower()


def _values(
    collection: DNSCollection,
    owner: str,
    record_type: str,
) -> list[str]:
    expected = _owner(owner)

    return [
        str(item.metadata.get("value", ""))
        for item in collection.observations
        if item.metadata.get("record_type") == record_type
        and _owner(str(item.metadata.get("owner", ""))) == expected
    ]


def _query_failed(
    collection: DNSCollection,
    owner: str,
    record_type: str,
) -> bool:
    expected = _owner(owner)

    return any(
        error.record_type == record_type
        and _owner(error.name) == expected
        and error.error_type != "NXDOMAIN"
        for error in collection.errors
    )


def _finding(
    collection: DNSCollection,
    code: str,
    title: str,
    description: str,
    severity: Severity,
    metadata: dict[str, object] | None = None,
) -> Evidence:
    details = {"finding_code": code, **(metadata or {})}
    material = (
        f"{collection.target}|dns.records|{code}|{details}"
    ).encode("utf-8")

    return Evidence(
        id=hashlib.sha256(material).hexdigest()[:24],
        category="dns.records",
        title=title,
        description=description,
        target=collection.target,
        source="nova.dns.records",
        severity=severity,
        confidence=0.99,
        metadata=details,
    )


def analyze_mx(collection: DNSCollection) -> list[Evidence]:
    domain = collection.target

    if _query_failed(collection, domain, "MX"):
        return []

    records = _values(collection, domain, "MX")
    findings: list[Evidence] = []

    if not records:
        findings.append(_finding(
            collection,
            "mx_missing",
            "No MX records observed",
            "The completed DNS query returned no MX records. Confirm whether this domain is intended to receive email.",
            Severity.INFO,
        ))
        return findings

    exchanges: dict[str, set[int]] = {}

    for value in records:
        parts = value.split()

        if len(parts) < 2:
            continue

        try:
            priority = int(parts[0])
        except ValueError:
            continue

        exchange = _owner(parts[1])
        exchanges.setdefault(exchange, set()).add(priority)

    conflicting = {
        exchange: sorted(priorities)
        for exchange, priorities in exchanges.items()
        if len(priorities) > 1
    }

    if conflicting:
        findings.append(_finding(
            collection,
            "mx_priority_conflict",
            "MX exchange has multiple priorities",
            "The same mail exchanger was observed with multiple priority values. Review the published MX configuration.",
            Severity.LOW,
            {"exchanges": conflicting},
        ))

    return findings


def analyze_caa(collection: DNSCollection) -> list[Evidence]:
    domain = collection.target

    if _query_failed(collection, domain, "CAA"):
        return []

    records = _values(collection, domain, "CAA")

    if not records:
        return [
            _finding(
                collection,
                "caa_not_observed",
                "CAA policy not observed",
                "No CAA records were returned for this domain. Certificate issuance may be governed by inherited policy or CA defaults.",
                Severity.INFO,
            )
        ]

    findings: list[Evidence] = []
    parsed: list[dict[str, object]] = []

    for value in records:
        parts = value.split(None, 2)

        if len(parts) != 3:
            findings.append(_finding(
                collection,
                "caa_malformed",
                "Malformed CAA record",
                "A CAA record could not be parsed into flags, tag and value.",
                Severity.LOW,
                {"record": value},
            ))
            continue

        try:
            flags = int(parts[0])
        except ValueError:
            findings.append(_finding(
                collection,
                "caa_invalid_flags",
                "Invalid CAA flags",
                "The CAA flags field is not an integer.",
                Severity.LOW,
                {"record": value},
            ))
            continue

        tag = parts[1].lower()
        tag_value = parts[2].strip().strip('"')

        if tag not in {"issue", "issuewild", "iodef"}:
            findings.append(_finding(
                collection,
                "caa_unknown_tag",
                "Unknown CAA property tag",
                "The CAA record uses a property tag outside the commonly defined issue, issuewild and iodef tags.",
                Severity.INFO,
                {"tag": tag},
            ))

        parsed.append({
            "flags": flags,
            "tag": tag,
            "value": tag_value,
        })

    issue_records = [
        item for item in parsed
        if item["tag"] == "issue"
    ]

    if not issue_records:
        findings.append(_finding(
            collection,
            "caa_issue_not_observed",
            "CAA issue property not observed",
            "No issue property was observed. Review whether certificate issuance restrictions are intended.",
            Severity.INFO,
        ))

    return findings


def analyze_dns_consistency(
    collection: DNSCollection,
) -> list[Evidence]:
    findings: list[Evidence] = []

    seen: set[tuple[str, str, str]] = set()
    duplicates: dict[str, int] = {}

    for item in collection.observations:
        owner = _owner(str(item.metadata.get("owner", "")))
        record_type = str(item.metadata.get("record_type", "")).upper()
        value = str(item.metadata.get("value", ""))

        key = (owner, record_type, value)

        if key in seen:
            label = f"{owner}|{record_type}"
            duplicates[label] = duplicates.get(label, 0) + 1
        else:
            seen.add(key)

    for label, count in sorted(duplicates.items()):
        findings.append(_finding(
            collection,
            "dns_duplicate_observation",
            "Duplicate DNS observation",
            "The collection contains repeated identical DNS observations. This may be caused by repeated ingestion rather than a DNS configuration fault.",
            Severity.INFO,
            {"record": label, "duplicate_count": count},
        ))

    return findings


def analyze_dns_records(
    collection: DNSCollection,
) -> list[Evidence]:
    """Analyze MX, CAA and duplicate DNS observations offline."""
    return (
        analyze_mx(collection)
        + analyze_caa(collection)
        + analyze_dns_consistency(collection)
    )
