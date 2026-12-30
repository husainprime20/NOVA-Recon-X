from __future__ import annotations

import hashlib
import re

from core.evidence.models import Evidence, Severity
from modules.dns_intelligence.collector import DNSCollection
from modules.dns_intelligence.dmarc import parse_dmarc
from modules.dns_intelligence.spf import parse_spf


def _owner(value: str) -> str:
    return value.rstrip(".").lower()


def _txt(value: str) -> str:
    chunks = re.findall(r'"((?:\\.|[^"\\])*)"', value)

    if chunks:
        return "".join(
            re.sub(r"\\(.)", r"\1", chunk)
            for chunk in chunks
        )

    return value.strip().strip('"')


def _values(
    collection: DNSCollection,
    owner: str,
    record_type: str,
) -> list[str]:
    expected = _owner(owner)

    return [
        _txt(str(item.metadata.get("value", "")))
        for item in collection.observations
        if item.metadata.get("record_type") == record_type
        and _owner(str(item.metadata.get("owner", ""))) == expected
    ]


def _failed(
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
        f"{collection.target}|dns.quality|{code}|{details}"
    ).encode("utf-8")

    return Evidence(
        id=hashlib.sha256(material).hexdigest()[:24],
        category="dns.quality",
        title=title,
        description=description,
        target=collection.target,
        source="nova.dns.quality",
        severity=severity,
        confidence=0.99,
        metadata=details,
    )


def _analyze_spf(
    collection: DNSCollection,
) -> list[Evidence]:
    domain = collection.target

    if _failed(collection, domain, "TXT"):
        return []

    records = [
        value for value in _values(collection, domain, "TXT")
        if value.strip().lower().startswith("v=spf1")
    ]

    findings: list[Evidence] = []

    for index, record in enumerate(records):
        parsed = parse_spf(record)

        if not parsed.valid:
            findings.append(_finding(
                collection,
                "spf_syntax_invalid",
                "Invalid SPF record syntax",
                "The SPF parser identified one or more syntax errors.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "errors": list(parsed.errors),
                },
            ))

        if parsed.all_count == 0:
            findings.append(_finding(
                collection,
                "spf_all_missing",
                "SPF all mechanism not observed",
                "The SPF record has no all mechanism. Its final sender policy may be incomplete.",
                Severity.LOW,
                {"record_index": index},
            ))

        elif parsed.all_count > 1:
            findings.append(_finding(
                collection,
                "spf_all_multiple",
                "Multiple SPF all mechanisms",
                "The SPF record contains multiple all mechanisms and should be reviewed.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "count": parsed.all_count,
                },
            ))

        if parsed.lookup_terms > 10:
            findings.append(_finding(
                collection,
                "spf_lookup_limit_exceeded",
                "SPF DNS lookup limit exceeded",
                "The visible SPF terms exceed the ten-mechanism DNS lookup limit. Nested includes can increase the effective count further.",
                Severity.HIGH,
                {
                    "record_index": index,
                    "visible_lookup_terms": parsed.lookup_terms,
                    "limit": 10,
                },
            ))

        if any(
            mechanism == "?all"
            for mechanism in parsed.mechanisms
        ):
            findings.append(_finding(
                collection,
                "spf_neutral_all",
                "SPF uses a neutral all mechanism",
                "The SPF record uses ?all, which does not explicitly fail unauthorized senders.",
                Severity.LOW,
                {"record_index": index},
            ))

    return findings


def _analyze_dmarc(
    collection: DNSCollection,
) -> list[Evidence]:
    owner = f"_dmarc.{collection.target}"

    if _failed(collection, owner, "TXT"):
        return []

    records = [
        value for value in _values(collection, owner, "TXT")
        if value.strip().lower().startswith("v=dmarc1")
    ]

    findings: list[Evidence] = []

    for index, record in enumerate(records):
        parsed = parse_dmarc(record)

        if parsed.duplicates:
            findings.append(_finding(
                collection,
                "dmarc_duplicate_tags",
                "Duplicate DMARC tags",
                "The DMARC record contains repeated tag names.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "duplicate_tags": parsed.duplicates,
                },
            ))

        policy_errors = [
            error for error in parsed.errors
            if error == "invalid p policy"
        ]
        subdomain_errors = [
            error for error in parsed.errors
            if error == "invalid sp policy"
        ]

        if policy_errors:
            findings.append(_finding(
                collection,
                "dmarc_invalid_policy",
                "Invalid DMARC policy",
                "The DMARC p value must be none, quarantine, or reject.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "policy": parsed.tags.get("p"),
                },
            ))

        if subdomain_errors:
            findings.append(_finding(
                collection,
                "dmarc_invalid_sp",
                "Invalid DMARC subdomain policy",
                "The DMARC sp value must be none, quarantine, or reject.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "sp": parsed.tags.get("sp"),
                },
            ))

        remaining_errors = [
            error for error in parsed.errors
            if error not in policy_errors
            and error not in subdomain_errors
            and not error.startswith("duplicate DMARC tags:")
        ]

        if remaining_errors:
            findings.append(_finding(
                collection,
                "dmarc_malformed",
                "Malformed DMARC record",
                "The DMARC parser identified invalid tag syntax or tag values.",
                Severity.MEDIUM,
                {
                    "record_index": index,
                    "errors": remaining_errors,
                },
            ))

    return findings


def analyze_dns_quality(
    collection: DNSCollection,
) -> list[Evidence]:
    """Perform parser-backed offline SPF and DMARC quality checks."""
    return _analyze_spf(collection) + _analyze_dmarc(collection)
