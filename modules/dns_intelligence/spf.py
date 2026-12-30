from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[A-Za-z0-9_*%-](?:[A-Za-z0-9_*%-]{0,61}[A-Za-z0-9_*%-])?)"
    r"(?:\.(?:[A-Za-z0-9_*%-](?:[A-Za-z0-9_*%-]{0,61}[A-Za-z0-9_*%-])?))*\.?$"
)


@dataclass(frozen=True)
class SPFParseResult:
    valid: bool
    errors: tuple[str, ...]
    mechanisms: tuple[str, ...]
    modifiers: tuple[str, ...]
    lookup_terms: int
    all_count: int
    all_is_last: bool


def _valid_domain_spec(value: str) -> bool:
    if not value or any(char.isspace() for char in value):
        return False
    if value.startswith(".") or ".." in value:
        return False

    macro_pattern = re.compile(
        r"%\{([slodiphv])([0-9]*)(r?)([.\-+,/_=]*)\}",
        re.IGNORECASE,
    )

    def validate_macro(match: re.Match[str]) -> str:
        return "x"

    try:
        normalized = macro_pattern.sub(validate_macro, value)
    except ValueError:
        return False

    # RFC 7208 also defines literal macro escapes.
    normalized = normalized.replace("%%", "x")
    normalized = normalized.replace("%-", "x")
    normalized = normalized.replace("%_", "x")

    if "%" in normalized:
        return False

    return bool(_DOMAIN_PATTERN.fullmatch(normalized))


def _valid_cidr(value: str, version: int) -> bool:
    if not value:
        return True

    try:
        number = int(value)
    except ValueError:
        return False

    maximum = 32 if version == 4 else 128
    return 0 <= number <= maximum


def _parse_mechanism(token: str) -> tuple[bool, bool, str]:
    if token and token[0] in "+-~?":
        token = token[1:]
    if not token:
        return False, False, "empty mechanism"

    # RFC 7208: a and mx support optional domain-spec and
    # independent IPv4/IPv6 CIDR suffixes.
    match = re.fullmatch(
        r"(a|mx)(?::([^/]+))?(?:/(\d*))?(?:/(\d+))?",
        token,
        flags=re.IGNORECASE,
    )
    if match:
        name = match.group(1).lower()
        domain = match.group(2)
        cidr4 = match.group(3)
        cidr6 = match.group(4)

        if domain is not None and not _valid_domain_spec(domain):
            return False, True, f"invalid {name} domain"

        if cidr4 is not None:
            if not cidr4 and cidr6 is None:
                return False, True, f"invalid {name} IPv4 prefix"
            if cidr4 and not _valid_cidr(cidr4, 4):
                return False, True, f"invalid {name} IPv4 prefix"

        if cidr6 is not None and not _valid_cidr(cidr6, 6):
            return False, True, f"invalid {name} IPv6 prefix"

        return True, True, name

    name, separator, operand = token.partition(":")
    name = name.lower()

    if name == "all":
        if separator or operand:
            return False, False, "all mechanism must not have an operand"
        return True, False, "all"

    if name in {"include", "exists"}:
        if not separator or not _valid_domain_spec(operand):
            return False, name == "include" or name == "exists", f"invalid {name} mechanism"
        return True, True, name

    if name == "ptr":
        if separator and not _valid_domain_spec(operand):
            return False, True, "invalid ptr domain"
        return True, True, name

    if name in {"ip4", "ip6"}:
        if not separator or not operand:
            return False, False, f"{name} requires an address"
        try:
            network = ipaddress.ip_network(operand, strict=False)
        except ValueError:
            return False, False, f"invalid {name} network"
        expected_version = 4 if name == "ip4" else 6
        if network.version != expected_version:
            return False, False, f"{name} address family mismatch"
        return True, False, name

    return False, False, f"unknown mechanism: {name}"


def parse_spf(record: str) -> SPFParseResult:
    """Parse SPF syntax without performing DNS lookups."""

    tokens = record.strip().split()
    errors: list[str] = []
    mechanisms: list[str] = []
    modifiers: list[str] = []
    modifier_names: set[str] = set()
    seen_mechanisms: set[str] = set()
    lookup_terms = 0
    all_positions: list[int] = []

    if not tokens or tokens[0].lower() != "v=spf1":
        return SPFParseResult(
            False,
            ("missing or invalid SPF version",),
            (),
            (),
            0,
            0,
            False,
        )

    for token in tokens[1:]:
        if "=" in token and not token.startswith(("=", "+=", "-=", "~=", "?=")):
            name, value = token.split("=", 1)
            modifier = name.lower()

            if not modifier or not value:
                errors.append(f"invalid modifier: {token}")
                continue

            if not re.fullmatch(r"[a-z][a-z0-9_-]*", modifier):
                errors.append(f"invalid modifier name: {name}")
                continue

            if modifier in modifier_names:
                errors.append(f"duplicate modifier: {modifier}")
                continue

            modifier_names.add(modifier)
            modifiers.append(modifier)

            if modifier in {"redirect", "exp"} and not _valid_domain_spec(value):
                errors.append(f"invalid {modifier} domain")

            if modifier == "redirect":
                lookup_terms += 1

            continue

        valid, uses_lookup, name = _parse_mechanism(token)

        if not valid:
            errors.append(f"invalid mechanism: {token} ({name})")
            continue

        normalized = token.lower()

        if normalized in seen_mechanisms:
            errors.append(f"duplicate mechanism: {normalized}")
        seen_mechanisms.add(normalized)

        mechanisms.append(normalized)

        if uses_lookup:
            lookup_terms += 1

        if name == "all":
            all_positions.append(len(mechanisms) - 1)

    if len(all_positions) > 1:
        errors.append("multiple all mechanisms")

    all_is_last = bool(
        all_positions and all_positions[-1] == len(mechanisms) - 1
    )

    if all_positions and not all_is_last:
        errors.append("all mechanism is not the final mechanism")

    return SPFParseResult(
        valid=not errors,
        errors=tuple(errors),
        mechanisms=tuple(mechanisms),
        modifiers=tuple(modifiers),
        lookup_terms=lookup_terms,
        all_count=len(all_positions),
        all_is_last=all_is_last,
    )
