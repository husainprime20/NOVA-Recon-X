from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit


_POLICY_VALUES = {"none", "quarantine", "reject"}
_ALIGNMENT_VALUES = {"r", "s"}
_KNOWN_TAGS = {
    "v", "p", "sp", "np", "adkim", "aspf",
    "fo", "psd", "rua", "ruf", "t",
}
_TAG_NAME = re.compile(r"^[A-Za-z]+$")
_PRINTABLE_VALUE = re.compile(r"^[\x20-\x3A\x3C-\x7E]+$")


@dataclass
class DMARCParseResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)
    duplicates: list[str] = field(default_factory=list)
    unknown_tags: list[str] = field(default_factory=list)

    @property
    def effective_policy(self) -> str:
        return self.tags.get("p", "none")


def _valid_uri(value: str) -> bool:
    if not value or any(char.isspace() for char in value):
        return False

    # RFC 3986: unreserved, gen-delims, sub-delims, and percent encoding.
    allowed = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789"
        "-._~:/?#[]@!$&'()*+,;=%"
    )
    if any(char not in allowed for char in value):
        return False

    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        return False

    try:
        parsed = urlsplit(value)
    except ValueError:
        return False

    if not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9+.-]*",
        parsed.scheme,
    ):
        return False

    if any(
        "[" in component or "]" in component
        for component in (parsed.path, parsed.query, parsed.fragment)
    ):
        return False

    scheme = parsed.scheme.lower()

    if scheme in {"http", "https"}:
        if not parsed.hostname:
            return False

        try:
            if parsed.port is not None and not (
                1 <= parsed.port <= 65535
            ):
                return False
        except ValueError:
            return False

    elif scheme == "mailto":
        if parsed.netloc or parsed.path.count("@") != 1:
            return False

        local, domain = parsed.path.split("@", 1)

        if not local or not domain:
            return False

        if domain.startswith(".") or domain.endswith("."):
            return False

    return True

def _valid_reporting_uri(value: str) -> bool:
    uri = value

    # Optional legacy report-size suffix, e.g. !10m.
    suffix = re.fullmatch(
        r"(.+)!([0-9]+[kmgt]?)",
        value,
    )

    if suffix:
        uri = suffix.group(1)

    # Literal commas and exclamation marks must be URI-encoded.
    if "!" in uri or "," in uri:
        return False

    return _valid_uri(uri)


def _valid_uri_list(value: str) -> bool:
    entries = value.split(",")

    if not entries or any(not entry.strip() for entry in entries):
        return False

    return all(
        _valid_reporting_uri(entry.strip())
        for entry in entries
    )

def _valid_failure_options(value: str) -> bool:
    options = value.split(":")

    if not options or any(not item for item in options):
        return False

    if len(options) != len(set(options)):
        return False

    if any(item not in {"0", "1", "d", "s"} for item in options):
        return False

    if "0" in options and "1" in options:
        return False

    return True


def _validate_tag(name: str, value: str) -> str | None:
    if name in {"p", "sp", "np"}:
        if value not in _POLICY_VALUES:
            return f"invalid {name} policy"

    elif name in {"adkim", "aspf"}:
        if value not in _ALIGNMENT_VALUES:
            return f"invalid {name} alignment mode"

    elif name == "fo":
        if not _valid_failure_options(value):
            return "invalid fo reporting options"

    elif name == "psd":
        if value not in {"y", "n", "u"}:
            return "invalid psd value"

    elif name == "t":
        if value not in {"y", "n"}:
            return "invalid t value"

    elif name in {"rua", "ruf"}:
        if not _valid_uri_list(value):
            return f"invalid {name} URI list"

    return None


def parse_dmarc(record: str) -> DMARCParseResult:
    errors: list[str] = []
    tags: dict[str, str] = {}
    duplicates: set[str] = set()
    unknown: set[str] = set()
    seen_tags: set[str] = set()

    if not isinstance(record, str) or not record.strip():
        return DMARCParseResult(
            valid=False,
            errors=["empty DMARC record"],
        )

    parts = record.strip().split(";")

    if not parts or not parts[0].strip():
        return DMARCParseResult(
            valid=False,
            errors=["missing DMARC version tag"],
        )

    for index, part in enumerate(parts):
        part = part.strip()

        if not part:
            if index == len(parts) - 1:
                continue
            errors.append("empty DMARC tag")
            continue

        if "=" not in part:
            errors.append("tag must use key=value syntax")
            continue

        raw_name, raw_value = part.split("=", 1)
        name = raw_name.strip().lower()
        value = raw_value.strip()

        if not _TAG_NAME.fullmatch(raw_name.strip()):
            errors.append("invalid DMARC tag name")
            continue

        if not value or not _PRINTABLE_VALUE.fullmatch(value):
            errors.append(f"empty or invalid value for {name}")
            continue

        if index == 0:
            if raw_name.strip() != "v" or value != "DMARC1":
                errors.append(
                    "first tag must be exactly v=DMARC1"
                )
                continue
        elif name == "v":
            errors.append("version tag must appear first")
            continue

        if name in seen_tags:
            duplicates.add(name)
            continue

        seen_tags.add(name)

        if name not in _KNOWN_TAGS:
            unknown.add(name)
            continue

        tags[name] = value

    if tags.get("v") != "DMARC1":
        if "missing DMARC version tag" not in errors:
            errors.append("missing or invalid DMARC version")

    for name, value in tags.items():
        if name == "v":
            continue

        error = _validate_tag(name, value)
        if error:
            errors.append(error)

    if duplicates:
        errors.append("duplicate DMARC tags: " + ", ".join(
            sorted(duplicates)
        ))

    return DMARCParseResult(
        valid=not errors,
        errors=errors,
        tags=tags,
        duplicates=sorted(duplicates),
        unknown_tags=sorted(unknown),
    )
