
$ErrorActionPreference = "Stop"

$Root = (Get-Location).Path
$Python = Join-Path $Root ".venv\Scripts\python.exe"

if (!(Test-Path $Python)) {
    throw "Python virtual environment not found."
}

function Write-NewFile {
    param(
        [string]$RelativePath,
        [string]$Content
    )

    $FullPath = Join-Path $Root $RelativePath
    $Directory = Split-Path $FullPath -Parent

    if (Test-Path $FullPath) {
        Write-Host "PRESERVED: $RelativePath" -ForegroundColor Yellow
        return
    }

    if (!(Test-Path $Directory)) {
        New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    }

    [System.IO.File]::WriteAllText(
        $FullPath,
        $Content,
        [System.Text.UTF8Encoding]::new($false)
    )

    Write-Host "CREATED: $RelativePath" -ForegroundColor Green
}

Write-Host "`nNOVA RECON X | STAGES 4-7" -ForegroundColor Cyan

# STAGE 4: DOMAIN RDAP

$content = @'
from dataclasses import dataclass
from typing import Any
import ipaddress
import httpx


@dataclass
class DomainRegistration:
    domain: str
    registrar: str | None
    statuses: list[str]
    nameservers: list[str]
    events: dict[str, str]
    source: str = "rdap.org"


def validate_domain(domain: str) -> str:
    domain = domain.strip().rstrip(".").lower()

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain") from exc

    if len(domain) > 253:
        raise ValueError("Domain too long")

    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError("Fully qualified domain required")

    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("Invalid domain label")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError("Invalid domain label")
        if not all(c.isalnum() or c == "-" for c in label):
            raise ValueError("Invalid domain character")

    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        raise ValueError("Invalid top-level domain")

    return domain


def parse_domain_rdap(domain: str, data: dict[str, Any]):
    registrar = None

    for entity in data.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue

        vcard = entity.get("vcardArray", [])
        if len(vcard) > 1:
            for item in vcard[1]:
                if len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3])
                    break

        if registrar:
            break

    events = {}
    for event in data.get("events", []):
        action = event.get("eventAction")
        date = event.get("eventDate")
        if action and date:
            events[str(action)] = str(date)

    nameservers = sorted({
        str(item["ldhName"]).lower().rstrip(".")
        for item in data.get("nameservers", [])
        if item.get("ldhName")
    })

    return DomainRegistration(
        domain=domain,
        registrar=registrar,
        statuses=sorted(set(data.get("status", []))),
        nameservers=nameservers,
        events=events,
    )


async def lookup_domain(domain: str, *, authorized: bool = False,
                        timeout: float = 8.0):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    domain = validate_domain(domain)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "NOVA-Recon-X/0.1"},
    ) as client:
        response = await client.get(
            "https://rdap.org/domain/" + domain
        )
        response.raise_for_status()
        data = response.json()

    return parse_domain_rdap(domain, data)
'@
Write-NewFile "modules/domain_intelligence/rdap.py" $content

# STAGE 5: IP RDAP

$content = @'
from dataclasses import dataclass
from typing import Any
import ipaddress
import httpx


@dataclass
class IPRegistration:
    address: str
    network_start: str | None
    network_end: str | None
    name: str | None
    country: str | None
    handle: str | None
    source: str = "rdap.org"


def parse_ip_rdap(address: str, data: dict[str, Any]):
    return IPRegistration(
        address=address,
        network_start=data.get("startAddress"),
        network_end=data.get("endAddress"),
        name=data.get("name"),
        country=data.get("country"),
        handle=data.get("handle"),
    )


async def lookup_ip(address: str, *, authorized: bool = False,
                    timeout: float = 8.0):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    try:
        address = str(ipaddress.ip_address(address.strip()))
    except ValueError as exc:
        raise ValueError("Invalid IPv4 or IPv6 address") from exc

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "NOVA-Recon-X/0.1"},
    ) as client:
        response = await client.get(
            "https://rdap.org/ip/" + address
        )
        response.raise_for_status()
        data = response.json()

    return parse_ip_rdap(address, data)
'@
Write-NewFile "modules/ip_intelligence/rdap.py" $content

# STAGE 6: TLS INSPECTOR

$content = @'
import asyncio
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class TLSResult:
    host: str
    port: int
    tls_version: str | None
    cipher: str | None
    issuer: str | None
    subject: str | None
    san_names: list[str]
    not_before: str | None
    not_after: str | None
    days_remaining: int | None
    certificate_expired: bool | None


def format_name(value):
    if not value:
        return None

    return ", ".join(
        f"{key}={item}"
        for group in value
        for key, item in group
    )


def inspect_sync(host: str, port: int, timeout: float):
    context = ssl.create_default_context()

    with socket.create_connection(
        (host, port), timeout=timeout
    ) as raw:
        with context.wrap_socket(
            raw, server_hostname=host
        ) as connection:

            cert = connection.getpeercert()
            expiry_text = cert.get("notAfter")
            before_text = cert.get("notBefore")

            remaining = None
            if expiry_text:
                expiry = datetime.strptime(
                    expiry_text, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                remaining = int(
                    (expiry - datetime.now(timezone.utc)).total_seconds()
                    // 86400
                )

            cipher_info = connection.cipher()

            return TLSResult(
                host=host,
                port=port,
                tls_version=connection.version(),
                cipher=cipher_info[0] if cipher_info else None,
                issuer=format_name(cert.get("issuer")),
                subject=format_name(cert.get("subject")),
                san_names=[
                    value
                    for kind, value in cert.get("subjectAltName", [])
                    if kind == "DNS"
                ],
                not_before=before_text,
                not_after=expiry_text,
                days_remaining=remaining,
                certificate_expired=(
                    remaining < 0 if remaining is not None else None
                ),
            )


async def inspect_tls(host: str, port: int = 443, *,
                      authorized: bool = False,
                      timeout: float = 5.0):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")
    if not host or "/" in host or "\\" in host:
        raise ValueError("Invalid hostname")
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    return await asyncio.to_thread(
        inspect_sync, host, port, timeout
    )
'@
Write-NewFile "modules/tls_analysis/inspector.py" $content

# STAGE 7A: HTTP SECURITY HEADERS

$content = @'
from dataclasses import dataclass
from urllib.parse import urlparse
import httpx


SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass
class HeaderAssessment:
    url: str
    status_code: int
    present: dict[str, str]
    missing: list[str]
    source: str = "HTTP response headers"


def analyze_headers(url: str, status_code: int, headers):
    normalized = {
        key.lower(): value
        for key, value in headers.items()
    }

    present = {
        name: normalized[name]
        for name in SECURITY_HEADERS
        if name in normalized
    }

    missing = [
        name for name in SECURITY_HEADERS
        if name not in normalized
    ]

    return HeaderAssessment(
        url=url,
        status_code=status_code,
        present=present,
        missing=missing,
    )


async def inspect_headers(url: str, *,
                          authorized: bool = False,
                          timeout: float = 8.0):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP and HTTPS URLs are accepted")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not supported")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "NOVA-Recon-X/0.1"},
    ) as client:
        response = await client.head(url)

    return analyze_headers(
        url, response.status_code, response.headers
    )
'@
Write-NewFile "modules/web_assessment/headers.py" $content

# STAGE 7B: PASSIVE CERTIFICATE TRANSPARENCY

$content = @'
import httpx


def normalize_names(domain: str, names: list[str]):
    domain = domain.strip().lower().rstrip(".")

    if not domain or "." not in domain or "*" in domain:
        raise ValueError("Invalid base domain")

    found = set()

    for name in names:
        name = str(name).lower().strip().rstrip(".")
        if name.startswith("*."):
            name = name[2:]

        if name != domain and not name.endswith("." + domain):
            continue

        if not name or len(name) > 253:
            continue

        labels = name.split(".")
        valid = all(
            label
            and len(label) <= 63
            and label[0] != "-"
            and label[-1] != "-"
            and all(c.isalnum() or c == "-" for c in label)
            for label in labels
        )

        if valid:
            found.add(name)

    return sorted(found)


async def discover_from_ct(domain: str, *,
                           authorized: bool = False,
                           timeout: float = 12.0,
                           limit: int = 500):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")
    if not 1 <= limit <= 2000:
        raise ValueError("Invalid result limit")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    domain = domain.strip().lower().rstrip(".")

    if not domain or "." not in domain or "*" in domain:
        raise ValueError("Invalid base domain")

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "NOVA-Recon-X/0.1"},
    ) as client:
        response = await client.get(
            "https://crt.sh/",
            params={"q": "%." + domain, "output": "json"},
        )
        response.raise_for_status()
        records = response.json()

    if not isinstance(records, list):
        raise ValueError("Unexpected CT response")

    names = []

    for record in records:
        names.extend(
            str(record.get("name_value", "")).splitlines()
        )

    return normalize_names(domain, names)[:limit]
'@
Write-NewFile "modules/subdomain_discovery/ct.py" $content

# TESTS

$content = @'
import pytest

from modules.domain_intelligence.rdap import (
    validate_domain, parse_domain_rdap, lookup_domain
)
from modules.ip_intelligence.rdap import (
    parse_ip_rdap, lookup_ip
)
from modules.web_assessment.headers import analyze_headers, inspect_headers
from modules.subdomain_discovery.ct import normalize_names, discover_from_ct
from modules.tls_analysis.inspector import inspect_tls


def test_domain_validation():
    assert validate_domain("Example.COM.") == "example.com"


def test_domain_validation_rejects_invalid():
    with pytest.raises(ValueError):
        validate_domain("invalid domain")


def test_domain_rdap_parser():
    result = parse_domain_rdap("example.com", {
        "status": ["active"],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
        "events": [{
            "eventAction": "expiration",
            "eventDate": "2030-01-01",
        }],
        "entities": [{
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["fn", {}, "text", "Example Registrar"]],
            ],
        }],
    })

    assert result.registrar == "Example Registrar"
    assert result.nameservers == ["ns1.example.com"]
    assert result.events["expiration"] == "2030-01-01"


def test_ip_rdap_parser():
    result = parse_ip_rdap("192.0.2.1", {
        "startAddress": "192.0.2.0",
        "endAddress": "192.0.2.255",
        "name": "TEST-NET",
        "country": "US",
        "handle": "TEST",
    })

    assert result.network_start == "192.0.2.0"
    assert result.country == "US"


def test_header_analysis():
    result = analyze_headers(
        "https://example.com",
        200,
        {
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
        },
    )

    assert "content-security-policy" in result.present
    assert "strict-transport-security" in result.missing


def test_ct_domain_scoping():
    result = normalize_names("example.com", [
        "www.example.com",
        "*.mail.example.com",
        "example.com",
        "evil-example.com",
        "other.com",
    ])

    assert result == [
        "example.com",
        "mail.example.com",
        "www.example.com",
    ]


def test_ct_deduplication():
    result = normalize_names("example.com", [
        "www.example.com",
        "WWW.EXAMPLE.COM",
    ])

    assert result == ["www.example.com"]


@pytest.mark.asyncio
async def test_rdap_authorization():
    with pytest.raises(PermissionError):
        await lookup_domain("example.com")


@pytest.mark.asyncio
async def test_ip_authorization():
    with pytest.raises(PermissionError):
        await lookup_ip("192.0.2.1")


@pytest.mark.asyncio
async def test_tls_authorization():
    with pytest.raises(PermissionError):
        await inspect_tls("example.com")


@pytest.mark.asyncio
async def test_web_authorization():
    with pytest.raises(PermissionError):
        await inspect_headers("https://example.com")


@pytest.mark.asyncio
async def test_ct_authorization():
    with pytest.raises(PermissionError):
        await discover_from_ct("example.com")
'@
Write-NewFile "tests/unit/test_stage4_7.py" $content

Write-Host "`nCompiling all Python files..." -ForegroundColor Cyan

& $Python -m compileall -q core modules api tests

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed."
}

Write-Host "`nRunning complete test suite..." -ForegroundColor Cyan

& $Python -m pytest -v

if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Do not continue to the next stage."
}

Write-Host "`nSTAGES 4-7 BUILD VERIFIED." -ForegroundColor Green
