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