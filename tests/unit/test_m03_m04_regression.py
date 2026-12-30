import pytest
import asyncio
from unittest.mock import AsyncMock, patch, MagicMock
from modules.web_assessment.headers import inspect_headers, analyze_headers
from modules.vulnerability_intelligence import (
    VulnerabilityRecord,
    CVSSInfo,
    match_vulnerabilities,
    _version_matches
)
from core.orchestration.unified import _WebCheck, _VulnCheck
from core.evidence.models import Evidence, Severity

# --- M03: Web Security Headers Tests ---

@pytest.mark.asyncio
async def test_inspect_headers_ssrf_protection():
    """Verify that inspect_headers rejects blocked networks."""
    # Private IP
    with pytest.raises(ValueError, match="Blocked destination"):
        await inspect_headers("http://192.168.1.1", authorized=True)

    # Loopback
    with pytest.raises(ValueError, match="Blocked destination"):
        await inspect_headers("http://127.0.0.1", authorized=True)

@pytest.mark.asyncio
async def test_inspect_headers_timeout_bounds():
    """Verify that inspect_headers enforces timeout bounds."""
    # Too small
    with pytest.raises(ValueError, match="Invalid timeout"):
        await inspect_headers("http://example.com", authorized=True, timeout=0)

    # Too large
    with pytest.raises(ValueError, match="Invalid timeout"):
        await inspect_headers("http://example.com", authorized=True, timeout=31)

@pytest.mark.asyncio
async def test_inspect_headers_redirect_rejection():
    """Verify that inspect_headers does not follow redirects."""
    mock_response = MagicMock()
    mock_response.status_code = 302
    mock_response.headers = {"Location": "http://malicious.com"}

    with patch("httpx.AsyncClient.head", new_callable=AsyncMock) as mock_head:
        mock_head.return_value = mock_response
        with patch("modules.web_assessment.headers._resolve_and_validate") as mock_resolve:
            mock_resolve.return_value = ("93.184.216.34", "/", 80, False)
            result = await inspect_headers("http://example.com", authorized=True)
            assert result.status_code == 302

@pytest.mark.asyncio
async def test_web_check_evidence_generation():
    """Verify _WebCheck generates correct evidence for missing/present headers."""
    # Mock result with some present, some missing
    mock_result = MagicMock()
    mock_result.url = "https://example.com"
    mock_result.status_code = 200
    mock_result.present = {"strict-transport-security": "max-age=31536000"}
    mock_result.missing = ["content-security-policy", "x-frame-options"]

    check = _WebCheck(assessment_id="test-web")

    with patch("core.orchestration.unified.inspect_headers", new_callable=AsyncMock) as mock_inspect:
        mock_inspect.return_value = mock_result
        findings = await check.execute("example.com")

        # Should have 1 summary finding (MEDIUM because some missing)
        # Plus 2 specific missing findings
        assert len(findings) == 3

        categories = [f.category for f in findings]
        assert "web.security_headers" in categories
        assert "web.missing_header.content-security-policy" in categories
        assert "web.missing_header.x-frame-options" in categories

        summary = next(f for f in findings if f.category == "web.security_headers")
        assert summary.severity == Severity.MEDIUM

# --- M04: Vulnerability Intelligence Tests ---

def test_cve_pattern_validation():
    """Verify CVE identifier validation."""
    # Valid
    rec = VulnerabilityRecord(
        cve_id="CVE-2023-1234",
        title="Test Vuln",
        description="Desc",
        severity="high",
        cvss=CVSSInfo(version="3.1", base_score=7.5, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        affected_products=[{"product": "test-prod", "version": "1.0"}],
        references=[],
        published_at="2023-01-01T00:00:00Z",
        last_modified="2023-01-01T00:00:00Z"
    )
    assert rec.cve_id == "CVE-2023-1234"

    # Normalization (lowercase to uppercase)
    rec2 = VulnerabilityRecord(
        cve_id="cve-2023-56789",
        title="Test",
        description="Test",
        severity="medium",
        cvss=CVSSInfo(version="3.1", base_score=5.0, vector="..."),
        affected_products=[],
        references=[],
        published_at="...",
        last_modified="..."
    )
    assert rec2.cve_id == "CVE-2023-56789"

def test_cvss_info_validation():
    """Verify CVSS score bounds."""
    with pytest.raises(ValueError):
        CVSSInfo(version="3.1", base_score=11.0, vector="...")
    with pytest.raises(ValueError):
        CVSSInfo(version="3.1", base_score=-0.1, vector="...")

def test_version_range_matching():
    """Verify _version_matches handles various operators and ranges."""
    # Exact
    assert _version_matches("1.2.3", "1.2.3") is True
    assert _version_matches("1.2.3", "1.2.4") is False

    # Operators
    assert _version_matches(">=1.0.0", "1.2.3") is True
    assert _version_matches("<2.0.0", "1.2.3") is True
    assert _version_matches("<=1.2.3", "1.2.3") is True
    assert _version_matches(">1.2.3", "1.2.3") is False

    # Multiple (comma separated)
    assert _version_matches(">=1.0.0, <2.0.0", "1.5.0") is True
    assert _version_matches(">=1.0.0, <2.0.0", "2.1.0") is False

    # Single vs list
    assert _version_matches(">=1.0.0", "0.5.0") is False

def test_vulnerability_matching_logic():
    """Verify confirmed vs potential matches and deduplication."""
    records = [
        VulnerabilityRecord(
            cve_id="CVE-2023-0001",
            title="Prod A Vuln",
            description="...",
            severity="high",
            cvss=CVSSInfo(version="3.1", base_score=8.0, vector="..."),
            affected_products=[{"product": "prod-a", "version": ">=1.0, <2.0"}],
            references=[],
            published_at="...",
            last_modified="..."
        )
    ]

    # Confirmed match
    asset_software = [{"product": "prod-a", "version": "1.5"}]
    matches = match_vulnerabilities(records, asset_software)
    assert len(matches) == 1
    assert matches[0].match_type == "confirmed"
    assert matches[0].confidence == 0.9

    # Potential match (product matches, but version doesn't or is unknown)
    asset_software_no_ver = [{"product": "prod-a"}]
    matches_pot = match_vulnerabilities(records, asset_software_no_ver)
    assert len(matches_pot) == 1
    assert matches_pot[0].match_type == "potential"
    assert matches_pot[0].confidence == 0.4

    # No match
    asset_software_wrong = [{"product": "prod-b", "version": "1.5"}]
    matches_none = match_vulnerabilities(records, asset_software_wrong)
    assert len(matches_none) == 0

@pytest.mark.asyncio
async def test_vuln_check_integration():
    """Verify _VulnCheck generates evidence with correct severity."""
    records = [
        VulnerabilityRecord(
            cve_id="CVE-2023-0001",
            title="Critical Vuln",
            description="...",
            severity="critical",
            cvss=CVSSInfo(version="3.1", base_score=9.8, vector="..."),
            affected_products=[{"product": "web-server", "version": "1.0"}],
            references=[],
            published_at="...",
            last_modified="..."
        )
    ]

    asset_software = [{"product": "web-server", "version": "1.0"}]
    check = _VulnCheck(records=records, asset_software=asset_software)
    findings = await check.execute("example.com")

    assert len(findings) == 1
    assert findings[0].category == "vuln.confirmed"
    assert findings[0].severity == Severity.CRITICAL
    assert "CVE-2023-0001" in findings[0].title
