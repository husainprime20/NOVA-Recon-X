"""M02 — TLS Analysis Integration regression tests.

All network calls are mocked. No external scans are performed.
"""

import asyncio
import ipaddress
import socket
import ssl

import pytest

from core.evidence.models import Evidence, Severity
from core.intelligence.assets import AssetType
from core.orchestration.scope import AssessmentScope
from core.orchestration.unified import (
    UnifiedAssessmentEngine,
    _TlsCheck,
)
from database.repository import Repository
from modules.tls_analysis.inspector import (
    TLSResult,
    _BLOCKED_NETWORKS,
    _is_blocked_ip,
    _resolve_and_validate,
    inspect_sync,
)


def _tls_result(**overrides) -> TLSResult:
    defaults = dict(
        host="example.com",
        port=443,
        tls_version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        issuer="CN=Example CA",
        subject="CN=example.com",
        san_names=["example.com", "www.example.com"],
        not_before="Jan  1 00:00:00 2020 GMT",
        not_after="Jan  1 00:00:00 2030 GMT",
        days_remaining=365,
        certificate_expired=False,
    )
    defaults.update(overrides)
    return TLSResult(**defaults)


def _scope(target="example.com", authorized=True, ref="m02-test"):
    return AssessmentScope(
        target=target,
        authorized=authorized,
        owner_or_reference=ref,
    )


@pytest.mark.asyncio
async def test_tls_check_successful_inspection(tmp_path, monkeypatch):
    captured = {}

    async def fake_inspect_tls(host, port=443, *, authorized=False, timeout=5.0):
        captured["host"] = host
        captured["authorized"] = authorized
        captured["timeout"] = timeout
        return _tls_result()

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    findings = await check.execute("example.com")

    assert len(findings) == 1
    assert findings[0].category == "tls.certificate"
    assert findings[0].source == "tls"
    assert findings[0].target == "example.com"
    assert findings[0].severity == Severity.INFO
    assert findings[0].metadata["tls_version"] == "TLSv1.3"
    assert findings[0].metadata["certificate_expired"] is False
    assert captured["authorized"] is True


@pytest.mark.asyncio
async def test_tls_check_expired_certificate(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        return _tls_result(certificate_expired=True, days_remaining=-10)

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    findings = await check.execute("example.com")

    categories = {f.category for f in findings}
    assert "tls.certificate_expired" in categories
    expired = [f for f in findings if f.category == "tls.certificate_expired"]
    assert expired[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_tls_check_expiring_soon_warning(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        return _tls_result(days_remaining=10, certificate_expired=False)

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    findings = await check.execute("example.com")

    categories = {f.category for f in findings}
    assert "tls.certificate_expiring" in categories
    expiring = [f for f in findings if f.category == "tls.certificate_expiring"]
    assert expiring[0].severity == Severity.MEDIUM
    assert "10 days" in expiring[0].description


@pytest.mark.asyncio
async def test_tls_check_no_duplicate_warning_when_not_expiring(
    tmp_path, monkeypatch
):
    async def fake_inspect_tls(*args, **kwargs):
        return _tls_result(days_remaining=90, certificate_expired=False)

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    findings = await check.execute("example.com")

    categories = {f.category for f in findings}
    assert categories == {"tls.certificate"}


@pytest.mark.asyncio
async def test_tls_check_connection_failure_isolated(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    with pytest.raises(ConnectionRefusedError):
        await check.execute("example.com")


@pytest.mark.asyncio
async def test_tls_check_invalid_certificate_raises(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        raise ssl.SSLCertVerificationError("hostname mismatch", 1)

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    check = _TlsCheck(assessment_id="assess-1")
    with pytest.raises(ssl.SSLCertVerificationError):
        await check.execute("example.com")


@pytest.mark.asyncio
async def test_tls_check_timeout(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        await asyncio.sleep(100)
        return _tls_result()

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    runner_mod = __import__("core.orchestration.runner", fromlist=["AssessmentRunner"])
    repo = Repository(tmp_path / "tls_timeout.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=__import__(
            "tests.unit.test_m01_orchestration_regression", fromlist=["FakeDNSCollector"]
        ).FakeDNSCollector(
            observations=[
                __import__(
                    "tests.unit.test_m01_orchestration_regression", fromlist=["_obs"]
                )._obs("example.com")
            ]
        ),
        runner=runner_mod.AssessmentRunner(max_concurrency=1, timeout_seconds=0.1),
    )

    def fake_lookup(*args, **kwargs):
        return None

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_lookup)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_lookup)

    result = await engine.run(_scope())
    assert result["status"] in ("partial", "failed")
    assert result["error_count"] >= 1


@pytest.mark.asyncio
async def test_tls_check_wired_into_engine(tmp_path, monkeypatch):
    calls = []

    async def fake_inspect_tls(host, port=443, *, authorized=False, timeout=5.0):
        calls.append(host)
        return _tls_result()

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    async def fake_lookup(*args, **kwargs):
        return None

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_lookup)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_lookup)

    repo = Repository(tmp_path / "tls_wired.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=__import__(
            "tests.unit.test_m01_orchestration_regression", fromlist=["FakeDNSCollector"]
        ).FakeDNSCollector(
            observations=[
                __import__(
                    "tests.unit.test_m01_orchestration_regression", fromlist=["_obs"]
                )._obs("example.com")
            ]
        ),
    )
    result = await engine.run(_scope())

    assert "example.com" in calls
    assert any(f["category"].startswith("tls.") for f in result["findings"])


@pytest.mark.asyncio
async def test_tls_evidence_persisted(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        return _tls_result()

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    async def fake_lookup(*args, **kwargs):
        return None

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_lookup)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_lookup)

    repo = Repository(tmp_path / "tls_persist.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=__import__(
            "tests.unit.test_m01_orchestration_regression", fromlist=["FakeDNSCollector"]
        ).FakeDNSCollector(
            observations=[
                __import__(
                    "tests.unit.test_m01_orchestration_regression", fromlist=["_obs"]
                )._obs("example.com")
            ]
        ),
    )
    result = await engine.run(_scope())

    persisted = repo.list_evidence(result["assessment_id"])
    tls_rows = [e for e in persisted if str(e.get("category", "")).startswith("tls.")]
    assert len(tls_rows) >= 1


# ---------------- SSRF / network security tests ----------------


def test_is_blocked_ip_loopback():
    assert _is_blocked_ip("127.0.0.1") is True


def test_is_blocked_ip_private_ranges():
    assert _is_blocked_ip("10.0.0.1") is True
    assert _is_blocked_ip("172.16.0.1") is True
    assert _is_blocked_ip("192.168.1.1") is True


def test_is_blocked_ip_link_local():
    assert _is_blocked_ip("169.254.169.254") is True


def test_is_blocked_ip_multicast():
    assert _is_blocked_ip("224.0.0.1") is True


def test_is_blocked_ip_ipv6_loopback():
    assert _is_blocked_ip("::1") is True


def test_is_blocked_ip_ipv6_private():
    assert _is_blocked_ip("fc00::1") is True


def test_is_blocked_ip_ipv6_link_local():
    assert _is_blocked_ip("fe80::1") is True


def test_is_blocked_ip_public_ipv4_allowed():
    assert _is_blocked_ip("8.8.8.8") is False
    assert _is_blocked_ip("1.1.1.1") is False


def test_is_blocked_ip_public_ipv6_allowed():
    assert _is_blocked_ip("2001:4860:4860::8888") is False


def test_resolve_and_validate_ip_literal_public():
    assert _resolve_and_validate("8.8.8.8") == "8.8.8.8"


def test_resolve_and_validate_ip_literal_blocked():
    with pytest.raises(ValueError, match="Blocked destination"):
        _resolve_and_validate("127.0.0.1")


def test_resolve_and_validate_hostname_single_resolution(monkeypatch):
    resolutions = []

    def fake_getaddrinfo(host, port):
        resolutions.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    result = _resolve_and_validate("example.com")
    assert result == "93.184.216.34"
    assert len(resolutions) == 1  # single resolution — DNS rebinding protection


def test_resolve_and_validate_resolved_blocked(monkeypatch):
    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="Blocked destination"):
        _resolve_and_validate("evil.example.com")


def test_inspect_sync_connects_to_validated_ip(monkeypatch):
    connected = {}

    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            self._args = args
            connected["addr"] = args[0]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeSSLSocket:
        def __init__(self, sock, *args, server_hostname=None, **kwargs):
            self.server_hostname = server_hostname
            self._sock = sock

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self):
            return {
                "issuer": ((("commonName", "Example CA"),),),
                "subject": ((("commonName", "example.com"),),),
                "subjectAltName": (("DNS", "example.com"),),
            }

        def cipher(self):
            return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

        def version(self):
            return "TLSv1.3"

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", FakeSocket)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", lambda self, sock, **kw: FakeSSLSocket(sock, **kw))

    result = inspect_sync("example.com", 443, 5.0)
    assert result.host == "example.com"
    assert connected["addr"][0] == "93.184.216.34"


def test_blocked_networks_cover_ipv4_and_ipv6():
    has_v4 = any(net.version == 4 for net in _BLOCKED_NETWORKS)
    has_v6 = any(net.version == 6 for net in _BLOCKED_NETWORKS)
    assert has_v4 and has_v6
    # loopback, private, link-local, multicast, reserved, unspecified present
    assert ipaddress.ip_network("127.0.0.0/8") in _BLOCKED_NETWORKS
    assert ipaddress.ip_network("10.0.0.0/8") in _BLOCKED_NETWORKS
    assert ipaddress.ip_network("192.168.0.0/16") in _BLOCKED_NETWORKS
    assert ipaddress.ip_network("::1/128") in _BLOCKED_NETWORKS
    assert ipaddress.ip_network("fc00::/7") in _BLOCKED_NETWORKS


@pytest.mark.asyncio
async def test_tls_check_auth_rejection(tmp_path, monkeypatch):
    async def fake_inspect_tls(*args, **kwargs):
        return _tls_result()

    monkeypatch.setattr(
        "core.orchestration.unified.inspect_tls", fake_inspect_tls
    )

    async def fake_lookup(*args, **kwargs):
        return None

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_lookup)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_lookup)

    repo = Repository(tmp_path / "tls_auth.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=__import__(
            "tests.unit.test_m01_orchestration_regression", fromlist=["FakeDNSCollector"]
        ).FakeDNSCollector(
            observations=[
                __import__(
                    "tests.unit.test_m01_orchestration_regression", fromlist=["_obs"]
                )._obs("example.com")
            ]
        ),
    )
    with pytest.raises(PermissionError):
        await engine.run(_scope(authorized=False))
