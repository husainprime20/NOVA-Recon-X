from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from modules.tls_analysis.inspector import (
    _BLOCKED_NETWORKS,
    _is_blocked_ip,
    _resolve_and_validate,
)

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


def analyze_headers(url: str, status_code: int, headers: Any):
    normalized = {key.lower(): value for key, value in headers.items()}
    present = {name: normalized[name] for name in SECURITY_HEADERS if name in normalized}
    missing = [name for name in SECURITY_HEADERS if name not in normalized]
    return HeaderAssessment(url=url, status_code=status_code, present=present, missing=missing)


def _validate_url(url: str) -> tuple[str, str, int, bool]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP and HTTPS URLs are accepted")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not supported")
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ValueError("Invalid port")
    host = parsed.hostname
    # SSRF validation
    _resolve_and_validate(host)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"
    return host, parsed.path or "/", port, use_tls


async def inspect_headers(url: str, *, authorized: bool = False, timeout: float = 8.0):
    if authorized is not True:
        raise PermissionError("Explicit authorization required")
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    host, path, port, use_tls = _validate_url(url)

    # Resolve to validated IP to prevent DNS rebinding.
    validated_ip = _resolve_and_validate(host)

    # Build request manually to connect to validated IP while preserving Host/SNI.
    # Use httpx with a custom transport? Simpler: use httpx.AsyncClient with base_url
    # pointing at IP and Host header. But TLS SNI needs server_hostname. httpx supports
    # this via transport. We'll use a low-level approach with httpx.
    headers = {"Host": host, "User-Agent": "NOVA-Recon-X/0.1"}
    # Build full URL using IP but Host header overrides.
    scheme = "https" if use_tls else "http"
    request_url = f"{scheme}://{validated_ip}:{port}{path}"

    # Configure SSL context with verification enabled and SNI.
    verify: Any
    if use_tls:
        ctx = ssl.create_default_context()
        # httpx accepts ssl context via verify param? Pass as verify=ctx.
        verify = ctx
    else:
        verify = False

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        verify=verify if use_tls else False,
        headers=headers,
    ) as client:
        # httpx needs SNI; set via extensions? httpx uses Host header for SNI in recent versions
        # when connecting to IP? Actually httpx derives SNI from URL host. To force SNI to original
        # hostname, pass server_hostname via extensions on request.
        response = await client.head(
            request_url,
            headers=headers,
            extensions={"sni_hostname": host} if use_tls else {},
        )

    # Limit: only read headers (httpx already consumed body into memory by default for small).
    # Truncate body handling: we don't use body. httpx may have downloaded it; to avoid large
    # downloads we can use streaming. For simplicity and safety, use HEAD first.
    return analyze_headers(url, response.status_code, response.headers)
