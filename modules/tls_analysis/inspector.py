import asyncio
import ipaddress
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


_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
]


def _is_blocked_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    for net in _BLOCKED_NETWORKS:
        if ip in net:
            return True
    return False


def _resolve_and_validate(host: str) -> str:
    # If host is an IP literal, validate directly.
    try:
        ipaddress.ip_address(host)
        if _is_blocked_ip(host):
            raise ValueError("Blocked destination")
        return host
    except ValueError:
        pass
    # Resolve hostname once.
    infos = socket.getaddrinfo(host, None)
    resolved = []
    for info in infos:
        sockaddr = info[4]
        addr = sockaddr[0]
        if _is_blocked_ip(addr):
            raise ValueError("Blocked destination")
        resolved.append(addr)
    if not resolved:
        raise ValueError("Unable to resolve host")
    # Use first resolved validated address (DNS rebinding protection: single resolution).
    return resolved[0]


def inspect_sync(host: str, port: int, timeout: float):
    context = ssl.create_default_context()
    validated_ip = _resolve_and_validate(host)

    with socket.create_connection(
        (validated_ip, port), timeout=timeout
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