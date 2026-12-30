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