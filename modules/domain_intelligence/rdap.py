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