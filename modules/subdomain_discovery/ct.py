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