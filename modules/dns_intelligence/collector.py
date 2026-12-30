from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from core.evidence.models import Evidence, Severity
from core.intelligence.assets import Asset, AssetType


RECORD_TYPES = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "NS",
    "SOA",
    "TXT",
    "CAA",
)


@dataclass
class DNSQueryError:
    name: str
    record_type: str
    error_type: str
    message: str


@dataclass
class DNSCollection:
    target: str
    observations: list[Evidence] = field(default_factory=list)
    errors: list[DNSQueryError] = field(default_factory=list)

    @property
    def record_count(self) -> int:
        return len(self.observations)

    @property
    def successful(self) -> bool:
        return self.record_count > 0


class DNSCollector:
    """Bounded DNS intelligence collector.

    Uses the configured system DNS resolver by default.
    DNS responses are observations, not independent DNSSEC validation.
    """

    def __init__(
        self,
        timeout: float = 4.0,
        lifetime: float = 8.0,
        concurrency: int = 4,
        resolver: Any | None = None,
    ):
        if timeout <= 0 or lifetime <= 0 or concurrency < 1:
            raise ValueError("Invalid DNS execution limits")

        self.timeout = timeout
        self.lifetime = lifetime
        self.semaphore = asyncio.Semaphore(concurrency)

        self.resolver = resolver or dns.asyncresolver.Resolver()
        if hasattr(self.resolver, "use_search_by_default"):
            self.resolver.use_search_by_default = False

    async def _query(
        self,
        name: str,
        record_type: str,
    ) -> tuple[list[Evidence], DNSQueryError | None]:

        async with self.semaphore:
            try:
                answer = await asyncio.wait_for(
                    self.resolver.resolve(
                        name,
                        record_type,
                        lifetime=self.lifetime,
                        raise_on_no_answer=False,
                        search=False,
                    ),
                    timeout=self.timeout,
                )

                rrset = getattr(answer, "rrset", None)
                if rrset is None:
                    return [], None

                ttl = getattr(rrset, "ttl", None)
                observations = []

                for record in rrset:
                    value = record.to_text()
                    owner = str(getattr(rrset, "name", name))

                    material = (
                        f"{owner}|{record_type}|{value}"
                    ).encode("utf-8")

                    evidence_id = hashlib.sha256(
                        material
                    ).hexdigest()[:24]

                    observations.append(
                        Evidence(
                            id=evidence_id,
                            category="dns.record",
                            title=f"{record_type} record discovered",
                            description=(
                                f"DNS resolver returned a {record_type} "
                                f"record for {owner}."
                            ),
                            target=name,
                            source="dns.resolver",
                            severity=Severity.INFO,
                            confidence=0.95,
                            metadata={
                                "owner": owner,
                                "record_type": record_type,
                                "value": value,
                                "ttl": ttl,
                                "dnssec_validated": False,
                            },
                        )
                    )

                return observations, None

            except asyncio.TimeoutError:
                return [], DNSQueryError(
                    name, record_type, "Timeout",
                    "DNS query exceeded its configured timeout."
                )

            except dns.resolver.NXDOMAIN:
                return [], DNSQueryError(
                    name, record_type, "NXDOMAIN",
                    "The queried DNS name does not exist."
                )

            except dns.resolver.NoAnswer:
                return [], None

            except dns.exception.Timeout:
                return [], DNSQueryError(
                    name, record_type, "Timeout",
                    "DNS query exceeded its time limit."
                )

            except dns.exception.DNSException as exc:
                return [], DNSQueryError(
                    name, record_type, type(exc).__name__,
                    "DNS resolver returned an error."
                )

            except Exception as exc:
                return [], DNSQueryError(
                    name, record_type, type(exc).__name__,
                    "Unexpected DNS collection error."
                )

    async def collect(self, target: str) -> DNSCollection:
        asset = Asset(type=AssetType.DOMAIN, value=target)
        domain = asset.value

        result = DNSCollection(target=domain)

        queries = [
            (domain, record_type)
            for record_type in RECORD_TYPES
        ]

        # DMARC is published under its dedicated DNS name.
        queries.append((f"_dmarc.{domain}", "TXT"))

        outcomes = await asyncio.gather(
            *(
                self._query(name, record_type)
                for name, record_type in queries
            )
        )

        for observations, error in outcomes:
            result.observations.extend(observations)
            if error:
                result.errors.append(error)

        return result
