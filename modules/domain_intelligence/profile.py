from dataclasses import dataclass

from core.evidence.models import Evidence, Severity
from modules.dns_intelligence.collector import (
    DNSCollection,
    DNSCollector,
)
from modules.dns_intelligence.posture import analyze_email_security
from modules.dns_intelligence.quality import analyze_dns_quality
from modules.dns_intelligence.records import analyze_dns_records


@dataclass
class DomainProfile:
    domain: str
    dns: DNSCollection

    @property
    def email_security_findings(self) -> list[Evidence]:
        return analyze_email_security(self.dns)

    @property
    def dns_quality_findings(self) -> list[Evidence]:
        return analyze_dns_quality(self.dns)

    @property
    def dns_record_findings(self) -> list[Evidence]:
        return analyze_dns_records(self.dns)

    @property
    def all_findings(self) -> list[Evidence]:
        return (
            self.email_security_findings
            + self.dns_quality_findings
            + self.dns_record_findings
        )

    @property
    def summary(self) -> dict:
        findings = self.all_findings

        severity_counts = {
            severity.value: sum(
                1 for finding in findings
                if finding.severity == severity
            )
            for severity in Severity
        }

        return {
            "domain": self.domain,
            "dns_records": self.dns.record_count,
            "dns_errors": len(self.dns.errors),
            "email_security_findings": len(
                self.email_security_findings
            ),
            "dns_quality_findings": len(
                self.dns_quality_findings
            ),
            "dns_record_findings": len(
                self.dns_record_findings
            ),
            "findings_total": len(findings),
            "findings_by_severity": severity_counts,
            "status": (
                "observed"
                if self.dns.successful
                else "no_records_observed"
            ),
        }


async def build_domain_profile(
    target: str,
    collector: DNSCollector | None = None,
) -> DomainProfile:
    engine = collector or DNSCollector()
    result = await engine.collect(target)

    return DomainProfile(
        domain=result.target,
        dns=result,
    )
