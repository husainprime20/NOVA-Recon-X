from pydantic import BaseModel, Field

from core.evidence.models import Evidence, Severity


WEIGHTS = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
    Severity.CRITICAL: 10,
}


class RiskAssessment(BaseModel):
    score: float = Field(ge=0, le=10)
    level: str
    finding_count: int
    rationale: str


def assess_risk(findings: list[Evidence]) -> RiskAssessment:
    if not findings:
        return RiskAssessment(
            score=0,
            level="informational",
            finding_count=0,
            rationale="No findings supplied.",
        )

    # Confidence-weighted triage score, not CVSS or breach probability.
    total = sum(
        WEIGHTS[item.severity] * item.confidence
        for item in findings
    )
    score = round(min(10.0, total / len(findings)), 2)

    if score >= 8:
        level = "critical"
    elif score >= 6:
        level = "high"
    elif score >= 3:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "informational"

    return RiskAssessment(
        score=score,
        level=level,
        finding_count=len(findings),
        rationale=(
            "Mean severity weight adjusted by evidence confidence. "
            "This is a prioritization indicator, not a CVSS score."
        ),
    )