from core.evidence.models import Evidence, Severity


SEVERITY_WEIGHTS = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
    Severity.CRITICAL: 10,
}


def calculate_priority(evidence: list[Evidence]) -> float:
    """Calculate a transparent, confidence-weighted priority indicator.

    This is a triage score, not a CVSS score or probability of compromise.
    """
    if not evidence:
        return 0.0

    weighted = [
        SEVERITY_WEIGHTS[item.severity] * item.confidence
        for item in evidence
    ]
    return round(sum(weighted) / len(weighted), 2)
