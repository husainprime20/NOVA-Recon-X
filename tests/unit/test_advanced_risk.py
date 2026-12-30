from core.evidence.models import Evidence, Severity
from core.risk.advanced import assess_risk


def test_empty_risk():
    result = assess_risk([])
    assert result.score == 0
    assert result.level == "informational"


def test_high_confidence_critical_finding():
    finding = Evidence(
        id="critical-1",
        category="test",
        title="Critical test",
        description="Test evidence",
        target="example.com",
        source="unit-test",
        severity=Severity.CRITICAL,
        confidence=1.0,
    )
    result = assess_risk([finding])
    assert result.score == 10
    assert result.level == "critical"