from core.evidence.models import Evidence, Severity
from core.risk.scoring import calculate_priority


def test_empty_evidence_has_zero_priority():
    assert calculate_priority([]) == 0.0


def test_priority_uses_severity_and_confidence():
    item = Evidence(
        id="test-1",
        category="configuration",
        title="Test finding",
        description="Test evidence",
        target="example.test",
        source="unit-test",
        severity=Severity.HIGH,
        confidence=1.0,
    )
    assert calculate_priority([item]) == 6.0
