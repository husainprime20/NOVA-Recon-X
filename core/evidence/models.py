from datetime import UTC, datetime
from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Evidence(BaseModel):
    """A traceable observation collected during an assessment."""

    id: str
    category: str
    title: str
    description: str
    target: str
    source: str
    severity: Severity = Severity.INFO
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    observed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
    metadata: dict[str, object] = Field(default_factory=dict)
