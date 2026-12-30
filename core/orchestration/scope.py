from dataclasses import dataclass


@dataclass(frozen=True)
class AssessmentScope:
    """Explicitly authorized assessment scope."""

    target: str
    authorized: bool
    owner_or_reference: str

    def validate(self) -> None:
        if not self.target.strip():
            raise ValueError("Assessment target cannot be empty.")
        if not self.authorized:
            raise PermissionError(
                "Assessment blocked: explicit authorization is required."
            )
