from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Protocol

from core.evidence.models import Evidence
from core.orchestration.scope import AssessmentScope


class AssessmentCheck(Protocol):
    name: str

    async def execute(self, target: str) -> list[Evidence]:
        ...


@dataclass
class CheckError:
    check: str
    error_type: str
    message: str


@dataclass
class AssessmentResult:
    findings: list[Evidence] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)


class AssessmentRunner:
    def __init__(
        self,
        max_concurrency: int = 5,
        timeout_seconds: float = 15.0,
    ):
        if max_concurrency < 1 or timeout_seconds <= 0:
            raise ValueError("Invalid execution limits")
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.timeout_seconds = timeout_seconds

    async def _run_one(
        self, check: AssessmentCheck, target: str
    ) -> tuple[list[Evidence], CheckError | None]:
        async with self.semaphore:
            try:
                findings = await asyncio.wait_for(
                    check.execute(target),
                    timeout=self.timeout_seconds,
                )
                return findings, None
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                return [], CheckError(
                    check=check.name,
                    error_type="TimeoutError",
                    message="Assessment check exceeded its time limit",
                )
            except Exception as exc:
                return [], CheckError(
                    check=check.name,
                    error_type=type(exc).__name__,
                    message="Assessment check failed",
                )

    async def run(
        self,
        scope: AssessmentScope,
        checks: list[AssessmentCheck],
    ) -> AssessmentResult:
        scope.validate()

        result = AssessmentResult()
        tasks = [
            self._run_one(check, scope.target)
            for check in checks
        ]

        outcomes = await asyncio.gather(*tasks)

        for findings, error in outcomes:
            result.findings.extend(findings)
            if error is not None:
                result.errors.append(error)

        return result