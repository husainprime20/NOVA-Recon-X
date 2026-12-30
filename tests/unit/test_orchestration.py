import pytest

from core.orchestration.runner import AssessmentRunner
from core.orchestration.scope import AssessmentScope


class DemoCheck:
    name = "demo"

    async def execute(self, target):
        return []


@pytest.mark.asyncio
async def test_unauthorized_scope_is_rejected():
    runner = AssessmentRunner()
    scope = AssessmentScope(
        target="example.com",
        authorized=False,
        owner_or_reference="",
    )

    with pytest.raises(PermissionError):
        await runner.run(scope, [DemoCheck()])


@pytest.mark.asyncio
async def test_authorized_scope_runs():
    runner = AssessmentRunner()
    scope = AssessmentScope(
        target="example.com",
        authorized=True,
        owner_or_reference="local-test",
    )

    result = await runner.run(scope, [DemoCheck()])
    assert result.findings == []
    assert result.errors == []