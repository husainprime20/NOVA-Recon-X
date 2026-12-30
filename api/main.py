from __future__ import annotations

import hmac
import logging
import os
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field

from core.engine.health import get_engine_status
from core.evidence.models import Evidence
from core.orchestration.scope import AssessmentScope
from core.orchestration.unified import UnifiedAssessmentEngine
from core.risk.advanced import assess_risk

logger = logging.getLogger("nova.api")

app = FastAPI(
    title="NOVA Recon X API",
    version="0.2.0",
    docs_url="/api/docs",
    redoc_url=None,
)

app.state.engine = UnifiedAssessmentEngine()

api_key_header = APIKeyHeader(
    name="X-NOVA-API-Key",
    auto_error=False,
)


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=253)
    authorization_confirmed: Literal[True]
    authorization_reference: str = Field(min_length=3, max_length=200)


def require_api_key(
    supplied_key: str | None = Depends(api_key_header),
) -> None:
    expected_key = os.environ.get("NOVA_API_KEY", "")

    if not expected_key:
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured.",
        )

    if not supplied_key or not hmac.compare_digest(
        supplied_key,
        expected_key,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def get_engine(request: Request) -> UnifiedAssessmentEngine:
    return request.app.state.engine


@app.get("/api/health")
async def health():
    status = get_engine_status()
    return {
        "application": status.name,
        "version": app.version,
        "status": status.status,
    }


@app.post("/api/assessments")
async def create_assessment(
    payload: AssessmentRequest,
    _: None = Depends(require_api_key),
    engine: UnifiedAssessmentEngine = Depends(get_engine),
):
    scope = AssessmentScope(
        target=payload.target,
        authorized=True,
        owner_or_reference=payload.authorization_reference,
    )

    try:
        return await engine.run(scope)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Assessment execution failed")
        raise HTTPException(
            status_code=500,
            detail="Assessment execution failed. Check server logs.",
        ) from exc


@app.get("/api/assessments/{assessment_id}")
async def get_assessment(
    assessment_id: str,
    _: None = Depends(require_api_key),
    engine: UnifiedAssessmentEngine = Depends(get_engine),
):
    repository = engine.repository

    with repository.connect() as db:
        row = db.execute(
            "SELECT id,target,status,created_at "
            "FROM assessments WHERE id=?",
            (assessment_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Assessment not found.",
        )

    stored = repository.list_evidence(assessment_id)
    findings = [
        Evidence.model_validate_json(item["payload"])
        for item in stored
    ]
    risk = assess_risk(findings)

    return {
        "assessment_id": row["id"],
        "target": row["target"],
        "status": row["status"],
        "created_at": row["created_at"],
        "finding_count": len(findings),
        "risk": risk.model_dump(),
        "findings": [
            item.model_dump(mode="json") for item in findings
        ],
    }
