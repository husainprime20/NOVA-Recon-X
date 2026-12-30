import sqlite3

import pytest
from fastapi.testclient import TestClient

from api.main import app


class FakeRepository:
    def __init__(self, database_path):
        self.database_path = database_path

        with self.connect() as db:
            db.execute(
                """CREATE TABLE assessments (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )

    def connect(self):
        db = sqlite3.connect(self.database_path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def list_evidence(self, assessment_id=None):
        return []


class FakeEngine:
    def __init__(self, database_path):
        self.repository = FakeRepository(database_path)

    async def run(self, scope):
        return {
            "assessment_id": "test-assessment",
            "target": scope.target,
            "status": "completed",
            "finding_count": 0,
        }


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("NOVA_API_KEY", "test-secret-key")

    previous_engine = app.state.engine
    app.state.engine = FakeEngine(tmp_path / "test.db")

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.state.engine = previous_engine


def test_health_is_public(client):
    response = client.get("/api/health")
    assert response.status_code == 200


def test_health_version_matches_api(client):
    response = client.get("/api/health")
    assert response.json()["version"] == app.version


def test_assessment_rejects_missing_key(client):
    response = client.post(
        "/api/assessments",
        json={
            "target": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "owner-approval",
        },
    )
    assert response.status_code == 401


def test_assessment_rejects_wrong_key(client):
    response = client.post(
        "/api/assessments",
        headers={"X-NOVA-API-Key": "wrong-key"},
        json={
            "target": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "owner-approval",
        },
    )
    assert response.status_code == 401


def test_assessment_accepts_valid_key(client):
    response = client.post(
        "/api/assessments",
        headers={"X-NOVA-API-Key": "test-secret-key"},
        json={
            "target": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "owner-approval",
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "completed"


def test_assessment_requires_explicit_confirmation(client):
    response = client.post(
        "/api/assessments",
        headers={"X-NOVA-API-Key": "test-secret-key"},
        json={
            "target": "example.com",
            "authorization_confirmed": False,
            "authorization_reference": "owner-approval",
        },
    )
    assert response.status_code == 422


def test_assessment_rejects_extra_fields(client):
    response = client.post(
        "/api/assessments",
        headers={"X-NOVA-API-Key": "test-secret-key"},
        json={
            "target": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "owner-approval",
            "unexpected": "value",
        },
    )
    assert response.status_code == 422


def test_missing_server_key_fails_closed(client, monkeypatch):
    monkeypatch.delenv("NOVA_API_KEY")

    response = client.get(
        "/api/assessments/test-assessment",
        headers={"X-NOVA-API-Key": "test-secret-key"},
    )
    assert response.status_code == 503


def test_unknown_assessment_returns_404(client):
    response = client.get(
        "/api/assessments/not-found",
        headers={"X-NOVA-API-Key": "test-secret-key"},
    )
    assert response.status_code == 404
