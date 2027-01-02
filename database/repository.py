from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.evidence.models import Evidence
from core.intelligence.assets import Asset
from core.intelligence.correlation import AssetRelationship


_GENESIS_HASH = "0" * 64
_SCHEMA = Path(__file__).with_name("schema.sql")


class _ClosingConnection(sqlite3.Connection):
    """SQLite connection that commits/rolls back and closes on context exit."""

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class Repository:
    """SQLite persistence for NOVA assessments, assets, evidence and audit events.

    Database files contain user assessment data and are never deleted or reset by
    initialize(). Schema creation is additive and safe to call repeatedly.
    """

    def __init__(self, database_path: str | Path | None = None) -> None:
        configured = database_path if database_path is not None else os.getenv(
            "NOVA_DB_PATH", "database/nova.db"
        )
        self.database_path = Path(configured).expanduser()
        if str(self.database_path) != ":memory:":
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        path = str(self.database_path)
        db = sqlite3.connect(path, timeout=10.0, factory=_ClosingConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 10000")
        if path != ":memory:":
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = NORMAL")
        return db

    def initialize(self) -> None:
        schema = _SCHEMA.read_text(encoding="utf-8")
        with self.connect() as db:
            db.executescript(schema)

    def create_assessment(self, assessment_id: str, target: str) -> None:
        if not assessment_id or not target:
            raise ValueError("Assessment ID and target are required")
        with self.connect() as db:
            db.execute(
                "INSERT INTO assessments (id,target,status,created_at) VALUES (?,?,?,?)",
                (assessment_id, target, "running", _utc_now()),
            )

    def finish_assessment(self, assessment_id: str, status: str) -> None:
        if status not in {"completed", "partial", "failed", "cancelled"}:
            raise ValueError("Invalid terminal assessment status")
        with self.connect() as db:
            cursor = db.execute(
                "UPDATE assessments SET status=?, completed_at=? WHERE id=?",
                (status, _utc_now(), assessment_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Assessment does not exist")

    def upsert_asset(self, asset: Asset) -> None:
        now = _utc_now()
        attributes = _canonical_json(asset.attributes)
        with self.connect() as db:
            existing = db.execute(
                "SELECT confidence,attributes FROM assets WHERE id=?", (asset.id,)
            ).fetchone()
            if existing is None:
                db.execute(
                    """INSERT INTO assets
                    (id,type,value,source,confidence,attributes,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?)""",
                    (asset.id, asset.type.value, asset.value, asset.source,
                     asset.confidence, attributes, now, now),
                )
            else:
                merged = json.loads(existing["attributes"] or "{}")
                merged.update(asset.attributes)
                confidence = max(float(existing["confidence"]), asset.confidence)
                db.execute(
                    """UPDATE assets SET source=?,confidence=?,attributes=?,updated_at=?
                    WHERE id=?""",
                    (asset.source, confidence, _canonical_json(merged), now, asset.id),
                )

    def list_assets(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT id,type,value,source,confidence,attributes,created_at,updated_at
                FROM assets ORDER BY created_at,id"""
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["attributes"] = json.loads(item["attributes"] or "{}")
            result.append(item)
        return result

    def add_evidence(self, evidence: Evidence, assessment_id: str) -> None:
        payload = evidence.model_dump_json()
        observed_at = evidence.observed_at.isoformat()
        with self.connect() as db:
            db.execute(
                """INSERT INTO evidence
                (id,assessment_id,category,severity,target,source,payload,observed_at)
                VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                    assessment_id=excluded.assessment_id,
                    category=excluded.category,
                    severity=excluded.severity,
                    target=excluded.target,
                    source=excluded.source,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at""",
                (evidence.id, assessment_id, evidence.category, evidence.severity.value,
                 evidence.target, evidence.source, payload, observed_at),
            )

    def list_evidence(self, assessment_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as db:
            if assessment_id is None:
                rows = db.execute(
                    "SELECT * FROM evidence ORDER BY observed_at,id"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM evidence WHERE assessment_id=? ORDER BY observed_at,id",
                    (assessment_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def add_relationship(self, relationship: AssetRelationship) -> None:
        with self.connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO relationships
                (source_asset_id,target_asset_id,relationship,evidence_id,confidence,created_at)
                VALUES (?,?,?,?,?,?)""",
                (relationship.source_asset_id, relationship.target_asset_id,
                 relationship.relationship, relationship.evidence_id,
                 relationship.confidence, _utc_now()),
            )

    def list_relationships(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT source_asset_id,target_asset_id,relationship,evidence_id,
                confidence,created_at FROM relationships
                ORDER BY created_at,source_asset_id,target_asset_id"""
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _audit_hash(
        event_type: str, payload: str, timestamp: str, previous_hash: str
    ) -> str:
        material = "\n".join((previous_hash, timestamp, event_type, payload))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def append_audit_event(self, event_type: str, details: dict[str, Any]) -> str:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("Audit event type is required")
        payload = _canonical_json(details)
        timestamp = _utc_now()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hash = str(previous["event_hash"]) if previous else _GENESIS_HASH
            event_hash = self._audit_hash(event_type, payload, timestamp, previous_hash)
            db.execute(
                """INSERT INTO audit_events
                (event_type,payload,timestamp,previous_hash,event_hash)
                VALUES (?,?,?,?,?)""",
                (event_type, payload, timestamp, previous_hash, event_hash),
            )
        return event_hash

    def verify_audit_chain(self) -> bool:
        with self.connect() as db:
            rows = db.execute(
                """SELECT event_type,payload,timestamp,previous_hash,event_hash
                FROM audit_events ORDER BY id"""
            ).fetchall()
        previous_hash = _GENESIS_HASH
        for row in rows:
            if row["previous_hash"] != previous_hash:
                return False
            expected = self._audit_hash(
                row["event_type"], row["payload"], row["timestamp"], previous_hash
            )
            if not hmac.compare_digest(expected, row["event_hash"]):
                return False
            previous_hash = row["event_hash"]
        return True
