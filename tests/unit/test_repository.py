from __future__ import annotations

import sqlite3

from core.evidence.models import Evidence, Severity
from core.intelligence.assets import Asset, AssetType
from core.intelligence.correlation import AssetRelationship
from database.repository import Repository


def test_asset_persistence(tmp_path):
    repo = Repository(tmp_path / "test.db")
    asset = Asset(type=AssetType.DOMAIN, value="example.com")
    repo.upsert_asset(asset)

    saved = repo.list_assets()
    assert len(saved) == 1
    assert saved[0]["value"] == "example.com"
    assert saved[0]["id"] == asset.id


def test_asset_upsert_keeps_highest_confidence_and_merges_attributes(tmp_path):
    repo = Repository(tmp_path / "assets.db")
    repo.upsert_asset(
        Asset(type=AssetType.DOMAIN, value="example.com", confidence=0.7,
              attributes={"first_seen": "dns"})
    )
    repo.upsert_asset(
        Asset(type=AssetType.DOMAIN, value="example.com", confidence=0.4,
              attributes={"source_hint": "rdap"})
    )

    saved = repo.list_assets()
    assert len(saved) == 1
    assert saved[0]["confidence"] == 0.7
    assert saved[0]["attributes"] == {
        "first_seen": "dns",
        "source_hint": "rdap",
    }


def test_evidence_and_relationship_persistence(tmp_path):
    repo = Repository(tmp_path / "relationships.db")
    repo.create_assessment("assessment-1", "example.com")
    source = Asset(type=AssetType.DOMAIN, value="example.com")
    target = Asset(type=AssetType.IPV4, value="8.8.8.8")
    repo.upsert_asset(source)
    repo.upsert_asset(target)
    evidence = Evidence(
        id="evidence-1",
        category="asset.resolves_to",
        title="Domain resolves to IP",
        description="A DNS record associates the domain with the IP.",
        target="example.com",
        source="dns_enrichment",
        severity=Severity.INFO,
        confidence=0.95,
        metadata={
            "asset_id": source.id,
            "related_asset_ids": [target.id],
        },
    )
    repo.add_evidence(evidence, "assessment-1")
    repo.add_relationship(
        AssetRelationship(
            source_asset_id=source.id,
            target_asset_id=target.id,
            relationship="asset.resolves_to",
            evidence_id=evidence.id,
            confidence=0.95,
        )
    )

    stored_evidence = repo.list_evidence("assessment-1")
    stored_relationships = repo.list_relationships()
    assert len(stored_evidence) == 1
    assert stored_evidence[0]["id"] == evidence.id
    assert len(stored_relationships) == 1
    assert stored_relationships[0]["source_asset_id"] == source.id


def test_assessment_status_persists(tmp_path):
    repo = Repository(tmp_path / "status.db")
    repo.create_assessment("assessment-2", "example.com")
    repo.finish_assessment("assessment-2", "completed")

    with repo.connect() as db:
        row = db.execute(
            "SELECT status,completed_at FROM assessments WHERE id=?",
            ("assessment-2",),
        ).fetchone()
    assert row["status"] == "completed"
    assert row["completed_at"] is not None


def test_audit_chain_verification(tmp_path):
    repo = Repository(tmp_path / "audit.db")
    repo.append_audit_event("assessment.started", {"target": "example.com"})
    repo.append_audit_event("assessment.completed", {"findings": 0})
    assert repo.verify_audit_chain()


def test_audit_chain_detects_tampering(tmp_path):
    repo = Repository(tmp_path / "audit-tamper.db")
    repo.append_audit_event("assessment.started", {"target": "example.com"})

    with repo.connect() as db:
        db.execute(
            "UPDATE audit_events SET payload=? WHERE id=1",
            ('{"target":"changed.example"}',),
        )

    assert not repo.verify_audit_chain()


def test_foreign_keys_reject_orphan_relationships(tmp_path):
    repo = Repository(tmp_path / "foreign-keys.db")
    try:
        with repo.connect() as db:
            db.execute(
                """INSERT INTO relationships
                (source_asset_id,target_asset_id,relationship,evidence_id,confidence,created_at)
                VALUES (?,?,?,?,?,?)""",
                ("missing-a", "missing-b", "related", "missing-evidence", 0.5, "now"),
            )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("Orphan relationship was accepted")
