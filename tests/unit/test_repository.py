from core.intelligence.assets import Asset, AssetType
from database.repository import Repository


def test_asset_persistence(tmp_path):
    repo = Repository(tmp_path / "test.db")
    asset = Asset(type=AssetType.DOMAIN, value="example.com")
    repo.upsert_asset(asset)

    saved = repo.list_assets()
    assert len(saved) == 1
    assert saved[0]["value"] == "example.com"


def test_audit_chain_verification(tmp_path):
    repo = Repository(tmp_path / "audit.db")
    repo.append_audit_event("assessment.started", {"target": "example.com"})
    repo.append_audit_event("assessment.completed", {"findings": 0})
    assert repo.verify_audit_chain()