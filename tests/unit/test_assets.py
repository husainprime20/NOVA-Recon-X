import pytest

from core.intelligence.assets import Asset, AssetType


def test_domain_normalization():
    asset = Asset(type=AssetType.DOMAIN, value="Example.COM.")
    assert asset.value == "example.com"


def test_ip_normalization():
    asset = Asset(type=AssetType.IPV4, value="192.0.2.1")
    assert asset.value == "192.0.2.1"


def test_wrong_ip_type_rejected():
    with pytest.raises(ValueError):
        Asset(type=AssetType.IPV4, value="2001:db8::1")


def test_asset_id_is_deterministic():
    first = Asset(type=AssetType.DOMAIN, value="example.com")
    second = Asset(type=AssetType.DOMAIN, value="EXAMPLE.COM")
    assert first.id == second.id