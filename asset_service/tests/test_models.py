"""Unit tests of the Asset model and the validators it uses (no HTTP)."""
import pytest

from common.errors import ValidationError
from asset_service.models import Asset, check_owner_id

BASE = dict(asset_name="Core DB", asset_type="database", ip_address="192.168.1.10",
            department="Finance", owner_id=1, criticality_level="critical")


def build(**overrides):
    return Asset(**{**BASE, **overrides})


def test_valid_asset_is_normalised():
    asset = build(asset_name="  Core DB  ", operating_system="   ", location=" Rack 4 ")
    assert asset.asset_name == "Core DB"
    assert asset.asset_type == "Database"
    assert asset.criticality_level == "Critical"
    assert asset.operating_system is None        # blank optional field becomes NULL
    assert asset.location == "Rack 4"
    assert asset.status == "Active"


@pytest.mark.parametrize("field,value,message", [
    ("asset_name", "", "asset_name is required"),
    ("asset_name", 42, "asset_name must be text"),
    ("asset_type", "Printer", "asset_type must be one of"),
    ("ip_address", "10.0.0", "not a valid IP address"),
    ("ip_address", "10.0.0.256", "not a valid IP address"),
    ("department", None, "department is required"),
    ("criticality_level", "urgent", "criticality_level must be one of"),
    ("status", "Gone", "status must be one of"),
    ("owner_id", "abc", "owner_id must be a positive whole number"),
    ("owner_id", 1.5, "owner_id must be a positive whole number"),
    ("owner_id", [1], "owner_id must be a positive whole number"),
])
def test_invalid_values_raise_validation_error(field, value, message):
    with pytest.raises(ValidationError, match=message):
        build(**{field: value})


@pytest.mark.parametrize("value,expected", [(1, 1), ("7", 7), (250, 250)])
def test_check_owner_id_accepts_whole_numbers(value, expected):
    assert check_owner_id(value) == expected


@pytest.mark.parametrize("value", [0, -1, True, False, None, "0", "-5", " 12", "1e3"])
def test_check_owner_id_rejects_everything_else(value):
    with pytest.raises(ValidationError):
        check_owner_id(value)


def test_validation_error_carries_status_400():
    with pytest.raises(ValidationError) as caught:
        build(asset_type="x")
    assert caught.value.status_code == 400
