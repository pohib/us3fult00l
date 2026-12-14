from __future__ import annotations

import uuid

import pytest

from vre.core.assets import (
    AssetRelationshipRecord,
    AssetType,
    normalize_asset_value,
)


@pytest.mark.parametrize(
    ("asset_type", "value", "expected"),
    [
        ("ip_address", "192.0.2.10", "192.0.2.10"),
        ("ip_address", "2001:0db8::1", "2001:db8::1"),
        ("network", "192.0.2.10/24", "192.0.2.0/24"),
        ("hostname", "WWW.Example.Test.", "www.example.test"),
        ("domain", "Example.Test", "example.test"),
        ("url", "HTTPS://Example.Test:443/login#fragment",
         "https://example.test/login"),
        ("network_service", "tcp://192.0.2.10:443", "tcp://192.0.2.10:443"),
    ],
)
def test_asset_identity_normalization(asset_type: AssetType, value: str, expected: str) -> None:
    assert normalize_asset_value(asset_type, value) == expected


@pytest.mark.parametrize(
    ("asset_type", "value"),
    [
        ("ip_address", "not-an-ip"),
        ("network", "192.0.2.1/99"),
        ("hostname", "bad..example.test"),
        ("url", "file:///etc/passwd"),
        ("url", "https://user:password@example.test/"),
    ],
)
def test_asset_identity_rejects_invalid_values(asset_type: AssetType, value: str) -> None:
    with pytest.raises(ValueError):
        normalize_asset_value(asset_type, value)


def test_asset_identity_rejects_unknown_type() -> None:
    with pytest.raises(ValueError, match="Unsupported asset type"):
        normalize_asset_value("unknown", "example.test")  # type: ignore[arg-type]


def test_dns_resolution_relationship_is_a_supported_asset_relation() -> None:
    engagement_id, source_id, target_id = (str(uuid.uuid4()) for _ in range(3))
    relation = AssetRelationshipRecord(
        engagement_id=engagement_id,
        source_asset_id=source_id,
        target_asset_id=target_id,
        relationship_type="resolves_to",
        source="dnsx",
        source_ref="task-artifact://dnsx/output.jsonl",
        confidence="unverified",
        evidence={"record_type": "A", "address": "192.0.2.44", "inference": False},
    )
    assert relation.relationship_type == "resolves_to"
