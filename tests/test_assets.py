from __future__ import annotations

import pytest

from vre.core.assets import AssetType, normalize_asset_value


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
