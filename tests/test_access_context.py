from __future__ import annotations

from uuid import uuid4

import pytest

from vre.core.access_context import (
    AccessContextRecord,
    validate_access_state_transition,
)


def test_access_context_records_metadata_without_reusable_credentials() -> None:
    record = AccessContextRecord(
        engagement_id=str(uuid4()),
        asset_id=str(uuid4()),
        principal="DOMAIN\\analyst",
        method="winrm",
        privilege="administrator",
        source="operator_observation",
        actor="operator",
        context={"authentication": "password-based", "port": 5986},
    )

    assert record.state == "observed"
    assert record.privilege == "administrator"
    assert record.context["port"] == 5986


@pytest.mark.parametrize(
    "context",
    [
        {"password": "do-not-store"},
        {"access_token": "do-not-store"},
        {"connection": {"private_key": "do-not-store"}},
        {"headers": [{"authorization": "Bearer do-not-store"}]},
    ],
)
def test_access_context_rejects_reusable_authentication_material(
    context: dict[str, object],
) -> None:
    with pytest.raises(ValueError, match="Reusable authentication material"):
        AccessContextRecord(
            engagement_id=str(uuid4()),
            principal="operator",
            method="ssh",
            source="operator_observation",
            actor="operator",
            context=context,
        )


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        ("observed", "validated"),
        ("validated", "expired"),
        ("expired", "observed"),
        ("revoked", "observed"),
        ("inconclusive", "validated"),
    ],
)
def test_access_context_allows_explicit_lifecycle_transitions(
    current: str, requested: str
) -> None:
    assert validate_access_state_transition(current, requested) == requested


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        ("validated", "observed"),
        ("revoked", "validated"),
        ("expired", "validated"),
    ],
)
def test_access_context_rejects_unsupported_lifecycle_transitions(
    current: str, requested: str
) -> None:
    with pytest.raises(ValueError, match="Invalid access context transition"):
        validate_access_state_transition(current, requested)
