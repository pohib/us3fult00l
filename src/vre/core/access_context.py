"""Post-access context records and conservative session-state transitions.

This model stores access metadata only. It must never contain passwords, tokens,
private keys, cookies, or other reusable authentication material.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

AccessMethod = Literal[
    "ssh", "rdp", "winrm", "smb", "http", "database", "kubernetes",
    "cloud_console", "local", "other",
]
AccessPrivilege = Literal[
    "unknown", "user", "administrator", "root", "service", "system",
]
AccessState = Literal[
    "observed", "validated", "expired", "revoked", "inconclusive",
]

_ALLOWED_ACCESS_TRANSITIONS: dict[AccessState, set[AccessState]] = {
    "observed": {"observed", "validated", "expired", "revoked", "inconclusive"},
    "validated": {"validated", "expired", "revoked", "inconclusive"},
    "expired": {"expired", "observed", "inconclusive"},
    "revoked": {"revoked", "observed", "inconclusive"},
    "inconclusive": {"inconclusive", "observed", "validated", "expired", "revoked"},
}


class AccessContextRecord(BaseModel):
    """Engagement-scoped record of an access context, not a live control channel."""

    model_config = ConfigDict(frozen=True)

    session_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    asset_id: str | None = Field(default=None, min_length=36, max_length=36)
    principal: str = Field(min_length=1, max_length=256)
    method: AccessMethod
    privilege: AccessPrivilege = "unknown"
    state: AccessState = "observed"
    source: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=256)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_verified_at: datetime | None = None
    evidence_record_ids: tuple[str, ...] = ()
    context: dict[str, object] = Field(default_factory=dict)

    @field_validator("principal", "source", "actor")
    @classmethod
    def validate_nonempty(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Access context identity, source and actor cannot be empty.")
        return normalized

    @field_validator("context")
    @classmethod
    def reject_secret_material(cls, value: dict[str, object]) -> dict[str, object]:
        forbidden = {
            "password", "passwd", "token", "access_token", "refresh_token",
            "secret", "private_key", "privatekey", "cookie", "authorization",
            "credential", "credentials",
        }

        def walk(item: object, path: str = "context") -> None:
            if isinstance(item, dict):
                for key, child in item.items():
                    normalized = str(key).casefold().replace("-", "_")
                    if normalized in forbidden or any(
                        marker in normalized for marker in ("password", "token", "secret")
                    ):
                        raise ValueError(
                            f"Reusable authentication material is forbidden at {path}.{key}."
                        )
                    walk(child, f"{path}.{key}")
            elif isinstance(item, list):
                for index, child in enumerate(item):
                    walk(child, f"{path}[{index}]")

        walk(value)
        return value


def validate_access_state_transition(
    current: AccessState, requested: AccessState
) -> AccessState:
    """Reject impossible lifecycle transitions; this does not establish access validity."""
    if requested not in _ALLOWED_ACCESS_TRANSITIONS[current]:
        raise ValueError(f"Invalid access context transition: {current} -> {requested}.")
    return requested
