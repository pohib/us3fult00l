"""Deterministic engagement scope policy evaluation.

This module is a pure Core policy primitive. It does not persist policy, create
audit events, resolve DNS, or authorize execution by itself; callers must enforce
its decision at queue time and again at the execution boundary.
"""
from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ScopeMode(StrEnum):
    EXPLICIT = "explicit"
    UNRESTRICTED_TARGETS = "unrestricted_targets"


class ScopeAction(StrEnum):
    PASSIVE_COLLECTION = "passive_collection"
    LOW_IMPACT_DISCOVERY = "low_impact_discovery"
    ACTIVE_SCANNING = "active_scanning"
    AUTHENTICATED_CHECKS = "authenticated_checks"
    DIAGNOSTIC_VALIDATION = "diagnostic_validation"
    EXPLOIT_EXECUTION = "exploit_execution"
    POST_ACCESS_RESEARCH = "post_access_research"
    PERSISTENCE_VALIDATION = "persistence_validation"
    LATERAL_MOVEMENT_VALIDATION = "lateral_movement_validation"
    CLEANUP = "cleanup"


class ScopeRule(BaseModel):
    """One target inclusion/exclusion rule with optional transport constraints."""

    model_config = ConfigDict(frozen=True)

    kind: str
    value: str = Field(min_length=1, max_length=2048)
    ports: tuple[int, ...] = ()
    protocols: tuple[str, ...] = ()

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str) -> str:
        if value not in {"ip", "cidr", "hostname", "domain"}:
            raise ValueError("Scope rule kind must be ip, cidr, hostname, or domain.")
        return value

    @field_validator("value")
    @classmethod
    def normalize_value(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or any(char in normalized for char in "\r\n\x00"):
            raise ValueError("Scope rule value is invalid.")
        return normalized

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if any(port < 1 or port > 65535 for port in value):
            raise ValueError("Scope ports must be between 1 and 65535.")
        return tuple(sorted(set(value)))

    @field_validator("protocols")
    @classmethod
    def normalize_protocols(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(sorted({item.lower() for item in value}))
        if any(
            item not in {"tcp", "udp", "sctp", "icmp", "http", "https"}
            for item in normalized
        ):
            raise ValueError("Unsupported scope protocol.")
        return normalized

    @model_validator(mode="after")
    def validate_rule_value(self) -> ScopeRule:
        if self.kind == "ip":
            object.__setattr__(self, "value", str(ipaddress.ip_address(self.value)))
        elif self.kind == "cidr":
            object.__setattr__(self, "value", str(ipaddress.ip_network(self.value, strict=False)))
        else:
            domain = self.value.rstrip(".").encode("idna").decode("ascii").lower()
            labels = domain.split(".")
            if (
                len(domain) > 253
                or any(not label or len(label) > 63 for label in labels)
                or any(
                    not (label[0].isalnum() and label[-1].isalnum())
                    or any(not (char.isalnum() or char == "-") for char in label)
                    for label in labels
                )
            ):
                raise ValueError("Scope hostname/domain is invalid.")
            object.__setattr__(self, "value", domain)
        return self


class ScopePolicy(BaseModel):
    """Versioned technical target/action/time policy snapshot."""

    model_config = ConfigDict(frozen=True)

    engagement_id: str = Field(min_length=36, max_length=36)
    version: int = Field(ge=1)
    mode: ScopeMode = ScopeMode.EXPLICIT
    inclusions: tuple[ScopeRule, ...] = ()
    exclusions: tuple[ScopeRule, ...] = ()
    permitted_actions: tuple[ScopeAction, ...] = ()
    valid_from: datetime
    valid_until: datetime
    unrestricted_reason: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_policy(self) -> ScopePolicy:
        for value in (self.valid_from, self.valid_until):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("Scope policy timestamps must be timezone-aware.")
        if self.valid_until <= self.valid_from:
            raise ValueError("Scope policy validity window is invalid.")
        if not self.permitted_actions:
            raise ValueError("At least one permitted action category is required.")
        if self.mode == ScopeMode.EXPLICIT and not self.inclusions:
            raise ValueError("Explicit scope requires at least one inclusion rule.")
        if self.mode == ScopeMode.UNRESTRICTED_TARGETS:
            if not self.unrestricted_reason or not self.unrestricted_reason.strip():
                raise ValueError("Unrestricted target scope requires a recorded reason.")
        return self


class ScopeRequest(BaseModel):
    engagement_id: str = Field(min_length=36, max_length=36)
    target: str = Field(min_length=1, max_length=2048)
    action: ScopeAction
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    third_party: bool | None = None

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if normalized not in {"tcp", "udp", "sctp", "icmp", "http", "https"}:
            raise ValueError("Unsupported scope protocol.")
        return normalized


class ScopeDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    allowed: bool
    engagement_id: str
    policy_version: int | None = None
    scope_mode: str = "scoped"
    target: str
    action: ScopeAction
    matched_rule: str | None = None
    reason: str
    decided_at: datetime


def _normalize_target(target: str) -> tuple[str, int | None, str | None]:
    raw = target.strip()
    if not raw or any(char in raw for char in "\r\n\x00,;"):
        raise ValueError("Scope target must be one IP address, hostname, or URL.")
    candidate = raw
    port: int | None = None
    scheme: str | None = None
    if "://" in raw:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if (
            scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError(
                "Only absolute HTTP(S) URLs without embedded credentials are supported."
            )
        candidate = parsed.hostname
        parsed_port = parsed.port
        port = parsed_port if parsed_port is not None else (443 if scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError("Target port is outside the valid range.")
    else:
        if "/" in raw:
            try:
                network = ipaddress.ip_network(raw, strict=False)
                return str(network), None, None
            except ValueError:
                pass
        try:
            address = ipaddress.ip_address(raw)
            return str(address), None, None
        except ValueError:
            pass
        if raw.count(":") == 1:
            host, possible_port = raw.rsplit(":", 1)
            if possible_port.isdigit():
                candidate = host
                port = int(possible_port)
                if not 1 <= port <= 65535:
                    raise ValueError("Target port is outside the valid range.")
    try:
        return str(ipaddress.ip_address(candidate)), port, scheme
    except ValueError:
        domain = candidate.rstrip(".").encode("idna").decode("ascii").lower()
        labels = domain.split(".")
        if (
            len(domain) > 253
            or any(not label or len(label) > 63 for label in labels)
            or any(
                not (label[0].isalnum() and label[-1].isalnum())
                or any(not (char.isalnum() or char == "-") for char in label)
                for label in labels
            )
        ):
            raise ValueError("Scope target is not a valid single hostname or IP address.") from None
        return domain, port, scheme


def _rule_matches(
    rule: ScopeRule, target: str, *, exclusion: bool = False
) -> bool:
    try:
        target_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        target_network = None
    if rule.kind in {"ip", "cidr"}:
        if rule.kind == "ip":
            prefix = 32 if ":" not in rule.value else 128
            rule_network = ipaddress.ip_network(f"{rule.value}/{prefix}")
        else:
            rule_network = ipaddress.ip_network(rule.value)
        if target_network is not None:
            if target_network.version != rule_network.version:
                return False
            if exclusion:
                return target_network.overlaps(rule_network)
            return target_network.subnet_of(rule_network)
        try:
            return ipaddress.ip_address(target) in rule_network
        except ValueError:
            return False
    if rule.kind == "hostname":
        return target == rule.value
    return target == rule.value or target.endswith("." + rule.value)


def evaluate_scope(policy: ScopePolicy, request: ScopeRequest) -> ScopeDecision:
    """Evaluate one action against a policy snapshot; deny by default."""
    decided_at = datetime.now(UTC)
    try:
        target, url_port, url_scheme = _normalize_target(request.target)
    except (ValueError, UnicodeError) as exc:
        return ScopeDecision(
            allowed=False,
            engagement_id=request.engagement_id,
            policy_version=policy.version,
            target=request.target,
            action=request.action,
            reason=f"Invalid target: {exc}",
            decided_at=decided_at,
        )

    def decision(allowed: bool, reason: str, matched: str | None = None) -> ScopeDecision:
        return ScopeDecision(
            allowed=allowed,
            engagement_id=request.engagement_id,
            policy_version=policy.version,
            target=target,
            action=request.action,
            matched_rule=matched,
            reason=reason,
            decided_at=decided_at,
        )

    if request.engagement_id != policy.engagement_id:
        return decision(False, "Policy belongs to a different engagement.")
    at = request.requested_at
    if at.tzinfo is None or at.utcoffset() is None:
        return decision(False, "Request timestamp must be timezone-aware.")
    if not policy.valid_from <= at <= policy.valid_until:
        return decision(False, "Request is outside the configured Scope time window.")
    if request.action not in policy.permitted_actions:
        return decision(False, "Action category is not permitted by this engagement.")
    if request.port is not None and url_port is not None and request.port != url_port:
        return decision(False, "Requested port conflicts with the URL authority.")
    if (
        request.protocol is not None
        and url_scheme is not None
        and request.protocol != url_scheme
    ):
        return decision(False, "Requested protocol conflicts with the URL scheme.")
    port = request.port if request.port is not None else url_port
    protocol = request.protocol or url_scheme
    try:
        target_network = ipaddress.ip_network(target, strict=False)
        is_network_target = target_network.prefixlen < target_network.max_prefixlen
    except ValueError:
        is_network_target = False
    if request.port is None and is_network_target and any(
        rule.ports for rule in (*policy.inclusions, *policy.exclusions)
    ):
        return decision(
            False,
            "CIDR target cannot be evaluated against port-specific Scope rules; "
            "use individual IP targets.",
        )

    matching_exclusion = next(
        (
            rule
            for rule in policy.exclusions
            if _rule_matches(rule, target, exclusion=True)
            and (not rule.ports or port in rule.ports)
            and (not rule.protocols or protocol in rule.protocols)
        ),
        None,
    )
    if matching_exclusion is not None:
        return decision(
            False,
            "Target matches an explicit exclusion.",
            f"{matching_exclusion.kind}:{matching_exclusion.value}",
        )

    if policy.mode == ScopeMode.UNRESTRICTED_TARGETS:
        return decision(
            True,
            "Unrestricted target scope is explicitly enabled; action and time policy matched.",
        )

    matching_inclusion = next(
        (
            rule
            for rule in policy.inclusions
            if _rule_matches(rule, target)
            and (not rule.ports or port in rule.ports)
            and (not rule.protocols or protocol in rule.protocols)
        ),
        None,
    )
    if matching_inclusion is None:
        return decision(False, "Target does not match an inclusion rule.")
    return decision(
        True,
        "Target, action, and time window are permitted.",
        f"{matching_inclusion.kind}:{matching_inclusion.value}",
    )


def evaluate_unscoped_scope(request: ScopeRequest) -> ScopeDecision:
    """Evaluate only the explicit absence of a Scope target boundary.

    This is not authorization: it means only that no Scope allowlist is being
    applied. Target syntax and request consistency are still validated.
    """
    decided_at = datetime.now(UTC)
    try:
        target, url_port, url_scheme = _normalize_target(request.target)
    except (ValueError, UnicodeError) as exc:
        return ScopeDecision(
            allowed=False,
            engagement_id=request.engagement_id,
            policy_version=None,
            scope_mode="unscoped",
            target=request.target,
            action=request.action,
            reason=f"Invalid target: {exc}",
            decided_at=decided_at,
        )
    if request.requested_at.tzinfo is None or request.requested_at.utcoffset() is None:
        allowed = False
        reason = "Request timestamp must be timezone-aware."
    elif request.port is not None and url_port is not None and request.port != url_port:
        allowed = False
        reason = "Requested port conflicts with the URL authority."
    elif (
        request.protocol is not None
        and url_scheme is not None
        and request.protocol != url_scheme
    ):
        allowed = False
        reason = "Requested protocol conflicts with the URL scheme."
    else:
        allowed = True
        reason = (
            "Unscoped mode: no Scope target allowlist is applied. "
            "This decision does not establish legal authorization or override "
            "independent action permissions, approvals, or execution controls."
        )
    return ScopeDecision(
        allowed=allowed,
        engagement_id=request.engagement_id,
        policy_version=None,
        scope_mode="unscoped",
        target=target,
        action=request.action,
        reason=reason,
        decided_at=decided_at,
    )
