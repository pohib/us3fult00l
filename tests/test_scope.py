from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from vre.core.scope import (
    ScopeAction,
    ScopeMode,
    ScopePolicy,
    ScopeRequest,
    ScopeRule,
    evaluate_scope,
)


ENGAGEMENT_ID = str(uuid4())
NOW = datetime.now(UTC)


def make_policy(**overrides: object) -> ScopePolicy:
    values: dict[str, object] = {
        "engagement_id": ENGAGEMENT_ID,
        "version": 1,
        "inclusions": (ScopeRule(kind="cidr", value="192.0.2.0/24"),),
        "permitted_actions": (ScopeAction.ACTIVE_SCANNING,),
        "valid_from": NOW - timedelta(minutes=5),
        "valid_until": NOW + timedelta(minutes=5),
        "authorization_reference": "ROE-2026-001",
        "authorizing_party": "Example Security Owner",
        "responsible_operator": "APTT Operator",
        "confirmed_at": NOW,
    }
    values.update(overrides)
    return ScopePolicy.model_validate(values)


def make_request(**overrides: object) -> ScopeRequest:
    values: dict[str, object] = {
        "engagement_id": ENGAGEMENT_ID,
        "target": "192.0.2.10",
        "action": ScopeAction.ACTIVE_SCANNING,
        "requested_at": NOW,
        "third_party": False,
    }
    values.update(overrides)
    return ScopeRequest.model_validate(values)


def test_scope_allows_target_inside_authorized_cidr() -> None:
    result = evaluate_scope(make_policy(), make_request())

    assert result.allowed is True
    assert result.policy_version == 1
    assert result.matched_rule == "cidr:192.0.2.0/24"


def test_scope_exclusions_take_precedence_over_inclusions() -> None:
    policy = make_policy(
        exclusions=(ScopeRule(kind="ip", value="192.0.2.10"),)
    )

    result = evaluate_scope(policy, make_request())

    assert result.allowed is False
    assert "exclusion" in result.reason


def test_scope_domain_rule_matches_subdomains_but_not_lookalikes() -> None:
    policy = make_policy(
        inclusions=(ScopeRule(kind="domain", value="example.org"),)
    )

    allowed = evaluate_scope(policy, make_request(target="api.example.org"))
    denied = evaluate_scope(policy, make_request(target="example.org.attacker.test"))

    assert allowed.allowed is True
    assert denied.allowed is False


def test_scope_supports_idn_and_url_port_constraints() -> None:
    policy = make_policy(
        inclusions=(
            ScopeRule(
            kind="domain",
            value="пример.рф",
            ports=(443,),
            protocols=("https",),
        ),
        )
    )

    allowed = evaluate_scope(
        policy,
        make_request(target="https://пример.рф/api", protocol="https"),
    )
    denied = evaluate_scope(
        policy,
        make_request(target="https://пример.рф/api", protocol="http"),
    )

    assert allowed.allowed is True
    assert denied.allowed is False


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"action": ScopeAction.EXPLOIT_EXECUTION}, "not permitted"),
        ({"target": "198.51.100.10"}, "does not match"),
        ({"engagement_id": str(uuid4())}, "different engagement"),
        ({"requested_at": NOW + timedelta(days=1)}, "time window"),
        ({"target": "-sV"}, "Invalid target"),
    ],
)
def test_scope_denies_policy_mismatches(
    overrides: dict[str, object], reason: str
) -> None:
    result = evaluate_scope(make_policy(), make_request(**overrides))

    assert result.allowed is False
    assert reason in result.reason


def test_explicit_scope_requires_at_least_one_inclusion() -> None:
    with pytest.raises(ValidationError, match="at least one inclusion"):
        make_policy(inclusions=())


def test_unrestricted_scope_requires_reason_and_separate_confirmation() -> None:
    with pytest.raises(ValidationError, match="recorded reason"):
        make_policy(mode=ScopeMode.UNRESTRICTED_TARGETS)

    policy = make_policy(
        mode=ScopeMode.UNRESTRICTED_TARGETS,
        unrestricted_reason="Written authorization covers the managed lab estate.",
        unrestricted_confirmed_at=datetime.now(UTC),
    )
    assert evaluate_scope(
        policy,
        make_request(target="198.51.100.20", third_party=False),
    ).allowed is True


def test_unrestricted_scope_blocks_unknown_or_third_party_targets() -> None:
    policy = make_policy(
        mode=ScopeMode.UNRESTRICTED_TARGETS,
        unrestricted_reason="Written authorization covers the managed lab estate.",
        unrestricted_confirmed_at=NOW,
    )

    unknown = evaluate_scope(policy, make_request(third_party=None))
    third_party = evaluate_scope(policy, make_request(third_party=True))

    assert unknown.allowed is False
    assert third_party.allowed is False


def test_scope_rule_rejects_invalid_ports_and_networks() -> None:
    with pytest.raises(ValidationError):
        ScopeRule(kind="ip", value="not-an-ip")
    with pytest.raises(ValidationError):
        ScopeRule(kind="cidr", value="192.0.2.1/99")
    with pytest.raises(ValidationError):
        ScopeRule(kind="hostname", value="example.org", ports=(70000,))



def test_scope_infers_protocol_from_absolute_url() -> None:
    policy = make_policy(
        inclusions=(
            ScopeRule(kind="domain", value="example.org", protocols=("https",)),
        )
    )

    result = evaluate_scope(
        policy,
        make_request(target="https://example.org/assessment"),
    )

    assert result.allowed is True


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        (
            {"target": "https://example.org:443/", "port": 8443},
            "conflicts with the URL authority",
        ),
        (
            {"target": "https://example.org/", "protocol": "http"},
            "conflicts with the URL scheme",
        ),
        (
            {"target": "https://user:secret@example.org/"},
            "Invalid target",
        ),
    ],
)
def test_scope_rejects_conflicting_or_credentialed_url_authority(
    overrides: dict[str, object], reason: str
) -> None:
    policy = make_policy(
        inclusions=(ScopeRule(kind="domain", value="example.org"),)
    )

    result = evaluate_scope(policy, make_request(**overrides))

    assert result.allowed is False
    assert reason in result.reason


def test_scope_rejects_unsupported_protocol_values() -> None:
    with pytest.raises(ValidationError, match="Unsupported scope protocol"):
        make_request(protocol="ssh")



def test_scope_denies_unknown_third_party_status_even_inside_inclusion() -> None:
    result = evaluate_scope(make_policy(), make_request(third_party=None))

    assert result.allowed is False
    assert "status is unknown" in result.reason



def test_scope_rejects_zero_port_in_url_authority() -> None:
    result = evaluate_scope(
        make_policy(),
        make_request(target="https://example.org:0/"),
    )

    assert result.allowed is False
    assert "port is outside the valid range" in result.reason
