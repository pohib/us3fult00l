"""PostgreSQL-backed execution-time Scope Gate for tool adapters."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from vre.core.scope import ScopeAction, ScopeDecision, ScopeRequest
from vre.tools.adapter import (
    ExecutionContext,
    ExecutionDenied,
    ExecutionPermit,
)


class PersistentScopeExecutionGate:
    """Revalidate a previously approved decision against the latest policy.

    The caller must first create and present an allowed preflight decision.
    This gate verifies that decision's engagement, target, action and request
    attributes, then records a second decision against the current persisted
    policy immediately before process creation. A changed/expired policy or a
    closed engagement therefore fails closed.
    """

    def __init__(
        self,
        *,
        actor: str,
        permit_lifetime: timedelta = timedelta(seconds=15),
    ) -> None:
        normalized_actor = actor.strip()
        if not normalized_actor or len(normalized_actor) > 256:
            raise ValueError("Scope gate actor must contain 1 to 256 characters.")
        if permit_lifetime <= timedelta(0) or permit_lifetime > timedelta(minutes=1):
            raise ValueError("Scope permit lifetime must be between 0 and 60 seconds.")
        self._actor = normalized_actor
        self._permit_lifetime = permit_lifetime

    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        """Perform blocking PostgreSQL checks off the event loop."""
        return await asyncio.to_thread(self._authorize_sync, context)

    def _authorize_sync(self, context: ExecutionContext) -> ExecutionPermit:
        # Import lazily to keep the Core policy module independent of storage.
        from vre.storage import get_engagement, get_scope_decision, record_scope_decision

        try:
            requested_action = ScopeAction(context.action)
        except ValueError as exc:
            raise ExecutionDenied(
                f"Unsupported scope action: {context.action!r}."
            ) from exc

        try:
            prior = get_scope_decision(
                context.engagement_id, context.scope_decision_id
            )
            if prior is None:
                raise ExecutionDenied("No persisted preflight scope decision was found.")

            engagement = get_engagement(context.engagement_id)
            if engagement is None or engagement.status != "active":
                raise ExecutionDenied("Execution engagement is missing or inactive.")
            prior_request: ScopeRequest = prior["request"]
            prior_decision: ScopeDecision = prior["decision"]
            if prior_decision.scope_mode != engagement.scope_mode:
                raise ExecutionDenied(
                    "Engagement Scope mode changed after the task preflight decision."
                )
            if prior.get("scope_mode") != engagement.scope_mode:
                raise ExecutionDenied("Persisted Scope decision mode metadata is inconsistent.")
            if not prior_decision.allowed:
                raise ExecutionDenied("The preflight scope decision was denied.")
            if (
                prior_decision.decision_id != context.scope_decision_id
                or prior_decision.engagement_id != context.engagement_id
                or prior_decision.action != prior_request.action
                or prior_decision.policy_version != prior.get("policy_version")
            ):
                raise ExecutionDenied(
                    "Persisted preflight decision metadata is inconsistent."
                )
            if prior.get("task_id") is not None and prior["task_id"] != context.task_id:
                raise ExecutionDenied(
                    "Execution task does not match the preflight decision task."
                )

            expected = (
                context.engagement_id,
                context.target,
                requested_action,
                context.port,
                context.protocol,
                context.third_party,
            )
            actual = (
                prior_request.engagement_id,
                prior_request.target,
                prior_request.action,
                prior_request.port,
                prior_request.protocol,
                prior_request.third_party,
            )
            if actual != expected:
                raise ExecutionDenied(
                    "Execution context does not match the persisted preflight decision."
                )

            # record_scope_decision loads and evaluates the newest policy while
            # holding the engagement row lock, and persists the fresh decision.
            fresh_request = prior_request.model_copy(
                update={"requested_at": datetime.now(UTC)}
            )
            fresh_decision = record_scope_decision(
                fresh_request,
                created_by=self._actor,
                task_id=context.task_id,
            )
            if not fresh_decision.allowed:
                raise ExecutionDenied(
                    "Execution-time Scope revalidation denied the action: "
                    + fresh_decision.reason
                )
        except ExecutionDenied:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            raise ExecutionDenied(
                f"Execution-time Scope validation failed closed: {exc}"
            ) from exc

        return ExecutionPermit(
            # Keep the caller's preflight decision reference for the executor's
            # correlation check; the fresh decision is independently audited.
            scope_decision_id=context.scope_decision_id,
            expires_at=datetime.now(UTC) + self._permit_lifetime,
            scope_mode=fresh_decision.scope_mode,
            policy_version=fresh_decision.policy_version,
        )
