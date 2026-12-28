"""PostgreSQL-backed background worker for bounded tool execution."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from vre.core.models import ResearchReport, ServiceResearch
from vre.core.scope import ScopeAction
from vre.core.tasks import TaskAction, TaskRecord, TaskStatus
from vre.follow_up import generate_follow_up_recommendations
from vre.input.nuclei import parse_nuclei_json
from vre.poc_engine import (
    claim_poc_execution_process,
    get_poc,
    get_poc_execution_attempt_for_task,
    get_poc_revision,
    PocOutputStreamRedactor,
    record_poc_execution_result,
)
from vre.poc_runtime import classify_poc_process_result, execute_poc_source_async
from vre.research import research_components, research_cves, research_services
from vre.storage import (
    add_asset_observation,
    add_asset_relationship,
    claim_next_task,
    get_recommendation_statuses,
    get_scope_decision,
    get_task,
    heartbeat_task_lease,
    record_task_output_chunk,
    recover_expired_task_leases,
    save_report,
    transition_task_record,
)
from vre.storage import save_task_artifact as _save_task_artifact
from vre.tools.adapter import ExecutionError, ExecutionLimits
from vre.tools.dnsx_execution import DnsxExecutionService
from vre.tools.execution import ExecutionDenied, NmapExecutionService
from vre.tools.httpx_execution import HttpxExecutionService
from vre.tools.nuclei_execution import NucleiExecutionService
from vre.tools.registry import EXECUTABLE_WORKER_TOOL_IDS
from vre.tools.scope_gate import PersistentScopeExecutionGate
from vre.tools.subfinder_execution import SubfinderExecutionService

_LOGGER = logging.getLogger(__name__)

# PoC execution is a first-class Task adapter, not a scanner-tool registry entry.
SUPPORTED_WORKER_TASK_TOOL_IDS = (*EXECUTABLE_WORKER_TOOL_IDS, "poc_operator")


def save_task_artifact(
    task_id: str, *, expected_attempt: int, allow_expired_lease: bool = False,
    **kwargs: Any,
) -> dict[str, object]:
    """Persist output for an active lease or its exact recovered attempt."""
    kwargs["expected_attempt"] = expected_attempt
    kwargs["require_active_lease"] = not allow_expired_lease
    kwargs["allow_expired_lease"] = allow_expired_lease
    return _save_task_artifact(task_id, **kwargs)


@dataclass(frozen=True)
class WorkerConfig:
    """Bounded worker polling, concurrency, and lease settings."""

    worker_id: str
    poll_interval_seconds: float = 1.0
    lease_seconds: int = 60
    max_concurrency: int = 1

    def __post_init__(self) -> None:
        if not self.worker_id.strip() or len(self.worker_id) > 128:
            raise ValueError("Worker ID must contain 1 to 128 characters.")
        if not 0.1 <= self.poll_interval_seconds <= 60:
            raise ValueError("Worker poll interval must be between 0.1 and 60 seconds.")
        if not 5 <= self.lease_seconds <= 3600:
            raise ValueError("Worker lease must be between 5 and 3600 seconds.")
        if not 1 <= self.max_concurrency <= 16:
            raise ValueError("Worker concurrency must be between 1 and 16.")


class WorkerExecutionError(RuntimeError):
    """Raised when a claimed task cannot be executed by this worker."""


class TaskWorker:
    """Claim, execute, persist, and finalize supported background tasks.

    This worker supports Nmap discovery/service detection, Subfinder passive
    subdomain collection, dnsx DNS inventory, HTTPX service discovery, and bounded
    Nuclei scanning, and explicitly acknowledged Worker-queued PoC revisions.
    Unsupported tool IDs remain queued rather than being consumed or executed
    through shell commands.
    """

    def __init__(self, config: WorkerConfig) -> None:
        self.config = config
        self._active: set[asyncio.Task[None]] = set()

    async def _claim_next_supported_task(
        self, *, engagement_id: str | None = None
    ) -> TaskRecord | None:
        """Claim only tasks backed by an executable Worker adapter."""
        return await asyncio.to_thread(
            claim_next_task,
            worker_id=self.config.worker_id,
            actor=self.config.worker_id,
            engagement_id=engagement_id,
            tool_ids=SUPPORTED_WORKER_TASK_TOOL_IDS,
            lease_seconds=self.config.lease_seconds,
        )

    async def run_once(self, *, engagement_id: str | None = None) -> bool:
        """Claim and execute at most one eligible task."""
        await asyncio.to_thread(
            recover_expired_task_leases, actor=self.config.worker_id
        )
        task = await self._claim_next_supported_task(engagement_id=engagement_id)
        if task is None:
            return False
        await self._execute_claimed(task)
        return True

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        """Poll PostgreSQL, execute up to the configured concurrency, and drain."""
        while not stop_event.is_set():
            await asyncio.to_thread(
                recover_expired_task_leases, actor=self.config.worker_id
            )
            self._active = {item for item in self._active if not item.done()}
            while len(self._active) < self.config.max_concurrency and not stop_event.is_set():
                try:
                    task = await self._claim_next_supported_task()
                except ValueError:
                    # A concurrent policy/engagement change can invalidate a
                    # candidate between selection and dispatch. Leave it queued
                    # for explicit review instead of executing stale work.
                    break
                if task is None:
                    break
                running = asyncio.create_task(self._execute_claimed(task))
                self._active.add(running)
            if self._active:
                await asyncio.wait(
                    self._active,
                    timeout=self.config.poll_interval_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            else:
                try:
                    await asyncio.wait_for(
                        stop_event.wait(), timeout=self.config.poll_interval_seconds
                    )
                except TimeoutError:
                    pass
        if self._active:
            await asyncio.gather(*self._active, return_exceptions=True)

    async def _finalize_poc_attempt_if_running(
        self, task: TaskRecord, *, outcome: str, summary: str
    ) -> None:
        """Finalize a PoC attempt when its Worker exits before normal result handling."""
        if task.tool_id != "poc_operator":
            return
        attempt = await asyncio.to_thread(get_poc_execution_attempt_for_task, task.task_id)
        if attempt is None or attempt.status != "running":
            return
        await asyncio.to_thread(
            record_poc_execution_result, attempt.attempt_id,
            outcome=outcome, summary=summary[:4000],
            actor=self.config.worker_id, task_id=task.task_id,
        )

    async def _persist_partial_process_output(
        self,
        task: TaskRecord,
        error: BaseException,
        *,
        allow_expired_lease: bool = False,
    ) -> None:
        """Retain bounded subprocess output before a failed/cancelled Task is finalized."""
        partial = getattr(error, "partial_result", None)
        if partial is None:
            return
        artifacts = (
            (
                f"{task.tool_id}-{task.task_id}-attempt-{task.attempt}.partial.stdout.txt",
                "text/plain; charset=utf-8",
                getattr(partial, "stdout", b""),
            ),
            (
                f"{task.tool_id}-{task.task_id}-attempt-{task.attempt}.partial.stderr.txt",
                "text/plain; charset=utf-8",
                getattr(partial, "stderr", b""),
            ),
        )
        for name, media_type, content in artifacts:
            if not isinstance(content, bytes) or not content:
                continue
            if task.tool_id == "poc_operator":
                redactor = PocOutputStreamRedactor()
                redacted = redactor.feed(
                    content.decode("utf-8", errors="replace")
                ) + redactor.finish()
                content = redacted.encode("utf-8")
                if not content:
                    continue
            try:
                await asyncio.to_thread(
                    save_task_artifact,
                    task.task_id,
                    expected_attempt=task.attempt,
                    name=name,
                    media_type=media_type,
                    content=content,
                    actor=self.config.worker_id,
                    allow_expired_lease=allow_expired_lease,
                )
            except (OSError, RuntimeError, ValueError):
                _LOGGER.exception(
                    "Could not persist partial %s output for Task %s attempt %s",
                    task.tool_id,
                    task.task_id,
                    task.attempt,
                )

    async def _execute_claimed(self, task: TaskRecord) -> None:
        """Run one claimed task while renewing its lease and watching cancellation."""
        execution = asyncio.create_task(self._execute_supported_task(task))
        monitor = asyncio.create_task(
            self._monitor_lease(task.task_id, task.attempt, execution)
        )
        try:
            done, _ = await asyncio.wait(
                {execution, monitor}, return_when=asyncio.FIRST_COMPLETED
            )
            if monitor in done:
                monitor_result = monitor.result()
                if monitor_result == "cancelled":
                    execution_outcome = await asyncio.gather(
                        execution, return_exceptions=True
                    )
                    await self._finalize_poc_attempt_if_running(
                        task, outcome="cancelled",
                        summary="Worker cancellation stopped the PoC execution.",
                    )
                    if execution_outcome and isinstance(
                        execution_outcome[0], BaseException
                    ):
                        await self._persist_partial_process_output(
                            task, execution_outcome[0]
                        )
                    await asyncio.to_thread(
                        transition_task_record,
                        task.task_id,
                        TaskAction.CONFIRM_CANCEL,
                        actor=self.config.worker_id,
                        worker_id=self.config.worker_id,
                        expected_attempt=task.attempt,
                    )
                    return
                if monitor_result == "lease_lost":
                    execution.cancel()
                    execution_outcome = await asyncio.gather(
                        execution, return_exceptions=True
                    )
                    await self._finalize_poc_attempt_if_running(
                        task, outcome="cancelled",
                        summary="Worker lease was lost; the PoC process was terminated.",
                    )
                    if execution_outcome and isinstance(
                        execution_outcome[0], BaseException
                    ):
                        await self._persist_partial_process_output(
                            task,
                            execution_outcome[0],
                            allow_expired_lease=True,
                        )
                    return
            result = await execution
            latest = await asyncio.to_thread(get_task, task.task_id)
            if latest is not None and latest.status is TaskStatus.CANCELLATION_REQUESTED:
                await asyncio.to_thread(
                    transition_task_record,
                    task.task_id,
                    TaskAction.CONFIRM_CANCEL,
                    actor=self.config.worker_id,
                    worker_id=self.config.worker_id,
                    expected_attempt=task.attempt,
                )
                return
            await asyncio.to_thread(
                transition_task_record,
                task.task_id,
                TaskAction.COMPLETE,
                actor=self.config.worker_id,
                worker_id=self.config.worker_id,
                expected_attempt=task.attempt,
                result=result,
            )
            try:
                from vre.core.operation_feedback import (
                    refresh_core_operation_candidates_after_task,
                )

                await asyncio.to_thread(
                    refresh_core_operation_candidates_after_task,
                    task.task_id,
                    actor=self.config.worker_id,
                )
            except Exception:
                # The Task result is already committed. Planner refresh is a
                # separate advisory event and must never roll back Worker success.
                _LOGGER.exception(
                    "Core operation planner refresh failed after Task %s completed",
                    task.task_id,
                )
        except asyncio.CancelledError:
            execution.cancel()
            execution_outcome = await asyncio.gather(
                execution, return_exceptions=True
            )
            await self._finalize_poc_attempt_if_running(
                task, outcome="cancelled",
                summary="Worker shutdown cancelled the PoC execution.",
            )
            if execution_outcome and isinstance(
                execution_outcome[0], BaseException
            ):
                await self._persist_partial_process_output(
                    task, execution_outcome[0]
                )
            raise
        except ExecutionDenied as exc:
            await self._finalize_poc_attempt_if_running(
                task, outcome="failed", summary=f"PoC Worker preflight failed: {exc}"
            )
            if not monitor.done():
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)
            try:
                await asyncio.to_thread(
                    transition_task_record,
                    task.task_id,
                    TaskAction.BLOCK,
                    actor=self.config.worker_id,
                    worker_id=self.config.worker_id,
                    expected_attempt=task.attempt,
                    error=f"Execution preflight failed: {exc}"[:4000],
                )
            except ValueError:
                return
        except Exception as exc:
            await self._finalize_poc_attempt_if_running(
                task, outcome="failed",
                summary=f"PoC Worker execution failed: {type(exc).__name__}: {exc}",
            )
            if not monitor.done():
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)
            await self._persist_partial_process_output(task, exc)
            try:
                await asyncio.to_thread(
                    transition_task_record,
                    task.task_id,
                    TaskAction.FAIL,
                    actor=self.config.worker_id,
                    worker_id=self.config.worker_id,
                    expected_attempt=task.attempt,
                    error=f"{type(exc).__name__}: {exc}"[:4000],
                )
            except ValueError:
                # The lease may have expired or ownership may have changed.
                # Recovery will record the uncertain outcome without replay.
                return
        finally:
            if not monitor.done():
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)

    async def _monitor_lease(
        self, task_id: str, expected_attempt: int,
        execution: asyncio.Task[dict[str, Any]]
    ) -> str:
        """Renew the lease and propagate persisted cancellation to the subprocess."""
        loop = asyncio.get_running_loop()
        heartbeat_due = loop.time() + self.config.lease_seconds / 3
        poll_interval = min(1.0, max(0.1, self.config.lease_seconds / 6))
        while not execution.done():
            await asyncio.sleep(poll_interval)
            current = await asyncio.to_thread(get_task, task_id)
            if (
                current is None
                or current.worker_id != self.config.worker_id
                or current.attempt != expected_attempt
            ):
                execution.cancel()
                return "lease_lost"
            if current.status is TaskStatus.CANCELLATION_REQUESTED:
                execution.cancel()
                return "cancelled"
            if current.status is not TaskStatus.RUNNING:
                execution.cancel()
                return "lease_lost"
            if loop.time() >= heartbeat_due:
                try:
                    await asyncio.to_thread(
                        heartbeat_task_lease,
                        task_id,
                        worker_id=self.config.worker_id,
                        expected_attempt=expected_attempt,
                        lease_seconds=self.config.lease_seconds,
                    )
                except ValueError:
                    execution.cancel()
                    return "lease_lost"
                heartbeat_due = loop.time() + self.config.lease_seconds / 3
        return "finished"

    async def _execute_subfinder_task(self, task: TaskRecord) -> dict[str, Any]:
        """Run Subfinder and persist raw output plus domain observations."""
        if task.action != ScopeAction.PASSIVE_COLLECTION.value:
            raise WorkerExecutionError(
                f"Subfinder does not support task action {task.action!r}."
            )
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        third_party = prior["request"].third_party
        service = SubfinderExecutionService(
            actor=self.config.worker_id,
            gate=PersistentScopeExecutionGate(actor=self.config.worker_id),
        )
        result = await service.run(
            engagement_id=task.engagement_id,
            target=task.target,
            third_party=third_party,
            task_id=task.task_id,
        )
        artifact_name = (
            f"subfinder-{task.task_id}-attempt-{task.attempt}.jsonl"
        )
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=artifact_name,
            media_type="application/x-ndjson",
            content=result.process.stdout,
            actor=self.config.worker_id,
        )
        if result.process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"subfinder-{task.task_id}-attempt-{task.attempt}.stderr.txt",
                media_type="text/plain; charset=utf-8",
                content=result.process.stderr,
                actor=self.config.worker_id,
            )
        if result.parse_error is not None:
            raise WorkerExecutionError(
                "Subfinder output was retained, but JSONL parsing failed: "
                + result.parse_error
            )
        normalized = json.dumps(
            [
                {"hostname": item.hostname, "sources": list(item.sources)}
                for item in result.observations
            ],
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"subfinder-{task.task_id}-attempt-{task.attempt}.normalized.json",
            media_type="application/json",
            content=normalized,
            actor=self.config.worker_id,
        )
        created = 0
        for observation in result.observations:
            await asyncio.to_thread(
                add_asset_observation,
                task.engagement_id,
                "domain",
                observation.hostname,
                display_name=observation.hostname,
                source="subfinder",
                source_ref=artifact_name,
                confidence="unverified",
                details={
                    "root_domain": task.target,
                    "sources": list(observation.sources),
                    "task_id": task.task_id,
                    "tool_version": result.tool_version,
                },
                created_by=self.config.worker_id,
            )
            created += 1
        return {
            "tool_id": "subfinder",
            "root_domain": task.target,
            "observations": created,
            "artifact": artifact_name,
            "tool_version": result.tool_version,
            "exit_code": result.process.exit_code,
        }

    async def _execute_httpx_task(self, task: TaskRecord) -> dict[str, Any]:
        """Run HTTPX and persist raw JSONL plus unverified URL observations."""
        if task.action != ScopeAction.LOW_IMPACT_DISCOVERY.value:
            raise WorkerExecutionError(
                f"HTTPX does not support task action {task.action!r}."
            )
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        third_party = prior["request"].third_party
        service = HttpxExecutionService(
            actor=self.config.worker_id,
            gate=PersistentScopeExecutionGate(actor=self.config.worker_id),
        )
        result = await service.run(
            engagement_id=task.engagement_id,
            target=task.target,
            third_party=third_party,
            task_id=task.task_id,
        )
        artifact_name = f"httpx-{task.task_id}-attempt-{task.attempt}.jsonl"
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=artifact_name,
            media_type="application/x-ndjson",
            content=result.process.stdout,
            actor=self.config.worker_id,
        )
        if result.process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"httpx-{task.task_id}-attempt-{task.attempt}.stderr.txt",
                media_type="text/plain; charset=utf-8",
                content=result.process.stderr,
                actor=self.config.worker_id,
            )
        resolved_targets = getattr(result, "resolved_targets", ())
        if resolved_targets:
            preflight_decisions = getattr(result, "preflight_decisions", ())
            resolution_artifact = json.dumps(
                {
                    "requested_target": task.target,
                    "resolved_addresses": list(resolved_targets),
                    "scope_decisions": [
                        {
                            "target": item.target,
                            "allowed": item.allowed,
                            "decision_id": item.decision_id,
                            "policy_version": item.policy_version,
                        }
                        for item in preflight_decisions
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8")
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"httpx-{task.task_id}-attempt-{task.attempt}.resolution.json",
                media_type="application/json",
                content=resolution_artifact,
                actor=self.config.worker_id,
            )
        normalized = json.dumps(
            [
                {
                    "url": item.url,
                    "host_ip": getattr(item, "host_ip", None),
                    "status_code": item.status_code,
                    "title": item.title,
                    "webserver": item.webserver,
                    "content_type": item.content_type,
                    "technologies": list(item.technologies),
                }
                for item in result.observations
            ],
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"httpx-{task.task_id}-attempt-{task.attempt}.normalized.json",
            media_type="application/json",
            content=normalized,
            actor=self.config.worker_id,
        )
        if result.parse_error is not None:
            raise WorkerExecutionError(
                "HTTPX output was retained, but JSONL parsing failed: "
                + result.parse_error
            )
        if result.process.exit_code != 0:
            raise WorkerExecutionError(
                f"HTTPX exited with status {result.process.exit_code}; raw output was retained."
            )
        relationships_created = 0
        relationship_keys: set[tuple[str, str]] = set()
        for observation in result.observations:
            details = {
                "status_code": observation.status_code,
                "host_ip": getattr(observation, "host_ip", None),
                "title": observation.title,
                "webserver": observation.webserver,
                "content_type": observation.content_type,
                "technologies": list(observation.technologies),
                "task_id": task.task_id,
                "tool_version": result.tool_version,
            }
            url_asset, _ = await asyncio.to_thread(
                add_asset_observation,
                task.engagement_id,
                "url",
                observation.url,
                display_name=observation.url,
                source="httpx",
                source_ref=artifact_name,
                confidence="unverified",
                details=details,
                created_by=self.config.worker_id,
            )
            # A responding endpoint is useful inventory evidence, but remains
            # unverified. Only connect it to the URL when the adapter supplies
            # a syntactically valid, pinned IP address.
            raw_host_ip = getattr(observation, "host_ip", None)
            if not isinstance(raw_host_ip, str) or not raw_host_ip.strip():
                continue
            try:
                host_ip = str(ipaddress.ip_address(raw_host_ip.strip()))
            except ValueError:
                continue
            host_asset, _ = await asyncio.to_thread(
                add_asset_observation,
                task.engagement_id,
                "ip_address",
                host_ip,
                display_name=host_ip,
                source="httpx",
                source_ref=artifact_name,
                confidence="unverified",
                details={
                    "requested_url": observation.url,
                    "task_id": task.task_id,
                    "tool_version": result.tool_version,
                },
                created_by=self.config.worker_id,
            )
            relationship_key = (host_asset.asset_id, url_asset.asset_id)
            if (
                host_asset.asset_id == url_asset.asset_id
                or relationship_key in relationship_keys
            ):
                continue
            await asyncio.to_thread(
                add_asset_relationship,
                task.engagement_id,
                host_asset.asset_id,
                url_asset.asset_id,
                "serves_application",
                source="httpx",
                source_ref=artifact_name,
                confidence="unverified",
                evidence={
                    "requested_url": observation.url,
                    "endpoint_ip": host_ip,
                    "http_status": observation.status_code,
                    "task_id": task.task_id,
                    "tool_version": result.tool_version,
                    "inference": False,
                },
                created_by=self.config.worker_id,
            )
            relationship_keys.add(relationship_key)
            relationships_created += 1
        return {
            "tool_id": "httpx",
            "target": task.target,
            "observations": len(result.observations),
            "asset_relationships": relationships_created,
            "artifact": artifact_name,
            "tool_version": result.tool_version,
            "exit_code": result.process.exit_code,
        }

    async def _execute_dnsx_task(self, task: TaskRecord) -> dict[str, Any]:
        """Run one scoped DNS query and persist unverified inventory evidence."""
        if task.action != ScopeAction.LOW_IMPACT_DISCOVERY.value:
            raise WorkerExecutionError(f"dnsx does not support task action {task.action!r}.")
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        service = DnsxExecutionService(
            actor=self.config.worker_id,
            gate=PersistentScopeExecutionGate(actor=self.config.worker_id),
        )
        result = await service.run(
            engagement_id=task.engagement_id, target=task.target,
            third_party=prior["request"].third_party, task_id=task.task_id,
        )
        artifact = f"dnsx-{task.task_id}-attempt-{task.attempt}.jsonl"
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=artifact,
            media_type="application/x-ndjson", content=result.process.stdout,
            actor=self.config.worker_id,
        )
        if result.process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"dnsx-{task.task_id}-attempt-{task.attempt}.stderr.txt",
                media_type="text/plain; charset=utf-8", content=result.process.stderr,
                actor=self.config.worker_id,
            )
        normalized = json.dumps(
            [item.__dict__ for item in result.observations],
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"dnsx-{task.task_id}-attempt-{task.attempt}.normalized.json",
            media_type="application/json", content=normalized,
            actor=self.config.worker_id,
        )
        if result.parse_error:
            raise WorkerExecutionError(
                "dnsx output was retained, but JSONL parsing failed: "
                + result.parse_error
            )
        if result.process.exit_code:
            raise WorkerExecutionError(
                f"dnsx exited with status {result.process.exit_code}; "
                "raw output was retained."
            )
        relationships = 0
        ip_count = 0
        hostname_count = 0
        for item in result.observations:
            domain_asset, _ = await asyncio.to_thread(
                add_asset_observation, task.engagement_id, "domain", item.domain,
                display_name=item.domain, source="dnsx", source_ref=artifact,
                confidence="unverified",
                details={"record_types": {
                    "A": list(item.a), "AAAA": list(item.aaaa), "CNAME": list(item.cname),
                    "MX": list(item.mx), "NS": list(item.ns), "TXT": list(item.txt),
                    "SRV": list(item.srv), "SOA": list(item.soa), "CAA": list(item.caa),
                }, "task_id": task.task_id, "tool_version": result.tool_version},
                created_by=self.config.worker_id,
            )
            for record_type, addresses in (("A", item.a), ("AAAA", item.aaaa)):
                for address in dict.fromkeys(addresses):
                    ip_asset, _ = await asyncio.to_thread(
                        add_asset_observation, task.engagement_id, "ip_address", address,
                        display_name=address, source="dnsx", source_ref=artifact,
                        confidence="unverified",
                        details={"domain": item.domain, "record_type": record_type,
                                 "task_id": task.task_id, "tool_version": result.tool_version},
                        created_by=self.config.worker_id,
                    )
                    ip_count += 1
                    await asyncio.to_thread(
                        add_asset_relationship, task.engagement_id,
                        domain_asset.asset_id, ip_asset.asset_id, "resolves_to",
                        source="dnsx", source_ref=artifact, confidence="unverified",
                        evidence={"domain": item.domain, "record_type": record_type,
                                  "address": address, "task_id": task.task_id,
                                  "tool_version": result.tool_version, "inference": False},
                        created_by=self.config.worker_id,
                    )
                    relationships += 1

            # DNS names in CNAME, MX, and NS records are inventory observations,
            # not proof that the target is reachable or exploitable.
            hostname_records = (
                ("CNAME", item.cname, "aliases_to"),
                ("MX", item.mx, "mail_routes_to"),
                ("NS", item.ns, "uses_nameserver"),
                ("SRV", item.srv, "advertises_service"),
            )
            for record_type, records, relationship_type in hostname_records:
                for raw_record in dict.fromkeys(records):
                    preference = None
                    target = raw_record.strip()
                    if record_type == "MX":
                        fields = target.split()
                        if len(fields) != 2 or not fields[0].isdigit():
                            raise WorkerExecutionError(
                                f"dnsx returned malformed MX record {raw_record!r}."
                            )
                        preference = int(fields[0])
                        if not 0 <= preference <= 65535:
                            raise WorkerExecutionError(
                                f"dnsx returned out-of-range MX preference in {raw_record!r}."
                            )
                        target = fields[1]
                    elif record_type == "SRV":
                        target = target.strip()
                        if target == ".":
                            # RFC 2782: a target of "." means the service is unavailable.
                            continue
                    target = target.rstrip(".").lower()
                    if not target:
                        raise WorkerExecutionError(
                            f"dnsx returned an empty {record_type} target."
                        )
                    hostname_asset, _ = await asyncio.to_thread(
                        add_asset_observation, task.engagement_id, "hostname", target,
                        display_name=target, source="dnsx", source_ref=artifact,
                        confidence="unverified",
                        details={"domain": item.domain, "record_type": record_type,
                                 "mx_preference": preference, "raw_record": raw_record,
                                 "task_id": task.task_id, "tool_version": result.tool_version},
                        created_by=self.config.worker_id,
                    )
                    hostname_count += 1
                    await asyncio.to_thread(
                        add_asset_relationship, task.engagement_id,
                        domain_asset.asset_id, hostname_asset.asset_id, relationship_type,
                        source="dnsx", source_ref=artifact, confidence="unverified",
                        evidence={"domain": item.domain, "record_type": record_type,
                                  "raw_record": raw_record, "target": target,
                                  "mx_preference": preference, "task_id": task.task_id,
                                  "tool_version": result.tool_version, "inference": False},
                        created_by=self.config.worker_id,
                    )
                    relationships += 1
        return {"tool_id": "dnsx", "target": task.target,
                "observations": len(result.observations), "ip_addresses": ip_count,
                "hostname_targets": hostname_count, "asset_relationships": relationships,
                "artifact": artifact, "tool_version": result.tool_version,
                "exit_code": result.process.exit_code}

    async def _execute_nuclei_task(self, task: TaskRecord) -> dict[str, Any]:
        """Run Nuclei and persist raw output plus a normalized engagement report."""
        if task.action != ScopeAction.ACTIVE_SCANNING.value:
            raise WorkerExecutionError(f"Nuclei does not support task action {task.action!r}.")
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        service = NucleiExecutionService(actor=self.config.worker_id,
            gate=PersistentScopeExecutionGate(actor=self.config.worker_id))
        result = await service.run(engagement_id=task.engagement_id, target=task.target,
            third_party=prior["request"].third_party, task_id=task.task_id)
        artifact = f"nuclei-{task.task_id}-attempt-{task.attempt}.jsonl"
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=artifact,
            media_type="application/x-ndjson",
            content=result.process.stdout,
            actor=self.config.worker_id,
        )
        if result.process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"nuclei-{task.task_id}-attempt-{task.attempt}.stderr.txt",
                media_type="text/plain; charset=utf-8",
                content=result.process.stderr,
                actor=self.config.worker_id,
            )
        if result.process.exit_code != 0:
            raise WorkerExecutionError(
                f"Nuclei exited with status {result.process.exit_code}; "
                "raw output was retained."
            )
        try:
            output = result.process.stdout.decode("utf-8", errors="strict")
            parsed = parse_nuclei_json(output)
        except (UnicodeDecodeError, ValueError) as exc:
            raise WorkerExecutionError(
                f"Nuclei output was retained, but JSONL parsing failed: {exc}"
            ) from exc
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"nuclei-{task.task_id}-attempt-{task.attempt}.normalized.json",
            media_type="application/json", content=parsed.model_dump_json(indent=2).encode("utf-8"),
            actor=self.config.worker_id)
        report = ResearchReport(engagement_id=task.engagement_id, origin_task_id=task.task_id,
            origin_task_attempt=task.attempt, parser=parsed.parser, source_name=artifact,
            source_sha256=hashlib.sha256(result.process.stdout).hexdigest(),
            source_content=output, services=[],
            findings=parsed.findings, warnings=[*parsed.warnings,
            "Nuclei template matches are scanner observations; exploitation is not confirmed."])
        report_id = await asyncio.to_thread(save_report, report)
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"aptt-report-{task.task_id}-attempt-{task.attempt}.json",
            media_type="application/json", content=report.model_dump_json(indent=2).encode("utf-8"),
            actor=self.config.worker_id)

        # Link each scanner observation to the shared Engagement asset inventory.
        # These are unverified observations, not proof that a service is exploitable.
        asset_ids: dict[tuple[str, str], str] = {}
        relationship_keys: set[tuple[str, str]] = set()
        relationships_created = 0
        for finding in parsed.findings:
            host_value = finding.host
            if not host_value and finding.matched_at:
                try:
                    matched = urlsplit(finding.matched_at)
                    host_value = matched.hostname
                except ValueError:
                    host_value = None
            if not host_value:
                continue
            try:
                host_address = ipaddress.ip_address(host_value)
                host_type = "ip_address"
                normalized_host = host_address.compressed
            except ValueError:
                host_type = "hostname"
                normalized_host = host_value.rstrip(".").encode("idna").decode("ascii").lower()
            host_key = (host_type, normalized_host)
            host_asset_id = asset_ids.get(host_key)
            if host_asset_id is None:
                host_asset, _ = await asyncio.to_thread(
                    add_asset_observation, task.engagement_id, host_type, normalized_host,
                    display_name=normalized_host, source="nuclei", source_ref=artifact,
                    confidence="unverified",
                    details={"task_id": task.task_id, "tool_version": result.tool_version,
                             "observation": "scanner_finding_target"},
                    created_by=self.config.worker_id,
                )
                host_asset_id = host_asset.asset_id
                asset_ids[host_key] = host_asset_id

            # Nuclei may report the resolved endpoint IP separately from its
            # hostname target. Reuse the shared IP identity and record only the
            # scanner-observed DNS association, never a confirmed reachability edge.
            raw_ip = finding.raw.get("ip") if isinstance(finding.raw, dict) else None
            if isinstance(raw_ip, str) and host_type == "hostname":
                try:
                    normalized_ip = ipaddress.ip_address(raw_ip.strip()).compressed
                except ValueError:
                    normalized_ip = None
                if normalized_ip:
                    ip_key = ("ip_address", normalized_ip)
                    ip_asset_id = asset_ids.get(ip_key)
                    if ip_asset_id is None:
                        ip_asset, _ = await asyncio.to_thread(
                            add_asset_observation, task.engagement_id, "ip_address",
                            normalized_ip, display_name=normalized_ip, source="nuclei",
                            source_ref=artifact, confidence="unverified",
                            details={"hostname": normalized_host, "task_id": task.task_id,
                                     "tool_version": result.tool_version,
                                     "observation": "scanner_resolved_ip"},
                            created_by=self.config.worker_id,
                        )
                        ip_asset_id = ip_asset.asset_id
                        asset_ids[ip_key] = ip_asset_id
                    relationship_key = (host_asset_id, ip_asset_id)
                    if (
                        host_asset_id != ip_asset_id
                        and relationship_key not in relationship_keys
                    ):
                        await asyncio.to_thread(
                            add_asset_relationship, task.engagement_id,
                            host_asset_id, ip_asset_id, "resolves_to",
                            source="nuclei", source_ref=artifact, confidence="unverified",
                            evidence={"hostname": normalized_host, "address": normalized_ip,
                                      "task_id": task.task_id,
                                      "tool_version": result.tool_version, "inference": False},
                            created_by=self.config.worker_id,
                        )
                        relationship_keys.add(relationship_key)
                        relationships_created += 1

            matched_at = finding.matched_at
            if not matched_at:
                continue
            try:
                matched_url = urlsplit(matched_at)
                matched_hostname = matched_url.hostname
                if (
                    matched_url.scheme.lower() not in {"http", "https"}
                    or not matched_hostname
                    or matched_url.username is not None
                    or matched_url.password is not None
                    or matched_hostname.encode("idna").decode("ascii").lower()
                    != normalized_host
                ):
                    continue
                url_key = ("url", matched_at)
                url_asset_id = asset_ids.get(url_key)
                if url_asset_id is None:
                    url_asset, _ = await asyncio.to_thread(
                        add_asset_observation, task.engagement_id, "url", matched_at,
                        display_name=matched_at, source="nuclei", source_ref=artifact,
                        confidence="unverified",
                        details={"task_id": task.task_id, "template_id": finding.template_id,
                                 "finding_title": finding.title},
                        created_by=self.config.worker_id,
                    )
                    url_asset_id = url_asset.asset_id
                    asset_ids[url_key] = url_asset_id
                relationship_key = (host_asset_id, url_asset_id)
                if relationship_key in relationship_keys:
                    continue
                await asyncio.to_thread(
                    add_asset_relationship, task.engagement_id, host_asset_id, url_asset_id,
                    "hosts_service", source="nuclei", source_ref=artifact,
                    confidence="unverified",
                    evidence={"matched_at": matched_at, "template_id": finding.template_id,
                              "finding_title": finding.title, "inference": False},
                    created_by=self.config.worker_id,
                )
                relationship_keys.add(relationship_key)
                relationships_created += 1
            except (UnicodeError, ValueError):
                # Preserve the Finding/report even if malformed location metadata
                # cannot be represented as a canonical inventory asset.
                continue

        return {"tool_id": "nuclei", "tool_version": result.tool_version,
            "report_id": report_id, "findings": len(parsed.findings),
            "assets_observed": len(asset_ids), "asset_relationships": relationships_created,
            "exit_code": result.process.exit_code, "artifact": artifact}

    async def _execute_poc_task(self, task: TaskRecord) -> dict[str, Any]:
        """Execute one explicitly acknowledged PoC revision under the Task lease."""
        if task.input.get("execution_mode") != "worker_queued":
            raise WorkerExecutionError("PoC Worker Task lacks explicit worker_queued mode.")
        if task.action not in {
            ScopeAction.DIAGNOSTIC_VALIDATION.value,
            ScopeAction.EXPLOIT_EXECUTION.value,
        }:
            raise WorkerExecutionError(f"Unsupported PoC execution action {task.action!r}.")
        attempt = await asyncio.to_thread(get_poc_execution_attempt_for_task, task.task_id)
        if (
            attempt is None or attempt.status != "running"
            or attempt.task_id != task.task_id
        ):
            raise WorkerExecutionError(
                "Linked PoC execution attempt is missing or not running."
            )
        poc = await asyncio.to_thread(get_poc, attempt.poc_id)
        revision = await asyncio.to_thread(
            get_poc_revision, attempt.poc_id, attempt.revision_number
        )
        if (
            poc is None or revision is None
            or revision.source_sha256 != attempt.source_sha256
            or revision.source_sha256 != task.input.get("source_sha256")
        ):
            raise WorkerExecutionError(
                "PoC revision lineage does not match the acknowledged attempt."
            )
        claimed = await asyncio.to_thread(
            claim_poc_execution_process, attempt.attempt_id,
            actor=self.config.worker_id, execution_mode="worker_process",
        )
        if not claimed:
            raise WorkerExecutionError("PoC execution process slot has already been claimed.")
        streamed_bytes = {"stdout": 0, "stderr": 0}
        stream_truncated = {"stdout": False, "stderr": False}
        output_redactors = {
            "stdout": PocOutputStreamRedactor(),
            "stderr": PocOutputStreamRedactor(),
        }

        async def persist_output(stream: str, chunk: str) -> None:
            encoded = chunk.encode("utf-8")
            remaining = max(0, 256_000 - streamed_bytes[stream])
            visible = encoded[:remaining]
            streamed_bytes[stream] += len(encoded)
            if visible:
                redacted = output_redactors[stream].feed(
                    visible.decode("utf-8", errors="replace")
                )
                if redacted:
                    await asyncio.to_thread(
                        record_task_output_chunk,
                        task.task_id,
                        expected_attempt=task.attempt,
                        worker_id=self.config.worker_id,
                        stream=stream,
                        chunk=redacted,
                    )
            if len(encoded) > remaining and not stream_truncated[stream]:
                stream_truncated[stream] = True
                await asyncio.to_thread(
                    record_task_output_chunk,
                    task.task_id,
                    expected_attempt=task.attempt,
                    worker_id=self.config.worker_id,
                    stream=stream,
                    chunk=(
                        "[live event preview capped at 256 KiB; remaining output "
                        "is omitted from the live event stream]"
                    ),
                    truncated=True,
                )

        process = await execute_poc_source_async(
            source_code=revision.source_code, language=poc.language,
            runtime_command=task.input.get("runtime_command") or poc.runtime,
            arguments=task.input.get("arguments") or [],
            cwd=task.input.get("working_directory"),
            timeout_seconds=task.input.get("timeout_seconds"),
            filename_stem=f"revision-{revision.revision_number}",
            on_output=persist_output,
        )
        for stream, redactor in output_redactors.items():
            tail = redactor.finish()
            if tail:
                await asyncio.to_thread(
                    record_task_output_chunk,
                    task.task_id,
                    expected_attempt=task.attempt,
                    worker_id=self.config.worker_id,
                    stream=stream,
                    chunk=tail,
                )
        outcome, summary = classify_poc_process_result(process)
        finalized = await asyncio.to_thread(
            record_poc_execution_result, attempt.attempt_id,
            outcome=outcome, summary=summary[:4000], actor=self.config.worker_id,
            task_id=task.task_id, process_result=process,
        )
        if finalized.status == "failed":
            raise WorkerExecutionError(summary)
        return {
            "tool_id": "poc_operator", "poc_id": attempt.poc_id,
            "poc_attempt_id": attempt.attempt_id,
            "revision_number": attempt.revision_number,
            "outcome": finalized.status, "summary": summary,
            "exit_code": process.get("exit_code"),
            "timed_out": process.get("timed_out", False),
            "source_sha256": attempt.source_sha256,
        }

    async def _execute_supported_task(self, task: TaskRecord) -> dict[str, Any]:
        """Dispatch only to the explicitly implemented adapter for this task."""
        if task.tool_id == "poc_operator":
            return await self._execute_poc_task(task)
        if task.tool_id == "dnsx":
            return await self._execute_dnsx_task(task)
        if task.tool_id == "subfinder":
            return await self._execute_subfinder_task(task)
        if task.tool_id == "httpx":
            return await self._execute_httpx_task(task)
        if task.tool_id == "nuclei":
            return await self._execute_nuclei_task(task)
        if task.tool_id != "nmap" or task.tool_id not in EXECUTABLE_WORKER_TOOL_IDS:
            raise WorkerExecutionError(
                f"No executable adapter is registered for tool {task.tool_id!r}."
            )
        if task.action != "active_scanning":
            raise WorkerExecutionError(
                f"Nmap worker does not support task action {task.action!r}."
            )
        profile = task.input.get("profile")
        if profile is None:
            from vre.application.tool_profiles import ToolOptionProfileStore

            profile = ToolOptionProfileStore().get_profile("nmap").get(
                "profile", "quick_tcp"
            )
        if not isinstance(profile, str) or profile not in {
            "quick_tcp", "top_tcp", "syn_tcp", "full_tcp",
            "os_detection", "nse", "top_udp", "common_udp", "tcp_udp"
        }:
            raise WorkerExecutionError(
                f"Unsupported Nmap discovery profile {profile!r}."
            )
        enrich = task.input.get("enrich", True)
        if not isinstance(enrich, bool):
            raise WorkerExecutionError("Task input 'enrich' must be a boolean.")
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        third_party = prior["request"].third_party

        gate = PersistentScopeExecutionGate(actor=self.config.worker_id)
        profile_timeouts = {
            "quick_tcp": 180,
            "top_tcp": 300,
            "syn_tcp": 300,
            "os_detection": 600,
            "nse": 600,
            "top_udp": 600,
            "common_udp": 900,
            "tcp_udp": 900,
            "full_tcp": 3600,
        }
        limits = ExecutionLimits(
            timeout_seconds=profile_timeouts[profile],
            max_output_bytes=64_000_000 if profile == "full_tcp" else 4_000_000,
        )
        service = NmapExecutionService(
            actor=self.config.worker_id,
            gate=gate,
            limits=limits,
        )
        if profile == "quick_tcp":
            quick_kwargs = {
                "engagement_id": task.engagement_id,
                "target": task.target,
                "third_party": third_party,
                "task_id": task.task_id,
                "attempt": task.attempt,
            }
            for option in (
                "scripts", "ports", "timing", "retries", "service_version",
                "default_scripts", "os_detection", "arp_discovery", "host_timeout",
                "scan_delay", "max_rate", "source_port", "additional_args",
            ):
                if task.input.get(option) is not None:
                    quick_kwargs[option] = task.input[option]
            result = await service.run_quick_tcp(**quick_kwargs)
        else:
            profile_kwargs = {
                "engagement_id": task.engagement_id,
                "target": task.target,
                "profile": profile,
                "third_party": third_party,
                "task_id": task.task_id,
                "attempt": task.attempt,
            }
            if task.input.get("scripts") is not None or profile == "nse":
                profile_kwargs["scripts"] = task.input.get("scripts", "default,safe")
            if task.input.get("ports"):
                profile_kwargs["ports"] = task.input["ports"]
            if task.input.get("timing") is not None:
                profile_kwargs["timing"] = task.input["timing"]
            if task.input.get("retries") is not None:
                profile_kwargs["retries"] = task.input["retries"]
            for option in (
                "service_version", "default_scripts", "os_detection",
                "arp_discovery", "host_timeout", "scan_delay", "max_rate",
                "source_port", "additional_args",
            ):
                if task.input.get(option) is not None:
                    profile_kwargs[option] = task.input[option]
            result = await service.run_discovery_profile(**profile_kwargs)

        process = result.process
        resolved_targets = getattr(result, "resolved_targets", ())
        if resolved_targets:
            resolution_artifact = json.dumps(
                {
                    "requested_target": task.target,
                    "resolved_addresses": list(resolved_targets),
                },
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8")
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"nmap-{task.task_id}-attempt-{task.attempt}.resolution.json",
                media_type="application/json",
                content=resolution_artifact,
                actor=self.config.worker_id,
            )
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"nmap-{task.task_id}-attempt-{task.attempt}.xml",
            media_type="application/xml",
            content=process.stdout,
            actor=self.config.worker_id,
        )
        if process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"nmap-{task.task_id}-attempt-{task.attempt}.stderr.txt",
                media_type="text/plain; charset=utf-8",
                content=process.stderr,
                actor=self.config.worker_id,
            )
        if result.parsed is not None:
            normalized = result.parsed.model_dump_json(indent=2).encode("utf-8")
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
                expected_attempt=task.attempt,
                name=f"nmap-{task.task_id}-attempt-{task.attempt}.normalized.json",
                media_type="application/json",
                content=normalized,
                actor=self.config.worker_id,
            )
        if result.parse_error is not None:
            raise WorkerExecutionError(
                "Nmap process output was retained, but parsing failed: " + result.parse_error
            )
        if result.parsed is None:
            raise WorkerExecutionError("Nmap completed without normalized scan data.")

        discovered_tcp_ports = tuple(
            sorted(
                {
                    item.port
                    for item in result.parsed.services
                    if item.protocol.lower() == "tcp"
                }
            )
        )
        # New Tasks with an explicit service_version setting either run -sV
        # in the primary argv or disable it entirely. Preserve the historical
        # follow-up enrichment only for Tasks created before this option existed.
        if (
            discovered_tcp_ports
            and "service_version" not in task.input
            and profile not in {"top_udp", "common_udp"}
        ):
            service_detection_ports = discovered_tcp_ports
            service_detection = None
            try:
                service_detection = await service.run_service_detection(
                    engagement_id=task.engagement_id,
                    target=task.target,
                    ports=service_detection_ports,
                    third_party=third_party,
                    task_id=task.task_id,
                    attempt=task.attempt,
                    **(
                        {"resolved_targets": resolved_targets}
                        if resolved_targets else {}
                    ),
                )
            except ExecutionError as exc:
                result.parsed.warnings.append(
                    f"Nmap service version detection failed: {type(exc).__name__}: {exc}"
                )
            if service_detection is not None:
                for port, reason in service_detection.denied_ports:
                    result.parsed.warnings.append(
                        f"Scope advisory for TCP/{port}: {reason}; "
                        "the port was still included in service version detection."
                    )
                if service_detection.process is not None:
                    detection_process = service_detection.process
                    await asyncio.to_thread(
                        save_task_artifact,
                        task.task_id,
                        expected_attempt=task.attempt,
                        name=(
                            f"nmap-service-detection-{task.task_id}-"
                            f"attempt-{task.attempt}.xml"
                        ),
                        media_type="application/xml",
                        content=detection_process.stdout,
                        actor=self.config.worker_id,
                    )
                    if detection_process.stderr:
                        await asyncio.to_thread(
                            save_task_artifact,
                            task.task_id,
                            expected_attempt=task.attempt,
                            name=(
                                f"nmap-service-detection-{task.task_id}-"
                                f"attempt-{task.attempt}.stderr.txt"
                            ),
                            media_type="text/plain; charset=utf-8",
                            content=detection_process.stderr,
                            actor=self.config.worker_id,
                        )
                    if service_detection.parsed is not None:
                        detection_normalized = (
                            service_detection.parsed.model_dump_json(indent=2).encode("utf-8")
                        )
                        await asyncio.to_thread(
                            save_task_artifact,
                            task.task_id,
                            expected_attempt=task.attempt,
                            name=(
                                f"nmap-service-detection-{task.task_id}-"
                                f"attempt-{task.attempt}.normalized.json"
                            ),
                            media_type="application/json",
                            content=detection_normalized,
                            actor=self.config.worker_id,
                        )
                        detected_by_key = {
                            (item.host, item.port, item.protocol): item
                            for item in service_detection.parsed.services
                        }
                        result.parsed.services = [
                            detected_by_key.get(
                                (item.host, item.port, item.protocol), item
                            )
                            for item in result.parsed.services
                        ]
                        result.parsed.findings.extend(service_detection.parsed.findings)
                        result.parsed.warnings.extend(service_detection.parsed.warnings)
                    if service_detection.parse_error is not None:
                        result.parsed.warnings.append(
                            "Nmap service version detection output was retained but "
                            f"could not be parsed: {service_detection.parse_error}"
                        )
                elif service_detection.denied_ports:
                    result.parsed.warnings.append(
                        "Scope decisions marked every discovered TCP port outside the "
                        "configured Scope; service version detection still ran for all ports."
                    )


        cve_ids = list(
            dict.fromkeys(
                cve_id
                for finding in result.parsed.findings
                for cve_id in finding.cve_ids
            )
        )
        if enrich:
            try:
                (
                    vulnerabilities,
                    research_warnings,
                    cve_sources,
                ) = await asyncio.to_thread(research_cves, cve_ids)
            except Exception as exc:
                vulnerabilities, cve_sources = [], []
                research_warnings = [
                    f"CVE enrichment failed: {type(exc).__name__}: {exc}"
                ]
            try:
                (
                    service_results,
                    service_warnings,
                    service_sources,
                ) = await asyncio.to_thread(
                    research_services, result.parsed.services
                )
            except Exception as exc:
                warning = (
                    f"Service enrichment failed: {type(exc).__name__}: {exc}"
                )
                service_results = [
                    {
                        "fingerprint": service,
                        "candidates": [],
                        "notes": [warning],
                    }
                    for service in result.parsed.services
                ]
                service_warnings, service_sources = [warning], []
            try:
                (
                    component_research,
                    component_warnings,
                    component_sources,
                ) = await asyncio.to_thread(
                    research_components, result.parsed.components
                )
            except Exception as exc:
                warning = f"Component CVE enrichment failed: {type(exc).__name__}: {exc}"
                component_research, component_sources = [], []
                component_warnings = [warning]
        else:
            vulnerabilities, research_warnings, cve_sources = [], [], []
            service_results = [
                ServiceResearch(
                    fingerprint=service,
                    candidates=[],
                    notes=[],
                    lookup_status="not_attempted",
                )
                for service in result.parsed.services
            ]
            service_warnings, service_sources = [], []
            component_research, component_warnings, component_sources = [], [], []

        # A research adapter may return an empty or partial result set after a
        # successful scan. Preserve every original scanner fingerprint instead
        # of silently dropping service evidence from the saved report.
        researched_service_keys: set[tuple[str, int, str]] = set()
        for item in service_results:
            fingerprint = (
                item.get("fingerprint")
                if isinstance(item, dict)
                else getattr(item, "fingerprint", None)
            )
            if isinstance(fingerprint, dict):
                key = (
                    fingerprint.get("host"),
                    fingerprint.get("port"),
                    fingerprint.get("protocol"),
                )
            else:
                key = (
                    getattr(fingerprint, "host", None),
                    getattr(fingerprint, "port", None),
                    getattr(fingerprint, "protocol", None),
                )
            if (
                isinstance(key[0], str)
                and isinstance(key[1], int)
                and isinstance(key[2], str)
            ):
                researched_service_keys.add((key[0], key[1], key[2]))
        for service in result.parsed.services:
            service_key = (service.host, service.port, service.protocol)
            if service_key not in researched_service_keys:
                service_results.append(
                    ServiceResearch(
                        fingerprint=service,
                        candidates=[],
                        notes=[
                            "Service research returned no result; original scanner "
                            "fingerprint was retained."
                        ],
                        lookup_status="not_attempted",
                    )
                )
                researched_service_keys.add(service_key)

        recommendations = generate_follow_up_recommendations(
            result.parsed.services,
            result.parsed.hosts,
            service_results if enrich else [],
            service_warnings,
            service_sources,
        )
        saved_statuses = await asyncio.to_thread(
            get_recommendation_statuses,
            [item.recommendation_id for item in recommendations],
            task.engagement_id,
        )
        for recommendation in recommendations:
            if recommendation.recommendation_id in saved_statuses:
                recommendation.status = saved_statuses[recommendation.recommendation_id]

        report = ResearchReport(
            engagement_id=task.engagement_id,
            origin_task_id=task.task_id,
            origin_task_attempt=task.attempt,
            parser=result.parsed.parser,
            source_name=result.parsed.source_name,
            source_sha256=(
                result.parsed.source_sha256
                or hashlib.sha256(process.stdout).hexdigest()
            ),
            source_content=(
                result.parsed.source_content
                if result.parsed.source_content is not None
                else process.stdout.decode("utf-8", errors="strict")
            ),
            services=service_results,
            hosts=result.parsed.hosts,
            findings=result.parsed.findings,
            components=result.parsed.components,
            sbom_document=result.parsed.sbom_document,
            component_research=component_research,
            vulnerabilities=vulnerabilities,
            warnings=[
                *result.parsed.warnings,
                *research_warnings,
                *service_warnings,
                *component_warnings,
            ],
            sources_queried=list(dict.fromkeys(
                [*cve_sources, *service_sources, *component_sources]
            )),
            recommendations=recommendations,
        )
        report_id = await asyncio.to_thread(save_report, report)
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            expected_attempt=task.attempt,
            name=f"aptt-report-{task.task_id}-attempt-{task.attempt}.json",
            media_type="application/json",
            content=report.model_dump_json(indent=2).encode("utf-8"),
            actor=self.config.worker_id,
        )
        # Persist Nmap hosts and open service endpoints into the shared
        # Engagement inventory. IP identities are shared with DNSx/HTTPX;
        # service edges retain scanner provenance and remain unverified.
        nmap_artifact = f"nmap-{task.task_id}-attempt-{task.attempt}.xml"
        inventory_asset_ids: dict[tuple[str, str], str] = {}
        inventory_relationships: set[tuple[str, str, str]] = set()

        async def ensure_ip_asset(
            raw_address: str, *, details: dict[str, object]
        ) -> tuple[str, str] | None:
            try:
                normalized_address = ipaddress.ip_address(raw_address).compressed
            except ValueError:
                return None
            key = ("ip_address", normalized_address)
            asset_id = inventory_asset_ids.get(key)
            if asset_id is None:
                asset, _ = await asyncio.to_thread(
                    add_asset_observation,
                    task.engagement_id,
                    "ip_address",
                    normalized_address,
                    display_name=normalized_address,
                    source="nmap",
                    source_ref=nmap_artifact,
                    confidence="unverified",
                    details={
                        **details,
                        "task_id": task.task_id,
                        "tool_version": result.tool_version,
                    },
                    created_by=self.config.worker_id,
                )
                asset_id = asset.asset_id
                inventory_asset_ids[key] = asset_id
            return normalized_address, asset_id

        for host in result.parsed.hosts:
            host_identity = await ensure_ip_asset(
                host.address,
                details={
                    "observation": "nmap_host",
                    "status": host.status,
                    "hostname": host.hostname,
                    "mac_vendor": host.mac_vendor,
                    "os_matches": list(host.os_matches),
                },
            )
            if host_identity is None or not host.hostname:
                continue
            try:
                hostname_asset, _ = await asyncio.to_thread(
                    add_asset_observation,
                    task.engagement_id,
                    "hostname",
                    host.hostname,
                    display_name=host.hostname,
                    source="nmap",
                    source_ref=nmap_artifact,
                    confidence="unverified",
                    details={
                        "observation": "nmap_reverse_dns_name",
                        "address": host_identity[0],
                        "task_id": task.task_id,
                        "tool_version": result.tool_version,
                    },
                    created_by=self.config.worker_id,
                )
            except (UnicodeError, ValueError):
                # A malformed reverse-DNS label must not discard the scan report.
                continue
            inventory_asset_ids[("hostname", hostname_asset.canonical_value)] = (
                hostname_asset.asset_id
            )

        service_assets_created = 0
        for service in result.parsed.services:
            host_identity = await ensure_ip_asset(
                service.host,
                details={"observation": "nmap_service_host"},
            )
            if host_identity is None:
                continue
            protocol = service.protocol.lower()
            if protocol not in {"tcp", "udp", "sctp"}:
                continue
            endpoint_host = (
                f"[{host_identity[0]}]"
                if ":" in host_identity[0]
                else host_identity[0]
            )
            endpoint = f"{protocol}://{endpoint_host}:{service.port}"
            service_key = ("network_service", endpoint)
            service_asset_id = inventory_asset_ids.get(service_key)
            if service_asset_id is None:
                service_asset, _ = await asyncio.to_thread(
                    add_asset_observation,
                    task.engagement_id,
                    "network_service",
                    endpoint,
                    display_name=(
                        f"{protocol.upper()}/{service.port} "
                        f"{service.service or 'unknown'}"
                    ),
                    source="nmap",
                    source_ref=nmap_artifact,
                    confidence="unverified",
                    details={
                        "observation": "open_network_service",
                        "host": host_identity[0],
                        "port": service.port,
                        "protocol": protocol,
                        "state": service.state,
                        "service": service.service,
                        "product": service.product,
                        "version": service.version,
                        "extra_info": service.extra_info,
                        "cpe": list(service.cpe),
                        "task_id": task.task_id,
                        "tool_version": result.tool_version,
                    },
                    created_by=self.config.worker_id,
                )
                service_asset_id = service_asset.asset_id
                inventory_asset_ids[service_key] = service_asset_id
                service_assets_created += 1
            relationship_key = (
                host_identity[1],
                service_asset_id,
                "hosts_service",
            )
            if relationship_key in inventory_relationships:
                continue
            await asyncio.to_thread(
                add_asset_relationship,
                task.engagement_id,
                host_identity[1],
                service_asset_id,
                "hosts_service",
                source="nmap",
                source_ref=nmap_artifact,
                confidence="unverified",
                evidence={
                    "host": host_identity[0],
                    "port": service.port,
                    "protocol": protocol,
                    "state": service.state,
                    "service": service.service,
                    "product": service.product,
                    "version": service.version,
                    "task_id": task.task_id,
                    "tool_version": result.tool_version,
                    "inference": False,
                },
                created_by=self.config.worker_id,
            )
            inventory_relationships.add(relationship_key)

        return {
            "tool_id": "nmap",
            "tool_version": result.tool_version,
            "profile": profile,
            "report_id": report_id,
            "exit_code": process.exit_code,
            "duration_seconds": process.duration_seconds,
            "started_at": process.started_at.isoformat(),
            "finished_at": process.finished_at.isoformat(),
            "scope_preflight_decision_id": result.preflight_decision.decision_id,
            "assets_observed": len(inventory_asset_ids),
            "service_assets": service_assets_created,
            "asset_relationships": len(inventory_relationships),
            "parsed": result.parsed.model_dump(mode="json") if result.parsed else None,
        }
