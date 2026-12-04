"""PostgreSQL-backed background worker for bounded tool execution."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from vre.core.tasks import TaskAction, TaskRecord, TaskStatus
from vre.storage import (
    claim_next_task,
    get_scope_decision,
    get_task,
    heartbeat_task_lease,
    recover_expired_task_leases,
    save_task_artifact,
    transition_task_record,
)
from vre.tools.execution import ExecutionDenied, NmapExecutionService
from vre.tools.scope_gate import PersistentScopeExecutionGate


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

    This first worker supports only the implemented Nmap quick_tcp adapter.
    Tasks for unsupported tool IDs are left queued for a future adapter rather
    than being consumed, failed, or executed through shell commands.
    """

    def __init__(self, config: WorkerConfig) -> None:
        self.config = config
        self._active: set[asyncio.Task[None]] = set()

    async def run_once(self, *, engagement_id: str | None = None) -> bool:
        """Claim and execute at most one eligible task."""
        await asyncio.to_thread(
            recover_expired_task_leases, actor=self.config.worker_id
        )
        task = await asyncio.to_thread(
            claim_next_task,
            worker_id=self.config.worker_id,
            actor=self.config.worker_id,
            engagement_id=engagement_id,
            tool_id="nmap",
            lease_seconds=self.config.lease_seconds,
        )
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
                    task = await asyncio.to_thread(
                        claim_next_task,
                        worker_id=self.config.worker_id,
                        actor=self.config.worker_id,
                        tool_id="nmap",
                        lease_seconds=self.config.lease_seconds,
                    )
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

    async def _execute_claimed(self, task: TaskRecord) -> None:
        """Run one claimed task while renewing its lease and watching cancellation."""
        execution = asyncio.create_task(self._execute_supported_task(task))
        monitor = asyncio.create_task(self._monitor_lease(task.task_id, execution))
        try:
            done, _ = await asyncio.wait(
                {execution, monitor}, return_when=asyncio.FIRST_COMPLETED
            )
            if monitor in done:
                monitor_result = monitor.result()
                if monitor_result == "cancelled":
                    await asyncio.gather(execution, return_exceptions=True)
                    await asyncio.to_thread(
                        transition_task_record,
                        task.task_id,
                        TaskAction.CONFIRM_CANCEL,
                        actor=self.config.worker_id,
                        worker_id=self.config.worker_id,
                    )
                    return
                if monitor_result == "lease_lost":
                    execution.cancel()
                    await asyncio.gather(execution, return_exceptions=True)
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
                )
                return
            await asyncio.to_thread(
                transition_task_record,
                task.task_id,
                TaskAction.COMPLETE,
                actor=self.config.worker_id,
                worker_id=self.config.worker_id,
                result=result,
            )
        except asyncio.CancelledError:
            execution.cancel()
            await asyncio.gather(execution, return_exceptions=True)
            raise
        except ExecutionDenied as exc:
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
                    error=f"Execution-time policy denied launch: {exc}"[:4000],
                )
            except ValueError:
                return
        except Exception as exc:
            if not monitor.done():
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)
            try:
                await asyncio.to_thread(
                    transition_task_record,
                    task.task_id,
                    TaskAction.FAIL,
                    actor=self.config.worker_id,
                    worker_id=self.config.worker_id,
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
        self, task_id: str, execution: asyncio.Task[dict[str, Any]]
    ) -> str:
        """Renew the lease and propagate persisted cancellation to the subprocess."""
        loop = asyncio.get_running_loop()
        heartbeat_due = loop.time() + self.config.lease_seconds / 3
        poll_interval = min(1.0, max(0.1, self.config.lease_seconds / 6))
        while not execution.done():
            await asyncio.sleep(poll_interval)
            current = await asyncio.to_thread(get_task, task_id)
            if current is None or current.worker_id != self.config.worker_id:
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
                        lease_seconds=self.config.lease_seconds,
                    )
                except ValueError:
                    execution.cancel()
                    return "lease_lost"
                heartbeat_due = loop.time() + self.config.lease_seconds / 3
        return "finished"

    async def _execute_supported_task(self, task: TaskRecord) -> dict[str, Any]:
        """Dispatch only to the explicitly implemented adapter for this task."""
        if task.tool_id != "nmap":
            raise WorkerExecutionError(
                f"No executable adapter is registered for tool {task.tool_id!r}."
            )
        if task.action != "active_scanning":
            raise WorkerExecutionError(
                f"Nmap worker does not support task action {task.action!r}."
            )
        profile = task.input.get("profile", "quick_tcp")
        if profile != "quick_tcp":
            raise WorkerExecutionError(
                f"Unsupported Nmap profile {profile!r}; only quick_tcp is implemented."
            )
        if task.scope_decision_id is None:
            raise WorkerExecutionError("Task has no persisted Scope decision.")
        prior = await asyncio.to_thread(
            get_scope_decision, task.engagement_id, task.scope_decision_id
        )
        if prior is None:
            raise WorkerExecutionError("Task Scope decision could not be loaded.")
        third_party = prior["request"].third_party

        gate = PersistentScopeExecutionGate(actor=self.config.worker_id)
        service = NmapExecutionService(actor=self.config.worker_id, gate=gate)
        result = await service.run_quick_tcp(
            engagement_id=task.engagement_id,
            target=task.target,
            third_party=third_party,
            task_id=task.task_id,
            attempt=task.attempt,
        )

        process = result.process
        await asyncio.to_thread(
            save_task_artifact,
            task.task_id,
            name=f"nmap-{task.task_id}-attempt-{task.attempt}.xml",
            media_type="application/xml",
            content=process.stdout,
            actor=self.config.worker_id,
        )
        if process.stderr:
            await asyncio.to_thread(
                save_task_artifact,
                task.task_id,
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
                name=f"nmap-{task.task_id}-attempt-{task.attempt}.normalized.json",
                media_type="application/json",
                content=normalized,
                actor=self.config.worker_id,
            )
        if result.parse_error is not None:
            raise WorkerExecutionError(
                "Nmap process output was retained, but parsing failed: " + result.parse_error
            )
        return {
            "tool_id": "nmap",
            "tool_version": result.tool_version,
            "profile": "quick_tcp",
            "exit_code": process.exit_code,
            "duration_seconds": process.duration_seconds,
            "started_at": process.started_at.isoformat(),
            "finished_at": process.finished_at.isoformat(),
            "scope_preflight_decision_id": result.preflight_decision.decision_id,
            "parsed": result.parsed.model_dump(mode="json") if result.parsed else None,
        }
