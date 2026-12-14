"""CLI compatibility exports for the shared workspace context service."""

from vre.application.context import (
    ResolvedWorkspaceContext,
    WorkspaceContextService,
)
from vre.application.context_store import WorkspaceContext, WorkspaceContextStore

__all__ = [
    "ResolvedWorkspaceContext",
    "WorkspaceContext",
    "WorkspaceContextService",
    "WorkspaceContextStore",
]
