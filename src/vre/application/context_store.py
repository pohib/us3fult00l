"""User-controlled local persistence for the active workspace context."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CONTEXT_SCHEMA_VERSION = 2
_SUPPORTED_CONTEXT_SCHEMA_VERSIONS = {1, 2}
ASSESSMENT_STAGE_IDS = (
    "engagement_setup", "external_reconnaissance", "vulnerability_research",
    "poc_engineering", "initial_access", "internal_reconnaissance",
    "privilege_escalation_research", "persistence_research",
    "post_exploitation_research", "lateral_movement_pivot_research",
    "cleanup_recovery", "reporting",
)


@dataclass(frozen=True, slots=True)
class WorkspaceContext:
    """Selected Project, optional Engagement and its current assessment stage."""

    project_id: str | None = None
    engagement_id: str | None = None
    stage_id: str | None = None

    def __post_init__(self) -> None:
        if self.engagement_id is not None and self.project_id is None:
            raise ValueError("An active Engagement requires an active Project.")
        if self.stage_id is not None and self.engagement_id is None:
            raise ValueError("An active assessment stage requires an active Engagement.")
        if self.stage_id is not None and self.stage_id not in ASSESSMENT_STAGE_IDS:
            raise ValueError(f"Unknown assessment stage: {self.stage_id}")
        for value in (self.project_id, self.engagement_id):
            if value is not None and (not value.strip() or len(value) > 36):
                raise ValueError("Workspace context identifiers must contain 1 to 36 characters.")


class WorkspaceContextStore:
    """Persist only non-secret context IDs in a per-user configuration file.

    Set APTT_WORKSPACE_CONTEXT_FILE to isolate a workspace or override the
    default per-user location. The file is atomically replaced on updates.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or self.default_path()

    @staticmethod
    def default_path() -> Path:
        override = os.environ.get("APTT_WORKSPACE_CONTEXT_FILE")
        if override:
            return Path(override).expanduser()
        if os.name == "nt":
            root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        else:
            root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        return root / "aptt" / "workspace-context.json"

    def load(self) -> WorkspaceContext:
        if not self.path.exists():
            return WorkspaceContext()
        try:
            payload: Any = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            message = f"Cannot read workspace context at {self.path}: {exc}"
            raise ValueError(message) from exc
        valid_schema = isinstance(payload, dict) and (
            payload.get("schema_version") in _SUPPORTED_CONTEXT_SCHEMA_VERSIONS
        )
        if not valid_schema:
            message = "Unsupported or malformed APTT workspace context file."
            raise ValueError(message)
        project_id = payload.get("project_id")
        engagement_id = payload.get("engagement_id")
        stage_id = payload.get("stage_id")
        if project_id is not None and not isinstance(project_id, str):
            raise ValueError("Workspace context project_id must be a string or null.")
        if engagement_id is not None and not isinstance(engagement_id, str):
            raise ValueError("Workspace context engagement_id must be a string or null.")
        if stage_id is not None and not isinstance(stage_id, str):
            raise ValueError("Workspace context stage_id must be a string or null.")
        return WorkspaceContext(
            project_id=project_id, engagement_id=engagement_id, stage_id=stage_id
        )

    def save(self, context: WorkspaceContext) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": _CONTEXT_SCHEMA_VERSION,
            "project_id": context.project_id,
            "engagement_id": context.engagement_id,
            "stage_id": context.stage_id,
        }
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        try:
            temporary.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                temporary.chmod(0o600)
            os.replace(temporary, self.path)
        finally:
            if temporary.exists():
                temporary.unlink()

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)
