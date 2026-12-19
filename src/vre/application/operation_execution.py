"""Shared operator-facing execution previews for registered Core operations."""

from __future__ import annotations

import shlex
from typing import Any

from vre.application.tool_profiles import ToolOptionProfileStore
from vre.tools.integrations import create_default_adapter_registry

WORKER_TOOL_BY_OPERATION = {
    "network.service_inventory": "nmap",
    "network.subdomain_enumeration": "subfinder",
    "network.dns_resolution": "dnsx",
    "web.endpoint_inventory": "httpx",
    "web.vulnerability_scan": "nuclei",
}

_PREVIEW_TARGETS = {
    "nmap": "192.0.2.1",
    "subfinder": "example.com",
    "dnsx": "example.com",
    "httpx": "http://192.0.2.1",
    "nuclei": "http://192.0.2.1",
}


def operation_execution_preview(
    tool_id: str,
    *,
    target: str | None = None,
    profile_store: ToolOptionProfileStore | None = None,
) -> dict[str, Any]:
    """Build the adapter's real argv using a documentation-only target placeholder.

    The preview never executes a process. It delegates argument construction to the
    same adapter used by Worker execution, so option validation and argv ordering
    cannot silently drift between the UI and the runtime.
    """
    normalized_tool = tool_id.casefold()
    adapters = create_default_adapter_registry(profile_store=profile_store)
    adapter = adapters.get(normalized_tool)
    if adapter is None:
        raise ValueError(f"No executable adapter is registered for {tool_id!r}.")
    store = profile_store or ToolOptionProfileStore()
    preview_target = target or _PREVIEW_TARGETS.get(normalized_tool)
    if not preview_target:
        raise ValueError(f"No preview target is defined for {normalized_tool!r}.")
    saved_options = store.get_profile(normalized_tool)
    if normalized_tool == "nmap":
        options = {"profile": "quick_tcp", **saved_options}
        command = adapter.build_command(target=preview_target, options=options)
        profile = str(options.get("profile", "quick_tcp"))
    else:
        command = adapter.build_command(target=preview_target)
        profile = "saved tool profile" if saved_options else "adapter defaults"
    argv = [command.executable, *command.args]
    if target is None:
        placeholder = _PREVIEW_TARGETS[normalized_tool]
        argv = [item.replace(placeholder, "<target>") for item in argv]
    return {
        "tool_id": normalized_tool,
        "adapter": type(adapter).__name__,
        "profile": profile,
        "argv": argv,
        "command": shlex.join(argv),
        "saved_options": saved_options,
        "target": target or "<target>",
        "stdin_preview": (
            command.stdin_data.decode("utf-8", errors="replace")
            .replace(preview_target, "<target>")
            if command.stdin_data else None
        ),
    }


def describe_stealth_strategy(strategy: Any) -> str | None:
    """Format the operator-selected assessment strategy without assuming its model type."""
    if strategy is None:
        return None
    if isinstance(strategy, dict):
        profile = strategy.get("profile", "standard")
        execution_mode = strategy.get("execution_mode", "controlled_validation")
    else:
        profile = getattr(strategy, "profile", "standard")
        execution_mode = getattr(strategy, "execution_mode", "controlled_validation")
    return f"{profile} / {execution_mode}"


def format_operation_execution_preview(
    tool_id: str | None,
    *,
    target: str | None = None,
    profile_store: ToolOptionProfileStore | None = None,
) -> list[str]:
    """Return concise, consistent execution details for CLI Shell and TUI."""
    if tool_id is None:
        return [
            "Execution: shared Core workflow; no external Worker adapter is registered."
        ]
    try:
        preview = operation_execution_preview(
            tool_id, target=target, profile_store=profile_store
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        return [
            f"Tool: {tool_id}",
            "Adapter preview: unavailable",
            f"Configuration error: {exc}",
        ]
    lines = [
        f"Tool: {preview['tool_id']}",
        f"Adapter: {preview['adapter']}",
        f"Profile: {preview['profile']}",
        f"Effective argv: {preview['command']}",
    ]
    if preview["saved_options"]:
        lines.append(f"Saved options: {preview['saved_options']}")
    if preview["stdin_preview"]:
        lines.append(f"Standard input: {preview['stdin_preview'].strip()}")
    lines.append(
        f"Configure: tools options {tool_id} · tools configure {tool_id} · "
        f"tools preview {tool_id} --target <target>"
        if tool_id == "nmap"
        else (
            f"Configure: tools options {tool_id} · tools configure {tool_id} · "
            f"tools preview {tool_id} --target <target>"
        )
    )
    lines.append("Preview only; no external process was started.")
    return lines
