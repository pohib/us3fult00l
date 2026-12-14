"""Shared context bindings for planner evidence and reviewed task artifacts."""

from __future__ import annotations

_EVIDENCE_CONTEXT_BINDINGS = (
    ("kubernetes.", "cluster_id", "cluster_id"),
    ("network.dns_", "domain", "domain"),
    ("network.subdomains", "domain", "domain"),
    ("network.resolved_addresses", "domain", "domain"),
    ("network.", "target", "target"),
    ("web.", "base_url", "base_url"),
    ("source.", "source_ref", "source_ref"),
    ("vulnerability.", "finding_ref", "finding_ref"),
    ("poc.", "finding_ref", "finding_ref"),
    ("access.", "session_ref", "session_ref"),
    ("internal.", "session_ref", "session_ref"),
    ("privilege.", "session_ref", "session_ref"),
    ("persistence.", "host_ref", "host_ref"),
    ("post_exploitation.", "session_ref", "session_ref"),
    ("lateral.", "network_ref", "network_ref"),
)

_EXACT_TASK_TARGET_INPUTS = {
    "network.dns_resolution": "domain",
    "network.subdomain_enumeration": "domain",
}
_TASK_TARGET_PREFIX_INPUTS = (
    ("network.", "target"),
    ("web.", "base_url"),
    ("source.", "source_ref"),
)


def evidence_context_binding(evidence_key: str) -> tuple[str, str] | None:
    """Return the operator-input and evidence-source keys for one evidence class."""
    for prefix, input_key, source_key in _EVIDENCE_CONTEXT_BINDINGS:
        if evidence_key.startswith(prefix):
            return input_key, source_key
    return None


def task_target_input_key(operation_id: str) -> str | None:
    """Return the immutable plan input that a Task target must match."""
    exact = _EXACT_TASK_TARGET_INPUTS.get(operation_id)
    if exact is not None:
        return exact
    for prefix, input_key in _TASK_TARGET_PREFIX_INPUTS:
        if operation_id.startswith(prefix):
            return input_key
    return None
