"""Curated links from deterministic Planner recommendations to KB articles."""


_CORE_ARTICLE = "aptt.core.command-generation"

_OBJECTIVE_ARTICLES: dict[str, tuple[str, ...]] = {
    "Identify the service product and exact version": (
        "aptt.tools.nmap.service-version",
    ),
    "Identify the operating system and platform family": (
        "aptt.tools.nmap.os-detection",
    ),
    "Identify Active Directory domain-controller indicators": (
        "aptt.tools.nmap.nse",
        "aptt.endpoint.active-directory.security-assessment",
        "aptt.identity.ldap.signing-channel-binding",
    ),
    "Establish common TCP service coverage": (
        "aptt.network.discovery-coverage",
    ),
}


def references_for_recommendation(objective: str, tool: str) -> list[str]:
    """Return stable, curated KB IDs relevant to a Planner recommendation.

    The mapping is deterministic and deliberately conservative: a reference is
    included only when a substantive article exists for the objective/tool.
    """
    references = [_CORE_ARTICLE]
    if tool == "nmap":
        references.extend(_OBJECTIVE_ARTICLES.get(objective, ()))
        if objective.startswith("Collect ") or (
            objective.startswith("Identify ") and objective not in _OBJECTIVE_ARTICLES
        ):
            references.append("aptt.tools.nmap.nse")
        if objective.startswith("Investigate no-open-ports result"):
            references.append("aptt.network.discovery-coverage")
    return list(dict.fromkeys(references))
