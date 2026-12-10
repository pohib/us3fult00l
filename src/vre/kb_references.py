"""Curated links from deterministic Planner recommendations to KB articles."""


_CORE_ARTICLE = "aptt.core.command-generation"

_OBJECTIVE_ARTICLES: dict[str, tuple[str, ...]] = {
    "Identify the service product and exact version": (
        "aptt.tools.nmap.service-version",
    ),
    "Identify the operating system and platform family": (
        "aptt.tools.nmap.os-detection",
    ),
    "Collect Linux distribution and package inventory": (
        "aptt.endpoint.linux.security-assessment",
    ),
    "Collect Windows OS, installed-software, and hotfix inventory": (
        "aptt.endpoint.windows.security-assessment",
    ),
    "Collect HTTP response metadata and TLS certificate details": (
        "aptt.owasp.wstg.assessment-workflow",
        "aptt.network.tls.configuration-assessment",
    ),
    "Identify SMB protocol and security configuration": (
        "aptt.endpoint.active-directory.security-assessment",
        "aptt.tools.netexec.smb-assessment",
    ),
    "Identify RDP security and encryption configuration": (
        "aptt.endpoint.windows.security-assessment",
    ),
    "Collect LDAP RootDSE capability metadata": (
        "aptt.endpoint.active-directory.security-assessment",
        "aptt.identity.ldap.signing-channel-binding",
        "aptt.tools.netexec.ldap-active-directory",
        "aptt.tools.impacket.ldap-kerberos",
    ),
    "Collect DNS server identity metadata": (
        "aptt.network.dns.security-assessment",
    ),
    "Identify Active Directory domain-controller indicators": (
        "aptt.tools.nmap.nse",
        "aptt.endpoint.active-directory.security-assessment",
        "aptt.identity.ldap.signing-channel-binding",
        "aptt.tools.netexec.ldap-active-directory",
        "aptt.tools.impacket.ldap-kerberos",
        "aptt.tools.bloodhound.ad-assessment",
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
    references.extend(_OBJECTIVE_ARTICLES.get(objective, ()))
    if tool == "nmap":
        if objective.startswith("Collect ") or (
            objective.startswith("Identify ") and objective not in _OBJECTIVE_ARTICLES
        ):
            references.append("aptt.tools.nmap.nse")
        if objective.startswith("Investigate no-open-ports result"):
            references.append("aptt.network.discovery-coverage")
    return list(dict.fromkeys(references))
