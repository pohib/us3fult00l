"""Declarative tool capabilities; this catalog does not execute external tools."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ToolDomain = Literal[
    "api",
    "bluetooth",
    "cloud",
    "container",
    "database",
    "dependency",
    "firmware",
    "identity",
    "iot",
    "linux",
    "macos",
    "mobile",
    "network",
    "web",
    "wifi",
    "windows",
]
ToolAction = Literal[
    "active_scan",
    "authenticated_check",
    "cleanup",
    "diagnostic_validation",
    "exploit_execution",
    "low_impact_discovery",
    "passive_collection",
    "post_access",
]
ToolPlatform = Literal["kali", "linux", "macos", "windows"]
IntegrationLevel = Literal["catalog_only", "command_guidance", "import_only"]

# Keep Worker dispatch and advertised executable adapters in one explicit contract.
EXECUTABLE_WORKER_TOOL_IDS = ("nmap", "subfinder", "httpx", "dnsx", "nuclei")


class ToolOption(BaseModel):
    """Discoverable, validated option metadata shared by every operator interface."""

    model_config = ConfigDict(frozen=True)

    key: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    flag: str
    description: str
    value_type: Literal["boolean", "string", "enum", "integer"] = "boolean"
    default: str | int | bool | None = None
    choices: tuple[str, ...] = ()
    pattern: str | None = None
    minimum: int | None = None
    maximum: int | None = None
    required: bool = False
    conflicts: tuple[str, ...] = ()
    impact: str = "low"
    privilege: str = "none"
    scope_required: bool = True
    approval_required: bool = False


class ToolCapability(
        BaseModel,
    ):
    """Machine-readable description of a tool's current APTT integration."""

    model_config = ConfigDict(frozen=True)

    tool_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    display_name: str
    domains: tuple[ToolDomain, ...]
    supported_platforms: tuple[ToolPlatform, ...]
    actions: tuple[ToolAction, ...]
    import_formats: tuple[str, ...] = ()
    output_formats: tuple[str, ...] = ()
    integration_level: IntegrationLevel = "catalog_only"
    execution_adapter: bool = False
    notes: str = ""
    options: tuple[ToolOption, ...] = ()


class ToolCapabilityRegistry:
    """In-memory registry for deterministic tool discovery and planner queries."""

    def __init__(self, capabilities: tuple[ToolCapability, ...] = ()) -> None:
        self._capabilities: dict[str, ToolCapability] = {}
        for capability in capabilities:
            self.register(capability)

    def register(
        self, capability: ToolCapability, *, replace: bool = False
    ) -> None:
        tool_id = capability.tool_id.casefold()
        if tool_id in self._capabilities and not replace:
            raise ValueError(f"Tool capability already registered: {tool_id}")
        self._capabilities[tool_id] = capability

    def get(self, tool_id: str) -> ToolCapability | None:
        capability = self._capabilities.get(tool_id.casefold())
        return capability.model_copy(deep=True) if capability is not None else None

    def list(
        self,
        domain: str | None = None,
        action: str | None = None,
        platform: str | None = None,
        import_format: str | None = None,
    ) -> list[ToolCapability]:
        normalized_domain = domain.casefold() if domain else None
        normalized_action = action.casefold() if action else None
        normalized_platform = platform.casefold() if platform else None
        normalized_format = import_format.casefold() if import_format else None
        matches = [
            capability
            for capability in self._capabilities.values()
            if (
                normalized_domain is None
                or normalized_domain in capability.domains
            )
            and (
                normalized_action is None
                or normalized_action in capability.actions
            )
            and (
                normalized_platform is None
                or normalized_platform in capability.supported_platforms
            )
            and (
                normalized_format is None
                or normalized_format in capability.import_formats
            )
        ]
        return [
            item.model_copy(deep=True)
            for item in sorted(matches, key=lambda value: value.display_name.casefold())
        ]

    def supports(self, tool_id: str, action: str) -> bool:
        capability = self._capabilities.get(tool_id.casefold())
        return capability is not None and action.casefold() in capability.actions

    def can_execute(self, tool_id: str, action: str) -> bool:
        """Return true only when an adapter is implemented for the requested action."""
        capability = self._capabilities.get(tool_id.casefold())
        return (
            capability is not None
            and capability.execution_adapter
            and action.casefold() in capability.actions
        )


BUILTIN_TOOL_CAPABILITIES = (
    ToolCapability(
        tool_id="dnsx", display_name="ProjectDiscovery dnsx",
        domains=("network",), supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("low_impact_discovery",), output_formats=("dnsx_jsonl",),
        integration_level="command_guidance", execution_adapter=True,
        options=(
            ToolOption(
                key="a_records", flag="-a",
                description="Collect A records.", default=True,
            ),
            ToolOption(
                key="aaaa_records",
                flag="-aaaa",
                description="Collect AAAA records.",
                default=True
            ),
            ToolOption(
                key="cname_records",
                flag="-cname",
                description="Collect CNAME records.",
                default=True
            ),
            ToolOption(
                key="mx_records",
                flag="-mx",
                description="Collect MX records.",
                default=True
            ),
            ToolOption(
                key="ns_records",
                flag="-ns",
                description="Collect NS records.",
                default=True
            ),
            ToolOption(
                key="txt_records",
                flag="-txt",
                description="Collect TXT records.",
                default=True
            ),
            ToolOption(
                key="srv_records",
                flag="-srv",
                description="Collect SRV records.",
                default=True
            ),
            ToolOption(
                key="soa_records",
                flag="-soa",
                description="Collect SOA records.",
                default=True
            ),
            ToolOption(
                key="caa_records",
                flag="-caa",
                description="Collect CAA records.",
                default=True
            ),
            ToolOption(
                key="retries",
                flag="-retry",
                description="DNS retry count.",
                value_type="integer",
                default=1,
                minimum=0,
                maximum=10
            ),
            ToolOption(
                key="timeout",
                flag="-timeout",
                description="Per-query timeout in seconds.",
                value_type="integer",
                default=2,
                minimum=1,
                maximum=30
            ),
            ToolOption(
                key="threads",
                flag="-t",
                description="Concurrent DNS workers.",
                value_type="integer",
                default=1,
                minimum=1,
                maximum=100
            ),
            ToolOption(
                key="rate_limit",
                flag="-rl",
                description="Maximum DNS queries per second.",
                value_type="integer",
                default=5,
                minimum=1,
                maximum=10000
            ),
            ToolOption(
                key="additional_args", flag="(argv)",
                description=(
                    "Additional native argv tokens as a JSON string array. "
                    "APTT-managed target/output arguments cannot be replaced."
                ),
                value_type="string",
            ),
        ),
        notes=(
            "Bounded DNS record inventory for one scoped domain; record types and "
            "query throughput are configurable. No subdomain enumeration, brute "
            "force, recursion, or AXFR."
        ),
    ),
    ToolCapability(
        tool_id="httpx",
        display_name="ProjectDiscovery HTTPX",
        domains=("network", "web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("low_impact_discovery",),
        output_formats=("httpx_jsonl",),
        integration_level="command_guidance",
        execution_adapter=True,
        options=(
            ToolOption(
                key="status_code",
                flag="-sc",
                description="Collect HTTP status codes.",
                default=True
            ),
            ToolOption(
                key="title",
                flag="-title",
                description="Collect page titles.",
                default=True
            ),
            ToolOption(
                key="webserver",
                flag="-server",
                description="Collect web server headers.",
                default=True
            ),
            ToolOption(
                key="content_type",
                flag="-ct",
                description="Collect content types.",
                default=True
            ),
            ToolOption(
                key="technologies",
                flag="-td",
                description="Collect technology fingerprints.",
                default=True
            ),
            ToolOption(
                key="host_ip",
                flag="-ip",
                description="Collect the connected host IP.",
                default=True
            ),
            ToolOption(
                key="method",
                flag="-x",
                description="HTTP request method.",
                value_type="enum",
                default="GET",
                choices=("GET", "HEAD")
            ),
            ToolOption(
                key="timeout",
                flag="-timeout",
                description="Per-request timeout in seconds.",
                value_type="integer",
                default=10,
                minimum=1,
                maximum=120
            ),
            ToolOption(
                key="threads",
                flag="-threads",
                description="Concurrent HTTP workers.",
                value_type="integer",
                default=1,
                minimum=1,
                maximum=100
            ),
            ToolOption(
                key="retries",
                flag="-retries",
                description="Request retry count.",
                value_type="integer",
                default=0,
                minimum=0,
                maximum=5
            ),
            ToolOption(
                key="rate_limit",
                flag="-rate-limit",
                description="Maximum requests per second.",
                value_type="integer",
                default=5,
                minimum=1,
                maximum=1000
            ),
            ToolOption(
                key="additional_args", flag="(argv)",
                description=(
                    "Additional native argv tokens as a JSON string array. "
                    "APTT-managed target/output arguments cannot be replaced."
                ),
                value_type="string",
            ),
        ),
        notes=(
            "Runs a single-origin HTTP service probe with DNS pinning. Redirect "
            "following remains disabled so the request cannot silently leave the "
            "operator-selected origin; output fields and request tuning are configurable."
        ),
    ),
    ToolCapability(
        tool_id="subfinder",
        display_name="Subfinder",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection",),
        output_formats=("subfinder_jsonl",),
        integration_level="command_guidance",
        execution_adapter=True,
        options=(
            ToolOption(
                key="all_sources",
                flag="-all",
                description="Use all configured passive sources.",
                default=False
            ),
            ToolOption(
                key="recursive",
                flag="-recursive",
                description="Enable recursive passive enumeration.",
                default=False
            ),
            ToolOption(
                key="sources",
                flag="-s",
                description="Comma-separated passive source names.",
                value_type="string",
                pattern=r"^[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)*$"
            ),
            ToolOption(
                key="exclude_sources",
                flag="-es",
                description="Comma-separated passive sources to exclude.",
                value_type="string",
                pattern=r"^[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)*$"
            ),
            ToolOption(
                key="timeout",
                flag="-timeout",
                description="Per-source timeout in seconds.",
                value_type="integer",
                default=10,
                minimum=1,
                maximum=300
            ),
            ToolOption(
                key="max_time",
                flag="-max-time",
                description="Maximum enumeration time in minutes.",
                value_type="integer",
                default=10,
                minimum=1,
                maximum=120
            ),
            ToolOption(
                key="threads",
                flag="-t",
                description="Concurrent source workers.",
                value_type="integer",
                default=10,
                minimum=1,
                maximum=100
            ),
            ToolOption(
                key="rate_limit",
                flag="-rl",
                description="Maximum requests per second.",
                value_type="integer",
                minimum=1,
                maximum=10000
            ),
            ToolOption(
                key="additional_args", flag="(argv)",
                description=(
                    "Additional native argv tokens as a JSON string array. "
                    "APTT-managed target/output arguments cannot be replaced."
                ),
                value_type="string",
            ),
        ),
        notes=(
            "Executes passive subdomain enumeration for a domain. Source selection, "
            "recursion, concurrency and time budgets are configurable."
        ),
    ),
    ToolCapability(
        tool_id="nmap",
        display_name="Nmap",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("low_impact_discovery", "active_scan", "authenticated_check"),
        import_formats=("nmap_text", "nmap_xml", "nmap_grepable"),
        output_formats=("nmap_text", "nmap_xml", "nmap_grepable"),
        integration_level="command_guidance",
        execution_adapter=True,
        options=(
            ToolOption(
                key="service_version", flag="-sV",
                description="Probe open ports to identify service names and versions.",
                default=False, impact="active", privilege="none",
            ),
            ToolOption(
                key="default_scripts", flag="-sC",
                description=(
                    "Run Nmap's default NSE script set; scripts may send additional probes."
                ),
                default=False, impact="active", privilege="none",
                conflicts=("scripts",),
            ),
            ToolOption(
                key="os_detection", flag="-O",
                description="Enable TCP/IP stack fingerprinting to infer the operating system.",
                default=False, impact="active", privilege="raw-sockets",
            ),
            ToolOption(
                key="ports", flag="-p",
                description="Select TCP/UDP ports or ranges, e.g. 22,80,443 or 1-1024.",
                value_type="string", default=None,
                pattern=r"^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$",
                minimum=1, maximum=65535, impact="active",
            ),
            ToolOption(
                key="retries", flag="--max-retries",
                description="Limit retransmissions per probe (0–10).",
                value_type="integer", default=None, minimum=0, maximum=10,
                impact="active",
            ),
            ToolOption(
                key="timing", flag="-T",
                description=(
                    "Set timing template: T0 paranoid through T5 insane; "
                    "faster templates are noisier."
                ),
                value_type="enum", default="T2",
                choices=("T0", "T1", "T2", "T3", "T4", "T5"),
                impact="active",
            ),
            ToolOption(
                key="arp_discovery", flag="-PR",
                description=(
                    "Use ARP discovery on local Ethernet networks; Nmap may use it "
                    "automatically for directly connected IPv4 targets."
                ),
                default=False, impact="active", privilege="raw-sockets",
            ),
            ToolOption(
                key="host_timeout", flag="--host-timeout",
                description=(
                    "Stop work on a host after a duration such as 30s, 2m, or 1h."
                ),
                value_type="string", default=None,
                pattern=r"^[1-9][0-9]*(?:ms|s|m|h)$",
                impact="active",
            ),
            ToolOption(
                key="scan_delay", flag="--scan-delay",
                description=(
                    "Set the minimum delay between probes, e.g. 100ms, 1s, or 2m."
                ),
                value_type="string", default=None,
                pattern=r"^[1-9][0-9]*(?:ms|s|m|h)$",
                impact="active",
            ),
            ToolOption(
                key="max_rate", flag="--max-rate",
                description="Cap the packet rate in packets per second.",
                value_type="integer", default=None, minimum=1, maximum=2147483647,
                impact="active",
            ),
            ToolOption(
                key="source_port", flag="-g",
                description="Use the specified source port for Nmap probes.",
                value_type="integer", default=None, minimum=1, maximum=65535,
                impact="active",
            ),
            ToolOption(
                key="additional_args", flag="(argv)",
                description=(
                    "Additional Nmap arguments as a JSON string array. Arguments are "
                    "passed directly without a shell; target and output-control arguments "
                    "remain managed by APTT."
                ),
                value_type="string", default=None,
                impact="active",
            ),
            ToolOption(
                key="profile", flag="",
                description=(
                    "Built-in Nmap scan preset used when an operation does not "
                    "override its per-run profile."
                ),
                value_type="enum", default="quick_tcp",
                choices=(
                    "quick_tcp", "top_tcp", "syn_tcp", "full_tcp", "os_detection",
                    "nse", "top_udp", "common_udp", "tcp_udp",
                ),
                impact="active",
            ),
            ToolOption(
                key="scripts", flag="--script",
                description="Select NSE categories or script names (comma-separated).",
                value_type="string", default=None,
                pattern=r"^[a-z0-9][a-z0-9_.-]*(?:,[a-z0-9][a-z0-9_.-]*)*$",
                impact="active", conflicts=("default_scripts",),
            ),
        ),
        notes=(
            "The adapter builds quick_tcp, top_tcp (top 1000 TCP ports), syn_tcp "
            "(SYN scan of the top 1000 TCP ports), full_tcp (all 65535 TCP ports), "
            "os_detection (-O OS fingerprinting), nse (selected NSE categories or "
            "script names), top_udp (top 100 UDP ports), common_udp (common UDP "
            "service ports), tcp_udp (top 100 ports on both protocols with independent "
            "Scope decisions), plus explicit-port "
            "service/version detection. XML normalization retains OS matches and NSE "
            "findings; the Worker executes all nine profiles."
        ),
    ),
    ToolCapability(
        tool_id="host-shell",
        display_name="Host shell",
        domains=("linux",),
        supported_platforms=("kali", "linux"),
        actions=("authenticated_check",),
        integration_level="command_guidance",
        notes=(
            "APTT generates operator-run Linux inventory commands for evidence collection. "
            "No remote shell or local command execution adapter is implemented."
        ),
    ),
    ToolCapability(
        tool_id="windows-shell",
        display_name="Windows host shell",
        domains=("windows",),
        supported_platforms=("windows",),
        actions=("authenticated_check",),
        integration_level="command_guidance",
        notes=(
            "APTT generates operator-run read-only Windows inventory commands. "
            "No remote PowerShell or local command execution adapter is implemented."
        ),
    ),
    ToolCapability(
        tool_id="nuclei",
        display_name="Nuclei",
        domains=("web", "api", "network"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "diagnostic_validation"),
        import_formats=("nuclei_json", "nuclei_jsonl", "nuclei_text"),
        output_formats=("nuclei_jsonl",),
        integration_level="command_guidance",
        execution_adapter=True,
        options=(
            ToolOption(
                key="severity",
                flag="-severity",
                description="Comma-separated severity levels.",
                value_type="string",
                default="info,low,medium,high,critical",
                pattern=(
                    r"^(?:info|low|medium|high|critical)"
                    r"(?:,(?:info|low|medium|high|critical))*$"
                ),
            ),
            ToolOption(
                key="tags",
                flag="-tags",
                description="Comma-separated template tags.",
                value_type="string",
                pattern=r"^[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)*$"
            ),
            ToolOption(
                key="exclude_tags",
                flag="-etags",
                description="Comma-separated template tags to exclude.",
                value_type="string",
                pattern=r"^[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)*$"
            ),
            ToolOption(
                key="templates",
                flag="-t",
                description="Template path or comma-separated template paths.",
                value_type="string",
                pattern=r"^[A-Za-z0-9_./,:-]+$"
            ),
            ToolOption(
                key="rate_limit",
                flag="-rate-limit",
                description="Maximum requests per second.",
                value_type="integer",
                default=10,
                minimum=1,
                maximum=1000
            ),
            ToolOption(
                key="bulk_size",
                flag="-bulk-size",
                description="Maximum hosts per template request batch.",
                value_type="integer",
                default=1,
                minimum=1,
                maximum=100
            ),
            ToolOption(
                key="concurrency",
                flag="-concurrency",
                description="Concurrent template executions.",
                value_type="integer",
                default=1,
                minimum=1,
                maximum=100
            ),
            ToolOption(
                key="retries",
                flag="-retries",
                description="Request retry count.",
                value_type="integer",
                default=0,
                minimum=0,
                maximum=5
            ),
            ToolOption(
                key="timeout",
                flag="-timeout",
                description="Per-request timeout in seconds.",
                value_type="integer",
                default=5,
                minimum=1,
                maximum=120
            ),
            ToolOption(
                key="additional_args", flag="(argv)",
                description=(
                    "Additional native argv tokens as a JSON string array. "
                    "APTT-managed target/output arguments cannot be replaced."
                ),
                value_type="string",
            ),
        ),
        notes=(
            "Executes one scoped HTTP(S) target with configurable template selection, "
            "severity, rate, concurrency, timeout and retry settings; stores raw JSONL "
            "and normalized Findings in the Engagement."
        ),
    ),
    ToolCapability(
        tool_id="owasp-zap",
        display_name="OWASP ZAP",
        domains=("web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check", "diagnostic_validation"),
        import_formats=("zap_xml",),
        integration_level="import_only",
        notes="ZAP XML import is supported; no ZAP adapter is launched by APTT.",
    ),
    ToolCapability(
        tool_id="nikto",
        display_name="Nikto",
        domains=("web",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "low_impact_discovery"),
        import_formats=("nikto_text",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="sqlmap",
        display_name="sqlmap",
        domains=("web", "api", "database"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "diagnostic_validation", "exploit_execution"),
        import_formats=("sqlmap_text",),
        integration_level="import_only",
        notes="Imported output can be analyzed; APTT does not execute sqlmap or its payloads.",
    ),
    ToolCapability(
        tool_id="whatweb",
        display_name="WhatWeb",
        domains=("web",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("whatweb_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="masscan",
        display_name="Masscan",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("active_scan",),
        import_formats=("masscan_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="trivy",
        display_name="Trivy",
        domains=("container", "dependency", "cloud"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery", "active_scan"),
        import_formats=("trivy_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="nessus",
        display_name="Nessus",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check"),
        import_formats=("nessus_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="openvas",
        display_name="Greenbone OpenVAS",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux"),
        actions=("active_scan", "authenticated_check"),
        import_formats=("openvas_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="burp-suite",
        display_name="Burp Suite",
        domains=("web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check", "diagnostic_validation"),
        import_formats=("burp_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="grype",
        display_name="Grype",
        domains=("container", "dependency"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("grype_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="osv-scanner",
        display_name="OSV-Scanner",
        domains=("dependency",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("osv_scanner_json",),
        integration_level="import_only",
    ),
)



# Additional catalog entries are discovery metadata only. Each must gain a
# version-tested adapter, fixtures, and parser tests before being considered
# integrated or executable.
ADDITIONAL_CATALOG_CAPABILITIES = (
    ToolCapability(
        tool_id="amass",
        display_name="OWASP Amass",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        notes="Planned external attack-surface discovery integration.",
    ),
    ToolCapability(
        tool_id="assetfinder",
        display_name="Assetfinder",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection",),
        notes="Planned passive asset discovery integration.",
    ),
    ToolCapability(
        tool_id="naabu",
        display_name="Naabu",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan",),
        notes="Planned port discovery integration.",
    ),
    ToolCapability(
        tool_id="rustscan",
        display_name="RustScan",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("active_scan",),
        notes="Planned port discovery integration.",
    ),
    ToolCapability(
        tool_id="ffuf",
        display_name="ffuf",
        domains=("web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan",),
        notes="Planned content and parameter discovery integration.",
    ),
    ToolCapability(
        tool_id="feroxbuster",
        display_name="feroxbuster",
        domains=("web",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("active_scan",),
        notes="Planned content discovery integration.",
    ),
    ToolCapability(
        tool_id="testssl",
        display_name="testssl-sh",
        domains=("web", "network"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("low_impact_discovery", "diagnostic_validation"),
        notes="Planned TLS configuration assessment integration.",
    ),
    ToolCapability(
        tool_id="enum4linux-ng",
        display_name="enum4linux-ng",
        domains=("network", "windows", "identity"),
        supported_platforms=("kali", "linux"),
        actions=("low_impact_discovery", "authenticated_check"),
        notes="Planned SMB and Windows network enumeration integration.",
    ),
    ToolCapability(
        tool_id="bloodhound",
        display_name="BloodHound",
        domains=("identity", "windows"),
        supported_platforms=("kali", "linux", "windows"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("bloodhound_json",),
        notes="Planned Active Directory relationship analysis and collection import.",
    ),
    ToolCapability(
        tool_id="netexec",
        display_name="NetExec",
        domains=("identity", "windows", "linux", "network"),
        supported_platforms=("kali", "linux"),
        actions=("low_impact_discovery", "authenticated_check"),
        notes="Planned authenticated network and directory assessment integration.",
    ),
    ToolCapability(
        tool_id="impacket",
        display_name="Impacket",
        domains=("identity", "windows", "network"),
        supported_platforms=("kali", "linux", "windows"),
        actions=("low_impact_discovery", "authenticated_check"),
        notes=(
            "Planned protocol and identity assessment adapters; individual modules "
            "require separate capability definitions."
        ),
    ),
    ToolCapability(
        tool_id="ldapsearch",
        display_name="ldapsearch",
        domains=("identity", "windows", "linux"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("low_impact_discovery", "authenticated_check"),
        notes="Planned LDAP query and directory evidence integration.",
    ),
    ToolCapability(
        tool_id="lynis",
        display_name="Lynis",
        domains=("linux",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("lynis_report",),
        notes="Planned Linux configuration audit integration.",
    ),
    ToolCapability(
        tool_id="openscap",
        display_name="OpenSCAP",
        domains=("linux",),
        supported_platforms=("kali", "linux"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("arf", "xccdf"),
        notes="Planned compliance and configuration evidence integration.",
    ),
    ToolCapability(
        tool_id="osquery",
        display_name="osquery",
        domains=("linux", "windows", "macos"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("osquery_json",),
        notes="Planned endpoint inventory and query-result integration.",
    ),
    ToolCapability(
        tool_id="kismet",
        display_name="Kismet",
        domains=("wifi", "network"),
        supported_platforms=("kali", "linux"),
        actions=("passive_collection",),
        import_formats=("kismet_json",),
        notes="Planned passive wireless survey integration.",
    ),
    ToolCapability(
        tool_id="aircrack-ng",
        display_name="Aircrack-ng",
        domains=("wifi",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "active_scan", "diagnostic_validation"),
        notes=(
            "Planned wireless assessment integration; monitor-mode and injection "
            "capabilities require explicit hardware and authorization checks."
        ),
    ),
    ToolCapability(
        tool_id="bettercap",
        display_name="bettercap",
        domains=("network", "wifi", "bluetooth"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "active_scan", "diagnostic_validation"),
        notes=(
            "Planned network and wireless assessment integration; active interception "
            "requires explicit authorization."
        ),
    ),
    ToolCapability(
        tool_id="mobsf",
        display_name="MobSF",
        domains=("mobile",),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection", "low_impact_discovery", "diagnostic_validation"),
        import_formats=("mobsf_json",),
        notes="Planned mobile application static and dynamic analysis integration.",
    ),
    ToolCapability(
        tool_id="jadx",
        display_name="JADX",
        domains=("mobile",),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        notes="Planned Android package reverse-engineering evidence integration.",
    ),
    ToolCapability(
        tool_id="apktool",
        display_name="Apktool",
        domains=("mobile",),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        notes="Planned Android package decoding integration.",
    ),
    ToolCapability(
        tool_id="frida",
        display_name="Frida",
        domains=("mobile", "linux", "windows", "macos"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("diagnostic_validation", "authenticated_check"),
        notes=(
            "Planned runtime instrumentation integration; target and device "
            "authorization are mandatory."
        ),
    ),
    ToolCapability(
        tool_id="prowler",
        display_name="Prowler",
        domains=("cloud",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("prowler_json",),
        notes="Planned cloud security posture assessment integration.",
    ),
    ToolCapability(
        tool_id="scoutsuite",
        display_name="ScoutSuite",
        domains=("cloud",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("scoutsuite_json",),
        notes="Planned cloud configuration assessment integration.",
    ),
    ToolCapability(
        tool_id="kube-bench",
        display_name="kube-bench",
        domains=("container", "cloud"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("kube_bench_json",),
        notes="Planned Kubernetes benchmark result integration.",
    ),
    ToolCapability(
        tool_id="kube-hunter",
        display_name="kube-hunter",
        domains=("container", "cloud", "network"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("low_impact_discovery", "active_scan"),
        import_formats=("kube_hunter_json",),
        notes="Planned Kubernetes exposure assessment; active checks require explicit scope.",
    ),
    ToolCapability(
        tool_id="kubescape",
        display_name="Kubescape",
        domains=("container", "cloud"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "authenticated_check"),
        import_formats=("kubescape_json",),
        notes="Planned Kubernetes posture and workload configuration integration.",
    ),
    ToolCapability(
        tool_id="semgrep",
        display_name="Semgrep",
        domains=("dependency", "web", "api"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("semgrep_json",),
        notes="Planned source-code security analysis integration.",
    ),
    ToolCapability(
        tool_id="bandit",
        display_name="Bandit",
        domains=("dependency",),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("bandit_json",),
        notes="Planned Python source security analysis integration.",
    ),
    ToolCapability(
        tool_id="gitleaks",
        display_name="Gitleaks",
        domains=("dependency",),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("gitleaks_json",),
        notes="Planned repository secret-scanning result integration.",
    ),
    ToolCapability(
        tool_id="codeql",
        display_name="CodeQL",
        domains=("dependency",),
        supported_platforms=("linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("sarif",),
        notes="Planned SARIF and CodeQL result integration.",
    ),
    ToolCapability(
        tool_id="binwalk",
        display_name="Binwalk",
        domains=("firmware", "iot"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection",),
        notes="Planned firmware extraction and analysis integration.",
    ),
    ToolCapability(
        tool_id="wireshark",
        display_name="Wireshark",
        domains=("network", "wifi", "bluetooth"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("pcap", "pcapng"),
        notes="Planned packet capture analysis and import integration.",
    ),
    ToolCapability(
        tool_id="tshark",
        display_name="TShark",
        domains=("network", "wifi", "bluetooth"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("passive_collection",),
        import_formats=("pcap", "pcapng"),
        notes="Planned command-line packet analysis integration.",
    ),
    ToolCapability(
        tool_id="tcpdump",
        display_name="tcpdump",
        domains=("network", "wifi"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection",),
        import_formats=("pcap", "pcapng"),
        notes="Planned packet capture integration.",
    ),
    ToolCapability(
        tool_id="zeek",
        display_name="Zeek",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection",),
        import_formats=("zeek_json",),
        notes="Planned network telemetry import and analysis integration.",
    ),
    ToolCapability(
        tool_id="suricata",
        display_name="Suricata",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "diagnostic_validation"),
        import_formats=("eve_json",),
        notes="Planned IDS event and network evidence integration.",
    ),
    ToolCapability(
        tool_id="hashcat",
        display_name="Hashcat",
        domains=("identity", "linux", "windows"),
        supported_platforms=("kali", "linux", "windows"),
        actions=("diagnostic_validation",),
        notes=(
            "Planned offline password-audit integration; input handling and "
            "authorization boundaries required."
        ),
    ),
    ToolCapability(
        tool_id="john-the-ripper",
        display_name="John the Ripper",
        domains=("identity", "linux", "windows"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("diagnostic_validation",),
        notes="Planned offline password-audit integration.",
    ),
    ToolCapability(
        tool_id="hydra",
        display_name="THC Hydra",
        domains=("identity", "network", "web"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("active_scan", "authenticated_check"),
        notes=(
            "Planned online authentication audit integration with strict rate and "
            "lockout controls."
        ),
    ),
    ToolCapability(
        tool_id="metasploit-framework",
        display_name="Metasploit Framework",
        domains=("network", "web", "linux", "windows"),
        supported_platforms=("kali", "linux", "windows", "macos"),
        actions=("diagnostic_validation", "exploit_execution", "post_access"),
        notes=(
            "Planned exploit research and authorized validation integration; no "
            "execution adapter is currently available."
        ),
    ),
    ToolCapability(
        tool_id="searchsploit",
        display_name="SearchSploit",
        domains=("network", "web", "linux", "windows"),
        supported_platforms=("kali", "linux", "macos"),
        actions=("passive_collection", "diagnostic_validation"),
        notes="Planned local Exploit-DB research integration.",
    ),
    ToolCapability(
        tool_id="linpeas",
        display_name="LinPEAS",
        domains=("linux",),
        supported_platforms=("kali", "linux"),
        actions=("passive_collection", "authenticated_check"),
        notes="Planned Linux host assessment evidence import.",
    ),
    ToolCapability(
        tool_id="winpeas",
        display_name="WinPEAS",
        domains=("windows",),
        supported_platforms=("windows", "kali", "linux"),
        actions=("passive_collection", "authenticated_check"),
        notes="Planned Windows host assessment evidence import.",
    ),
    ToolCapability(
        tool_id="seatbelt",
        display_name="Seatbelt",
        domains=("windows", "identity"),
        supported_platforms=("windows",),
        actions=("passive_collection", "authenticated_check"),
        notes="Planned Windows host and identity posture evidence import.",
    ),
)



def create_default_tool_registry() -> ToolCapabilityRegistry:
    """Return a fresh registry populated with built-in capability metadata."""
    return ToolCapabilityRegistry((*BUILTIN_TOOL_CAPABILITIES, *ADDITIONAL_CATALOG_CAPABILITIES))
