# Roadmap

VRE is developed first as a self-contained vulnerability research application. CLI, local storage, reports, and source research must remain useful without an LLM. HTTP/OpenAPI is an optional integration surface.

## Cross-cutting assessment model
VRE is intended for authorized black-box, gray-box, and white-box security assessments. These are engagement profiles over one shared evidence and asset model, not separate products or separate analysis engines.

- **Black-box:** analyze externally observable attack surface and evidence supplied by network, web, API, DNS, TLS, and other external assessment tools. Do not assume internal host, package, source-code, or identity visibility.
- **Gray-box:** correlate external observations with explicitly supplied credentials, limited authenticated results, partial inventories, architecture notes, and scoped internal access.
- **White-box:** additionally consume source code findings, dependency and SBOM data, endpoint inventories, configuration audits, cloud/container configuration, identity-system exports, and other internal artifacts.
- A single engagement may combine profiles by target or asset. The selected profile controls expected evidence, coverage gaps, and recommendation eligibility; it must never be used to infer that inaccessible evidence is absent.
- All recommendations must be tied to an explicitly authorized engagement scope, a concrete asset/evidence gap, a tool capability, expected output, and a risk category. VRE proposes commands and workflows; it does not silently execute scanners, exploit code, or model-generated commands.
- Tool support has two distinct dimensions: importing and normalizing tool output, and planning a useful next assessment step with that tool. An import adapter does not imply a follow-up planner exists, and a planner must verify tool availability/version/options before presenting a command.
- Evidence provenance, timestamps, coverage limitations, authentication context, and collection method must survive normalization and report comparison.

## Tool ecosystem map (planned coverage; not a claim of current implementation)
The following are candidate tool families to guide adapter and planner development. A tool is not considered supported merely because it is named here: support requires a documented adapter or validated recommendation template, fixtures, version/option checks, and clear safety/scope metadata.

- **External attack-surface discovery (black-box):** Amass, Subfinder, Assetfinder, dnsx, httpx, Naabu, Nmap, Masscan; DNS and certificate-transparency evidence.
- **Web and API assessment (black-box / gray-box / white-box):** Burp Suite, OWASP ZAP, Nuclei, Nikto, WhatWeb, ffuf, feroxbuster, testssl.sh; API schema and traffic imports for REST, GraphQL, and SOAP.
- **Network protocols and infrastructure (black-box / gray-box):** Nmap/NSE, Netcat, testssl.sh, enum4linux-ng, SNMP and DNS assessment utilities; network-device and firewall configuration evidence for white-box work.
- **Active Directory and identity (gray-box / white-box):** BloodHound/SharpHound, NetExec, Impacket, LDAP enumeration and directory-policy exports. Recommendations must distinguish unauthenticated observations from authenticated collection and privileged actions.
- **Linux and Windows endpoints (gray-box / white-box):** Lynis, OpenSCAP, osquery, Windows security-policy and system inventory exports, plus package-manager inventories and configuration-audit results.
- **Wireless (black-box / gray-box):** Kismet and Aircrack-ng ecosystem results, wireless survey exports, access-point configuration and authorized client-side assessment evidence.
- **Mobile (gray-box / white-box):** MobSF, JADX, apktool, Frida and platform-native diagnostic/security reports; distinguish static artifacts from runtime observations.
- **Cloud and infrastructure-as-code (gray-box / white-box):** Prowler, ScoutSuite, cloud-provider security posture exports, Terraform/IaC scanners and IAM/configuration evidence.
- **Containers and Kubernetes (gray-box / white-box):** Trivy, Grype, kube-bench, kube-hunter and Kubernetes configuration/RBAC exports; distinguish image findings from live-cluster findings.
- **Source code, secrets and dependencies (white-box):** Semgrep, Bandit, Gitleaks, OSV-Scanner, Dependency-Check, SBOM formats and repository-native security findings.
- **Databases, IoT and firmware (all profiles as applicable):** database-native audit exports, protocol-specific assessment tools, firmware/static-analysis reports and device inventory evidence.

The planner must not assume every candidate tool is installed, licensed, reachable, or suitable for every engagement. It should expose prerequisites and offer a manual evidence request when no validated automated workflow exists. Missing evidence is not a negative finding.

## Implementation order
1. Complete Milestone 7 (Guided follow-up reconnaissance) in VRE Core.
2. Revisit and complete every remaining unchecked item in Milestones 0–6 in dependency order.
3. Complete Milestone 8 (local LLM integration) only after the standalone application, its workflows, reports, and tests are stable and polished.

Milestone 8 must not become a prerequisite for any core VRE capability.

## Milestone 0 — Standalone foundation
- [x] Python package and installable CLI
- [x] Input auto-detection and scanner adapters
- [x] File, stdin, API-paste and interactive multiline CLI input
- [x] Human-readable and JSON reports
- [x] FastAPI health and analysis endpoints
- [x] SQLite report history
- [x] CLI history list/show commands
- [x] HTTP report history endpoints
- [ ] Report export to HTML/Markdown
- [ ] Target/project/engagement grouping, assessment profiles (black-box / gray-box / white-box), scope boundaries, and tags
- [ ] Configuration wizard and first-run diagnostics

## Milestone 1 — Reliable intelligence collection
- [x] NVD API 2.0 exact-CVE and CPE lookup
- [x] CISA KEV enrichment
- [x] GitHub repository metadata search for public PoC references
- [x] Exploit-DB metadata index lookup
- [x] Persistent source-response cache with TTL for NVD and CISA KEV
- [x] Retry/backoff for transient NVD and CISA KEV failures
- [x] NVD request pacing (5 requests/30s without API key; 50 requests/30s with API key)
- [ ] Rate limits and quotas for GitHub, Exploit-DB and additional sources
- [ ] Deterministic recorded fixtures for all source clients
- [ ] OSV API and GitHub Security Advisories enrichment
- [ ] Vendor advisory source adapters

## Milestone 2 — Evidence-based correlation
- [x] Basic CPE 2.2 to 2.3 normalization
- [x] Parse individual NVD CPE match criteria and evaluate supported dotted-numeric version bounds
- [x] Evaluate complete NVD configuration trees (AND/OR/negation) with tri-state logic; preserve unknown for incomplete CPE inventories
- [ ] Feed complete host-level CPE inventories into configuration evaluation before assigning host applicability
- [ ] Product identity normalization and alias mapping across scanner, CPE, and vendor naming schemes
- [x] Add conservative curated aliases for common service products and deduplicate equivalent keyword lookups
- [x] Add an explicit CPE vendor/product crosswalk for curated products while preserving unknown identities without guessing
- [x] Detect conflicts between high-confidence scanner product aliases and curated CPE identities without overriding either source
- [ ] Linux distribution package revision/backport awareness
- [ ] Explainable confidence score and evidence trail
- [ ] Deduplicate CVEs across scanner findings and service fingerprints

## Milestone 3 — PoC and exploit intelligence
- [x] Public PoC reference discovery
- [x] NVD Exploit-tagged references
- [ ] Repository/link metadata inspection, source provenance, and stale-link detection
- [ ] Relevance ranking by CVE, product, version, platform, architecture, prerequisites, and exploit conditions
- [ ] Explicit states: reference found / PoC reviewed / technically assessed / lab-validated / known exploited; never conflate a public reference with a working exploit
- [ ] PoC artifact model covering source, dependencies, setup, parameters, expected behavior, limitations, and validation evidence
- [ ] Distinguish diagnostic/verification PoCs from full exploit PoCs
- [ ] Generate diagnostic PoCs when existing verification coverage is missing and sufficient evidence exists
- [ ] Design an Exploit PoC generation workflow for cases where no suitable public PoC exists; use available vulnerability details, affected product/version/platform, and evidence to determine feasibility
- [ ] Generated exploit PoCs must be accompanied by a clear risk warning describing potential availability, integrity, confidentiality, and data-impact consequences; do not add mandatory sandboxing or extra generation-confirmation gates beyond the warning
- [ ] Generate a usage guide for each generated PoC: prerequisites, dependencies, configuration, parameters, invocation, expected output, troubleshooting, limitations, and cleanup/recovery notes
- [ ] Track generated PoC provenance and validation state; distinguish static/code checks from successful runtime validation
- [ ] Keep PoC generation separate from PoC execution; never silently execute downloaded or generated code

## Milestone 4 — Research workspace
- [ ] Projects, targets, assets, and engagements with per-target assessment profile and explicit authorized scope
- [ ] Shared asset/evidence model for external observations, authenticated observations, internal inventories, source-code findings, and configuration evidence
- [ ] Track assessment coverage by domain, access level, collection method, and evidence freshness
- [ ] Timeline of scans, findings, and analyst decisions
- [ ] Semantic duplicate-check prevention
- [ ] Finding lifecycle: new / confirmed / false positive / accepted / fixed
- [ ] Notes, evidence attachments, and analyst annotations
- [x] Compare saved reports and detect service/finding/CVE changes

## Milestone 5 — Scanner and asset coverage
- [x] Nmap normal/XML/grepable
- [x] Nmap normal host metadata, service states, NSE, TLS/HTTP evidence, identity hints and unknown-service fingerprints
- [x] Nuclei JSON/JSONL/text
- [x] SARIF, Trivy, Nessus, ZAP, SQLmap, WhatWeb, Masscan
- [x] Nikto, Burp Suite XML, Greenbone/OpenVAS XML
- [x] Grype and OSV-Scanner JSON
- [ ] CycloneDX and SPDX SBOM
- [ ] Dependency-Check and additional SCA formats
- [ ] Windows/Linux endpoint inventory and assessment exports
- [ ] Active Directory assessment imports
- [ ] Wireless assessment imports (survey, configuration audit, and authorized assessment exports)
- [ ] Mobile assessment imports (Android/iOS static and dynamic analysis reports)
- [ ] Cloud assessment imports (AWS/Azure/GCP posture, IAM, network, and storage findings)
- [ ] Container and Kubernetes assessment imports (image, runtime, orchestration, and configuration findings)
- [ ] IoT/embedded/firmware assessment imports
- [ ] Database security assessment imports
- [ ] Network-device and firewall configuration/audit imports
- [ ] Source-code and secret-scanning imports (SAST, SCA, secrets, IaC, and code-quality security findings)
- [ ] Normalize findings from manual testing and consultant-provided evidence without requiring a scanner-specific format

## Milestone 6 — Usability and integrations
- [ ] Rich terminal output, filtering, and severity summaries
- [ ] Engagement setup wizard for black-box / gray-box / white-box profiles, authorized scope, exclusions, credentials context, and permitted test categories
- [ ] Coverage matrix showing tested / partially tested / not tested / not applicable, without treating missing evidence as proof of safety
- [ ] HTML/Markdown/PDF report generation, including CVSS estimate/vector/rationale, PoC state, and evidence references
- [ ] Local web UI for projects, findings, and history
- [ ] Stable, versioned OpenAPI contract
- [ ] API authentication and request limits before LAN exposure
- [ ] Prepare stable API and machine-readable response contracts for later LLM integrations
- [ ] Windows installer, upgrade path, logs, and backup/restore

## Milestone 7 — Guided follow-up reconnaissance (VRE Core; no LLM dependency)
- [x] Model initial evidence gaps for open services with missing product/version data, hosts with no parsed services, and filtered/closed-only port results
- [ ] Expand evidence-gap modeling to incomplete banners, ambiguous protocols, service-specific missing metadata, and routing/firewall hypotheses
- [ ] Make evidence-gap analysis independent of Nmap and reusable across network, web, API, identity, endpoint, wireless, mobile, cloud, container, database, source-code, and dependency domains
- [ ] Make the planner assessment-profile-aware: recommend only evidence collection compatible with the target's black-box / gray-box / white-box access level and engagement scope
- [x] Add the core recommendation data model and deterministic initial planner for missing product/version data on open services and missing TCP coverage on hosts with no parsed services
- [x] Generate structured follow-up recommendations with reason, target, missing data, objective, tool, command, expected evidence, priority, status, and next action for the initial supported cases
- [ ] Expand evidence-gap rules across protocols and service families; validate command options against supported tool versions
- [ ] Add a tool capability registry describing supported input/output formats, domains, authentication needs, safe/intrusive categories, version constraints, and evidence produced
- [ ] Add a multi-tool recommendation planner; Nmap must be one provider among network, web, API, AD, endpoint, wireless, mobile, cloud, container, database, and code-analysis tools
- [ ] Add domain-specific follow-up workflows for web/API, AD/identity, Linux/Windows, Wi-Fi, mobile, cloud, containers/Kubernetes, databases, IoT, and source-code/dependency analysis
- [ ] Support manual analyst tasks and evidence requests when no reliable automated tool or adapter is available
- [x] Add initial service-specific Nmap NSE templates for HTTP(S)/TLS, SSH, SMB, RDP, and LDAP
- [x] Extend initial service-specific templates to DNS, SNMP, MySQL, Microsoft SQL Server, MongoDB, Oracle TNS, and Memcached
- [ ] Validate all Nmap NSE script names/options against the supported Nmap versions and add version-aware fallbacks
- [ ] Generate narrowly scoped commands using the actual discovered hosts and ports; avoid generic command dumps
- [x] Add initial no-open-ports branches for hosts without parsed services, filtered TCP/UDP ports, and closed-only port results
- [ ] Expand the no-open-ports decision tree with host-discovery, routing, firewall, privileges, and scan-method hypotheses
- [x] Add an initial no-CVE workflow that requests Linux distribution/package revision and backport evidence when a successful NVD keyword lookup returns no candidates
- [ ] Extend the no-CVE workflow to Windows builds, vendor advisories, explicit CPE collection, and PoC-source coverage gaps
- [ ] After a diagnostic PoC confirms a finding, calculate a provisional CVSS assessment from available evidence and show the selected CVSS version, score, severity, vector, parameter-by-parameter rationale, and confidence/unknowns
- [ ] Keep provisional CVSS clearly distinct from vendor/CNA-assigned scores; do not infer missing metrics or treat diagnostic confirmation alone as sufficient to determine every metric
- [ ] After successful diagnostic validation and provisional CVSS presentation, offer the analyst the option to generate a full Exploit PoC; do not generate it automatically
- [ ] If the analyst chooses generation, show the exploit-risk warning and then provide the generated PoC plus its complete usage guide
- [ ] If exploit PoC generation is infeasible or evidence is insufficient, explain why, identify missing prerequisites, and recommend further evidence collection or an alternative research vector
- [ ] Generalize no-match workflows beyond CVEs: missing web/API coverage, identity evidence, endpoint configuration, cloud posture, dependency provenance, and source-code context
- [ ] Distinguish tool unavailable, unsupported version, insufficient privileges, out-of-scope, not attempted, inconclusive, and completed states
- [x] Persist recommendation lifecycle status (suggested / executed / inconclusive / completed) across reports and expose analyst updates through the API
- [ ] Add cross-report semantic duplicate suppression and CLI status-management commands
- [x] Expose initial core recommendations through CLI text/JSON reports and the analysis API so any client can consume them
- [x] Add regression tests for version-unknown services, no-open-port scans, recommendation status persistence, and initial Linux no-CVE package evidence
- [ ] Add recorded scanner fixtures for ambiguous banners and broader no-CVE/no-PoC source scenarios
- [ ] Add cross-domain fixtures for black-box, gray-box, and white-box engagements, including mixed-access engagements and missing-evidence cases
- [ ] Keep recommendations evidence-driven; distinguish safe fingerprinting from intrusive validation and never claim a suggested command was executed
- [ ] A successful diagnostic PoC must trigger a post-validation workflow: update finding evidence/state, calculate a provisional CVSS assessment, and offer (not automatically start) full Exploit PoC generation
- [ ] PoC-generation recommendations must state whether they produce a diagnostic check or a full exploit, what evidence supports generation, and what remains unverified

## Milestone 8 — Local LLM integration and assisted research workflow (optional client layer)
- [ ] Add a provider abstraction so the core application does not depend on one model runtime or vendor
- [ ] Support local Ollama models through their native API
- [ ] Support LM Studio and other local runtimes exposing an OpenAI-compatible API
- [ ] Define connection settings, model selection, timeouts, health checks, and clear provider-unavailable behavior
- [ ] Publish a stable, versioned tool/API contract for submitting scan output, retrieving reports, researching CVEs, and requesting follow-up recommendations
- [ ] Integrate with Open WebUI using documented API/tool-calling workflows; keep Open WebUI optional
- [ ] Build compact, evidence-linked context packages for LLM prompts instead of sending unbounded raw scan output
- [ ] Return structured results to the chat: affected assets, services, CVEs, applicability state, confidence, evidence, CVSS assessment, PoC references/artifacts and validation states, warnings, and next-step recommendations
- [ ] Let the LLM explain and discuss recommendations already generated by VRE; it must not select evidence gaps or generate authoritative commands in place of the core planner
- [ ] Feed command output back into VRE and re-run deterministic parsing, correlation, and research before the LLM responds again
- [ ] Add an interactive investigation state so chat sessions can reference the same project, target, reports, and recommendation statuses
- [ ] Add LLM-assisted exploit research: compare PoC prerequisites and platform/version claims with VRE evidence, identify missing validation, and distinguish references from reviewed or validated PoCs
- [ ] Let the LLM explain VRE-generated provisional CVSS scores and vectors without independently changing the score or evidence state
- [ ] Let the LLM help the analyst request Exploit PoC generation and explain the generated artifact and usage guide; PoC generation remains a VRE capability and must work without an LLM
- [ ] Allow exploitation planning and validation assistance only for explicitly authorized targets and scoped engagements; require user approval before any intrusive action
- [ ] Keep command execution outside the LLM provider: VRE may propose commands, but must not silently execute model-generated commands or downloaded PoCs
- [ ] Enforce target scope, action categories, approval records, timeouts, and audit logging at any future execution boundary
- [ ] Ensure model output cannot change VRE applicability, confidence, or validation states without deterministic evidence and explicit analyst decisions
- [ ] Provide a fully functional no-LLM mode; provider outages or malformed model output must not affect core research
- [ ] Add mocked-provider tests for tool calling, malformed responses, timeouts, provider outages, context limits, and multi-turn feedback loops
- [ ] Document local deployment examples for Ollama, LM Studio, and Open WebUI without requiring cloud services

## Quality gates
- Every parser/source adapter has fixture-based tests.
- Network source failures must not destroy parsed scan data.
- Applicability is never inferred from a banner alone.
- Follow-up commands must be generated by deterministic VRE Core logic, tied to a specific evidence gap and discovered target; no generic command dumps and no LLM dependency.
- An empty or no-open-ports scan must produce explicit coverage limitations and prioritized next-step guidance.
- Public PoC metadata is not described as a validated exploit.
- Diagnostic PoC success is recorded as evidence for the tested condition, not as proof of every exploit precondition or impact.
- Provisional CVSS scores include a versioned vector and rationale, disclose unknown metrics, and are not presented as official vendor/CNA scores.
- Every generated Exploit PoC is accompanied by a risk warning and a usage guide; generation is not represented as runtime validation.
- PoC generation does not silently execute generated or downloaded code.
- Reports remain readable and exportable without an LLM.
- LLM output is advisory; only VRE evidence and explicit analyst decisions can change technical finding states.
- No model-generated command or downloaded PoC is executed without explicit user approval and scope validation.
