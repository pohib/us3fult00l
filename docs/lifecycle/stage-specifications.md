# Assessment lifecycle stage specifications

This document defines the operator workflow, inputs, outputs, constraints, implementation boundary, and acceptance expectations for all twelve lifecycle areas. These are product specifications, not claims that each workflow is currently executable.

## 01 — Engagement Setup

**Purpose:** establish durable assessment context and technical operating constraints.

**Workflow:** select/create Project and Engagement; record objectives and success criteria; select Black-box, Gray-box, White-box, or Hybrid profile; set Manual, Assisted, or Automated mode; configure Scoped/Unscoped target matching, impact profile, Scope policy, Stealth Strategy, and initial lifecycle entry point; attach targets, evidence, reporting expectations, and secure credential references where supported.

**Inputs/outputs:** project and engagement IDs, objectives, target references, policy versions/decisions, operating and impact settings, strategy revisions, entry point, unresolved questions, audit events.

**Constraints:** Project differs from Engagement; profile differs from mode; Unscoped is not authorization; impact is not permission; entry point does not restrict later operations. Never place secrets in ordinary notes or reports.

**Current boundary:** persistent Project/Engagement records, entry-point persistence, operating/impact settings, and Scope foundations are partially implemented. Full setup coverage is not established.

**Acceptance:** campaign isolation, independent Scope, invalid settings, policy history, entry persistence, secret redaction, cancellation without partial writes.

## 02 — External Reconnaissance

**Purpose:** discover externally observable assets and services with provenance and Scope awareness.

**Workflow:** collect passive/public intelligence; resolve domains/DNS; enumerate permitted hosts/ranges; identify ports, protocols, services, web apps, technologies and certificates; import scanner output; normalize/deduplicate observations; correlate assets; identify gaps and propose bounded follow-up.

**Inputs/outputs:** seed domains/IPs, scanner results or asset inventory produce asset/service observations, source metadata, raw artifact references/hashes, parser identity, timestamps, confidence, target links, coverage gaps and recommendations.

**Constraints:** discovery does not authorize testing. Preserve DNS/provider ambiguity. Passive collection, command preparation, import, and active execution are distinct.

**Current boundary (2026-12-18):** multiple scanner import/analysis paths and normalized asset evidence exist. The Worker has bounded Nmap execution across nine profiles (`quick_tcp`, `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, `tcp_udp`), plus passive Subfinder, low-impact HTTPX, and single-domain dnsx. Nmap target handling includes IP/CIDR and hostname resolution with pinned addresses and Scope revalidation. These five integrations do not constitute full autonomous discovery; most catalog entries remain import, analysis, planning or command-guidance only.

**Acceptance:** supported formats, duplicate/alias resolution, stale/contradictory DNS, out-of-scope discovery, source integrity, unsupported formats, and Nmap policy boundaries.

## 03 — Vulnerability Research

**Purpose:** evaluate vulnerability hypotheses against product identity, version/build evidence, authoritative sources, and uncertainty.

**Workflow:** resolve product/component identity; collect exact version, build, platform, package and backport evidence; query advisories; correlate CPE/PURL and version ranges; inspect KEV/VEX; analyze contradictions; identify exploit references; assess confidence and gaps; create/update findings with rationale.

**Inputs/outputs:** SBOM, source finding, scanner result, asset/component inventory, CVE, CWE, or advisory yields research records, source references, applicability result, CVE/CWE links, source-specific severity, confidence, contradictions and evidence gaps.

**Constraints:** CVE is a specific vulnerability record; CWE is a weakness class. Never fabricate a CVE from CWE. Preserve vendor/CNA score separately from APTT assessment. Unknown version or unsupported identity remains unknown.

**Current boundary (2026-12-20):** NVD CVE/CPE/keyword research, CISA KEV, NVD exploit-reference metadata, GitHub/Exploit-DB PoC metadata, OSV PURL/version advisory research, and Red Hat CSAF VEX for supported RPM package/product-stream identities are implemented or partially integrated. Separate lookup states preserve failed/deferred/partial and completed-empty outcomes. Persistent CWE hypothesis records, report-ingestion materialization, selected multi-domain indicators, provenance, alternative explanations, artifact-backed validation, and CWE Planner candidates also exist. The Linux no-CVE follow-up and a separate Windows OS/build/software/hotfix inventory recommendation exist and are regression-tested; full Windows no-CVE vendor-advisory/CPE integration remains open. Finding-linked PoC context now retains independent CVE candidate/report and CWE hypothesis provenance in immutable revisions and is previewable from CLI/TUI; this does not yet provide source retrieval, PoC generation or runtime validation. Remaining CVE breadth limitations are vendor coverage beyond supported Red Hat RPM VEX and unsupported/ambiguous product/CPE identities. Remaining CWE gaps include broad evidence-driven domain coverage, inherited/dynamic/cross-module Django/DRF authorization semantics, Blackbox/Hybrid CWE-639 validation, and cross-domain fixtures. APTT integrates specialist SAST/SCA/DAST tools; it does not require a general-purpose first-party SAST engine.

**Acceptance:** affected/fixed/unaffected/unknown cases, backports, versionless advisories, conflicting sources, CWE-only cases, and source outages.

## 04 — PoC Engineering

**Purpose:** discover, analyze, author, validate, repair, and maintain versioned proof-of-concept artifacts.

**Workflow:** discover public references; assess code and applicability; generate a diagnostic PoC or exploit PoC; support user-authored/imported revisions; validate syntax, structure, dependencies, static behavior and supported runtime; analyze failures; create bounded repair revisions; verify diagnostic/execution/access outcomes; document usage and provenance.

**Inputs/outputs:** finding or explicit research request, product/version/platform evidence, source metadata, immutable PoC revisions, applicability assessments, validation runs, repair records, execution references, CVSS assessment, usage guide.

**Constraints:** discovery never implies applicability or execution. Diagnostic and exploit generation are separate. Exploit generation may be requested directly; diagnostic PoC and CVSS are not mandatory prerequisites. Before exploit generation, present the documented CIA-impact warning and record acknowledgement. Acknowledgement does not replace execution policy. Syntax success does not prove runtime success.

**Current boundary (2026-12-17):** public PoC reference discovery/metadata clients, PoC identity records, immutable content-addressed user-authored revisions, append-only revision-bound static validation records, and CLI/API/TUI access exist. Static validation is non-executing and does not establish safety or applicability. Source retrieval/review, applicability analysis, diagnostic/exploit generation, dependency/runtime validation, bounded repair, CVSS assessment, and Task/Worker execution/result lineage remain incomplete.

**Acceptance:** immutable revisions, provenance/license handling, CVE/CWE distinction, direct exploit-generation request, CIA acknowledgement, bounded repair, result-state separation, policy revalidation, redaction and report lineage. See [PoC Engine specification](../poc-engine-spec.md).

## 05 — Initial Access

**Purpose:** coordinate bounded validation of an approved initial-access hypothesis.

**Workflow:** select hypothesis; verify target/evidence binding; select PoC revision; resolve prerequisites; evaluate action/impact policy and approval; preview task; execute only through an available adapter; capture results/side effects; classify outcome; create Access Context only when access is positively established; register cleanup obligations.

**Inputs/outputs:** validated finding or supplied PoC yields attempt, revision reference, policy decision, task/artifacts, diagnostic status, execution/callback evidence, Access Context only if confirmed, and cleanup obligations.

**Constraints:** exploit attempt is not access. Diagnostic signal, vulnerability confirmation, process execution, callback, credential acquisition, session, and impact are distinct. Revalidate policy at execution.

**Current boundary:** complete Initial Access and confirmed-session subsystem are targets. Scope/task primitives and bounded Nmap are not exploit execution support.

**Acceptance:** preview-only, denial, wrong target, timeout, diagnostic-only signal, execution without session, verified callback, cancellation and secret redaction.

## 06 — Internal Reconnaissance

**Purpose:** build an evidence-backed internal view from a confirmed access vantage.

**Workflow:** collect host/network configuration; identify routes, interfaces, DNS, services, processes and identities; enumerate directory/cloud/container/orchestration context where supported; correlate hosts and trust relationships; identify segmentation and visibility gaps; bind observations to vantage.

**Inputs/outputs:** confirmed Access Context or integrity-checked imported evidence yields internal asset/service/identity observations, routes, trust relationships, vantage/session references, timestamps, artifacts, confidence and gaps.

**Constraints:** discovered addresses and identities are not automatically eligible for testing. Re-evaluate target/action policy before active follow-up. Preserve source host/session and privilege context.

**Current boundary:** Docker/Kubernetes inventory import and analysis, network parsers, and selected RBAC evidence are partially implemented. General session-bound internal reconnaissance is not established.

**Acceptance:** Access Context binding, local/remote vantage, route evidence, stale session, out-of-scope host, duplicate identity and import provenance.

## 07 — Privilege Escalation Research

**Purpose:** identify and validate privilege-boundary weaknesses from explicit identity and privilege context.

**Workflow:** inventory identity/group membership; inspect permissions, services, scheduled tasks, credential exposure indicators and platform controls; correlate known weaknesses; build candidate paths; prioritize evidence gaps; validate using least-impacting supported method; record confirmed transition as new Access Context revision.

**Inputs/outputs:** confirmed access or trusted inventory yields identity/privilege observations, candidate path edges, configuration evidence, CVE/CWE research, diagnostic validation, attempted/confirmed transition and updated Access Context.

**Constraints:** do not infer privilege from group names or file presence. Preserve OS/platform/version and execution context. Distinguish read access, command execution, effective identity and durable privilege.

**Current boundary:** selected Kubernetes RBAC/privilege-path analyses exist. General host privilege-escalation workflow and confirmed transition/session management remain targets.

**Acceptance:** false-positive paths, identity mismatch, container/host boundary, unsupported platform, read-only validation and transition verification.

## 08 — Persistence Research

**Purpose:** assess persistence mechanisms, provenance and cleanup implications without silently creating durable access.

**Workflow:** inventory startup, service, scheduled execution, account, credential, agent and orchestration mechanisms; analyze ownership and modification history; correlate weaknesses and defensive controls; if explicitly selected and permitted, record bounded test artifact and restoration procedure; verify cleanup.

**Inputs/outputs:** Access Context, configuration snapshot or defensive audit data yields mechanism inventory, snapshots, ownership/permission evidence, candidate findings, test plan, artifact registry, restoration instructions and residual-state result.

**Constraints:** inspection, controlled test, created artifact and verified removal are distinct. Default research is read-only. Do not create durable accounts, services, scheduled tasks, keys, agents or autorun entries merely to prove visibility.

**Current boundary:** no dedicated persistence subsystem or artifact registry is established. Cancellation and recovery metadata are not persistence execution or cleanup verification.

**Acceptance:** read-only inventory, no mutation on analysis path, artifact ownership, rollback failure, partial creation, reboot boundary and verified removal.

## 09 — Post-Exploitation Research

**Purpose:** evaluate impact and reachable data/capabilities after access is confirmed, with bounded collection.

**Workflow:** map effective identity and accessible resources; assess sensitive-data exposure using minimal metadata or approved samples; inspect trust boundaries and controls; evaluate reachable services and permissions; identify impact pathways; collect minimum evidence; correlate findings/remediation; track temporary artifacts.

**Inputs/outputs:** confirmed Access Context or equivalent imported evidence yields access snapshot, task lineage, minimal data-access evidence, resource/permission observations, impact rationale, finding updates, cleanup obligations and coverage limitations.

**Constraints:** this is not unrestricted command execution or bulk data collection. Do not equate listing/reading a path with broad compromise. Avoid unnecessary secret/content collection; redact credentials and personal data.

**Current boundary:** complete post-exploitation workflow and session-aware task lifecycle are targets; general Access Context/session subsystem is not established.

**Acceptance:** collection minimization, secret redaction, denied resources, partial results, identity changes, stale access, integrity and impact reproducibility.

## 10 — Lateral Movement & Pivot Research

**Purpose:** model and assess movement paths while preserving source access context and checking each destination independently.

**Workflow:** build candidate paths from asset, identity, route, service and trust evidence; identify credentials/vantage; resolve destination identity; evaluate destination Scope/action policy; plan bounded pivot; execute only through available adapter and eligible task; verify destination identity; update graph and provenance.

**Inputs/outputs:** confirmed Access Context or trusted network/identity graph yields candidate/confirmed edges, source/destination asset IDs, credential reference (not secret), route/vantage, policy decisions, task lineage, resulting Access Context and cleanup obligations.

**Constraints:** route, trust, shared credentials or reachability is not authorization. Never inherit Scope from source host to destination. Candidate, attempted and confirmed edges remain distinct.

**Current boundary:** no general attack graph, session-aware pivot engine, or lateral-movement execution workflow is established. Asset relationships and network evidence are foundations only.

**Acceptance:** out-of-scope destination, cross-engagement asset, invalid credential reference, route change, pivot failure, source-session loss and confirmed destination identity.

## 11 — Cleanup & Recovery

**Purpose:** track and verify restoration obligations created by assessment activity and report residual state accurately.

**Workflow:** resolve obligations from attempts/artifacts; identify owner, asset, creation/change evidence, expected original state and restoration method; plan/authorize cleanup; execute supported restoration; verify state; classify completed, failed, partial, not applicable or unknown; preserve residual-state evidence.

**Inputs/outputs:** cleanup obligations, dependencies, before/after evidence, restoration task/attempt, verification, operator decision, residual-state list, audit and report references.

**Constraints:** cleanup derives from actual actions/artifacts, not task completion. Do not delete evidence/logs as cleanup or blindly restore without known prior state. Never claim clean when verification is unavailable.

**Current boundary:** cancellation/recovery primitives and metadata exist, but no general cleanup planner, artifact registry or verified restoration workflow is established.

**Acceptance:** no-op, absent artifact, ownership mismatch, restore failure, partial restore, unavailable verification, evidence retention and residual-state reporting.

## 12 — Reporting

**Purpose:** produce a defensible evidence-linked view of methods, coverage, findings, limitations and outstanding work.

**Workflow:** select Project/Engagement and period; define audience/template; resolve evidence integrity; summarize objectives, Scope, methods, dates, assets, coverage and exclusions; present validated findings with evidence/confidence; include CVE/CWE/CVSS provenance; describe tasks, access/impact, cleanup, remediation and retest; disclose gaps; persist and compare immutable versions.

**Inputs/outputs:** immutable report snapshot, evidence references/hashes, Scope/coverage, findings/rationale, limitations, task/cleanup states, recommendations, remediation status, generation metadata and comparison lineage.

**Constraints:** reports may be generated at any lifecycle point. Never inflate coverage, promote recommendations to findings, omit failed/unknown operations, or claim remediation without retest evidence. Separate vendor severity from APTT assessment.

**Current boundary:** report persistence, history, comparison and CLI/API generation exist partially. Full lifecycle evidence coverage, access/session graph, cleanup records and all templates remain targets.

**Acceptance:** partial engagements, no findings, conflicting evidence, unknown cleanup, immutability, comparisons, redaction and engagement isolation.
