# APTT GUI — Product and Interface Design Specification

**Status:** Deferred product specification. These are target visual and interaction requirements, not a description of a supported or currently released GUI. Do not implement GUI features, migrate screens, or build/publish GUI artifacts until the standalone APTT product and required Core/CLI/Worker exit gates are complete, as defined in [the roadmap](roadmap.md). The transitional PySide6 prototype is not a supported operator interface.

## 1. Visual language

- Use a dark graphite / charcoal foundation, with a calm workspace feel inspired by Open WebUI.
- Do not use turquoise or blue as brand, decorative, or primary accent colors.
- Build the interface from several closely related graphite levels: the main window uses the darkest surface; the sidebar is slightly lighter; workspaces, cards, and raised panels use distinct but restrained gray surfaces.
- Buttons, inputs, dropdowns, tabs, and dialogs use neutral gray styling, subtle borders, and moderate corner rounding. Target approximately 7–9 px for buttons.
- Do not use neon gradients, glow, glassmorphism, decorative colored surfaces, or default white system fields.
- Primary text is light gray / near-white; secondary text is muted gray. Use a readable sans-serif for regular content and a monospace font for commands, IP addresses, hashes, IDs, and technical values.
- Typography guidance: 13–14 px for primary content and 11–12 px for secondary content. Maintain a clear hierarchy without oversized headings.
- All interactive elements must have consistent hover, pressed, disabled, focus, and selected states. Use custom-styled dialogs, notifications, tables, and controls instead of default QMessageBox and unstyled Qt widgets.
- Severity and status colors are allowed only as semantic indicators of a specific state. They must not become the product's permanent color theme. Always pair status color with text and/or an icon.
- Use one consistent, recognizable icon family for navigation, actions, tools, and object types. Do not leave empty square placeholders or use arbitrary symbols.

## 1.1 Operational workspace and interaction references

Use [Sliver GUI](https://github.com/sliverarmory/sliver-gui) as a secondary reference for the organization of complex operator workflows and polished desktop interaction patterns, not as a visual theme to copy. Translate only the useful interaction patterns into APTT's own information architecture:

- Dedicated operational workspaces for sessions, assets, processes, files, activity, and other context-specific views instead of forcing every operation into one generic screen.
- Persistent context around the selected project, engagement, target, asset, finding, task, and access context; show related evidence and history without losing the active workspace.
- Dense but readable live-status surfaces, sortable/filterable tables, contextual inspectors, and explicit empty/loading/error states.
- Tabbed terminal and session interaction areas with clear connection state, output history, command/input separation, and per-session context.
- A command-palette style navigation/action launcher for quickly opening workspaces and locating known targets, assets, sessions, and findings. Actions must remain bound to the selected engagement and existing Core policy.
- Configurable terminal font, cursor, scrollback, and color presentation. Inter is a useful sans-serif reference for application text, while Fira Code is a useful monospace reference for commands and terminal output; retain platform fallbacks and verify readability at APTT's target sizes. Terminal appearance must not override APTT's graphite application theme. Do not adopt Sliver's translucent/glass surfaces, blur, or decorative accent gradients because they conflict with APTT's approved opaque graphite visual direction.
- Separate windows or detachable workspaces may be considered for operationally intensive views, but must preserve shared Core state and visible engagement context.

Open WebUI remains the reference for APTT's graphite/charcoal visual language. Sliver GUI is a reference for operational information architecture and interaction patterns. Do not copy its branding, assets, GPL-licensed source, color choices, Electron/React implementation, or product-specific Sliver command model. APTT targets a Tauri 2 + React + TypeScript desktop application with Python Core-driven workflows.

## 2. Application layout

The application window has three primary work areas:

1. **Left navigation sidebar** — primary sections, project and engagement tree, recent work, and quick access to tools. Keep it compact, icon-supported, clearly labeled, and collapsible.
2. **Central workspace** — the active page, its tables/charts/editor/visualization, and primary actions.
3. **Right contextual inspector** — properties, relationships, history, evidence, related tasks, Core recommendations, and available actions for the selected object. It can be hidden or resized.

The top bar displays the selected Project and Engagement, Manual / Assisted / Automated mode, Core and Worker health, notifications, global search, and settings. The current Engagement context must remain visible while navigating between workspaces.

## 3. Primary navigation

- Dashboard
- Projects
- Engagements
- Assets
- Reconnaissance
- Vulnerability Research
- PoC Engineering
- Access & Sessions
- Internal Recon
- Privilege Escalation
- Persistence
- Post-Exploitation
- Lateral Movement
- Cleanup & Recovery
- Findings
- Tasks
- Evidence
- Attack Graph
- Reports
- Knowledge Base
- Tool Manager
- Terminal Manager
- Session & C2 Integration Manager
- Settings

All sections must use shared Core models. A navigation item is not considered implemented merely because it appears in the sidebar: its page must provide functional content, loading/error/empty states, and actions that match the capabilities actually available.

## 4. Dashboard

Show summary cards for active Engagements, Assets, Findings, Critical/High findings, queued/running tasks, errors, unreviewed recommendations, and APTT component health.

Charts and panels:
- Activity over time: tasks, discovered assets, and Findings.
- Findings distribution by severity.
- Task states: queued / running / completed / failed / cancelled / partial.
- Finding and asset trends.
- Filterable event stream.
- Recent Engagements, unfinished tasks, and Core recommendations.

Each card and chart segment must open the corresponding filtered list. Charts supplement, rather than replace, exact values and tables.

## 5. Projects and Engagements

**Projects** group related Engagements, assets, notes, history, reports, exports, and backups.

**Engagements** contain objectives, Black-box / Gray-box / White-box profile, dates, status, operating mode, Scope mode, optional Scope inclusions/exclusions, technical limits, execution-impact profile, lifecycle stages, history, and coverage.

Engagement creation without Scope is supported. Scoped Assessment and Unscoped Assessment are explicit technical modes. Missing Scope must not silently switch modes or automatically block the Planner.

## 6. Pentest lifecycle workspaces

Every lifecycle workspace is an independent valid entry point into an Engagement. The operator can open any phase or supported workflow step directly, including when earlier phases have not been performed. The lifecycle ordering below communicates relationships and navigation, not a mandatory execution sequence.

- Provide a clear **Start here** / **Open workflow** action in each workspace and allow direct navigation from assets, findings, evidence, imported reports, and Access Contexts into the relevant workflow.
- On entry, show the selected Engagement and object context, available evidence, actual prerequisites, missing inputs, and relevant technical policy state. Do not display unrelated earlier phases as blockers.
- Offer focused collection tasks or request the exact missing information when a selected operation has unmet prerequisites. Do not silently run earlier phases.
- Preserve progress and context when switching workspaces or restarting the application. The operator can resume any phase or task.
- Keep lifecycle navigation, task execution state, and assessment coverage separate. An unfinished earlier phase does not imply a later workflow is unavailable.
- Allow report generation at any point and visibly label incomplete coverage, unknowns, and unassessed areas.
- GUI and CLI must use the same Core entry-point and prerequisite semantics.

### Reconnaissance
Provide Domain, DNS, Subdomain, Network, Port, Service, TLS, Web, API, Fingerprinting, and External Exposure workspaces. The central table shows assets, addresses, ports, services, versions, source, and confidence. Additional views include asset maps, discovery charts, and raw/normalized results.

Primary actions: Add Target, Start Discovery, Scan Ports, Detect Services, Import Results, View Evidence, Add to Scope, and Create Finding. Core analyzes results and evidence gaps, then generates concrete follow-up tasks and commands independently of the LLM.

### Vulnerability Research
Correlate products, versions, builds, operating systems, backport information, identification sources, and confidence with CVE, CVSS, CWE, CPE, advisories, KEV, public PoCs, applicability, and coverage gaps. Charts include severity distribution, CVE trends, and applicability by asset. A CVE associated with a product does not by itself confirm a vulnerability on a target.

### PoC Engineering
Use a three-pane workspace: CVE/CWE, product, version, sources, and hypotheses on the left; PoC editor, parameters, dependencies, and versions in the center; static analysis, diagnostics, validation results, output, errors, and evidence on the right.

Support discovery of existing PoCs, generation of diagnostic and full PoCs, operator-authored code creation/editing, revisions, diffs, execution, failure diagnosis, repair, and retesting. System-generated, externally sourced, and operator-authored PoCs use the same execution mechanism and configured Engagement rules. Do not introduce a separate prohibition or mandatory confirmation based solely on PoC origin. Distinguish static analysis, execution/attempt, diagnostic confirmation, successful exploitation, and confirmed impact.

### Access & Sessions / Initial Access
Show hypotheses, confirmed vulnerabilities, exploitation attempts, actually established Access Contexts, and sessions. Never conflate a discovered vulnerability, diagnostic confirmation, exploit attempt, and actual access. A shell is not a mandatory outcome.

### Internal Reconnaissance
Inventory hosts, users, groups, services, packages, networks, firewalls, shares, AD, LDAP, Kerberos, and trust relationships. Provide user/group trees, service and package tables, network-interface maps, domain topology, and relationship views.

### Privilege Escalation
Track hypotheses and confirmed transitions involving users, groups, sudo, SUID, services, scheduled tasks, kernels, permissions, Windows services, token privileges, AD ACLs, and delegation. Graphs show source and destination privilege contexts with supporting evidence.

### Persistence
Research Windows services, scheduled tasks, startup locations, registry, and Linux services, cron, SSH, and systemd. For every action show before/after state, time, artifacts, validation, and cleanup/recovery status. An attempted deletion must not be reported as verified restoration.

### Post-Exploitation
Show accessible resources, files, network shares, accounts, trust relationships, defensive controls, and data. Explicitly distinguish accessible, inspected, collected, and transferred.

### Lateral Movement
Visualize network, trust, and identity relationships, remote services, pivots, reachability, and transitions. Use candidate, confirmed, blocked, and unknown states. Network connectivity alone does not prove authentication or a successful transition.

### Cleanup & Recovery
Maintain a register of assessment-created artifacts and changes with cleanup attempted, cleaned, verified restored, failed, and residual artifact states. Show owner, originating task, evidence, and residual risk.

## 7. Findings, Tasks, Evidence, and Attack Graph

**Findings:** table with ID, title, Asset, CWE, CVE, CVSS, severity, confidence, validation/remediation status, and first/last seen. Details include description, conditions, evidence, PoC, impact, sources, remediation, and history.

**Tasks:** Task ID, type, target, tool, profile, state, progress, duration, mode, and initiator. Details include command and parameters, technical limits, policy/Scope decision, stdout/stderr, logs, results, artifacts, recommendations, errors, retry, and cancel.

**Evidence:** Nmap XML, HTTP transactions, screenshots, logs, JSON/XML/text, PoCs, and tool reports. Each item records ID, source, timestamp, Task, Asset, Engagement, SHA-256, size, type, and sensitivity. Provide built-in viewers for text, JSON, XML, HTML, and images.

**Attack Graph:** node types include Host, Domain, User, Group, Service, Application, Vulnerability, Finding, Credential Context, Access Session, and Network Segment. Relationships include runs, belongs to, resolves to, authenticates to, trusts, exposes, vulnerable to, has access to, and can transition to. Support zoom, drag, filters, search, confirmed-only/hypothesis views, shortest paths, and attack paths.

## 8. Reports

Provide a report builder for Executive Summary, Scope/Methodology, Timeline, Asset Inventory, Findings, CVE/CWE/CVSS, Evidence, Exploitation/Validation, Access Contexts, Attack Paths, Privilege Escalation, Post-Exploitation, Cleanup, Limitations/Coverage Gaps, and Remediation. Support PDF, HTML, DOCX, and JSON, with section editing, preview, and links to source Evidence.

## 9. Knowledge Base

The Knowledge Base is a full documentation workspace, not a narrow table. The left pane contains category navigation and search; the center displays Markdown articles with table of contents, headings, code, tables, links, and warnings; the right pane shows sources, review date, reliability, related articles, Engagement applicability, and Planner recommendations. KB reading works offline. Core may link articles to recommendations, but deterministic command selection remains in Core.

## 10. Tool Manager, Terminal Manager, and Sessions

**Tool Manager** shows tool name, version, platforms, domains, actions, import formats, installation/update state, and integration maturity: Catalog Only, Command Guidance, Import Only, or Executable Integration. A catalog entry does not imply that a binary is installed or that APTT can execute it. Manage APTT dependencies separately from external pentest tools.

**Terminal Manager** provides terminal tabs, history, stdout/stderr, search/copy, Engagement association, and saving results as Evidence. The terminal does not replace the GUI.

**Session & C2 Integration Manager** shows sessions, host, user, privilege, source, timestamps, status, and events. It uses separate adapters and explicitly declares available capabilities.

## 11. Settings and autonomy

Settings includes Appearance, General, Runtime, Storage, Network, Security, Tools, Knowledge Base, optional LLM, Notifications, and Diagnostics. Support Local Autonomous Mode and Remote Server Mode. In local mode, the application manages Core, Worker, and PostgreSQL itself; users must not need to manually start Docker, the API, or the database. Remote mode connects to a server through the API.

## 12. Result and status presentation

Every completed or partially completed stage must produce a clear structured result, not merely a “Scan completed” message. Show:

- What was executed, why, and against which object.
- What data was obtained and which metrics were measured.
- What is confirmed, what remains a hypothesis, and what is unknown.
- Which Evidence items were created and how to open them.
- Errors, limitations, incomplete results, and their causes.
- What Core recommends next and which information is still missing.

Task state (queued/running/completed/failed/cancelled/partial) is separate from Finding/validation state (discovered/identified/suspected/confirmed/not applicable/needs review/blocked). Results include a summary, metrics, observations, known/unknown information, recommendations, and Evidence. Color is never the sole carrier of status.

## 13. Visual and functional acceptance criteria

- All primary screens use the same graphite theme, typography, and controls.
- No decorative turquoise/blue accents, square placeholders, white system fields, or inconsistent default dialogs.
- Primary actions have clear states; tables, charts, and panels remain readable at supported window sizes.
- All pentest stages are represented by connected workspaces using shared Core data and preserving history.
- Findings, statuses, evidence, and next steps remain understandable without an LLM.
- This document defines the target product. Completion of each area must be demonstrated by implementation and tests, not by the presence of a navigation item.
