# PoC Engine specification

**Status (2026-12-30):** In addition to PoC identities, immutable content-addressed revisions, static validation, independent CVE/CWE context, typed diagnostic/exploit/written definitions, acknowledged attempts, attempt-bound Evidence, operator-created and Worker-queued Tasks and Activity Timeline events, APTT now provides deterministic HTTP diagnostic source generation (status/header/body-marker, CWE-79 reflected input, CWE-693 security headers, CWE-614/CWE-1004 cookie attributes, and CWE-942 CORS origin review), revision-bound usage guides, an API generation-context assessment and matching CLI, CLI Shell and TUI workflows. Generation performs no network access; the CLI supports explicit operator-invoked execution of an exact revision using its configured or supplied runtime. Generated and imported PoCs are operator-editable: the TUI source editor saves changes as a new revision, CLI `poc edit` opens the current source in `$VISUAL`/`$EDITOR`, and API `POST /v1/pocs/{poc_id}/revisions` accepts operator-authored source. Previous revisions remain available and execution attempts stay pinned to the exact revision. Exploit generation now selects a multi-principal authorization matrix for CWE-284, CWE-285, CWE-639, CWE-862 and CWE-863. The generated, editable harness supports operator-selected HTTP methods, URL placeholders, custom headers, per-principal credentials from environment variables, request bodies, response inspection, per-principal expected HTTP statuses and response markers, and differential observations. Unknown principal labels in expectation rules are rejected before any request is sent. Other CWE contexts retain the editable general request harness and CWE-specific validation templates; broader vulnerability-specific proof logic remains open. Diagnostic and exploit generation now persists static validation for the exact generated revision; it does not execute source or contact the target. Per-CWE and per-CVE editable request templates are now generated from Finding context and surfaced in CLI, CLI Shell, TUI and API. Worker-queued execution is available for explicitly acknowledged Finding-linked PoCs. The Worker verifies the exact source digest, streams output through a best-effort credential redactor, retains at most 4 MiB per stream by default while preserving full-stream SHA-256/byte counts, and reconciles cancellation/lease loss without automatic replay. Incomplete PEM private-key blocks are redacted through end-of-output. Standalone PoCs remain executable locally without fabricated campaign records. Execution is not sandboxed; multi-forge source discovery, target applicability ranking and broader dependency/runtime validation remain open. A bounded public GitHub source inspect/import path is available through API, CLI/CLI Shell and TUI.

## Purpose

The PoC Engine manages proof-of-concept artifacts through discovery, analysis, authoring, validation, repair, execution and result verification. It is not merely a text generator or script directory. It owns provenance, immutable revisions, applicability assessments, validation records, execution-attempt references, result classification and usage guides. The deterministic Core remains authoritative; optional providers may assist, but Core records and policy work without an LLM.

PoC creation, validation and execution are separate. Syntax success does not prove a PoC works. A public repository or downloaded archive is never executed automatically.


## Implemented Core slice

The current implementation provides:
- reusable PoC identities with optional Engagement/Finding association and CVE/CWE labels;
- immutable, content-addressed source revisions with parent revision, author, rationale and source-reference metadata;
- append-only validation history tied to the exact revision and SHA-256 digest;
- deterministic metadata checks, Python syntax parsing and heuristic indicators for process, filesystem, network and credential-related behavior;
- structured validation contracts for generated diagnostic PoCs (objective, success/failure criteria, impact description, timeout and cleanup) and generated exploit PoCs (vulnerability context, prerequisites, expected impact, risk, limitations and usage guide); validation findings are advisory and do not gate execution;
- CLI contract input through `--validation-contract-json` on create and revise, API contract input through the existing `source_reference` object, and TUI workbench contract editing/revision preview;
- CLI commands for create, list, show, revise, validate, and public GitHub source search/inspect/import;
- API endpoints under `/v1/pocs`;
- a TUI PoC Workbench opened directly from Stage Hub with active campaign/stage context, selected-Finding prefill, source editor, revision history, generation, validation and execution output; CLI Shell `stage open poc_engineering` enters the guided workbench, including `poc run` and `poc queue`;

Static validation parses Python and runs language-aware behavior indicators but never imports, evaluates, compiles to executable bytecode, or runs the submitted source. Its findings are advisory; the operator may still execute the selected revision. Indicators are review prompts, not proof of maliciousness or safety. A successful syntax check does not establish exploitability or target applicability.

Example CLI workflow:

```bash
aptt poc create --title "Diagnostic check" --purpose "Check a narrow hypothesis" \
  --language python --source ./diagnostic.py --engagement-id "$ENGAGEMENT_ID"
aptt poc list --engagement-id "$ENGAGEMENT_ID"
aptt poc validate "$POC_ID"
aptt poc run "$POC_ID" --acknowledge-risk --arg=--url --arg=https://target.example
aptt poc revise "$POC_ID" --source ./diagnostic-v2.py --rationale "Correct response parsing"
aptt poc revise "$POC_ID" --source ./diagnostic-v3.py --rationale "Tighten diagnostic contract" \
  --validation-contract-json '{"objective":"Check object ownership","success_criteria":["Denied"],"failure_criteria":["Returned"],"max_impact":"low_impact","timeout_seconds":30,"cleanup":"No state changed"}'
aptt poc show "$POC_ID"
```

The CLI `poc run` command starts an acknowledged execution attempt, writes the selected revision to a temporary source file, invokes the configured/runtime command without a shell, passes repeated `--arg` values, and records the exit outcome and captured output against that exact revision. An optional `--timeout` may be supplied; no timeout is imposed by default. The API also exposes `POST /v1/pocs/{poc_id}/run` for direct execution of an exact revision with runtime, arguments, working directory and optional timeout. The API atomically claims the process slot for an attempt so a repeated idempotency key cannot execute the same attempt twice. CLI, CLI Shell, TUI and API pass captured process results through the shared PoC result service. For Finding-linked attempts, that service appends a `poc_execution` Evidence record with attempt/revision lineage, output excerpts and SHA-256 digests before finalizing the result. Unlinked attempts retain execution history without a Finding Evidence association. To use the background Worker, call `POST /v1/pocs/{poc_id}/execution-attempts` with `execution_mode: worker_queued` and the explicit risk acknowledgement fields. The Worker claims the linked `poc_operator` Task, verifies the exact revision digest and records the result against the same Attempt/Task/Evidence lineage. This is process execution under the Worker OS identity, not a sandbox.

The current source adapter accepts only credential-free HTTPS GitHub blob/raw URLs, maps them to raw.githubusercontent.com, rejects redirects and unsupported hosts/extensions, caps source at 1 MB, enforces a 1–20 second timeout, and verifies UTF-8 text. It retrieves GitHub repository license metadata, calculates the exact normalized source SHA-256, records repository/ref/path/fetch time, parses Python syntax without execution, and reports selected risky source indicators. Unknown licenses block import. Import requires explicit source-content and license-review acknowledgements and persists the source as an immutable imported revision with provenance; no retrieved source is executed. GitHub repository search returns unverified repository leads only and does not download source or prove applicability. Multi-forge support, license-text/compatibility analysis, applicability ranking, LLM-based vulnerability-specific generation and dependency/runtime validation remain future work. Worker dispatch for explicitly acknowledged Finding-linked PoCs is implemented.


### Public GitHub source discovery, review and import

The API exposes `POST /v1/pocs/sources/search`, `POST /v1/pocs/sources/inspect` and `POST /v1/pocs/sources/import`. The CLI/CLI Shell expose:

```bash
aptt poc source search --cve CVE-2025-1234 --cwe CWE-79 --term "Product name"
aptt poc source inspect https://github.com/owner/repository/blob/main/path/check.py
aptt poc source import https://github.com/owner/repository/blob/main/path/check.py \
  --title "Imported diagnostic" --purpose "Review upstream source" --type diagnostic \
  --acknowledge-source-review --acknowledge-license-review
```

Repository search queries GitHub repository metadata by CVE, CWE and bounded product/research terms. Results are explicitly marked `unreviewed_research_lead`; they do not prove that the repository contains a PoC, that a source file is relevant, or that the vulnerability applies to a target. Search does not download source.

Inspection is limited to public GitHub blob/raw file URLs and supported source extensions. APTT fetches one raw source file plus GitHub license metadata using verified HTTPS, rejects redirects, bounds response size and timeout, and never executes source. The review report includes repository, ref, path, source digest, detected language, Python syntax result where supported, selected static indicators, and SPDX license metadata when GitHub can identify it. A review remains required even when automated checks pass: the tool does not prove source trust, target applicability, exploitability, or license compatibility. Import is blocked for unknown licenses or Python syntax failures and requires explicit source and license review acknowledgements. Imported content is stored as an immutable revision with original URL, revision, digest, license evidence, static review and operator acknowledgement provenance.

The TUI can search CVE/CWE/title terms, display repository/license metadata, preview an exact source file and import only after explicit review checkboxes. This first adapter does not retrieve release archives, support GitLab/Exploit-DB/other forges, or run imported source.

### NVD CPE applicability carried into PoC context

NVD CVE candidates preserve their original structured `configurations` tree as `nvd_configurations`; the advisory's top-level `affected` state remains unchanged and is not inferred from a search result. When a Finding is resolved against its engagement-linked ResearchReport, PoC context compares each SBOM component's declared CPEs with the NVD vulnerable CPE criteria using the existing CPE 2.3 matcher. This is criterion-level evidence, not a flattened interpretation of the NVD configuration boolean tree: a positive vulnerable-criterion match is reported as `candidate_match`, never as host-level `affected`; absence of a positive match remains `unknown`, never an inferred `not_affected`. Every component assessment explicitly sets `host_applicability` to `unknown` with scope `component_vulnerable_cpe_criterion_only`, because normalized SBOM components do not currently carry a proven component-to-host relationship. Non-vulnerable environment criteria are not misreported as vulnerable components.

Each component assessment carries its SBOM identity, target CPE, matching vulnerable criteria, indeterminate criteria, explicit assessment scope and unknown host applicability into the generated CVE reproduction plan and immutable PoC revision provenance. Full NVD AND/OR evaluation remains available in the shared CPE correlation module. Runtime-container evaluation applies the complete tree independently to each container and only uses high-confidence, non-inferred runtime-attribution edges whose provenance identifies the exact ResearchReport ID and original SBOM SHA-256, in addition to the component reference and canonical component asset identity. Components from separate containers are never combined to satisfy an AND expression. A successful result is `candidate_match` at container scope only; host applicability remains `unknown`. An edge from another SBOM report—even in the same Engagement—or from a different source digest is excluded. The report ID must be a positive integer and the source digest must be a canonical lowercase 64-character hexadecimal SHA-256 value. Missing, malformed, uppercase, or mismatched provenance fails closed before any runtime inventory is evaluated. Incomplete runtime inventories never produce `not_affected`. The source report remains engagement-scoped; candidates and SBOM components from another report or Engagement are not joined. The NVD configuration payload is retained in the ResearchReport candidate for auditability but is not copied wholesale into the generated source. No network request or PoC execution occurs during context resolution or generation.

### Structured CVE applicability assessment

CVE-backed generated templates include a deterministic applicability assessment when the candidate supplies both an observed component and structured `affected_products` data. The observed component contract is `vendor`, `product`, and `version`, with optional `platform`. Each advisory product record uses `vendor`, `product`, optional `platform`, and a `versions` array. A version range supports inclusive `introduced`, exclusive `fixed`, or inclusive `last_affected`; a range must not supply both upper-bound fields.

The assessment returns `affected`, `not_affected`, or `unknown`. It only returns `not_affected` when comparable structured identity/range evidence supports that conclusion. Missing or malformed product identity, missing ranges, unsupported vendor-specific version syntax, conflicting bounds, and a mixture of unparseable ranges with no positive match remain `unknown`. A positive match in any comparable range is `affected`, even if another range is unparseable. Numeric dotted versions are compared conservatively (`2.1` equals `2.1.0`); distro revisions, epochs, prerelease labels and vendor suffixes are deliberately not normalized or guessed. Platform-specific advisory records require an observed platform before comparison.

This assessment is advisory metadata, not an execution gate and not a replacement for vendor package semantics, CPE evaluation, CSAF VEX, OSV or operator review. It does not make network requests. The upstream advisory `affected` field is preserved independently and is never overwritten by the locally calculated applicability status. The generated revision embeds the observed component, assessment status/reason and comparable ranges as provenance.

### CVE/CWE generation-context assessment

The API endpoint `POST /v1/pocs/context` returns independently sourced CVE and CWE context plus a generation-guidance assessment. It reports resolved candidates, active hypotheses, unresolved identifiers, evidence references, required evidence review and facts that must not be inferred. Authorization-related CWE classes request principal/role, ownership, object identifier, access policy and trust-boundary context; CWE-79 and CWE-89 request their respective input/sink context. The assessment is advisory: it does not prevent generic diagnostic templates, and it does not claim that context is sufficient for a vulnerability-specific PoC. Read-only CWE-639/CWE-863 proofs and a generic editable exploit-development scaffold are available; neither infers exploitability from a CVE/CWE alone. Generated revisions receive persisted non-executing static validation.

### Deterministic diagnostic generation

The API endpoint `POST /v1/pocs/generate/diagnostic` offers seven deterministic Python templates: `http_status`, `http_header`, `http_body_marker`, `http_reflected_marker`, `http_security_headers`, `http_cookie_flags`, and `http_cors_origin`. It requires an operator-supplied title, purpose and author; each vulnerability-specific template requires explicit matching CWE context: CWE-79, CWE-693, CWE-614/CWE-1004, or CWE-942 respectively. The reflected-marker template also requires a validated query parameter and HTML-sensitive marker. Timeout is bounded to positive timeouts. Generation persists a `generated_diagnostic` PoC and immutable revision with generator version, template parameters, CWE linkage, SHA-256 and the standard diagnostic validation contract. Security-header checks report a bounded set of browser response headers; cookie checks report missing Secure/HttpOnly/SameSite attributes without disclosing cookie values; CORS checks send one controlled `Origin: https://aptt.invalid` header and report the response policy. These are diagnostic signals, not proof of exploitability or data exposure. Generation does not resolve DNS, contact a target, run the generated source, or infer target details. The generated script accepts an explicit HTTP(S) URL at operator invocation, rejects URL credentials/fragments, does not follow redirects, uses TLS verification defaults, performs one GET without a body, and reads the full response body. HTTP GET is not guaranteed to be side-effect-free on every application; operators must verify authorization and endpoint behavior. This is a deterministic template generator, not an LLM-based vulnerability-specific exploit generator.

Every generated diagnostic revision also stores a structured usage guide with prerequisites, dependencies, configuration, runtime parameters, invocation example, expected output, troubleshooting, limitations and cleanup notes. The guide is versioned with the source snapshot and its SHA-256 lineage.


### Per-CWE and per-CVE editable template generation

The Finding template workflow is exposed as POST /v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-templates and the CLI command aptt poc generate-templates-from-finding --finding-id. It creates a separate PoC revision for every CVE and every CWE explicitly attached to the Finding. CVE and CWE are independent tracks; no relationship is inferred between them.

CWE profiles reuse the Planner's curated _RULES metadata: label, knowledge-base reference, domain, validation guidance and evidence requirements. Valid CWE identifiers without a curated rule still receive an identifier-specific generic profile rather than being silently omitted. CVE profiles embed the candidate description, severity, CVSS score/vector, affected state and public PoC references present in the Finding's linked research report. If a CVE has no linked report candidate, the template is still generated with the identifier and clearly empty research fields.

Each source is an editable Python request template with operator-configurable URL, HTTP method, headers, body, expected statuses, response marker and timeout. It records response status, headers, body size, SHA-256 and a response excerpt. The exact CWE/CVE profile is embedded in the source and retained in the revision validation contract and source-reference provenance. The generated `test_plan` carries the curated CWE objective, domain and required evidence, or the CVE advisory description, affected state, severity, CVSS, KEV/exploitation metadata and public references available in the linked report. Run `python generated_poc.py --show-plan` to inspect the plan without making a request. Generation itself does not contact the target. The generated source can be edited and executed as an ordinary PoC revision through the existing Workbench lifecycle.

The current templates provide a concrete request/reproduction harness and carry vulnerability-specific research context; they do not claim that a CVE's exploit mechanics have been reconstructed from an identifier alone. A curated CWE profile supplies domain-specific evidence requirements and validation guidance. A CVE with a reviewed upstream source can be paired with the existing source inspect/import workflow; the imported source remains independently versioned and reviewable.

### Generated PoC validation contracts

Generated PoC metadata may include a `validation_contract` object in revision `source_reference`. Static validation records a separate check for the matching generated origin:

- `generated_diagnostic`: requires an objective, explicit success and failure criteria, a declared impact ceiling (`passive`, `low_impact`, or `active`), a timeout from 1 to 300 seconds, and a cleanup statement. Missing fields produce a warning; invalid impact bounds or timeout produce a failed check.
- `generated_exploit`: requires vulnerability context, prerequisites, expected impact, risk, limitations, a complete usage guide, and `acknowledgement_required: true`. Missing documentation produces a warning; omitting the explicit acknowledgement requirement fails the check.

Example diagnostic creation:

```bash
aptt poc create --title "Ownership diagnostic" --purpose "Check object ownership" \
  --language python --source ./diagnostic.py --origin generated_diagnostic \
  --validation-contract-json '{"objective":"Check object ownership","success_criteria":["Unauthorized object is denied"],"failure_criteria":["Unauthorized object is returned"],"max_impact":"low_impact","timeout_seconds":30,"cleanup":"No state is changed"}'
```

These checks validate that the contract is documented, not that the source follows it. A passing contract is not runtime validation, proof of safety, or authorization. `acknowledgement_required` declares that the operator must explicitly acknowledge risk when starting an execution attempt; the metadata itself is not that acknowledgement. Once acknowledged, the exact revision may run locally or, for eligible Finding-linked PoCs, through the `poc_operator` Worker adapter. Static validation remains advisory and does not gate execution.

## Supported origins

1. **Public discovery:** find existing PoCs in GitHub and other sources using CVE/CWE, product, version, platform, language and technology.
2. **User-authored/imported:** create, import, edit, compare and maintain PoCs under APTT-managed identity and immutable revision history.
3. **Diagnostic generation:** create a minimal, low-impact test for a specific hypothesis when no suitable diagnostic PoC exists.
4. **Exploit generation:** create an exploit-oriented PoC directly when requested. A diagnostic PoC or CVSS score is not a prerequisite.

## Domain records

- PoC identity: title, purpose, origin, language/runtime, associated finding/CVE/CWE, applicability and current revision.
- Immutable revision: source snapshot/hash, parent revision, author/provider, timestamp, generation/import context, parameters, dependencies and rationale.
- Source reference: URL, commit/release, retrieval time, license metadata, attribution and original hash.
- Applicability assessment: target product/version/platform, prerequisites, unsupported conditions, evidence and confidence.
- Validation run: validator versions, environment, dependencies, syntax/static/runtime results, output references and limitations.
- Execution attempt: Engagement, target, immutable revision, validation record, optional Task, explicit risk acknowledgement, operator context, timestamps and result references. A Finding-linked PoC with a known host creates a Task bound to the exact PoC revision, source digest and validation record. `operator_mediated` attempts remain `awaiting_operator` for a local operator run/result; explicitly acknowledged `worker_queued` attempts transition to the normal Worker queue and use the `poc_operator` adapter. A standalone attempt remains taskless and can be executed locally; Worker queueing requires a Finding-linked PoC in an active Engagement. An attempt can only link Evidence whose source is `poc_execution` and whose context identifies that exact attempt; Task-backed Evidence must match the attempt's selected Task.
- Result assessment: diagnostic signal, vulnerability confirmation, execution, callback, access, impact, failure or unknown with evidence requirements.
- Usage guide and repair record: prerequisites, setup, dependencies, parameters, execution, interpretation, limitations, cleanup; diagnosed failure, new revision, validation rerun and bounded repair count.

Reusable PoC definitions may be referenced by multiple engagements. Target applicability, policy, execution and evidence remain engagement-scoped.

## Discovery and analysis

Accept a finding or explicit research query. Keep CVE and CWE distinct. Resolve product, version/build, platform, architecture and technology from trusted evidence. Search configured sources and record repository, commit/release, retrieval time, license, author and hash. Rank candidates by identifier, product identity, affected version, platform, runtime, dependencies and source quality. Display mismatches and missing applicability evidence. External source failures must not erase local records.

Analyze language/runtime, entry points, network/file/process behavior, privileges, parameters, hard-coded assumptions, dependencies, platform constraints, side effects and cleanup. Flag embedded credentials, destructive behavior, obfuscation, unexpected network destinations and unrelated behavior. Static analysis cannot prove runtime behavior. Dependency resolution must not silently install or execute untrusted packages.

## Diagnostic generation

A diagnostic PoC answers a narrow question with the least impact needed for a meaningful signal. The request identifies hypothesis, target context, prerequisites, expected signal and limitations. The result states what it can and cannot prove and avoids unnecessary execution, state changes, data access or persistence. Record alternative explanations, false-positive risks and evidence required for confirmation.

## Exploit generation

Exploit PoC generation may be requested directly; it does not depend on first generating a diagnostic PoC or assigning CVSS. Before generation, present the documented warning that exploit-oriented code may affect confidentiality, integrity or availability. Record acknowledgement with the request. Acknowledgement records awareness; it does not replace Scope/action policy or execution-time enforcement.

Record intended behavior, prerequisites, assumptions, target binding, likely side effects and limitations. Generation does not execute the result. Execution is a separate task governed by Core policy and adapter capability.

## Evidence-based source applicability assessment

The current applicability assessment compares only operator-declared source claims with explicitly supplied target evidence. Supported dimensions are CVE, CWE, product, exact version, platform and prerequisites. Each dimension reports matched, partial, conflicting, missing-evidence or not-declared state. The coverage score is the matched weight among declared dimensions; it is not a probability, confidence estimate, exploitability verdict or authorization decision. Unknown facts are not inferred, version ranges are not guessed, and a match never sets `applicability_confirmed` or `exploitability_confirmed`. The workflow is deterministic and offline after the source review record is available. It is exposed through `POST /v1/pocs/sources/applicability`, `aptt poc source applicability`, CLI Shell and the TUI PoC workbench.

## User-authored/imported workflow

Support blank-source creation, file/repository import, editing, revision comparison, parameters, dependencies, applicability notes and history. Every save creates an immutable revision. Imported source is untrusted and follows the same analysis and validation as generated source. Earlier attempts retain the exact revision used.

## Validation pipeline

Report each check independently: structural/metadata validation; syntax/compilation; dependency declaration/resolution; static analysis; parameter/schema validation; runtime validation in an explicitly selected supported context; expected-signal/result-contract validation. If runtime, dependency or adapter is unavailable, report the check as not run. Identify validator version and environment. Runtime validation does not authorize production testing.

## Error analysis and bounded repair

Capture exit code, stdout/stderr, structured exception, target response where available and environment metadata. Classify syntax, dependency, parameter, platform, network, authentication, target mismatch, policy denial, timeout, unexpected response and unknown errors.

A repair creates a new revision linked to failed revision and diagnostic evidence. Explain suspected cause and changed behavior, then rerun applicable validation. Repair attempts are bounded; exhaustion returns the diagnostic package to the operator. Never overwrite source or attempt history. Every operator-authored revision is automatically statically validated against its exact revision number and SHA-256 immediately after persistence in CLI, CLI Shell, TUI and API. A failed validation does not discard the saved source; it remains editable and the result is visible in revision history. The validation record is provenance and review context, not a blanket execution gate.

## Execution and result verification

The PoC Engine creates and finalizes Finding-linked Tasks only through the exact PoC Attempt lifecycle; generic Task transitions cannot desynchronize an Attempt. Evidence and Engagement Timeline events retain the same revision, validation, source hash, Attempt and Task lineage. Source execution is available locally through CLI, CLI Shell, TUI and API, and can be explicitly queued to the Worker for Finding-linked PoCs. The runtime uses argv-based subprocess invocation without shell interpolation, supports an optional operator-supplied timeout and working directory, and persists the outcome against the exact revision digest, validation record, Attempt, optional Task and Evidence. The `poc_operator` Worker verifies the revision digest, streams redacted Task output, bounds retained output while preserving full-stream hashes/byte counts, and reconciles cancellation/lease loss without automatic replay. Static validation remains advisory and does not gate execution. Risk acknowledgement is an operator confirmation, not a feature gate on generation or a hidden Scope/impact allowlist. Execution is not sandboxed. POSIX cancellation terminates the complete process group; Windows uses `taskkill.exe /PID <pid> /T /F` to terminate the process tree, with direct-parent termination as a fallback.

Keep these outcomes separate: no signal; diagnostic signal; vulnerability confirmed; execution confirmed; callback confirmed; access confirmed; impact confirmed; failed; denied; cancelled; partial; unknown. These are not a mandatory ladder. Create an Access Context only when identity and vantage are verified. Never infer access from a diagnostic signal or exit code.

## CVSS and usage guide

Store CVSS version, complete vector, score, severity, metric-by-metric rationale, evidence, unknown metrics and confidence. Keep APTT analyst assessment separate from CNA/vendor scores. Do not fabricate vectors with unknown metrics. CWE and CVSS are different concepts.

Each usable revision documents purpose, supported versions, prerequisites, privileges, dependencies, setup, parameters, invocation, expected output, interpretation, failure modes, limitations, cleanup and references. Distinguish validated behavior from assumptions.

## Provenance and integration

PoC revisions are immutable and content-addressed. Preserve source URL/commit/license, hashes, generation provider/model/version if used, operator edits, validator versions, execution attempts, task artifacts and report links. Execution events and Evidence links are append-only. Evidence is not accepted merely because it belongs to the same Engagement: it must carry the exact attempt ID in its `poc_execution` source context. Redact secrets.

Research supplies vulnerability context; Evidence Resolver supplies trusted target evidence; Planner identifies prerequisites; Task Manager/Worker owns execution, policy, cancellation and artifacts; Access Context Manager receives only verified transitions; Reporting consumes provenance and result states. CLI/TUI/GUI/API expose shared Core operations.

## Current implementation and acceptance

The repository contains a typed PoC identity/revision store, operator-editable content-addressed source revisions, revision-bound static validation, independent CVE/CWE context, reviewed public GitHub source import, deterministic diagnostic generation, Finding-guided editable CWE/CVE request templates, acknowledged execution attempts, and append-only result/event history. CLI Shell, TUI and API expose local execution and explicitly acknowledged Worker queueing for Finding-linked PoCs; standalone PoCs execute locally without synthetic Engagement/Task/Evidence records. The `poc_operator` Worker adapter verifies the exact revision digest, streams stdout/stderr as Task events, retains bounded output with full-stream hashes/byte counts, redacts common credentials and PEM private-key blocks before Task output/artifact persistence, and binds the result/Evidence to the same Attempt and Task. Cancellation and lease loss are reconciled without automatic replay. The process runs under the Worker OS identity and is not sandboxed. Remaining work includes broader vulnerability-specific proof logic, target applicability ranking, multi-forge source discovery, dependency/runtime validation, bounded repair, CVSS workflow, sandbox isolation and recovery of orphaned processes after abrupt Worker loss. Diagnostic generation is deterministic and performs no network access; generated source executes only after an explicit operator action. Static validation and redaction are advisory/defense-in-depth controls, not safety proofs or execution gates.

Acceptance still requires broader proof logic, provenance/license handling, CVE/CWE separation, direct exploit-generation requests, CIA warning acknowledgement, bounded repair, distinct diagnostic/exploit/access result states, execution-time policy provenance, secret redaction, process supervision and report lineage.


Example deterministic diagnostic generation:

```bash
aptt poc generate-diagnostic --template http_status \
  --title "HTTP status diagnostic" \
  --purpose "Check the documented response status" \
  --expected-status 204 --author operator --json

aptt poc context --engagement-id "$ENGAGEMENT_ID" --finding-id "$FINDING_ID" --json
```

The generated record contains source, SHA-256, generator/template provenance, a diagnostic validation contract, a usage guide and independently resolved CVE/CWE context. The API equivalents are `POST /v1/pocs/generate/diagnostic`, `POST /v1/pocs/context`, and `POST /v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-diagnostics`. The Finding route selects only templates mapped to scanner-declared or active finding-scoped CWE identifiers, preserves independent CVE context and Evidence references, and reports unsupported CWEs or missing inputs instead of guessing. The matching CLI command is `aptt poc generate-from-finding --engagement-id ... --finding-id ...`; the TUI PoC workbench exposes the same guided action.


## Source behavior review and import integrity

Public source inspection now performs bounded, non-executing behavior-indicator analysis for Python, PowerShell, Bash, JavaScript/TypeScript, PHP, Java, Go and C#. Findings include category and source line; unsupported languages report `not_run`. Indicators cover dynamic evaluation, process execution, network I/O, filesystem mutation, selected unsafe deserialization and security-configuration changes. This is a review aid, not a proof of safety or maliciousness.

Import acknowledgements are bound to the exact reviewed source SHA-256 and SPDX license identifier. The importer re-fetches the source and rejects content or license changes after review. The immutable revision records the acknowledged hash and license; a boolean acknowledgement detached from the inspected snapshot is insufficient.


Example source applicability assessment:

```bash
aptt poc source applicability \
  --source-claims-json '{"cve_ids":["CVE-2025-12345"],"products":["Example Server"],"versions":["2.4.1"]}' \
  --target-evidence-json '{"cve_ids":["CVE-2025-12345"],"products":["Example Server"],"versions":["2.4.1"]}' \
  --json
```

Public source import must use the exact values returned by the immediately preceding inspection:

```bash
aptt poc source inspect https://github.com/owner/repo/blob/commit/path.py --json
aptt poc source import https://github.com/owner/repo/blob/commit/path.py \
  --title "Reviewed diagnostic" --purpose "..." --type diagnostic \
  --acknowledge-source-review --acknowledge-license-review \
  --expected-source-sha256 <sha256-from-inspection> \
  --expected-license-spdx-id MIT
```

PoC runtime execution uses a dedicated process group on POSIX. If an operator-configured timeout expires, APTT terminates the process group and collects the final output before persisting the attempt result. Runtime source filenames are normalized to remain inside the temporary execution directory. Omitting a timeout remains supported; a supplied timeout must be finite and positive.


### Worker-queued execution

The default path remains operator-mediated execution on the operator host. For a Finding-linked PoC in an active Engagement, an operator may explicitly select Worker-queued execution in the Stage Hub PoC Workbench or run `poc queue` in CLI Shell. API clients may set `execution_mode=worker_queued` on `POST /v1/pocs/{poc_id}/execution-attempts`. APTT persists the exact revision digest, runtime, argv, working directory, timeout and Task lineage before publishing the Task to PostgreSQL. The Worker verifies the revision digest, executes without a shell, renews the Task lease, records stdout/stderr and Finding Evidence, and finalizes the Task. Cancelling a queued Task finalizes its Attempt and Task atomically; cancelling a running Task requests cancellation, after which the Worker terminates the process tree and finalizes the Attempt. A timeout is classified as inconclusive rather than a failed proof. This mode requires a Finding-linked PoC with a usable host target; standalone PoCs retain the operator-host path. Scope and impact-ceiling metadata remain audit context and do not gate the explicitly acknowledged PoC execution. POSIX cancellation terminates the complete process group; Windows uses `taskkill.exe /T /F` with a direct-parent fallback.
