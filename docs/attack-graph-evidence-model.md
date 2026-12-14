# Attack Graph Evidence and Path Confirmation

## Purpose

The Attack Graph is a projection of evidence-backed asset relationships and explicitly labelled hypotheses. It is not a graph of every inferred association, and a graph path is not confirmed merely because its nodes and edges exist.

This contract separates four questions: what was observed, which relationship the observation supports or contradicts, which transitions have been validated, and whether the complete path to a stated impact has been demonstrated.

## Evidence record

An Evidence Record is an immutable, engagement-scoped reference to one observation, validation, or contradiction. It is distinct from an evidence gap: a gap describes what is missing; a record describes what was actually collected or reviewed.

The persisted record contract must include:

- stable record ID and engagement ID;
- subject kind and subject ID (asset, relationship, finding, or path claim);
- evidence kind and outcome: observed, validated, contradicted, or inconclusive;
- source/tool name, tool version, task ID, and source reference;
- artifact ID and SHA-256 digest when backed by a stored artifact;
- observed-at and recorded-at timestamps;
- actor/producer identity and bounded structured context;
- optional supersedes/reference link for later re-evaluation without mutation.

Records are append-only. Corrections, retractions, and re-evaluations create new records referencing the earlier record; they do not rewrite historical evidence. Artifact bytes remain in the existing immutable task-artifact/report stores. Evidence Records reference those artifacts and verify engagement ownership, artifact identity, size, and digest before accepting the reference.

Caller-supplied confidence, status, or confirmed flags are not proof. The server derives trust from the source record, artifact integrity, ownership, target binding, and explicit validation result.

## Relationship evidence

An asset relationship remains a statement about two assets, not an assertion that an attacker can traverse it. Existing relationship confidence values describe source certainty and must not be overloaded as path confirmation.

A relationship can be hypothesized (inferred from indirect or incomplete evidence), observed (directly present in source data, without proving reachability), validated (a bounded check demonstrated the specific transition), contradicted (a check disproved the transition), or inconclusive (the check did not establish either outcome).

DNS resolution, CNAME, MX, NS, SRV, and inventory-derived relationships are observations. They do not prove network reachability, service exposure, vulnerability, exploitability, or impact. Kubernetes controller edges are persisted only when exactly one `controller=true` ownerReference resolves by UID, kind, name, and namespace. Non-controller references remain informational; ambiguous, missing, mismatched, cyclic, or over-depth chains are withheld and surfaced as evidence gaps. These edges remain observed, not validated or confirmed attack paths.

## Persistence implementation

The first persistence layer stores Evidence Records in PostgreSQL as engagement-scoped, append-only rows. Records are accepted only for an existing asset, relationship, or finding in the same engagement; path-claim subjects remain unavailable until path claims are persisted. When task-backed, ingestion checks that the task target matches the subject. A `validated` outcome additionally requires a succeeded task, an immutable Task Artifact, and a matching allowed Scope decision from a scoped engagement; unscoped mode cannot produce validation evidence. Artifact-backed ingestion verifies the stored bytes against SHA-256 and size, checks task and engagement ownership, and persists the artifact digest and size with the record. Database foreign keys enforce task, artifact, engagement, and superseded-record boundaries. A database trigger rejects updates and deletes. The current storage API supports append, exact-record retrieval, and engagement/subject-filtered history listing. Report-source artifact adapters and the deterministic path evaluator remain separate follow-up work; this persistence layer does not confirm Attack Graph paths.

## Path confirmation

A path claim identifies an ordered sequence of relationship IDs and a declared impact objective. The evaluator must verify:

1. every referenced relationship exists in the same engagement;
2. every relationship connects the expected adjacent assets in order;
3. every transition has at least one valid, non-superseded Evidence Record;
4. every transition's evidence outcome is validated, not merely observed;
5. every artifact-backed record passes digest, size, ownership, and target-binding checks;
6. no transition is contradicted or unresolved by newer applicable evidence;
7. the terminal impact has its own explicit validation evidence;
8. the assessment actions and evidence belong to the engagement's recorded scope and operating context.

A missing or invalid record leaves the path unconfirmed. A validated individual edge does not validate adjacent edges. A confirmed vulnerability does not by itself prove exploitability; exploitability does not by itself prove the stated impact.

## Path states

- hypothesized: one or more transitions are inferred or only observed;
- partially_confirmed: at least one transition is validated, but the complete chain or terminal impact is not;
- confirmed: every transition and the declared terminal impact satisfy the path-confirmation requirements;
- rejected: authoritative contradictory evidence invalidates a required transition or the terminal claim;
- inconclusive: checks ran but did not resolve a required transition.

The evaluator must return a machine-readable explanation listing each edge, its evidence IDs, validation state, blockers, and terminal-impact result. It must not collapse these states into a single numeric confidence score.

## Security and integrity invariants

- Engagement boundaries apply to records, relationships, artifacts, and paths.
- Evidence ingestion never promotes a finding or path to confirmed solely from scanner output, DNS data, LLM reasoning, version matching, or public PoC metadata.
- LLM output may propose a hypothesis or verification plan; only persisted, validated evidence can satisfy a path transition.
- Evidence references are content-addressed and immutable. A changed artifact produces a new digest and a new record.
- Re-evaluation is deterministic for the same persisted claim and evidence set; the evaluator reports its version.
- Out-of-scope or unauthorized actions cannot be used as validation evidence for a confirmed path.

## Persisted Attack Path Claims and evaluator

Attack Path Claims are immutable, engagement-scoped declarations of a source asset, an ordered sequence of relationship IDs, a terminal asset, and an explicit impact objective. Creation rejects relationships from another engagement, duplicate edges, broken endpoint continuity, and a sequence that does not terminate at the declared asset. Claims are append-only PostgreSQL records.

The deterministic evaluator independently checks each edge and the terminal-impact evidence. It filters the engagement evidence history by exact subject before evaluating supersession; unrelated asset, relationship, finding, path-claim, or cross-engagement records cannot become evidence or blockers for the selected subject. Every edge requires active, non-superseded validation evidence backed by a Task Artifact and explicitly bound in structured context to the exact relationship ID, source asset, and target asset. The terminal impact requires a separate validated Evidence Record attached to the path claim whose structured context exactly matches the declared impact objective. Contradictions take precedence unless explicitly superseded; inconclusive evidence blocks confirmation; branching supersession histories are inconclusive. The evaluator returns per-edge evidence IDs, impact evidence IDs, blockers, and an evaluator version, never a numeric confidence score.

The engagement-scoped Attack Graph read model projects assets, relationships, and persisted path claims. Edge evidence states are derived independently; stored relationships display as observed, never validated merely because they exist or have high source confidence. Each path state is copied from the deterministic evaluator, and API tests enforce engagement isolation and prevent a validated edge from promoting the entire path.

## Implementation sequence

1. Implemented: immutable Evidence Record model, PostgreSQL migration, append-only database guard, and engagement-scoped append/get/list storage APIs.
2. Implemented: Task Artifact references are validated for engagement/task ownership, stored size, and SHA-256; validated outcomes require a succeeded task and matching allowed scoped Scope decision.
3. Implemented: immutable ordered Attack Path Claims, endpoint/engagement validation, per-edge evidence evaluation, terminal impact validation, supersession handling, and machine-readable blockers.
4. Implemented: engagement-scoped Attack Graph API projection with node/edge inventory, exact-subject evidence states, path evaluations, summary counts, and cross-engagement isolation tests.
5. Pending: interactive graph visualization in TUI/GUI and evidence-linked report integration.

The schema and storage APIs are covered by PostgreSQL migration upgrade/downgrade tests and negative cases. A confirmed-path label remains unavailable to user-facing surfaces until API/CLI authorization and serialization are implemented.


## Textual Attack Graph workspace

The TUI exposes a dedicated, read-only Attack Graph workspace for the active Engagement. It projects the same deterministic core read model used by the API: engagement assets, relationships, persisted path claims, per-relationship evidence histories, and evaluator results. Operators can inspect node inventory, relationship evidence state, path state, terminal impact state, evidence IDs, and blockers. The workspace does not infer reachability from inventory edges and does not promote a path to confirmed without validated evidence for every transition and terminal impact.


The TUI also loads complete per-subject histories for both relationship and path-claim evidence. Selecting a graph edge shows its evidence records in a structured provenance table; selecting a path shows evidence for each transition and any terminal-impact evidence, alongside evaluator blockers. The evidence table is a read-only projection of append-only records and does not create or alter evidence.


The Attack Graph API projection includes the immutable Evidence Records associated with its projected relationship edges and path claims. This lets API consumers resolve every evidence ID referenced by an edge or path evaluation without a second query. The projection preserves full subject histories and does not treat an observation as validation.


Selecting an Attack Graph node in the TUI now shows its observation count, incident relationships and their evidence states, plus asset-level and incident-edge Evidence Records. The API projection includes asset-subject evidence as well as relationship and path-claim histories, so node, edge and path provenance is available from one response.


The graph loaders request evidence in three subject-kind batches (asset, relationship and path claim), rather than issuing one database query per graph element. Storage supports kind-only evidence filtering while retaining exact-subject filtering for evaluator and detail workflows. This keeps complete append-only histories without a per-node/per-edge query pattern.


### Evaluation cost and history isolation

The evaluator builds one engagement-scoped index keyed by subject kind and subject ID before traversing a claim. This avoids rescanning the entire append-only evidence history for every relationship in a path. Unrelated assets, findings, relationships, and other path claims cannot affect a subject's result. The path length remains bounded independently by MAX_ATTACK_PATH_RELATIONSHIPS; evidence history size is not artificially truncated, because dropping older records could hide supersession forks or stale contradictory records.


### Engagement report integration

The read-only engagement report composes immutable scan-report snapshots, canonical finding and recommendation lifecycle records, and the current evidence-derived Attack Graph. It groups edges by observed/validated/contradicted/inconclusive state and path claims by hypothesized/partially-confirmed/confirmed/rejected/inconclusive evaluator state. Each path retains per-edge evidence IDs, terminal-impact evidence IDs, and blockers. Finding-subject Evidence Records are included separately. The report never edits source report snapshots or upgrades a finding/path state. API: `GET /v1/engagements/{engagement_id}/report`; CLI: `aptt engagements report --engagement-id ...`.



### Report completeness metadata

Engagement report snapshots expose a top-level `completeness` object. The scan-report section is bounded to 200 immutable reports and the Attack Graph path-claim section to 1,000 claims; the report records included count, database total, configured limit, and whether each section was truncated. The overall status is `complete` only when both bounded sections have measured totals and neither is truncated. If any section exceeds its limit, status is `truncated` and `complete` is false. If source totals were not supplied by an embedding caller, status is `not_assessed` rather than an unsupported completeness claim. Assets, relationships, canonical findings/recommendations, and evidence histories are currently loaded without these report-level limits.
