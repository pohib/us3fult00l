# CWE Intelligence: structured indicators

## Purpose and boundaries

APTT derives CWE hypotheses from imported scanner results. CWE describes a weakness class, not a specific CVE or proof of a vulnerability. Automatically generated hypotheses start with low confidence and the `proposed` status; they do not change a Finding to `confirmed`, prove exploitation, or launch validation.

The existing CVE and CWE workflows remain separate. CVE describes a specific published vulnerability, while CWE describes a suspected weakness class. A Finding may carry both identifiers, but neither is inferred from the other.

## Processing flow

1. Parsers normalize Nuclei JSON/JSONL or SARIF 2.1.0 into Findings.
2. CWE Intelligence extracts only pre-approved structured indicators from Nuclei `info.metadata`, result fields, and SARIF `result.properties` / `rule.properties`.
3. CWE Intelligence matches exact field names and values against curated rules and records provenance: source, Finding identifier, affected asset, and field path.
4. When a report is stored in an Engagement, the hypothesis is persisted in PostgreSQL together with preconditions, missing evidence, validation guidance, and alternative explanations.
5. Follow-up Planner correlates persisted hypotheses using the canonical Engagement Finding ID and proposes compatible Core operations. Planning does not create Tasks or execute tools automatically.

## Supported structured indicators

Field names are normalized without regard to case or separators. An indicator is accepted only when both the allowlisted field name and expected value match exactly.

| CWE | Examples of accepted fields and conditions |
|---|---|
| CWE-295 | `certificateValidationEnabled=false`, `tlsVerificationEnabled=false`, `hostnameVerificationEnabled=false` |
| CWE-319 | `databaseTlsEnabled=false`, `databaseSslEnabled=false`, `dbTlsEnabled=false` |
| CWE-327 | `wirelessSecurity`, `wifiSecurity`, `wifiCipher`, `wpaCipher` with values WEP, TKIP, RC4, or DES |
| CWE-250 | `containerPrivileged=true`, `privilegedContainer=true`, `securityContext.privileged=true`, `allowPrivilegeEscalation=true` |
| CWE-732 | `publicAccess=true`, `publiclyAccessible=true`, `anonymousAccess=true`, `allowPublicAccess=true`; ACL values `public-read` and `public-read-write` are also accepted |
| CWE-798 | `defaultCredentials=true`, `usesDefaultCredentials=true`, `factoryCredentialsEnabled=true` |
| CWE-926 | `androidExported=true`, `exportedComponent=true` |
| CWE-306 | `managementAuthenticationRequired=false`, `apiAuthenticationRequired=false` |
| CWE-269 | `iamWildcardPermissions=true`, `wildcardRbacPermissions=true`, `clusterAdminBinding=true` |
| CWE-428 | `unquotedServicePath=true` |
| CWE-521 | `weakPasswordPolicy=true`, `passwordComplexityEnforced=false` |
| CWE-502 | `untrustedDeserialization=true` |
| CWE-89 | `untrustedInputInSqlQuery=true` |
| CWE-639 | `objectLevelAuthorizationEnforced=false` |
| CWE-862 | `protectedResourceAuthorizationRequired=false` |
| CWE-326 | `weakKeyLength=true` |

These are candidate indicators, not verdicts. For example, an exported Android component may be protected by a permission, a public resource may be intentionally public, and a privileged container may have no reachable path to a critical resource. Such alternatives remain part of the hypothesis.

## Import limits and privacy

- Structured-object traversal is bounded by depth, fields per object, list size, and a global processing budget.
- Only allowlisted fields and safe boolean/enum values are retained. Arbitrary strings, passwords, tokens, and credential values are not copied into normalized CWE metadata.
- The original report may be stored separately as an immutable audit artifact and checked with SHA-256. Filtering structured metadata does not sanitize the original file: operators must remove secrets from the report itself before import when retaining them is not permitted.
- Unknown fields, unsupported values, and missing indicators are not interpreted as absence of a weakness or proof of security.
- A rule match does not confirm a vulnerability, CVE, exploitability, impact, or successful access.

## Reviewing hypotheses and follow-up through the API

Import a report through `POST /v1/analyze` with `engagement_id`, `store=true`, and either `nuclei_json` or `sarif` format. After storage:

- `GET /v1/engagements/{engagement_id}/cwe-hypotheses` returns Engagement hypotheses.
- `GET /v1/engagements/{engagement_id}/follow-up-plan` returns correlation results, evidence gaps, and Core operation candidates.

Each operation candidate preserves its causal link to the CWE action: CWE ID, affected-asset key, canonical Finding IDs, source families, corroboration state, related hypotheses, missing evidence, contradictions, and asset-resolution result. This is selection and audit context, not a target binding: `target_binding=false` and `target_binding_required=true`. The operator must explicitly select the asset and inputs; the normal operation-plan and Task lifecycle recheck asset type, Scope, impact, mode, approvals, and prerequisites.

A client can preserve this lineage when selecting a candidate by sending its `action_id` as `source_cwe_action_id` to `POST /v1/engagements/{engagement_id}/operation-plan`. The API rebuilds the current follow-up snapshot and verifies that the action, operation, and entry point still match. The resulting immutable Core plan stores the resolved CWE source context and its evidence lineage. Stale actions and mismatched operation selections are rejected; an explicitly bound asset must match the resolved source asset.

Proposed operations require explicit operator selection and revalidation through the normal Task lifecycle. This mechanism does not automatically create Tasks, execute tools, or confirm hypotheses.

## Current coverage

This extends the existing CWE Intelligence, Finding, PostgreSQL, and Planner components; it is not a separate engine. Broader coverage across all domains, additional structured indicator sources, validation of complex alternative explanations, and diagnostic confirmation remain separate roadmap items.
