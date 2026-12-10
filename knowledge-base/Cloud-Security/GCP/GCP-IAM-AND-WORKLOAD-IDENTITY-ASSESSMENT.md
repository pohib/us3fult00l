---
kb_id: aptt.cloud.gcp.iam-workload-identity
title: Google Cloud IAM and workload identity security assessment
category: Cloud-Security/GCP
tags: [gcp, google-cloud, iam, service-accounts, workload-identity, cloud-audit-logs]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: not-reviewed
review_interval_days: 180
sources:
  - title: IAM overview
    publisher: Google Cloud
    url: https://docs.cloud.google.com/iam/docs/overview
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Best practices for using service accounts securely
    publisher: Google Cloud
    url: https://docs.cloud.google.com/iam/docs/best-practices-service-accounts
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Best practices for using Workload Identity Federation
    publisher: Google Cloud
    url: https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Google Cloud IAM and workload identity security assessment

## Purpose and boundary

Assess effective access across a Google Cloud organization, folders, projects, and individual resources. Determine who can perform which actions, on which resources, through which direct or inherited grants, and by which human or workload identity. A project-level IAM policy alone is not a complete authorization picture: inherited grants, resource policies, service-specific controls, and workload identity paths may change effective access.

Record organization ID, folder and project IDs, project number, regions, collection time, principal used for collection, and the exact read-only permissions available. Keep evidence sets separate for each project and principal. Never collect service-account private keys, OAuth refresh tokens, access tokens, or credential files as evidence.

## Identity and policy model

Google Cloud IAM evaluates a principal, a role containing permissions, and a resource. Review the complete hierarchy and distinguish:
- Human principals: Cloud Identity / Google Workspace users and groups, federated users, and emergency-access identities.
- Workload principals: service accounts, workload identity pool subjects, and service agents.
- Roles: basic roles, predefined roles, and custom roles. Record role ID, permission set, scope, grant source, and condition.
- Resources: organization, folders, projects, and service resources with their own IAM policies.
- Policy conditions: CEL expressions, time restrictions, resource attributes, and other conditional context.

Do not infer effective access from one policy response. Identify inherited grants, deny policies where configured, principal access boundaries where applicable, service-specific authorization, and resource-level policies. Treat a role name as a hint; inspect the actual permission set and current role definition.

## Read-only collection workflow

1. Confirm the active identity and project context. Use a dedicated assessment principal with minimum read permissions; record active account and CLI configuration after redacting user-specific details.
2. Enumerate organization, folders, projects, enabled services, and resource inventory. Preserve command, filters, API version, timestamp, and pagination status.
3. Collect IAM allow policies at organization, folder, project, and relevant resource levels. Preserve policy version and conditional bindings; do not strip CEL conditions during normalization.
4. Inventory service accounts, attached workloads, key metadata, service-account policies, impersonation grants, and workload identity pools/providers.
5. Review role definitions and identify high-impact permissions: policy mutation, service-account key creation, token creation, impersonation, workload attachment, resource administration, logging changes, and broad data access.
6. Review Cloud Audit Logs configuration and representative events for IAM policy changes, service-account key operations, token creation, and impersonation. Record retention and Data Access log coverage.
7. Correlate findings with workload ownership, deployment configuration, organization policies, and observed activity. Validate suspected privilege paths using policy analysis/simulation before proposing changes.
8. Produce a principal → grant path → resource map. Distinguish a permission being granted, effectively available, and actually exercised.

Example read-only starting commands (replace placeholders with confirmed identifiers):

- gcloud auth list
- gcloud config list --format=json
- gcloud organizations list
- gcloud projects list --format=json
- gcloud projects get-iam-policy PROJECT_ID --format=json
- gcloud iam service-accounts list --project=PROJECT_ID --format=json
- gcloud iam workload-identity-pools list --location=global --project=PROJECT_ID

These commands provide an initial inventory, not a complete organization-wide assessment. Repeat policy collection at relevant hierarchy levels and resource types. A successful command does not prove that the caller can see every resource or policy.

## Service-account and workload-identity review

- Prefer attached workload identities, service-account impersonation, and Workload Identity Federation over long-lived service-account keys where supported.
- Identify default service accounts, automatically granted broad roles, unused identities, shared identities, and service accounts with unclear ownership.
- Review who can create keys, attach a service account to compute resources, change its IAM policy, generate access tokens, or impersonate it.
- Treat permissions such as service-account act-as, token creation, and key management as potentially privilege-bearing. Trace the target service account effective permissions before deciding whether a path is exploitable.
- For Workload Identity Federation, inspect issuer, audience, attribute mappings, attribute conditions, pool/provider ownership, and which external subjects can impersonate each service account. Avoid broad subject mappings and unqualified access for all pool members.
- Correlate Cloud Audit Logs with CI/CD run identities and external identity-provider subjects. A service-account name alone may not identify the human or pipeline actor.

## Evidence and interpretation

Preserve sanitized JSON, policy etag/version, resource full name, principal identifier, role definition, condition expression, project/folder/organization path, collection principal, timestamp, and API/CLI version. Store raw artifacts separately from normalized grants. Redact personal data and all secrets.

Report direct versus inherited binding, the resource at which it was granted, conditional versus unconditional binding, human versus workload identity, permission granted versus effective permission versus observed use, and all visibility limitations. Record API errors, disabled services, missing Data Access logs, and incomplete pagination.

## False positives and blind spots

- Basic or predefined role names do not describe the complete effective permission set; role definitions can evolve.
- A broad binding may be constrained by resource hierarchy, deny policy, conditions, or service-specific authorization.
- Service-account key presence does not prove that the key is active or used; last-authentication metadata may be incomplete.
- A workload identity provider can be narrowly constrained by attribute conditions even when the pool is shared. Conversely, an apparently narrow issuer may accept many subjects.
- Cloud Audit Logs depend on enabled log types, service coverage, retention, and permissions. Absence of an event is not proof that an action did not occur.
- Resource inventory APIs may omit resources outside the caller visibility or selected locations.

## Remediation and retesting

Prefer narrowly scoped roles, resource-level grants where practical, dedicated service accounts per workload, short-lived credentials, constrained impersonation, and explicit federation attribute conditions. Remove broad default grants only after checking workload dependencies. Restrict key creation and rotate/revoke exposed credentials through the cloud owner change process. Enable appropriate audit coverage and protect log sinks.

Retest with the same principal and context. Compare before/after policy versions, effective permission analysis, workload identity paths, and audit events. Record residual access paths and intentionally retained exceptions.

## APTT integration and maturity

Reference and evidence-guidance article; no native GCP execution adapter is implied. APTT can store sanitized IAM policy exports, service-account inventories, workload identity provider configuration, asset inventory, and Cloud Audit Logs as evidence. Deterministic Planner follow-ups should be driven by explicit missing fields (organization/project identity, inherited policy, role definition, service-account trust, federation conditions, audit coverage). Future adapters must declare read-only capability, project/organization binding, credential source, pagination, rate limits, and provenance. LLM use is optional and must not be required to generate collection commands.

## Related material
- [GCP category overview](README.md)
- [AWS IAM assessment](../AWS/IAM-LEAST-PRIVILEGE.md)
- [Entra ID privileged access assessment](../Azure/ENTRA-ID-PRIVILEGED-ACCESS-ASSESSMENT.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
