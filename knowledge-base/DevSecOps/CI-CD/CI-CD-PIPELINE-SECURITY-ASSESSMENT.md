---
kb_id: aptt.devsecops.cicd.pipeline-security
title: CI/CD pipeline and build-system security assessment
category: DevSecOps/CI-CD
tags: [cicd, pipeline, build-security, secrets, artifacts, supply-chain]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: CI/CD Security Cheat Sheet
    publisher: OWASP
    url: https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# CI/CD pipeline and build-system security assessment

## Scope
Inventory source control, build runners, workflow definitions, secrets stores, artifact registries, deployment identities, third-party actions/plugins, and release processes. Record repository, branch/ref, runner image, pipeline revision, trigger type, and privileges available to each job.

## Control areas
- **Source control:** protected branches, review requirements, signed commits where appropriate, token scopes, repository visibility, fork/PR behavior, and ownership.
- **Workflow trust:** untrusted pull-request inputs, expression injection, reusable workflow pinning, action/plugin provenance, and mutable references.
- **Runner isolation:** ephemeral vs persistent runners, cross-job workspace reuse, privileged containers, host mounts, network egress, and runner credentials.
- **Secrets:** least-privilege scope, short-lived federation, masking, log/artifact leakage, environment separation, and rotation.
- **Build dependencies:** lockfiles, immutable versions, checksum/signature verification, package registries, dependency confusion, and build scripts.
- **Artifact integrity:** provenance, signing, digest pinning, promotion between environments, and verification at deployment.
- **Deployment:** environment separation, approval boundaries, identity scope, rollback, and audit trail.
- **Visibility:** workflow logs, administrative events, artifact retention, and detection of unexpected workflow changes.

## Assessment workflow
1. Map repositories, workflows, triggers, runners, identities, secrets, artifacts, and deployment targets.
2. Trace the trust boundary for code from forks, pull requests, tags, and external dependencies.
3. Inspect workflow permissions and identify jobs that can write repository, package, cloud, or production state.
4. Review runner isolation and persistence; determine what an untrusted job can access.
5. Check secret injection and whether secrets can enter logs, caches, artifacts, images, or command history.
6. Verify dependency and action pinning and artifact integrity from build through deployment.
7. Review production deployment gates, audit events, and rollback controls.
8. Validate findings with static workflow review and non-destructive test branches; do not execute untrusted workflow payloads on privileged runners.

## Evidence and remediation
Preserve workflow revision, permission declarations, runner labels/image, action references, sanitized logs, artifact digests, environment rules, and identity assignments. Remediate with least-privilege job permissions, isolated ephemeral runners, pinned dependencies/actions, secret federation, protected environments, signed/provenanced artifacts, and reviewed workflow changes.

## APTT integration and maturity
APTT can import workflow YAML, repository metadata, SBOMs, secret-scan output, and artifact provenance. This article does not imply a native GitHub/GitLab/Jenkins pipeline execution adapter.
