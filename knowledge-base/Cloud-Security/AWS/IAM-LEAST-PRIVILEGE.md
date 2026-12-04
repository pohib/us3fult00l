---
kb_id: aptt.cloud.aws.iam-least-privilege
title: AWS IAM least-privilege security assessment
category: Cloud-Security/AWS
tags: [aws, iam, sts, policies, least-privilege, access-analyzer]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Security best practices in IAM
    publisher: Amazon Web Services
    url: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: IAM Access Analyzer
    publisher: Amazon Web Services
    url: https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# AWS IAM least-privilege security assessment

## Purpose and boundary
Assess whether identities, roles, trust relationships, policies, credentials, and resource policies grant only access required by documented workloads. Record account, organization, partition, regions, identity context, collection time, and permissions used. Separate control-plane access from data-plane access. An IAM review is not a complete assessment of S3, KMS, EC2, Lambda, EKS, or application authorization.

## Identity and credential inventory
- Enumerate users, groups, roles, attached and inline policies, instance profiles, identity providers, permission sets, and service-linked roles.
- Map human access (federation, IAM Identity Center, role assumption) and workload access (instance/task/pod roles, web identity, service roles).
- Record credential type, age, last-used metadata, owner, and rotation requirements. Last-used data is an indicator, not proof a key is safe to delete.
- Verify root MFA and absence of root access keys; document break-glass controls without collecting secrets.
- Prefer temporary role credentials. Never copy secret keys, session tokens, or credential-process output into evidence.

## Effective policy analysis
Review identity policies, resource policies, trust policies, permissions boundaries, session policies, SCPs, and relevant resource controls together. A single policy document is not a complete authorization answer. For each statement capture Effect, Action/NotAction, Resource/NotResource, Condition, principal, policy source, attachment path, and version.
- Identify wildcard actions/resources, privilege-bearing actions, policy mutation, role assumption, credential creation, pass-role relationships, key management, and logging changes.
- Evaluate conditions such as MFA, source identity, source ARN/account, organization ID, VPC endpoint, requested region, tags, and session attributes.
- Review trust principals, cross-account paths, external IDs, and confused-deputy protections.
- Do not label every Resource "*" statement exploitable; interpret it per action and service.

## Assessment workflow
1. Establish read-only credentials and verify account identity with STS GetCallerIdentity.
2. Collect organization/account context, IAM inventory, policy documents, trust relationships, credential report, and Access Analyzer findings.
3. Build principal → role → resource access paths, including federation and workload identity.
4. Identify stale credentials, overbroad permissions, privilege-escalation paths, public/cross-account access, and missing guardrails.
5. Validate high-risk hypotheses with policy simulation and static analysis first. Do not perform writes or assume roles beyond the explicitly configured action profile.
6. Compare effective access with workload ownership and observed activity; propose narrower actions, resources, and conditions.
7. Recheck changes with the same principal and context; preserve before/after evidence.

## Evidence and interpretation
Preserve sanitized policy JSON, principal/role ARNs, account and region, policy version IDs, collection time, analyzer finding IDs, simulation context, and relevant CloudTrail event IDs. Redact credentials and sensitive resource data. Distinguish policy statement present from effective permission; permission available from permission exercised; analyzer finding from confirmed exploitable path; and unused in the observed period from permanently unnecessary.

## False positives and blind spots
SCPs, boundaries, session policies, explicit denies, resource policies, endpoint policies, organization context, and service-specific authorization can change effective access. Analyzer findings require contextual validation. CloudTrail coverage and retention affect conclusions about use. Workload identity and service-linked roles may not resemble human access patterns.

## Remediation
Prefer federation and temporary credentials, require MFA for human access, protect root access, remove unused credentials only after owner validation, replace broad policies with workload-specific actions/resources, constrain trust relationships, apply suitable boundaries/SCPs, and continuously review public and cross-account access. Stage policy changes and maintain rollback plans.

## APTT integration and maturity
Reference/evidence-guidance article. APTT may ingest sanitized AWS inventory, policies, CloudTrail, and Access Analyzer exports. This article does not imply native AWS API execution. A future adapter must declare account/region context, read-only action profile, credential source, rate limits, evidence provenance, and capability maturity. Deterministic Planner follow-ups should request missing account, principal, policy, trust, and resource evidence; an LLM is not required for command generation.

## Related material
- [AWS category overview](README.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
- [Core command generation](../../00-KB-Core/COMMAND-GENERATION.md)
