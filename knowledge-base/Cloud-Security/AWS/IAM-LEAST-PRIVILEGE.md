---
kb_id: aptt.cloud.aws.iam-least-privilege
title: AWS IAM least-privilege assessment
category: Cloud-Security/AWS
tags: [aws, iam, least-privilege, policies, cloud]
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
  - title: Security best practices for Amazon S3
    publisher: Amazon Web Services
    url: https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# AWS IAM least-privilege assessment

## Objective and context

Assess whether identities and workloads receive only the permissions required for their documented tasks. Record the AWS account, organization, partition, region, principal ARN, session context, and collection time. An IAM result without account and principal context is not actionable evidence.

## Review surfaces

- Human identities: federation, MFA, temporary sessions, root-user controls, and lifecycle of access keys.
- Workload identities: instance/task/function roles and credential delivery. Prefer short-lived role credentials over embedded long-lived keys.
- Identity policies: broad action/resource wildcards, unused permissions, privilege-bearing actions, and conditions.
- Resource policies: public or cross-account principals, unexpected trust, and overly broad resource access.
- Trust policies: who can assume a role, external IDs where relevant, federated subjects, and confused-deputy protections.
- Guardrails: permissions boundaries, organization service control policies, session policies, and explicit denies.
- Storage: S3 public access posture, bucket policies, access points, encryption, and logging.

## Assessment workflow

1. Establish read-only access and record the exact account and principal used for collection.
2. Inventory users, roles, groups, attached/inline policies, trust relationships, access keys, and relevant resource policies.
3. Identify wildcard actions/resources and policy statements granting sensitive operations. Review the effective permission context rather than reading a single policy in isolation.
4. Compare granted permissions with observed usage and business purpose. Unused permission is a review candidate, not automatic proof that it can be removed safely.
5. Review IAM Access Analyzer findings for external/public access and validate each finding against intended architecture.
6. Correlate CloudTrail activity with principals and policy changes where logs are available and retention is known.
7. Record exceptions, dependencies, and remediation owners; do not change production policies during a read-only assessment.

## Evidence and interpretation

Retain policy documents, policy versions, principal/resource identifiers, analyzer findings, relevant CloudTrail event IDs, account/organization context, timestamps, and hashes. Distinguish identity-policy permission from resource-policy permission and effective access after boundaries, session policies, organization controls, and explicit denies. A wildcard is a review signal; its risk depends on the action, resource, conditions, and effective guardrails.

## Common false positives and limits

- A broad managed policy attached to a role may be constrained by a permissions boundary or organization policy.
- A resource policy can grant access not obvious from the principal's identity policy.
- A role's trust policy controls who may assume it; it does not itself describe all permissions after assumption.
- An access analyzer finding may be intentional and must be checked against ownership and data classification.
- Missing CloudTrail events may reflect retention, region, organization trail, or collection gaps—not proof that an action never occurred.

## APTT integration

Knowledge and evidence guidance only. Do not infer cloud-account access or call AWS APIs unless a separately registered adapter and explicit credential context exist. The deterministic Planner may request missing policy, identity, or audit evidence; it must not treat a KB article as an execution capability.
