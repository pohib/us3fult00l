---
name: cloud-security-assessment
description: Review AWS, Azure, and Google Cloud security posture with emphasis on IAM, network exposure, storage, logging, and workload configuration.
---

# Cloud Security Assessment

Plan authorized cloud posture reviews. The skill does not access cloud accounts or make configuration changes.

## When to Use
Use for AWS, Azure, GCP, IAM, cloud storage, Kubernetes integration, serverless, cloud networking, secrets, or cloud audit questions.

## Prerequisites
- Written scope covering tenants, subscriptions, accounts, projects, and regions.
- Read-only audit role where possible.
- Confirm whether configuration changes are allowed; default to read-only.
- Never ask for access keys, client secrets, private keys, or session tokens.

## How to Run
Use provider-native security posture exports and read-only CLI commands. Keep provider commands distinct and identify the active account and region before interpreting results.

## Procedure
1. Inventory accounts, subscriptions, projects, regions, and organizational boundaries.
2. Review IAM principals, role bindings, wildcard permissions, federation, MFA, service identities, and key rotation.
3. Review public storage, object ACLs, snapshots, backups, and encryption policies.
4. Review security groups, firewall rules, public IPs, ingress/egress, private endpoints, and management-plane exposure.
5. Review audit logging, retention, alerting, security findings, and incident-response integrations.
6. Review workload identities, container registries, image provenance, secrets management, and serverless permissions.
7. Correlate findings with provider advisories and configuration evidence; distinguish policy violations from exploitable paths.

## Quick Reference
- AWS: aws sts get-caller-identity, aws iam get-account-summary
- Azure: az account show, az role assignment list
- GCP: gcloud config list, gcloud projects get-iam-policy <project-id>
- Run only after verifying the CLI context and approved account.

## Pitfalls
- A public IP alone is not proof of exposure to sensitive resources.
- Wildcard IAM permissions need effective-policy and resource-context review.
- Provider defaults and service behavior change; verify against current official docs.
- Do not disable logging, alter IAM, create access keys, or change network rules during an audit unless explicitly authorized.

## Verification
For each issue record provider, account/project, region, resource ID, effective principal, policy evidence, impact, remediation, and post-fix state.
