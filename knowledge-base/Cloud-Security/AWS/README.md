# AWS security assessment

## Scope

Assess AWS account and organization boundaries, IAM identities and trust, control-plane permissions, resource policies, workload identities, cloud network exposure, audit telemetry, and service-specific configurations. Always record partition, account, region, principal, credential context, and collection timestamp.

## Assessment workflow

1. Establish read-only identity and verify account context with STS.
2. Inventory users, roles, identity providers, permission sets, policies, and cross-account trust.
3. Evaluate effective permissions across identity/resource policies, boundaries, session policies, SCPs, and explicit denies.
4. Review credential hygiene, root protections, Access Analyzer findings, and CloudTrail coverage.
5. Correlate IAM paths with in-scope resources and service configurations; do not infer service security from IAM alone.
6. Preserve sanitized evidence and distinguish available permissions from exercised access.

## Articles

- [IAM least-privilege security assessment](IAM-LEAST-PRIVILEGE.md)

## APTT integration

The current material supports evidence interpretation and imported AWS inventory/policy artifacts. It does not claim native AWS API execution. Any future adapter must expose account/region binding, read-only profiles, credential provenance, rate limits, and action-policy integration.
