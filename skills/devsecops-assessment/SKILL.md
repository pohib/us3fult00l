---
name: devsecops-assessment
description: Review CI/CD pipelines, source dependencies, containers, infrastructure as code, secrets handling, and software supply-chain controls.
---

# DevSecOps Assessment

Use this skill for authorized reviews of repositories, build systems, containers, Kubernetes, IaC, and software supply chains. It gives analysis and commands for the user to run; it does not access repositories or execute pipelines.

## When to Use
Use for GitHub Actions, GitLab CI, Jenkins, Docker, Kubernetes, Terraform, Helm, SBOM, SAST, SCA, DAST, signing, or supply-chain security.

## Prerequisites
- Repository and pipeline scope.
- Permission to inspect workflow configuration and artifacts.
- Clarify whether production deployment paths are in scope.
- Redact secrets and tokens from logs before sharing.

## How to Run
Review source configuration first, then inspect generated artifacts and runtime posture. Treat scanner output as evidence requiring validation.

## Procedure
1. Map source repositories, branches, runners, build identities, registries, deployment environments, and approval gates.
2. Review workflow permissions, token scopes, untrusted pull-request handling, third-party actions, pinning, and secret exposure.
3. Review dependency manifests, lockfiles, transitive dependencies, provenance, SBOM, and vulnerability policy.
4. Review Dockerfiles, base image pinning, root execution, capabilities, secrets, health checks, and image signing.
5. Review Kubernetes RBAC, service accounts, network policies, admission controls, pod security, secrets, and ingress.
6. Review Terraform/Helm for public exposure, privilege escalation, insecure defaults, and drift.
7. Review SAST/SCA/DAST findings, deduplicate alerts, and validate against source and deployment context.
8. Recommend fixes with minimal disruption and add regression checks.

## Quick Reference
- ruff check .
- bandit -r .
- semgrep scan --config auto
- trivy fs .
- trivy image <image:tag>
- checkov -d .
- kubectl auth can-i --list
- Use tool-specific help to verify flags against installed versions.

## Pitfalls
- A clean scanner run does not prove the pipeline is secure.
- Do not print secret values or upload credentials to third-party scanners.
- A mutable image tag weakens reproducibility; assess digest pinning and provenance.
- Never recommend disabling security gates as a permanent fix.

## Verification
Tie each issue to a workflow, file/line, image digest, cluster resource, or dependency version, and define a repeatable regression check.
