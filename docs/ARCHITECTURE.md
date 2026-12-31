# Architecture & Threat Model

This repository implements an end-to-end, shift-left DevSecOps delivery platform
where security controls are enforced automatically across source code, dependencies,
containers, infrastructure-as-code, runtime HTTP behavior, and cloud deployment.

## 1. Seven-Stage Pipeline Architecture

Matching the delivery lifecycle (`Git Push -> Secret Scan -> SAST -> SCA -> Container Scan -> DAST -> Deploy`):

1. **Git Push / Pull Request** — Triggers `.github/workflows/devsecops-pipeline.yml` (and `.github/workflows/tf-plan-pr.yml` for IaC PRs).
2. **Secret Scan (`secret-scan`)** — Gitleaks scans the entire commit history (`fetch-depth: 0`) against `security/.gitleaks.toml`.
3. **SAST (`sast`)** — Semgrep executes `p/security-audit`, `p/python`, `p/owasp-top-ten`, and custom Python/FastAPI rules (`security/.semgrep.yml`), uploading SARIF and blocking on `ERROR` findings.
4. **SCA & SBOM (`sca-sbom`)** — Trivy scans `app/` dependencies (`CRITICAL,HIGH` hard gate) and generates a CycloneDX SBOM (`sbom-cyclonedx.json`).
5. **IaC & Policy-as-Code (`iac-policy`)** — Terraform (`fmt -check`, `validate`), TFLint, Checkov (Terraform + `Dockerfile` SARIF + hard fail), and OPA Conftest (`policies/opa/*.rego`) enforce cloud & container baselines before build.
6. **Container Scan & Staging DAST (`container-scan`, `staging-dast`)** — After `pytest` passes and the hardened multi-stage image is built (`test-and-build`), Trivy scans the image artifact and OWASP ZAP baseline runs against a live hardened container (`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`).
7. **AWS ECS Deploy via OIDC (`deploy-aws-oidc`)** — Runs only on `push` to `main` after all 7 upstream gates pass. Uses short-lived AWS STS credentials via GitHub OIDC (`0` static cloud keys in CI) to push an immutable `sha-<commit>` image to ECR and roll out ECS Fargate.

Diagram source: [`docs/architecture.mmd`](architecture.mmd).

## 2. Zero-Key Cloud Authentication (GitHub OIDC -> AWS IAM)

Long-lived IAM user keys (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`) are
completely eliminated and explicitly blocked by OPA policy (`policies/opa/iam.rego`).

```
GitHub Actions Runner (push to refs/heads/main)
  │  requests signed OIDC JWT (aud=sts.amazonaws.com, sub=repo:NIBRAS19/secure-ci-cd-pipeline:ref:refs/heads/main)
  ▼
AWS IAM OIDC Identity Provider (token.actions.githubusercontent.com)
  │  verifies signature + exact StringEquals conditions
  ▼
AWS STS AssumeRoleWithWebIdentity
  │  mints 1-hour scoped credentials capped by modules/guardrails permission boundary
  ▼
Amazon ECR (immutable tag push) + Amazon ECS Fargate (service rollout)
```

Key protections in `infra/terraform/modules/ecs_oidc/main.tf`:
- **Exact `StringEquals` trust policy**: Only `repo:NIBRAS19/secure-ci-cd-pipeline:ref:refs/heads/main` can assume the deploy role; pull requests, forks, and non-`main` branches are rejected at STS.
- **Least-privilege permissions & Permission Boundary**: Every IAM role created by Terraform (`app`, `flow_logs`, `ecs_task_execution`, `github_deploy`) attaches the shared `modules/guardrails` permission boundary denying IAM escalation (`iam:CreateAccessKey`, `iam:AttachRolePolicy`, etc.).
- **Minimal workflow `id-token: write` scope**: Only the final `deploy-aws-oidc` job holds `id-token: write`; upstream scan jobs run with `contents: read` / `security-events: write` only.

## 3. Three-Tier Network & Runtime Defense in Depth

- **Public Edge (`public_subnet_ids`, `public_edge_sg`)**: Hosts the AWS WAFv2-protected ALB accepting HTTPS 443 from explicit `allowed_ingress_cidrs` (`0.0.0.0/0` forbidden by Terraform validation and OPA), TLS 1.3 policy (`ELBSecurityPolicy-TLS13-1-2-2021-06`), invalid header dropping, and S3 access logging (`SSE-S3` + explicit ELB delivery policy).
- **Private App Tier (`private_subnet_ids`, `app_tier_sg`)**: Hosts ECS Fargate tasks with `assign_public_ip = false`, non-root UID `10001`, `readonlyRootFilesystem = true`, dropped Linux capabilities (`ALL`), `/tmp` ephemeral mount, and KMS-encrypted Secrets Manager injection (`API_KEY`, `DATABASE_URL`).
- **Isolated Data Tier (`data_subnet_ids`, `data_tier_sg`, `data_nacl`)**: Zero internet routes (not even via NAT), stateless NACL + stateful SG rules restricting access strictly to PostgreSQL `5432` from the app tier, and Multi-AZ KMS-encrypted RDS PostgreSQL (`rds.force_ssl = 1`).
- **Customer-Managed Encryption**: All S3 data buckets, CloudWatch Log Groups, ECR repositories, RDS storage, and Secrets Manager secrets encrypt at rest with a rotating KMS CMK (`modules/storage`).

## 4. Two-Engine IaC Policy Split (Checkov + OPA Conftest)

Checkov evaluates Terraform expressions including `jsonencode()` policies and
checks broad AWS CIS/Foundational benchmarks. OPA Conftest evaluates raw HCL2
with project-specific invariants (zero `aws_iam_access_key`, zero `aws_iam_user`,
zero public sensitive ports, zero data-tier internet routes, immutable/scanned ECR,
read-only/non-root ECS tasks). Running both prevents blind spots in either tool.
