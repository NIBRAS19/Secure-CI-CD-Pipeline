# Secure CI/CD Pipeline

A production-grade DevSecOps delivery pipeline and hardened cloud-native
microservice where every commit is checked across **secret scanning, SAST, SCA/SBOM,
IaC policy-as-code, security unit testing, container scanning, and live staging DAST**
before deploying to **AWS ECS Fargate via GitHub Actions OIDC** (`0` long-lived cloud keys in CI).

## Pipeline Architecture

```
Git Push / PR (main)
  ├──► 1. Secret Scan   (Gitleaks full git history)
  ├──► 2. SAST          (Semgrep public rulesets + custom FastAPI/Python rules)
  ├──► 3. SCA & SBOM    (Trivy FS CRITICAL/HIGH gate + CycloneDX SBOM)
  └──► 4. IaC & Policy  (Terraform fmt/validate + TFLint + Checkov + OPA Conftest)
            │
            ▼ all parallel gates pass
       5. Security Tests & Docker Build (pytest + multi-stage slim UID 10001 image)
            │
            ├──► 6. Container Scan (Trivy image CRITICAL/HIGH gate)
            └──► 7. Staging DAST   (OWASP ZAP baseline vs live hardened container /health)
                      │
                      ▼ all gates pass (main branch push only)
                 8. AWS ECS Deploy (GitHub OIDC -> STS -> Immutable ECR -> ECS Fargate)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/architecture.mmd](docs/architecture.mmd)
for the threat model, OIDC trust policy breakdown, and three-tier VPC design.

## Key Security Controls

- **Hardened FastAPI Microservice (`app/`)**:
  - Parameterized SQLite & PostgreSQL queries (`app/db.py`) with explicit `LIKE` wildcard escaping (`0` SQL injection).
  - Strict export filename allow-list + symlink/path containment checks + zero `subprocess`/`shell=True` (`app/security.py`).
  - `SecurityHeadersMiddleware` enforcing `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Cache-Control`, `Referrer-Policy`, `Permissions-Policy`, and stripping `Server` banners.
  - Environment-only configuration (`app/.env.example`), strict Pydantic `extra="forbid"` schemas, and docs disabled by default.
- **Hardened Multi-Stage Container (`Dockerfile`)**:
  - `python:3.12-slim-bookworm`, non-root `appuser` (`10001:10001`), `--no-server-header`, built-in Python `HEALTHCHECK`, and read-only rootfs compatibility.
- **Terraform AWS Stack + Policy-as-Code (`infra/terraform/`, `policies/opa/`)**:
  - Three-tier segmented VPC (public edge / private app / isolated data with zero internet route), locked default SG, data-tier NACL, KMS-encrypted VPC Flow Logs.
  - Customer-managed KMS key with rotation encrypting S3, CloudWatch Logs, and ECR (`IMMUTABLE` tags, `scan_on_push = true`).
  - Shared IAM permissions boundary (`modules/guardrails`) + GitHub OIDC provider & deploy role (`modules/ecs_oidc`) scoped strictly to `repo:NIBRAS19/secure-ci-cd-pipeline:ref:refs/heads/main`.
  - Custom OPA/Rego policies (`s3.rego`, `iam.rego`, `networking.rego`, `ecs.rego`, `database.rego`) evaluating both HCL2 and JSON plans to block static IAM access keys (`aws_iam_access_key`), wildcard admin policies, open sensitive ports, unencrypted RDS/Secrets, and unhardened ECS/ECR configs.
- **Before/After Remediation Reference (`docs/vulnerable-baseline/`, `docs/BEFORE_AFTER.md`)**:
  - Isolated educational baseline demonstrating how vulnerable code triggers SAST, SCA, and Checkov gates while keeping `main` clean.

## Repository Structure

```
.
├── .github/
│   ├── dependabot.yml                    # Weekly pip, Docker, Actions, Terraform updates
│   └── workflows/
│       ├── devsecops-pipeline.yml        # Full 8-stage DevSecOps CI/CD DAG
│       └── tf-plan-pr.yml                # PR Terraform validate, Checkov & OPA Conftest
├── app/
│   ├── main.py                           # FastAPI endpoints (/health, /api/tasks, /search, /export, /audit/summary)
│   ├── security.py                       # SecurityHeadersMiddleware, path/cmd validators, env settings
│   ├── db.py                             # Parameterized SQLite/PostgreSQL repository
│   ├── requirements.txt                  # Pinned production dependencies
│   └── .env.example                      # Safe env template (no real secrets)
├── tests/
│   └── test_app_security.py              # Security & CRUD pytest suite
├── infra/terraform/
│   ├── main.tf, variables.tf, outputs.tf, versions.tf
│   ├── modules/
│   │   ├── guardrails/                   # Shared IAM permission boundary
│   │   ├── storage/                      # KMS CMK + encrypted/logged S3 buckets
│   │   ├── networking/                   # 3-tier VPC, SGs, data NACL, VPC flow logs
│   │   ├── iam/                          # ECS task role + MFA enforcement policy
│   │   ├── database/                     # Multi-AZ RDS PostgreSQL + Secrets Manager CMK
│   │   └── ecs_oidc/                     # GitHub OIDC, ECR, ECS Fargate, WAFv2, TLS ALB
│   └── examples/prod/                    # Production stack composition example
├── policies/opa/                         # Rego policies (lib, s3, iam, networking, ecs, database)
├── security/
│   ├── .gitleaks.toml                    # Secret scan configuration
│   ├── .semgrep.yml                      # Custom Python/FastAPI SAST rules
│   └── .zap/rules.tsv                    # OWASP ZAP baseline tuning
├── docs/
│   ├── ARCHITECTURE.md                   # Pipeline, OIDC & threat model deep-dive
│   ├── BEFORE_AFTER.md                   # Remediation breakdown
│   ├── GATE_EVIDENCE.md                  # Gate matrix, Checkov exceptions, local checks
│   ├── architecture.mmd                  # Mermaid pipeline diagram
│   └── vulnerable-baseline/              # Intentionally vulnerable reference files (excluded from prod)
├── Dockerfile                            # Hardened multi-stage image
├── .dockerignore
├── .checkov.yaml
└── .tflint.hcl
```

## Quickstart (Local Verification)

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
pip install -r app/requirements.txt pytest httpx

# Run application security & functional test suite
pytest -v

# Run API locally
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

## GitHub Actions & AWS OIDC Setup

1. Provision `infra/terraform/examples/prod` with your `allowed_ingress_cidrs` and `acm_certificate_arn`.
2. Copy the `github_deploy_role_arn` Terraform output into GitHub repository secret `AWS_DEPLOY_ROLE_ARN` (in the `production` GitHub Environment).
3. Optionally configure repository variables `AWS_REGION`, `ECR_REPOSITORY`, `ECS_CLUSTER`, `ECS_SERVICE`, `ECS_TASK_FAMILY`, and `ALB_HEALTH_URL`.
4. Enable GitHub Branch Protection on `main` requiring all upstream security checks (`1. Secret Scan` through `7. Staging DAST`) before merge.
