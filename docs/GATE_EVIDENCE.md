# Security Gate Matrix & Verification Evidence

## Automated CI/CD Security Gates

| Gate | Stage | Tool | Blocking Condition | Output / Artifact |
|---|---|---|---|---|
| Gate 1 | Source | Gitleaks | Any secret detected in working tree or git history | Job failure (`secret-scan`) |
| Gate 2 | Source (SAST) | Semgrep (`p/security-audit`, `p/python`, `p/owasp-top-ten`, `security/.semgrep.yml`) | Any `ERROR`-severity finding | `semgrep-results.sarif` -> GitHub Security |
| Gate 3 | Dependencies (SCA) | Trivy FS (`app/`) | Any `HIGH` or `CRITICAL` CVE (`exit-code: 1`) | `trivy-fs-results.sarif` + `cyclonedx-sbom` artifact |
| Gate 4 | IaC & Policy | Terraform + TFLint + Checkov + OPA Conftest | Syntax/lint failure, Checkov failure (`soft_fail: false`), or Rego `deny` violation | `checkov-results.sarif` + Conftest output |
| Gate 5 | App Security Tests | `pytest` (`tests/test_app_security.py`) | Any test failure | JUnit/console output before Docker build |
| Gate 6 | Container Image | Trivy Image | Any `HIGH` or `CRITICAL` OS/package CVE (`exit-code: 1`) | `trivy-image-results.sarif` -> GitHub Security |
| Gate 7 | Staging Runtime (DAST) | OWASP ZAP Baseline (`security/.zap/rules.tsv`) | Any `FAIL` rule / High-risk alert against live container | `zap-dast-report` HTML artifact |
| Stage 8 | Production Deploy | AWS OIDC (`configure-aws-credentials@v4`) | Blocked unless Gates 1–7 pass & branch is `refs/heads/main` | Immutable ECR tag + ECS Fargate rollout |

## Documented Checkov Exceptions (`.checkov.yaml`)

All skipped Checkov checks are intentionally scoped and justified:
1. `CKV_AWS_144`: Cross-region S3 replication is out of scope for a single-region baseline.
2. `CKV_AWS_18`: Server access logging on the `access_logs` bucket itself would create recursive log delivery.
3. `CKV2_AWS_62`: S3 event notifications are omitted because no event consumer exists in this architecture.
4. `CKV2_AWS_5` / `CKV2_AWS_1`: Static HCL graph false positives on cross-module SG / count-indexed NACL references.
5. `CKV_AWS_355`: Required `Resource = "*"` on explicit IAM `Deny` guardrails and non-ARN AWS APIs (`ecr:GetAuthorizationToken`, `ecs:RegisterTaskDefinition`) with region conditions.
6. `CKV_AWS_338`: `log_retention_days = 365` is configured via module variables across two module hops.

## Local Reproduction Commands

```bash
# 1. Create virtual environment and run application security tests
python -m venv .venv
.venv/Scripts/activate   # or: source .venv/bin/activate
pip install -r app/requirements.txt pytest httpx
pytest -v

# 2. Terraform formatting, initialization & validation
terraform -chdir=infra/terraform fmt -check -recursive
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform validate

# 3. Checkov & OPA Conftest policy checks
checkov -d . --config-file .checkov.yaml
for dir in $(find infra/terraform -name '*.tf' -not -path '*/.terraform/*' -exec dirname {} + | sort -u); do
  conftest test --parser hcl2 --combine \
    --namespace terraform.security.s3 \
    --namespace terraform.security.iam \
    --namespace terraform.security.network \
    --namespace terraform.security.ecs \
    --namespace terraform.security.database \
    -p policies/opa "$dir"/*.tf
done

# 4. Build and scan hardened Docker image locally
docker build -t secure-cicd-app:local .
trivy image --severity CRITICAL,HIGH --exit-code 1 secure-cicd-app:local
```
