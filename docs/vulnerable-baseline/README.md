# Intentionally Vulnerable Baseline (Reference Only)

> **Warning:** Files in this directory contain deliberate security defects for
> educational comparison against the hardened implementation in `app/`,
> `app/requirements.txt`, and `Dockerfile`.

## How this directory is isolated from production

1. **Docker builds:** `.dockerignore` excludes `docs/` entirely, so none of these
   files ever enter a container image.
2. **CI SAST / SCA / IaC gates on `main`:** `.semgrepignore`, `.checkov.yaml`,
   and the Trivy filesystem target (`app/`) keep `main` green while allowing
   reviewers to run scanners explicitly against `docs/vulnerable-baseline/` to
   observe real blocking findings.

## Reproducing scanner findings locally

```bash
# SAST (Semgrep catches SQLi, shell=True command injection, hardcoded secret, reload=True, wildcard CORS)
semgrep --no-git-ignore --config security/.semgrep.yml --config p/python docs/vulnerable-baseline/app_vulnerable.py

# SCA (Trivy catches known CVEs in outdated packages)
trivy fs --scanners vuln docs/vulnerable-baseline/requirements_vulnerable.txt

# Container IaC (Checkov catches root user, missing HEALTHCHECK, ADD, unpinned base)
checkov -f docs/vulnerable-baseline/Dockerfile.vulnerable --framework dockerfile
```

See [../BEFORE_AFTER.md](../BEFORE_AFTER.md) for the line-by-line remediation breakdown.
