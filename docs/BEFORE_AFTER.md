# Before / After — Vulnerability Remediation Breakdown

This repository preserves an intentionally insecure educational baseline under
[`docs/vulnerable-baseline/`](vulnerable-baseline/) (excluded from production
Docker builds and `main` CI gates) so reviewers can inspect each flaw alongside
the hardened implementation in [`app/`](../app/), [`Dockerfile`](../Dockerfile),
and [`infra/terraform/`](../infra/terraform/).

---

## 1. SQL Injection (CWE-89 / OWASP A03:2021)

**Before (`docs/vulnerable-baseline/app_vulnerable.py`):**
```python
sql = f"SELECT id, title FROM tasks WHERE title LIKE '%{q}%'"
rows = conn.execute(sql).fetchall()
```
Concatenating user input into SQL lets payloads such as `%' OR '1'='1` or
`'; DROP TABLE tasks; --` alter query semantics.

**After (`app/db.py`):**
- Static SQL string constants (`SqlStatement`) with `?` (SQLite) or `%s`
  (PostgreSQL) bind parameters.
- Explicit `ESCAPE '\\'` wildcard escaping in `_escape_like_pattern()` so raw
  `%` and `_` characters cannot dump arbitrary records.
- Verified in `tests/test_app_security.py::test_sql_injection_and_like_wildcard_payloads_blocked`.

---

## 2. OS Command Injection & Path Traversal (CWE-78, CWE-22 / OWASP A03:2021, A01:2021)

**Before (`docs/vulnerable-baseline/app_vulnerable.py`):**
```python
target = Path("exports") / filename
subprocess.run(f"cp tasks.db {target}", shell=True, check=False)
```
Accepts shell metacharacters (`; rm -rf /`, `$(whoami)`) and relative traversal
(`../../etc/passwd`).

**After (`app/security.py` & `app/main.py`):**
- Eliminated `subprocess` / `shell=True` completely; exports write JSON/CSV
  in-process using Python stdlib (`json`, `csv`).
- `validate_safe_filename()` enforces strict allow-list regex
  `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(json|csv)$` and rejects shell
  metacharacters, null bytes, slashes, and `..`.
- `resolve_safe_path()` blocks symlinks and confirms `target.resolve().is_relative_to(base_dir.resolve())`.

---

## 3. Hardcoded Secrets & Static Cloud Keys (CWE-798 / OWASP A02:2021)

**Before:**
```python
SECRET_KEY = "insecure-hardcoded-demo-secret-value"
DB_PASSWORD = "insecure-hardcoded-db-password"
```
Plus long-lived `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` stored in CI settings.

**After:**
- `app/security.py` loads all runtime settings exclusively from environment
  variables via `load_settings()` (`app/.env.example` provides templates only).
- `.gitignore` excludes `.env`, `.env.*`, and `*.tfstate*`.
- Gitleaks scans full git history on every push/PR.
- AWS deployments use short-lived GitHub Actions OIDC tokens (`modules/ecs_oidc`)
  with OPA (`policies/opa/iam.rego`) blocking `aws_iam_access_key` and `aws_iam_user`.

---

## 4. Missing Security Headers, Wildcard CORS & Debug Exposure (CWE-16, CWE-489, CWE-942)

**Before:**
- `allow_origins=["*"]`, `uvicorn.run(..., reload=True)`, no security headers,
  default `Server` header exposed.

**After (`app/security.py` & `app/main.py`):**
- `SecurityHeadersMiddleware` injects `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, strict `Content-Security-Policy`, `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, and strips `Server`.
- Uvicorn launches with `--no-server-header` and no `--reload`.
- `ENABLE_DOCS` defaults to `false` (disabling `/docs`, `/redoc`, `/openapi.json`
  in production/staging).
- `load_settings()` rejects `CORS_ALLOWED_ORIGINS=*`.

---

## 5. Outdated Dependencies with Known CVEs (OWASP A06:2021)

**Before (`docs/vulnerable-baseline/requirements_vulnerable.txt`):**
Pinned unmaintained releases (`fastapi==0.65.0`, `starlette==0.14.2`, `requests==2.6.0`).

**After (`app/requirements.txt` & `.github/dependabot.yml`):**
- Pinned current patched dependency versions in `app/requirements.txt`.
- Trivy filesystem scan fails CI on `CRITICAL`/`HIGH` CVEs and publishes a
  CycloneDX SBOM artifact.
- Weekly Dependabot PRs keep `pip`, `docker`, `github-actions`, and `terraform` updated.

---

## 6. Privileged / Root Container Image (CWE-250)

**Before (`docs/vulnerable-baseline/Dockerfile.vulnerable`):**
Single-stage `FROM python:3.9`, `ADD`, runs as `root`, no `HEALTHCHECK`.

**After (`Dockerfile`):**
- Multi-stage `python:3.12-slim-bookworm` build (`builder` -> minimal `runtime`).
- Dedicated non-root user `appuser` (`10001:10001`).
- Built-in `HEALTHCHECK` probing `/health` without extra OS tools (`curl`).
- ECS task definition enforces `readonlyRootFilesystem = true`, `privileged = false`,
  and `capabilities = { drop = ["ALL"] }`.
