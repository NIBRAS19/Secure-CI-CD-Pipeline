"""Security controls, environment-only settings, input validation, and HTTP headers."""

from __future__ import annotations

import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

SAFE_FILENAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(json|csv)$")
ALLOWED_EXPORT_EXTENSIONS = frozenset({".json", ".csv"})
SHELL_METACHARACTERS = frozenset({";", "&", "|", "$", "`", ">", "<", "\n", "\r", "\x00"})
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
NON_PROD_ENVS = frozenset({"dev", "development", "test"})


class SecurityValidationError(ValueError):
    """Raised when user input violates a strict security boundary."""


@dataclass(frozen=True)
class Settings:
    """Application runtime configuration loaded exclusively from environment variables."""

    app_env: str
    host: str
    port: int
    database_url: str
    export_dir: Path
    enable_docs: bool
    api_key: str | None
    cors_allowed_origins: tuple[str, ...]

    @property
    def db_dialect(self) -> str:
        lowered = self.database_url.lower()
        if lowered.startswith(("postgresql://", "postgres://")):
            return "postgresql"
        return "sqlite"


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_origins(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    origins: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if cleaned == "*":
            raise SecurityValidationError("Wildcard CORS origin '*' is forbidden.")
        origins.append(cleaned)
    return tuple(origins)


def load_settings() -> Settings:
    """Load runtime settings strictly from environment variables (never hardcoded secrets)."""
    app_env = os.environ.get("APP_ENV", "production").strip().lower() or "production"
    host = os.environ.get("HOST", "0.0.0.0").strip() or "0.0.0.0"
    port_raw = os.environ.get("PORT", "8000").strip()
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise SecurityValidationError("PORT must be a valid integer.") from exc
    if not (1 <= port <= 65535):
        raise SecurityValidationError("PORT must be between 1 and 65535.")

    database_url = os.environ.get("DATABASE_URL", "sqlite:///./data/tasks.db").strip()
    if not database_url:
        raise SecurityValidationError("DATABASE_URL must not be empty.")

    export_dir = Path(os.environ.get("EXPORT_DIR", "./exports").strip() or "./exports")
    enable_docs = _parse_bool(os.environ.get("ENABLE_DOCS"), default=False)

    api_key_raw = os.environ.get("API_KEY")
    api_key = api_key_raw.strip() if api_key_raw and api_key_raw.strip() else None

    cors_origins = _parse_origins(os.environ.get("CORS_ALLOWED_ORIGINS"))

    return Settings(
        app_env=app_env,
        host=host,
        port=port,
        database_url=database_url,
        export_dir=export_dir,
        enable_docs=enable_docs,
        api_key=api_key,
        cors_allowed_origins=cors_origins,
    )


def sanitize_text(value: str, *, field_name: str, max_length: int) -> str:
    """Reject null bytes / control characters and enforce bounded text length."""
    if "\x00" in value:
        raise SecurityValidationError(f"{field_name} contains forbidden null byte.")
    cleaned = "".join(ch for ch in value if ch in ("\n", "\t") or ord(ch) >= 32).strip()
    if not cleaned:
        raise SecurityValidationError(f"{field_name} must not be empty.")
    if len(cleaned) > max_length:
        raise SecurityValidationError(f"{field_name} exceeds maximum length of {max_length}.")
    return cleaned


def assert_no_shell_metacharacters(value: str, *, field_name: str = "input") -> str:
    """Defense-in-depth validator rejecting command injection metacharacters."""
    if any(ch in value for ch in SHELL_METACHARACTERS):
        raise SecurityValidationError(f"{field_name} contains disallowed shell metacharacters.")
    return value


def validate_safe_filename(filename: str) -> str:
    """Validate an export filename against a strict allow-list with zero traversal."""
    if not isinstance(filename, str):
        raise SecurityValidationError("Filename must be a string.")
    assert_no_shell_metacharacters(filename, field_name="filename")
    if "/" in filename or "\\" in filename or ".." in filename:
        raise SecurityValidationError("Path traversal characters are forbidden in filename.")
    if not SAFE_FILENAME_PATTERN.fullmatch(filename):
        raise SecurityValidationError(
            "Filename must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\\.(json|csv)$."
        )
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXPORT_EXTENSIONS:
        raise SecurityValidationError("Unsupported export file extension.")
    return filename


def resolve_safe_path(base_dir: Path, filename: str) -> Path:
    """Resolve an export file path strictly inside base_dir, preventing symlink/path escapes."""
    safe_name = validate_safe_filename(filename)
    base_dir.mkdir(parents=True, exist_ok=True)
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / safe_name)

    if candidate.exists() and candidate.is_symlink():
        raise SecurityValidationError("Symlink targets are not permitted.")

    target_resolved = candidate.resolve()
    if not target_resolved.is_relative_to(base_resolved) or target_resolved.parent != base_resolved:
        raise SecurityValidationError("Resolved path escapes the allowed export directory.")
    return target_resolved


def require_runtime_api_key_configured(settings: Settings) -> None:
    """Enforce fail-closed startup in non-dev environments when API_KEY is unset."""
    if settings.app_env not in NON_PROD_ENVS and settings.api_key is None:
        raise SecurityValidationError(
            f"API_KEY must be configured when APP_ENV={settings.app_env!r} (fail-closed enforcement)."
        )


def verify_api_key(provided: str | None, expected: str | None, *, app_env: str = "production") -> bool:
    """Constant-time API key comparison; fails closed unless app_env explicitly permits dev/test unauth."""
    if expected is None:
        return app_env in NON_PROD_ENVS
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection payloads (CWE-1236) on CSV export."""
    if not isinstance(value, str) or not value:
        return value
    trimmed = value.lstrip(" ")
    if value.startswith(CSV_FORMULA_PREFIXES) or trimmed.startswith(CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def build_security_headers() -> dict[str, str]:
    """Return baseline OWASP-recommended security response headers."""
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security headers to every HTTP response and remove server banners."""

    def __init__(self, app, extra_headers: Iterable[tuple[str, str]] = ()) -> None:
        super().__init__(app)
        self._headers = build_security_headers()
        for key, value in extra_headers:
            self._headers[key] = value

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        for header, value in self._headers.items():
            response.headers[header] = value
        if "server" in response.headers:
            del response.headers["server"]
        return response
