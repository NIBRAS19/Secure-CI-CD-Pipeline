"""Hardened FastAPI task & security-audit microservice."""

from __future__ import annotations

import csv
import json
import logging
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Path as ApiPath, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.db import TaskRepository
from app.security import (
    SecurityHeadersMiddleware,
    SecurityValidationError,
    Settings,
    load_settings,
    require_runtime_api_key_configured,
    resolve_safe_path,
    sanitize_csv_cell,
    sanitize_text,
    verify_api_key,
)

logger = logging.getLogger("secure_cicd_app")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

SeverityLevel = Literal["low", "medium", "high", "critical"]
TaskStatus = Literal["open", "in_progress", "remediated"]


class TaskCreate(BaseModel):
    """Strict schema for creating a security task (extra fields forbidden)."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=120)
    description: str = Field(..., min_length=1, max_length=1000)
    severity: SeverityLevel = "medium"
    status: TaskStatus = "open"

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        return sanitize_text(value, field_name="title", max_length=120)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        return sanitize_text(value, field_name="description", max_length=1000)


class TaskStatusUpdate(BaseModel):
    """Strict schema for updating task remediation status."""

    model_config = ConfigDict(extra="forbid")
    status: TaskStatus


class ExportRequest(BaseModel):
    """Strict schema for exporting tasks without shell execution or path traversal."""

    model_config = ConfigDict(extra="forbid")
    filename: str = Field(..., min_length=5, max_length=69)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure a hardened FastAPI application instance."""
    settings = custom_settings or load_settings()
    repo = TaskRepository(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        require_runtime_api_key_configured(settings)
        repo.init_schema()
        yield
        repo.close()

    docs_url = "/docs" if settings.enable_docs else None
    redoc_url = "/redoc" if settings.enable_docs else None
    openapi_url = "/openapi.json" if settings.enable_docs else None

    application = FastAPI(
        title="Secure CI/CD Task & Audit Service",
        version="1.0.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    application.state.settings = settings
    application.state.repo = repo

    application.add_middleware(SecurityHeadersMiddleware)
    if settings.cors_allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_allowed_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "X-API-Key"],
        )

    def require_api_key_if_configured(x_api_key: str | None = Header(default=None)) -> None:
        if not verify_api_key(x_api_key, settings.api_key, app_env=settings.app_env):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API key.",
            )

    @application.exception_handler(SecurityValidationError)
    async def handle_security_validation(_request: Request, exc: SecurityValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": str(exc)},
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled application error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    @application.get("/health", tags=["system"])
    def health() -> JSONResponse:
        db_ok = repo.health_check()
        if not db_ok:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "degraded", "database": "unavailable"},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "ok",
                "database": "ok",
                "dialect": repo.dialect,
                "environment": settings.app_env,
            },
        )

    @application.get("/api/tasks", dependencies=[Depends(require_api_key_if_configured)], tags=["tasks"])
    def list_tasks(
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict:
        items = repo.list_tasks(limit=limit, offset=offset)
        return {"count": len(items), "items": items}

    @application.post(
        "/api/tasks",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_api_key_if_configured)],
        tags=["tasks"],
    )
    def create_task(payload: TaskCreate) -> dict:
        return repo.create_task(
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            status=payload.status,
        )

    @application.get("/api/tasks/search", dependencies=[Depends(require_api_key_if_configured)], tags=["tasks"])
    def search_tasks(q: str = Query(..., min_length=1, max_length=100)) -> dict:
        cleaned = sanitize_text(q, field_name="q", max_length=100)
        items = repo.search_tasks(cleaned)
        return {"query": cleaned, "count": len(items), "items": items}

    @application.post("/api/tasks/export", dependencies=[Depends(require_api_key_if_configured)], tags=["tasks"])
    def export_tasks(payload: ExportRequest) -> dict:
        target = resolve_safe_path(settings.export_dir, payload.filename)
        items = repo.list_all_tasks()

        if target.suffix.lower() == ".json":
            target.write_text(json.dumps({"items": items}, indent=2), encoding="utf-8")
        else:
            fieldnames = ["id", "title", "description", "severity", "status", "created_at"]
            safe_rows = [{k: sanitize_csv_cell(row.get(k)) for k in fieldnames} for row in items]
            with target.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(safe_rows)

        return {"status": "exported", "filename": target.name, "records": len(items)}

    @application.get(
        "/api/tasks/{task_id}",
        dependencies=[Depends(require_api_key_if_configured)],
        tags=["tasks"],
    )
    def get_task(task_id: int = ApiPath(..., ge=1)) -> dict:
        task = repo.get_task(task_id)
        if task is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
        return task

    @application.patch(
        "/api/tasks/{task_id}",
        dependencies=[Depends(require_api_key_if_configured)],
        tags=["tasks"],
    )
    def update_task(
        payload: TaskStatusUpdate,
        task_id: int = ApiPath(..., ge=1),
    ) -> dict:
        updated = repo.update_task_status(task_id, payload.status)
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
        return updated

    @application.delete(
        "/api/tasks/{task_id}",
        dependencies=[Depends(require_api_key_if_configured)],
        tags=["tasks"],
    )
    def delete_task(task_id: int = ApiPath(..., ge=1)) -> dict:
        deleted = repo.delete_task(task_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
        return {"status": "deleted", "id": task_id}

    @application.get("/api/audit/summary", dependencies=[Depends(require_api_key_if_configured)], tags=["audit"])
    def audit_summary() -> dict:
        summary = repo.audit_summary()
        return {
            "summary": summary,
            "controls": {
                "parameterized_queries": True,
                "security_headers": True,
                "path_traversal_guard": True,
                "command_injection_surface": "eliminated",
                "secret_loading": "env_only",
                "docs_enabled": settings.enable_docs,
                "api_key_auth_enabled": settings.api_key is not None,
            },
        }

    return application


app = create_app()
