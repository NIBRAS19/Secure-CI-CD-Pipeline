"""Comprehensive security & functional tests for the hardened FastAPI microservice."""

from __future__ import annotations

import csv
import json
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import TaskRepository
from app.main import create_app
from app.security import (
    SecurityValidationError,
    Settings,
    assert_no_shell_metacharacters,
    load_settings,
    require_runtime_api_key_configured,
    resolve_safe_path,
    sanitize_csv_cell,
    validate_safe_filename,
    verify_api_key,
)


@pytest.fixture()
def client_and_dirs(tmp_path: Path):
    db_file = tmp_path / "test_tasks.db"
    export_dir = tmp_path / "exports"
    settings = Settings(
        app_env="test",
        host="127.0.0.1",
        port=8000,
        database_url=f"sqlite:///{db_file.as_posix()}",
        export_dir=export_dir,
        enable_docs=False,
        api_key=None,
        cors_allowed_origins=(),
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, export_dir


def test_health_endpoint_and_security_headers(client_and_dirs) -> None:
    client, _ = client_and_dirs
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["dialect"] == "sqlite"
    assert body["environment"] == "test"

    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert "no-store" in resp.headers["Cache-Control"]
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "geolocation=()" in resp.headers["Permissions-Policy"]
    assert "server" not in {k.lower() for k in resp.headers.keys()}


def test_docs_disabled_by_default(client_and_dirs) -> None:
    client, _ = client_and_dirs
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_crud_and_audit_summary_flow(client_and_dirs) -> None:
    client, _ = client_and_dirs

    create_resp = client.post(
        "/api/tasks",
        json={
            "title": "Enable KMS key rotation",
            "description": "Ensure CMK rotation is active across all storage buckets.",
            "severity": "high",
            "status": "open",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    task_id = created["id"]
    assert created["title"] == "Enable KMS key rotation"
    assert created["severity"] == "high"
    assert created["status"] == "open"

    list_resp = client.get("/api/tasks")
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 1

    get_resp = client.get(f"/api/tasks/{task_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == task_id

    patch_resp = client.patch(f"/api/tasks/{task_id}", json={"status": "remediated"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "remediated"

    summary_resp = client.get("/api/audit/summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["summary"]["total_tasks"] == 1
    assert summary["summary"]["by_status"]["remediated"] == 1
    assert summary["summary"]["by_severity"]["high"] == 1
    assert summary["controls"]["parameterized_queries"] is True
    assert summary["controls"]["security_headers"] is True

    delete_resp = client.delete(f"/api/tasks/{task_id}")
    assert delete_resp.status_code == 200
    assert client.get(f"/api/tasks/{task_id}").status_code == 404


def test_mass_assignment_rejected(client_and_dirs) -> None:
    client, _ = client_and_dirs
    resp = client.post(
        "/api/tasks",
        json={
            "title": "Valid task",
            "description": "Valid description",
            "is_admin": True,
        },
    )
    assert resp.status_code == 422


@pytest.mark.parametrize(
    "sqli_payload",
    [
        "%' OR '1'='1",
        "' OR 1=1 --",
        "'; DROP TABLE tasks; --",
        "' UNION SELECT 1, 'x', 'y', 'high', 'open', 'now' --",
        "%",
        "_",
    ],
)
def test_sql_injection_and_like_wildcard_payloads_blocked(client_and_dirs, sqli_payload: str) -> None:
    client, _ = client_and_dirs
    client.post(
        "/api/tasks",
        json={
            "title": "Rotate OIDC role",
            "description": "Scope GitHub OIDC trust policy to main branch.",
            "severity": "critical",
        },
    )

    resp = client.get("/api/tasks/search", params={"q": sqli_payload})
    assert resp.status_code == 200
    data = resp.json()
    # Literal SQL injection or bare LIKE wildcards must NOT dump unrelated tasks
    assert data["count"] == 0
    assert data["items"] == []

    # Verify table integrity after DROP TABLE attempt
    verify_resp = client.get("/api/tasks/search", params={"q": "OIDC"})
    assert verify_resp.status_code == 200
    assert verify_resp.json()["count"] == 1


@pytest.mark.parametrize(
    "traversal_payload",
    [
        "../../etc/passwd",
        "..\\..\\secret.env",
        "../tasks.db",
        "/etc/passwd",
        "subdir/report.json",
        ".env",
        "report.txt",
        "report.sh",
        "bad\x00.json",
        "..",
    ],
)
def test_path_traversal_payloads_rejected(client_and_dirs, traversal_payload: str) -> None:
    client, export_dir = client_and_dirs
    resp = client.post("/api/tasks/export", json={"filename": traversal_payload})
    assert resp.status_code in (400, 422)

    with pytest.raises(SecurityValidationError):
        resolve_safe_path(export_dir, traversal_payload)


@pytest.mark.parametrize(
    "cmd_payload",
    [
        "export.json; rm -rf /",
        "$(whoami).json",
        "`id`.json",
        "out.json | cat /etc/passwd",
        "out.csv && echo pwned",
        "out.json\nid",
    ],
)
def test_command_injection_payloads_rejected(client_and_dirs, cmd_payload: str) -> None:
    client, _ = client_and_dirs
    resp = client.post("/api/tasks/export", json={"filename": cmd_payload})
    assert resp.status_code == 400

    with pytest.raises(SecurityValidationError):
        validate_safe_filename(cmd_payload)

    with pytest.raises(SecurityValidationError):
        assert_no_shell_metacharacters(cmd_payload)


def test_safe_export_json_and_csv(client_and_dirs) -> None:
    client, export_dir = client_and_dirs
    client.post(
        "/api/tasks",
        json={"title": "Verify Trivy gate", "description": "Block HIGH and CRITICAL CVEs."},
    )

    json_resp = client.post("/api/tasks/export", json={"filename": "audit-report.json"})
    assert json_resp.status_code == 200
    assert json_resp.json()["filename"] == "audit-report.json"
    assert json_resp.json()["records"] == 1
    exported_json = json.loads((export_dir / "audit-report.json").read_text(encoding="utf-8"))
    assert len(exported_json["items"]) == 1

    csv_resp = client.post("/api/tasks/export", json={"filename": "audit_report.csv"})
    assert csv_resp.status_code == 200
    assert (export_dir / "audit_report.csv").exists()


def test_symlink_escape_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    export_dir = tmp_path / "exports"
    export_dir.mkdir()
    outside_target = tmp_path / "outside.json"
    outside_target.write_text("sensitive", encoding="utf-8")
    link_path = export_dir / "evil.json"
    try:
        link_path.symlink_to(outside_target)
    except OSError:
        # Windows non-elevated hosts restrict symlink creation; exercise the guard directly
        link_path.write_text("placeholder", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def fake_is_symlink(self: Path) -> bool:
            if self.name == "evil.json":
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(SecurityValidationError):
        resolve_safe_path(export_dir, "evil.json")


def test_env_settings_and_api_key_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "staging")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'env.db').as_posix()}")
    monkeypatch.setenv("EXPORT_DIR", (tmp_path / "exp").as_posix())
    monkeypatch.setenv("API_KEY", "test-runtime-key-for-unit-suite")
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    settings = load_settings()
    app = create_app(settings)
    with TestClient(app) as client:
        # /health remains reachable for ALB/ECS health checks
        assert client.get("/health").status_code == 200
        # Protected endpoints require valid X-API-Key
        assert client.get("/api/tasks").status_code == 401
        assert client.get("/api/tasks", headers={"X-API-Key": "wrong"}).status_code == 401
        assert (
            client.get(
                "/api/tasks",
                headers={"X-API-Key": "test-runtime-key-for-unit-suite"},
            ).status_code
            == 200
        )


def test_wildcard_cors_rejected_in_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "*")
    with pytest.raises(SecurityValidationError):
        load_settings()


@pytest.mark.parametrize("env_name", ["production", "staging"])
def test_non_dev_envs_fail_closed_without_api_key(tmp_path: Path, env_name: str) -> None:
    settings = Settings(
        app_env=env_name,
        host="127.0.0.1",
        port=8000,
        database_url=f"sqlite:///{(tmp_path / f'{env_name}.db').as_posix()}",
        export_dir=tmp_path / "exports",
        enable_docs=False,
        api_key=None,
        cors_allowed_origins=(),
    )
    with pytest.raises(SecurityValidationError, match="API_KEY must be configured"):
        require_runtime_api_key_configured(settings)

    assert verify_api_key(None, None, app_env=env_name) is False
    assert verify_api_key("any-key", None, app_env=env_name) is False
    assert verify_api_key(None, None, app_env="dev") is True

    app = create_app(settings)
    with pytest.raises(SecurityValidationError, match="API_KEY must be configured"):
        with TestClient(app):
            pass


def test_csv_export_neutralizes_formula_injection(client_and_dirs) -> None:
    client, export_dir = client_and_dirs
    payloads = [
        ("=1+1", "+2+2"),
        ("-3+4", "@SUM(1,2)"),
    ]
    for title, description in payloads:
        res = client.post(
            "/api/tasks",
            json={"title": title, "description": description, "severity": "high"},
        )
        assert res.status_code == 201

    export_res = client.post("/api/tasks/export", json={"filename": "formula_check.csv"})
    assert export_res.status_code == 200

    with (export_dir / "formula_check.csv").open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert len(rows) == 2
    by_desc = {row["description"]: row for row in rows}
    assert by_desc["'+2+2"]["title"] == "'=1+1"
    assert by_desc["'@SUM(1,2)"]["title"] == "'-3+4"

    assert sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert sanitize_csv_cell(" =HYPERLINK()") == "' =HYPERLINK()"
    assert sanitize_csv_cell("safe value") == "safe value"


def test_export_returns_all_tasks_beyond_100(client_and_dirs) -> None:
    client, export_dir = client_and_dirs
    total_tasks = 105
    for idx in range(total_tasks):
        res = client.post(
            "/api/tasks",
            json={
                "title": f"Task #{idx}",
                "description": f"Pagination verification item {idx}",
                "severity": "low",
            },
        )
        assert res.status_code == 201

    json_res = client.post("/api/tasks/export", json={"filename": "all_tasks.json"})
    assert json_res.status_code == 200
    assert json_res.json()["records"] == total_tasks
    exported_json = json.loads((export_dir / "all_tasks.json").read_text(encoding="utf-8"))
    assert len(exported_json["items"]) == total_tasks

    csv_res = client.post("/api/tasks/export", json={"filename": "all_tasks.csv"})
    assert csv_res.status_code == 200
    assert csv_res.json()["records"] == total_tasks
    with (export_dir / "all_tasks.csv").open("r", encoding="utf-8", newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    assert len(csv_rows) == total_tasks


def test_postgres_error_rollback_and_reconnect_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    connections: list[object] = []

    class FakeCursor:
        def __init__(self, conn: "FakeConnection") -> None:
            self._conn = conn
            self._rows: list[dict] = []

        def __enter__(self) -> "FakeCursor":
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

        def execute(self, sql: str, params=()) -> None:
            if self._conn.closed:
                raise RuntimeError("connection closed")
            if self._conn.in_failed_tx:
                raise RuntimeError("current transaction is aborted")
            if self._conn.fail_next_query:
                self._conn.fail_next_query = False
                self._conn.in_failed_tx = True
                raise RuntimeError("transient sql error")
            if "COUNT(*)" in sql:
                self._rows = [{"cnt": 3}]
            else:
                self._rows = [{"ok": 1}]

        def fetchall(self) -> list[dict]:
            return list(self._rows)

    class FakeConnection:
        def __init__(self, dsn: str) -> None:
            self.dsn = dsn
            self.closed = 0
            self.in_failed_tx = False
            self.fail_next_query = False
            self.rollback_calls = 0
            connections.append(self)

        def cursor(self, cursor_factory=None) -> FakeCursor:
            return FakeCursor(self)

        def commit(self) -> None:
            self.in_failed_tx = False

        def rollback(self) -> None:
            self.rollback_calls += 1
            self.in_failed_tx = False

        def close(self) -> None:
            self.closed = 1

    fake_extras = types.SimpleNamespace(RealDictCursor=object())
    fake_psycopg2 = types.SimpleNamespace(
        connect=lambda dsn: FakeConnection(dsn),
        extras=fake_extras,
    )
    monkeypatch.setitem(sys.modules, "psycopg2", fake_psycopg2)
    monkeypatch.setitem(sys.modules, "psycopg2.extras", fake_extras)

    repo = TaskRepository("postgresql://user:pass@localhost:5432/taskdb?sslmode=require")
    assert repo.health_check() is True
    assert len(connections) == 1

    # Simulate query failure mid-transaction -> must rollback so next call does not hit aborted tx
    conn1 = connections[0]
    conn1.fail_next_query = True  # type: ignore[attr-defined]
    assert repo.health_check() is False
    assert conn1.rollback_calls == 1  # type: ignore[attr-defined]
    assert repo.health_check() is True

    # Simulate dropped TCP connection (`closed = 1`) -> _ensure_connection must reconnect cleanly
    conn1.closed = 1  # type: ignore[attr-defined]
    assert repo.health_check() is True
    assert len(connections) == 2

    repo.close()
