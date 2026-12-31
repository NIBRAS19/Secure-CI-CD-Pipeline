"""
INTENTIONALLY VULNERABLE BASELINE — DO NOT DEPLOY.

Kept strictly under docs/vulnerable-baseline/ (excluded via .dockerignore and
.semgrepignore) so reviewers can compare insecure patterns against app/main.py,
app/db.py, and app/security.py. See docs/BEFORE_AFTER.md for remediations.
"""

import sqlite3
import subprocess
from pathlib import Path
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

app = FastAPI()

# VULN 1 (CWE-942): Wildcard CORS allows arbitrary origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# VULN 2 (CWE-798): Hardcoded credentials in source code
SECRET_KEY = "insecure-hardcoded-demo-secret-value"
DB_PASSWORD = "insecure-hardcoded-db-password"


def get_conn():
    return sqlite3.connect("tasks.db")


@app.get("/health")
def health():
    return {"status": "ok"}


# VULN 3 (CWE-89): SQL injection via f-string concatenation
@app.get("/api/tasks/search")
def search_tasks_vulnerable(q: str = Query("")):
    conn = get_conn()
    sql = f"SELECT id, title FROM tasks WHERE title LIKE '%{q}%'"
    rows = conn.execute(sql).fetchall()
    return {"items": rows}


# VULN 4 (CWE-78 & CWE-22): OS command injection + path traversal
@app.post("/api/tasks/export")
def export_tasks_vulnerable(filename: str):
    target = Path("exports") / filename
    subprocess.run(f"cp tasks.db {target}", shell=True, check=False)
    return {"status": "exported", "file": str(target)}


# VULN 5 (CWE-489): Debug auto-reloader enabled on public interface
if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
