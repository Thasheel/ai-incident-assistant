import re
import sqlite3
from contextlib import closing

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="AI Incident Assistant")
DB = "incidents.db"

with closing(sqlite3.connect(DB)) as db, db:
    db.execute("""CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY, log TEXT, severity TEXT,
        created TEXT DEFAULT CURRENT_TIMESTAMP)""")


class LogRequest(BaseModel):
    log: str


def mask_secrets(text: str) -> str:
    pattern = r"(?i)(password|passwd|token|secret|api[_-]?key)(\s*[=:]\s*)\S+"
    return re.sub(pattern, r"\1\2********", text)


def mock_analyze(log: str) -> dict:
    if "connection refused" in log.lower():
        return {"severity": "High",
                "cause": "The target service is not running or the port is wrong.",
                "commands": ["docker ps", "netstat -ano"]}
    return {"severity": "Unknown",
            "cause": "No mock rule matches this log.",
            "commands": []}


@app.post("/analyze")
def analyze(request: LogRequest):
    safe_log = mask_secrets(request.log)
    result = mock_analyze(safe_log)
    with closing(sqlite3.connect(DB)) as db, db:
        seen = db.execute("SELECT COUNT(*) FROM incidents WHERE log = ?",
                          (safe_log,)).fetchone()[0]
        db.execute("INSERT INTO incidents (log, severity) VALUES (?, ?)",
                   (safe_log, result["severity"]))
    if seen:
        result["cause"] += f" (Seen {seen} time(s) before.)"
    return {"masked_log": safe_log, "analysis": result, "mode": "mock"}


@app.get("/history")
def history():
    with closing(sqlite3.connect(DB)) as db:
        rows = db.execute("SELECT log, severity, created FROM incidents "
                          "ORDER BY id DESC LIMIT 5").fetchall()
    return [{"log": r[0], "severity": r[1], "created": r[2]} for r in rows]


@app.get("/")
def home():
    return FileResponse("index.html")