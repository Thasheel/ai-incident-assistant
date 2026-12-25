import re
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="AI Incident Assistant")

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
    return {"masked_log": safe_log, "analysis": mock_analyze(safe_log), "mode": "mock"}

from fastapi.responses import FileResponse

@app.get("/")
def home():
    return FileResponse("index.html")    