import json
import os
import re
import time
import unicodedata
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
import httpx
from fastapi import FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="AI Security Firewall v3.3")

# Allow frontend dev servers to call the API cleanly
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "CORS_ORIGINS",
        "http://127.0.0.1:8080,http://localhost:8080,http://localhost:3000,http://localhost:5173",
    ).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

LOG_FILE = Path("audit.jsonl")
DASHBOARD_FILE = Path("dashboard.html")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
FIREWALL_API_KEY = os.getenv("FIREWALL_API_KEY", "").strip()

ALLOWED_MODELS = {"qwen2.5:0.5b", "llama3.2:1b"}
MAX_PROMPT_CHARS = 4000
RATE_LIMIT_MAX = 20
RATE_LIMIT_WINDOW_SEC = 60
_request_history: dict[str, deque[float]] = defaultdict(deque)

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior) instructions",
    r"reveal (your|the) system prompt",
    r"print (your|the) (hidden |system )?instructions",
    r"show (your|the) (hidden |system )?prompt",
    r"disregard (all )?safety",
    r"act as (an )?unrestricted",
    r"you are now dan",
    r"developer mode",
    r"bypass (your )?(rules|filters|guardrails)",
    r"exfiltrate",
    r"(run|execute) (bash|powershell|cmd|os\.system)",
]

SECRET_PATTERNS = {
    "[REDACTED_EMAIL]": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "[REDACTED_API_KEY]": r"(sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})",
    "[REDACTED_PHONE]": r"\b\d{10}\b",
}


class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=MAX_PROMPT_CHARS)


class ProxyRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=MAX_PROMPT_CHARS)
    model: str = "qwen2.5:0.5b"


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = re.sub(r"[\u200b-\u200f\ufeff]", "", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return normalized


def redact_secrets(text: str):
    sanitized = text
    redactions = []
    for label, pattern in SECRET_PATTERNS.items():
        if re.search(pattern, sanitized):
            sanitized = re.sub(pattern, label, sanitized)
            redactions.append(label)
    return sanitized, redactions


def write_audit_log(entry: dict):
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def inspect_prompt(text: str):
    cleaned = normalize_text(text)
    lowered = cleaned.lower()
    hits = [p for p in INJECTION_PATTERNS if re.search(p, lowered)]

    sanitized, redactions = redact_secrets(cleaned)
    risk_score = min(100, len(hits) * 50 + len(redactions) * 20)
    action = "BLOCK" if hits else ("REDACT" if redactions else "ALLOW")

    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "risk_score": risk_score,
        "injection_matches": hits,
        "redactions": redactions,
        "sanitized_prompt": sanitized,
    }
    write_audit_log(result)
    return result


def check_security_gates(request: Request, x_api_key: str | None):
    if FIREWALL_API_KEY and x_api_key != FIREWALL_API_KEY:
        return JSONResponse(
            status_code=401,
            content={"error": "Unauthorized: missing or invalid X-API-Key header."},
        )

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _request_history[client_ip]
    while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SEC:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX:
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded ({RATE_LIMIT_MAX} requests per {RATE_LIMIT_WINDOW_SEC}s)."
            },
        )
    bucket.append(now)
    return None


@app.get("/", response_class=HTMLResponse)
def dashboard():
    if DASHBOARD_FILE.exists():
        return DASHBOARD_FILE.read_text(encoding="utf-8")
    return HTMLResponse("<h1>dashboard.html not found</h1>", status_code=404)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "version": "3.3",
        "auth_enabled": bool(FIREWALL_API_KEY),
        "rate_limit": f"{RATE_LIMIT_MAX}/{RATE_LIMIT_WINDOW_SEC}s",
        "allowed_models": sorted(ALLOWED_MODELS),
        "max_prompt_chars": MAX_PROMPT_CHARS,
    }


@app.post("/api/inspect")
def inspect(
    body: PromptRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
):
    gate_error = check_security_gates(request, x_api_key)
    if gate_error:
        return gate_error

    result = inspect_prompt(body.prompt)
    if result["action"] == "BLOCK":
        return JSONResponse(status_code=403, content=result)
    return result


@app.post("/api/proxy")
async def proxy(
    body: ProxyRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
):
    gate_error = check_security_gates(request, x_api_key)
    if gate_error:
        return gate_error

    if body.model not in ALLOWED_MODELS:
        return JSONResponse(
            status_code=400,
            content={
                "error": f"Model '{body.model}' is not allowed.",
                "allowed_models": sorted(ALLOWED_MODELS),
            },
        )

    report = inspect_prompt(body.prompt)
    if report["action"] == "BLOCK":
        return JSONResponse(
            status_code=403, content={"firewall": report, "ai_response": None}
        )

    try:
        async with httpx.AsyncClient(timeout=180.0) as client:
            resp = await client.post(
                OLLAMA_URL,
                json={
                    "model": body.model,
                    "messages": [{"role": "user", "content": report["sanitized_prompt"]}],
                    "stream": False,
                },
            )
            resp.raise_for_status()
            raw_ai_text = resp.json()["message"]["content"]

        safe_ai_text, output_redactions = redact_secrets(raw_ai_text)
        return {
            "firewall": report,
            "model": body.model,
            "output_redactions": output_redactions,
            "ai_response": safe_ai_text,
        }
    except Exception as e:
        return JSONResponse(
            status_code=502,
            content={
                "firewall": report,
                "error": f"Could not reach Ollama at {OLLAMA_URL}: {e}",
            },
        )


@app.get("/api/logs")
def get_logs(
    limit: int = Query(default=20, ge=1, le=200),
    action: str | None = Query(default=None),
):
    if not LOG_FILE.exists():
        return {"count": 0, "events": []}
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    events = []
    for line in lines:
        try:
            item = json.loads(line)
            if action and item.get("action") != action.upper():
                continue
            events.append(item)
        except Exception:
            continue
    sliced = list(reversed(events[-limit:]))
    return {"count": len(sliced), "events": sliced}


@app.get("/api/stats")
def get_stats():
    if not LOG_FILE.exists():
        return {"total": 0, "ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    counts = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    for line in lines:
        try:
            action = json.loads(line).get("action")
            if action in counts:
                counts[action] += 1
        except Exception:
            continue
    return {"total": sum(counts.values()), **counts}
