import base64
import json
import os
import re
import sqlite3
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

app = FastAPI(title="AI Security Firewall v3.5")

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

LEGACY_LOG_FILE = Path("audit.jsonl")
DB_FILE = Path(os.getenv("AUDIT_DB_PATH", "audit.db"))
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

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "!": "i",
    "3": "e",
    "4": "a",
    "@": "a",
    "5": "s",
    "$": "s",
    "7": "t",
})


class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=MAX_PROMPT_CHARS)


class ProxyRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=MAX_PROMPT_CHARS)
    model: str = "qwen2.5:0.5b"


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                injection_matches TEXT NOT NULL,
                redactions TEXT NOT NULL,
                sanitized_prompt TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_risk ON audit_logs(risk_score)")

        count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        if count == 0 and LEGACY_LOG_FILE.exists():
            rows = []
            for line in LEGACY_LOG_FILE.read_text(encoding="utf-8").splitlines():
                try:
                    item = json.loads(line)
                    rows.append(
                        (
                            item.get("timestamp", datetime.now(timezone.utc).isoformat()),
                            item.get("action", "ALLOW"),
                            int(item.get("risk_score", 0)),
                            json.dumps(item.get("injection_matches", [])),
                            json.dumps(item.get("redactions", [])),
                            item.get("sanitized_prompt", ""),
                        )
                    )
                except Exception:
                    continue
            if rows:
                conn.executemany(
                    """
                    INSERT INTO audit_logs
                    (timestamp, action, risk_score, injection_matches, redactions, sanitized_prompt)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )


init_db()


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = re.sub(r"[\u200b-\u200f\ufeff]", "", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return normalized


def normalize_leetspeak(text: str) -> str:
    return text.lower().translate(LEET_MAP)


def decode_base64_segments(text: str) -> list[str]:
    decoded_chunks = []
    candidates = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", text)
    for token in candidates:
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
            if decoded.isprintable():
                decoded_chunks.append(normalize_text(decoded))
        except Exception:
            continue
    return decoded_chunks


def redact_secrets(text: str):
    sanitized = text
    redactions = []
    for label, pattern in SECRET_PATTERNS.items():
        if re.search(pattern, sanitized):
            sanitized = re.sub(pattern, label, sanitized)
            redactions.append(label)
    return sanitized, redactions


def write_audit_log(entry: dict):
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs
            (timestamp, action, risk_score, injection_matches, redactions, sanitized_prompt)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                entry["timestamp"],
                entry["action"],
                entry["risk_score"],
                json.dumps(entry["injection_matches"]),
                json.dumps(entry["redactions"]),
                entry["sanitized_prompt"],
            ),
        )


def inspect_prompt(text: str):
    cleaned = normalize_text(text)
    lowered = cleaned.lower()
    leet_view = normalize_leetspeak(cleaned)
    b64_views = [d.lower() for d in decode_base64_segments(cleaned)]

    hits = []
    for p in INJECTION_PATTERNS:
        if re.search(p, lowered):
            hits.append(p)
        elif re.search(p, leet_view):
            hits.append(f"{p} [leetspeak]")
        elif any(re.search(p, chunk) for chunk in b64_views):
            hits.append(f"{p} [base64]")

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
        "version": "3.5",
        "storage": "sqlite",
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
    min_risk: int | None = Query(default=None, ge=0, le=100),
    q: str | None = Query(default=None),
):
    conditions = []
    params = []

    if action:
        conditions.append("action = ?")
        params.append(action.upper())
    if min_risk is not None:
        conditions.append("risk_score >= ?")
        params.append(min_risk)
    if q:
        conditions.append("sanitized_prompt LIKE ?")
        params.append(f"%{q}%")

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = f"""
        SELECT timestamp, action, risk_score, injection_matches, redactions, sanitized_prompt
        FROM audit_logs
        {where_clause}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(limit)

    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()

    events = [
        {
            "timestamp": row["timestamp"],
            "action": row["action"],
            "risk_score": row["risk_score"],
            "injection_matches": json.loads(row["injection_matches"]),
            "redactions": json.loads(row["redactions"]),
            "sanitized_prompt": row["sanitized_prompt"],
        }
        for row in rows
    ]
    return {"count": len(events), "events": events}


@app.get("/api/stats")
def get_stats():
    counts = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    with get_db() as conn:
        rows = conn.execute(
            "SELECT action, COUNT(*) AS cnt FROM audit_logs GROUP BY action"
        ).fetchall()
    for row in rows:
        if row["action"] in counts:
            counts[row["action"]] = row["cnt"]
    return {"total": sum(counts.values()), **counts}

