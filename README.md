# AI Security Firewall (v3.1)

A local **AI Prompt-Injection Firewall, PII Redaction Proxy & Real-Time Dashboard** built with **Python + FastAPI** sitting in front of local LLMs via **Ollama**.

## Architecture
User Prompt -> NFKC Normalization -> Injection & Jailbreak Inspection -> PII/Secret Redaction -> Audit Log (audit.jsonl) -> Ollama Proxy -> Output Redaction -> Response

## Features
- **Prompt-Injection & Jailbreak Blocking (403 Forbidden)**
- **Unicode & Evasion Normalization (NFKC + zero-width char stripping)**
- **Input & Output Secret Redaction** (emails, 10-digit phones, sk-... / AIza... API keys)
- **Live Web Dashboard (GET /)** with real-time stats, interactive prompt tester, and audit log viewer
- **REST API Endpoints:** /api/inspect, /api/proxy, /api/logs, /api/stats

## Quick Start
pip install -r requirements.txt
ollama pull qwen2.5:0.5b
uvicorn firewall:app --reload --port 8080

Open http://127.0.0.1:8080/ for the dashboard or http://127.0.0.1:8080/docs for the interactive API docs.
