# PulseWatch — Automated API & Website Uptime, Latency & SSL Telemetry Monitor

PulseWatch is a production-grade full-stack Python NOC telemetry dashboard built with **FastAPI**, **AsyncIO**, **HTTPX**, and **SQLite**. It concurrently probes HTTPS endpoints, tracks round-trip latency sparklines, monitors TLS certificate expiration countdowns, logs incidents, and formats Discord/Slack/Generic JSON webhook alerts.

## Key Features

- **Concurrent AsyncIO Prober**: Uses `httpx.AsyncClient` + `asyncio.gather` to probe all active endpoints concurrently with non-blocking TLS certificate expiry checks (`ssl` + `socket`).
- **Serverless & Local Ready**: Runs a background 60-second probe loop locally and supports instant on-demand sweeps (`POST /api/check-now`) on serverless platforms like Vercel with automatic `/tmp/pulsewatch.db` fallback.
- **Precision NOC Telemetry UI**: Midnight Navy-Slate (`#070B14`) & Electric Cyan (`#38BDF8`) dark theme with an optional **Arctic Daylight** (`#F8FAFC`) high-contrast toggle, tabular monospace metrics, inline SVG latency sparklines, and expandable check history drawers.
- **Incident Timeline & Webhook Inspector**: Tracks state transitions (`UP`, `DEGRADED`, `DOWN`, `RESOLVED`) and previews/dispatches Discord Embed, Slack Block Kit, and Generic JSON alert payloads.
- **Hardened Security**: Strict CSP (`default-src 'self'`), SSRF DNS/IP blocking (including CGNAT & metadata ranges + `follow_redirects=False`), per-IP sliding-window rate limiting (`HTTP 429`), `16 KB` payload cap (`HTTP 413`), CSV formula-injection neutralization, XSS-safe DOM rendering, and `DEMO_MODE=true` support.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full system and security architecture diagram.

## Local Setup

```bash
python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

## Running Tests

```bash
pytest -v
```

## Vercel Deployment

1. Import the repository into Vercel.
2. `vercel.json` routes all traffic to `app/main.py` via `@vercel/python`.
3. Set environment variable `DEMO_MODE=true` for public read-only demo deployments (allows live probing of pre-seeded monitors, sparkline inspection, and CSV/JSON SLA export while blocking mutations).
