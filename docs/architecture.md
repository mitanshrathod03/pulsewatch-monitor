# PulseWatch Architecture

## System Overview

PulseWatch is a full-stack Python telemetry platform built on **FastAPI**, **AsyncIO**, **HTTPX**, and **SQLite** with automatic serverless fallback (`/tmp/pulsewatch.db`) for Vercel deployments.

```mermaid
flowchart LR
    UI["NOC Dashboard (HTML/CSS/JS)"] -->|"REST API + CSP/RateLimit"| API["FastAPI App (app/main.py)"]
    API -->|"SSRF & Header Guard"| SEC["Security Layer (app/security.py)"]
    API -->|"Concurrent Probes"| PROBE["AsyncIO Prober (app/prober.py)"]
    PROBE -->|"HTTPS + TLS Check (follow_redirects=False)"| TARGETS["Monitored HTTPS Endpoints"]
    PROBE -->|"Discord / Slack / JSON"| WEBHOOKS["Alert Webhooks"]
    API <-->|"Telemetry & Incidents"| DB[("SQLite /tmp/pulsewatch.db")]
```

## Security Controls

- **SSRF Defense-in-Depth**: Every target and webhook URL is validated before creation and re-validated before every probe. Only `https://` is permitted, embedded credentials and internal suffixes (`.local`, `.internal`, `localhost`) are rejected, DNS resolution (`socket.getaddrinfo`) blocks private, loopback, link-local, multicast, reserved, and CGNAT (`100.64.0.0/10`) IP ranges, and `follow_redirects=False` prevents open-redirect bypasses.
- **Strict Headers & CSP**: `default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
- **Rate Limiting & Payload Caps**: Sliding-window per-IP rate limiting (`HTTP 429`) and `16 KB` body cap (`HTTP 413`).
- **XSS & CSV Safety**: Zero `innerHTML` usage in frontend DOM rendering; CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
