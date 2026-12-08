from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import sqlite3
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.db import get_connection, init_db
from app.models import (
    CheckPointOut,
    IncidentOut,
    MonitorCreate,
    MonitorOut,
    MonitorUpdate,
    OverviewOut,
    WebhookConfigIn,
    WebhookConfigOut,
)
from app.prober import build_webhook_payload, run_probe_sweep
from app.security import (
    SecurityMiddleware,
    get_client_ip,
    is_demo_mode,
    probe_rate_limiter,
    require_non_demo,
    sanitize_csv_cell,
    validate_safe_https_url,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


async def _background_probe_loop() -> None:
    """Periodic background telemetry sweep when running as a persistent local server."""
    while True:
        await asyncio.sleep(60)
        try:
            await run_probe_sweep()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    bg_task = None
    is_serverless = bool(os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"))
    is_test = bool(os.getenv("PYTEST_CURRENT_TEST"))
    if not is_serverless and not is_test:
        bg_task = asyncio.create_task(_background_probe_loop())
    try:
        yield
    finally:
        if bg_task is not None:
            bg_task.cancel()
            with suppress(asyncio.CancelledError):
                await bg_task


app = FastAPI(
    title="PulseWatch Telemetry API",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(SecurityMiddleware)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _load_monitors_with_history(limit_history: int = 24) -> list[MonitorOut]:
    init_db()
    conn = get_connection()
    try:
        mon_rows = conn.execute("SELECT * FROM monitors ORDER BY id ASC").fetchall()
        out: list[MonitorOut] = []
        for m in mon_rows:
            hist_rows = conn.execute(
                """
                SELECT * FROM check_history
                WHERE monitor_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (m["id"], limit_history),
            ).fetchall()
            # Reverse to chronological order for sparklines
            hist_chrono = list(reversed(hist_rows))
            history = [
                CheckPointOut(
                    id=h["id"],
                    monitor_id=h["monitor_id"],
                    checked_at=h["checked_at"],
                    status_code=h["status_code"],
                    latency_ms=float(h["latency_ms"]),
                    ok=bool(h["ok"]),
                    error_detail=h["error_detail"],
                    ssl_days_left=h["ssl_days_left"],
                )
                for h in hist_chrono
            ]
            if history:
                ok_count = sum(1 for h in history if h.ok)
                uptime_pct = round((ok_count / len(history)) * 100.0, 2)
            else:
                uptime_pct = 100.0 if m["status"] in ("UP", "DEGRADED") else 0.0

            out.append(
                MonitorOut(
                    id=m["id"],
                    name=m["name"],
                    url=m["url"],
                    method=m["method"],
                    interval_sec=m["interval_sec"],
                    latency_threshold_ms=m["latency_threshold_ms"],
                    is_active=bool(m["is_active"]),
                    status=m["status"],
                    last_status_code=m["last_status_code"],
                    last_latency_ms=m["last_latency_ms"],
                    ssl_days_left=m["ssl_days_left"],
                    last_checked_at=m["last_checked_at"],
                    created_at=m["created_at"],
                    uptime_pct=uptime_pct,
                    history=history,
                )
            )
        return out
    finally:
        conn.close()


@app.get("/", include_in_schema=False)
async def serve_dashboard() -> FileResponse:
    init_db()
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/health")
async def health_check() -> dict[str, object]:
    init_db()
    return {
        "status": "ok",
        "service": "PulseWatch",
        "demo_mode": is_demo_mode(),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


@app.get("/api/overview", response_model=OverviewOut)
async def get_overview() -> OverviewOut:
    monitors = _load_monitors_with_history()
    total = len(monitors)
    active = sum(1 for m in monitors if m.is_active)
    up_count = sum(1 for m in monitors if m.status == "UP")
    degraded_count = sum(1 for m in monitors if m.status == "DEGRADED")
    down_count = sum(1 for m in monitors if m.status == "DOWN")

    if down_count > 0 or degraded_count > 0:
        system_status = "DEGRADED"
    else:
        system_status = "ALL SYSTEMS NOMINAL"

    global_uptime = (
        round(sum(m.uptime_pct for m in monitors) / total, 2) if total > 0 else 100.0
    )
    latencies = [m.last_latency_ms for m in monitors if m.last_latency_ms is not None]
    mean_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0

    checked_times = [m.last_checked_at for m in monitors if m.last_checked_at]
    last_sweep_at = max(checked_times) if checked_times else None

    conn = get_connection()
    try:
        inc_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM incidents WHERE resolved_at IS NULL"
        ).fetchone()
        active_incidents = int(inc_row["cnt"]) if inc_row else 0
    finally:
        conn.close()

    return OverviewOut(
        system_status=system_status,
        total_monitors=total,
        active_monitors=active,
        up_count=up_count,
        degraded_count=degraded_count,
        down_count=down_count,
        global_uptime_pct=global_uptime,
        mean_latency_ms=mean_latency,
        active_incidents=active_incidents,
        demo_mode=is_demo_mode(),
        last_sweep_at=last_sweep_at,
    )


@app.get("/api/monitors", response_model=list[MonitorOut])
async def list_monitors() -> list[MonitorOut]:
    return _load_monitors_with_history()


@app.post("/api/monitors", response_model=MonitorOut, status_code=201)
async def create_monitor(payload: MonitorCreate) -> MonitorOut:
    require_non_demo()
    init_db()
    try:
        safe_url = validate_safe_https_url(payload.url, resolve_dns=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO monitors (
                name, url, method, interval_sec, latency_threshold_ms,
                is_active, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, 'PENDING', ?)
            """,
            (
                payload.name,
                safe_url,
                payload.method,
                payload.interval_sec,
                payload.latency_threshold_ms,
                now_iso,
            ),
        )
        monitor_id = cur.lastrowid
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="A monitor for this URL already exists.") from exc
    finally:
        conn.close()

    # Immediately run a live probe for the newly added monitor
    await run_probe_sweep(monitor_id=monitor_id)
    monitors = _load_monitors_with_history()
    for m in monitors:
        if m.id == monitor_id:
            return m
    raise HTTPException(status_code=500, detail="Failed to retrieve created monitor.")


@app.patch("/api/monitors/{monitor_id}", response_model=MonitorOut)
async def update_monitor(monitor_id: int, payload: MonitorUpdate) -> MonitorOut:
    require_non_demo()
    init_db()
    conn = get_connection()
    try:
        existing = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Monitor not found.")

        new_name = payload.name.strip() if payload.name is not None else existing["name"]
        new_active = (
            (1 if payload.is_active else 0)
            if payload.is_active is not None
            else existing["is_active"]
        )
        new_interval = (
            payload.interval_sec if payload.interval_sec is not None else existing["interval_sec"]
        )
        new_threshold = (
            payload.latency_threshold_ms
            if payload.latency_threshold_ms is not None
            else existing["latency_threshold_ms"]
        )

        conn.execute(
            """
            UPDATE monitors
            SET name = ?, is_active = ?, interval_sec = ?, latency_threshold_ms = ?
            WHERE id = ?
            """,
            (new_name, new_active, new_interval, new_threshold, monitor_id),
        )
        conn.commit()
    finally:
        conn.close()

    for m in _load_monitors_with_history():
        if m.id == monitor_id:
            return m
    raise HTTPException(status_code=404, detail="Monitor not found.")


@app.delete("/api/monitors/{monitor_id}")
async def delete_monitor(monitor_id: int) -> dict[str, object]:
    require_non_demo()
    init_db()
    conn = get_connection()
    try:
        cur = conn.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Monitor not found.")
    finally:
        conn.close()
    return {"deleted": True, "id": monitor_id}


@app.post("/api/check-now")
async def trigger_sweep_all(request: Request) -> dict[str, object]:
    init_db()
    allowed, retry_after = probe_rate_limiter.check(get_client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Probe rate limit exceeded. Wait a few seconds before sweeping again.",
            headers={"Retry-After": str(retry_after)},
        )
    results = await run_probe_sweep()
    return {"swept": len(results), "results": results}


@app.post("/api/monitors/{monitor_id}/probe")
async def trigger_probe_single(monitor_id: int, request: Request) -> dict[str, object]:
    init_db()
    allowed, retry_after = probe_rate_limiter.check(get_client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Probe rate limit exceeded. Wait a few seconds before probing again.",
            headers={"Retry-After": str(retry_after)},
        )
    results = await run_probe_sweep(monitor_id=monitor_id)
    if not results:
        raise HTTPException(status_code=404, detail="Monitor not found.")
    return {"swept": 1, "result": results[0]}


@app.get("/api/incidents", response_model=list[IncidentOut])
async def list_incidents(limit: int = Query(default=25, ge=1, le=100)) -> list[IncidentOut]:
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            IncidentOut(
                id=r["id"],
                monitor_id=r["monitor_id"],
                monitor_name=r["monitor_name"],
                severity=r["severity"],
                title=r["title"],
                detail=r["detail"],
                webhook_format=r["webhook_format"],
                webhook_payload_json=r["webhook_payload_json"],
                delivered=bool(r["delivered"]),
                created_at=r["created_at"],
                resolved_at=r["resolved_at"],
            )
            for r in rows
        ]
    finally:
        conn.close()


@app.get("/api/webhook", response_model=WebhookConfigOut)
async def get_webhook_config() -> WebhookConfigOut:
    init_db()
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM webhook_config WHERE id = 1").fetchone()
        return WebhookConfigOut(
            provider=row["provider"],
            webhook_url=row["webhook_url"],
            enabled=bool(row["enabled"]),
            updated_at=row["updated_at"],
        )
    finally:
        conn.close()


@app.put("/api/webhook", response_model=WebhookConfigOut)
async def update_webhook_config(payload: WebhookConfigIn) -> WebhookConfigOut:
    require_non_demo()
    init_db()
    cleaned_url = payload.webhook_url.strip()
    if cleaned_url:
        try:
            cleaned_url = validate_safe_https_url(cleaned_url, resolve_dns=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif payload.enabled:
        raise HTTPException(status_code=400, detail="Webhook URL is required when enabled.")

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection()
    try:
        conn.execute(
            """
            UPDATE webhook_config
            SET provider = ?, webhook_url = ?, enabled = ?, updated_at = ?
            WHERE id = 1
            """,
            (payload.provider, cleaned_url, 1 if payload.enabled else 0, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    return WebhookConfigOut(
        provider=payload.provider,
        webhook_url=cleaned_url,
        enabled=payload.enabled,
        updated_at=now_iso,
    )


@app.post("/api/webhook/test")
async def preview_webhook_payload(
    provider: Literal["discord", "slack", "generic"] = Query(default="discord"),
) -> dict[str, object]:
    """Generate a live formatted webhook payload preview (safe in DEMO_MODE without outbound call)."""
    init_db()
    payload = build_webhook_payload(
        provider=provider,
        monitor_name="Edge Payment Gateway (503)",
        url="https://httpbin.org/status/503",
        severity="CRITICAL",
        title="HTTP 503 Service Unavailable",
        detail="Simulated alert payload preview from PulseWatch NOC.",
        status_code=503,
        latency_ms=504.0,
        ssl_days_left=61,
    )
    return {
        "provider": provider,
        "simulated": True,
        "payload": payload,
    }


@app.get("/api/export")
async def export_sla_report(
    fmt: Literal["csv", "json"] = Query(default="csv"),
) -> Response:
    monitors = _load_monitors_with_history()
    if fmt == "json":
        data = [m.model_dump() for m in monitors]
        return JSONResponse(
            content={"generated_at": datetime.now(timezone.utc).isoformat(), "monitors": data},
            headers={"Content-Disposition": 'attachment; filename="pulsewatch-sla-report.json"'},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID",
            "Name",
            "URL",
            "Method",
            "Status",
            "HTTP Code",
            "Latency (ms)",
            "Uptime (%)",
            "SSL Days Left",
            "Last Checked (UTC)",
        ]
    )
    for m in monitors:
        writer.writerow(
            [
                m.id,
                sanitize_csv_cell(m.name),
                sanitize_csv_cell(m.url),
                sanitize_csv_cell(m.method),
                sanitize_csv_cell(m.status),
                m.last_status_code if m.last_status_code is not None else "",
                m.last_latency_ms if m.last_latency_ms is not None else "",
                m.uptime_pct,
                m.ssl_days_left if m.ssl_days_left is not None else "",
                sanitize_csv_cell(m.last_checked_at or ""),
            ]
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="pulsewatch-sla-report.csv"'},
    )
