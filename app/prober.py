from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from app.db import get_connection
from app.security import is_demo_mode, validate_safe_https_url


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_ssl_expiry_sync(hostname: str, port: int = 443) -> Optional[int]:
    """Connect over TLS and return days remaining until certificate expiration."""
    if not hostname:
        return None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter") if cert else None
                if not not_after:
                    return None
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                delta = expires - datetime.now(timezone.utc)
                return max(0, delta.days)
    except Exception:
        return None


async def check_ssl_expiry(hostname: str, port: int = 443) -> Optional[int]:
    return await asyncio.to_thread(check_ssl_expiry_sync, hostname, port)


def build_webhook_payload(
    provider: str,
    monitor_name: str,
    url: str,
    severity: str,
    title: str,
    detail: str,
    status_code: Optional[int],
    latency_ms: float,
    ssl_days_left: Optional[int],
) -> dict[str, Any]:
    code_str = str(status_code) if status_code is not None else "N/A"
    ssl_str = f"{ssl_days_left}d" if ssl_days_left is not None else "N/A"

    if provider == "slack":
        icon = ":rotating_light:" if severity == "CRITICAL" else (":warning:" if severity == "WARNING" else ":white_check_mark:")
        return {
            "text": f"{icon} *[{severity}] {monitor_name}* — {title}",
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"{icon} *[{severity}] {monitor_name}*\n{detail}",
                    },
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Target:*\n{url}"},
                        {"type": "mrkdwn", "text": f"*HTTP:*\n{code_str}"},
                        {"type": "mrkdwn", "text": f"*Latency:*\n{latency_ms:.1f} ms"},
                        {"type": "mrkdwn", "text": f"*SSL:*\n{ssl_str}"},
                    ],
                }
            ],
        }

    if provider == "generic":
        return {
            "event": f"monitor.{severity.lower()}",
            "monitor_name": monitor_name,
            "url": url,
            "severity": severity,
            "title": title,
            "detail": detail,
            "metrics": {
                "status_code": status_code,
                "latency_ms": round(latency_ms, 1),
                "ssl_days_left": ssl_days_left,
            },
            "timestamp": _utc_now_iso(),
        }

    # Default: Discord embed format
    color = 16007990 if severity == "CRITICAL" else (16098851 if severity == "WARNING" else 1096065)
    return {
        "username": "PulseWatch NOC",
        "embeds": [
            {
                "title": f"[{severity}] {monitor_name} — {title}",
                "description": detail,
                "color": color,
                "fields": [
                    {"name": "Target", "value": url, "inline": True},
                    {"name": "HTTP Code", "value": code_str, "inline": True},
                    {"name": "Latency", "value": f"{latency_ms:.1f} ms", "inline": True},
                    {"name": "SSL Remaining", "value": ssl_str, "inline": True},
                ],
                "timestamp": _utc_now_iso(),
            }
        ],
    }


async def probe_single_endpoint(monitor: dict[str, Any], client: httpx.AsyncClient) -> dict[str, Any]:
    """Probe a single HTTPS endpoint safely and return structured telemetry."""
    url = monitor["url"]
    method = monitor.get("method", "GET")
    threshold_ms = int(monitor.get("latency_threshold_ms", 800))

    try:
        validate_safe_https_url(url, resolve_dns=True)
    except ValueError as exc:
        return {
            "monitor_id": monitor["id"],
            "checked_at": _utc_now_iso(),
            "status_code": None,
            "latency_ms": 0.0,
            "ok": False,
            "status": "DOWN",
            "error_detail": f"SSRF/URL validation blocked: {exc}",
            "ssl_days_left": monitor.get("ssl_days_left"),
        }

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or 443

    async def _do_http() -> tuple[Optional[int], float, Optional[str]]:
        start = time.perf_counter()
        try:
            resp = await client.request(method, url)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return resp.status_code, elapsed_ms, None
        except httpx.TimeoutException:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return None, elapsed_ms, "Request timed out (>8000ms)"
        except httpx.RequestError as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return None, elapsed_ms, f"Network error: {type(exc).__name__}"

    (status_code, latency_ms, err), ssl_days = await asyncio.gather(
        _do_http(),
        check_ssl_expiry(hostname, port),
    )

    if ssl_days is None:
        ssl_days = monitor.get("ssl_days_left")

    if err is not None or status_code is None:
        status = "DOWN"
        ok = False
        error_detail = err or "No response"
    elif status_code >= 400:
        status = "DOWN"
        ok = False
        error_detail = f"HTTP {status_code} response"
    elif latency_ms > threshold_ms:
        status = "DEGRADED"
        ok = True
        error_detail = f"Latency {latency_ms:.1f}ms exceeded {threshold_ms}ms threshold"
    else:
        status = "UP"
        ok = True
        error_detail = f"HTTP {status_code} redirect (not followed)" if 300 <= status_code < 400 else None

    return {
        "monitor_id": monitor["id"],
        "checked_at": _utc_now_iso(),
        "status_code": status_code,
        "latency_ms": latency_ms,
        "ok": ok,
        "status": status,
        "error_detail": error_detail,
        "ssl_days_left": ssl_days,
    }


async def _dispatch_webhook_if_enabled(
    client: httpx.AsyncClient, webhook_url: str, payload: dict[str, Any]
) -> bool:
    if not webhook_url or is_demo_mode():
        return False
    try:
        validate_safe_https_url(webhook_url, resolve_dns=True)
        resp = await client.post(webhook_url, json=payload, timeout=5.0)
        return 200 <= resp.status_code < 300
    except Exception:
        return False


async def run_probe_sweep(monitor_id: Optional[int] = None) -> list[dict[str, Any]]:
    """Run concurrent probes for all active monitors (or one specific monitor) and persist results."""
    conn = get_connection()
    try:
        if monitor_id is not None:
            rows = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM monitors WHERE is_active = 1 ORDER BY id ASC").fetchall()

        monitors = [dict(r) for r in rows]
        wh_row = conn.execute("SELECT * FROM webhook_config WHERE id = 1").fetchone()
        webhook_cfg = dict(wh_row) if wh_row else {"provider": "discord", "webhook_url": "", "enabled": 0}
    finally:
        conn.close()

    if not monitors:
        return []

    headers = {"User-Agent": "PulseWatch-Telemetry/1.0 (+https://pulsewatch.local)"}
    timeout = httpx.Timeout(6.0, connect=3.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=headers) as client:
        results = await asyncio.gather(*(probe_single_endpoint(m, client) for m in monitors))

        # Persist all results in a single transaction
        conn = get_connection()
        try:
            monitor_map = {m["id"]: m for m in monitors}
            provider = webhook_cfg.get("provider", "discord")
            webhook_url = webhook_cfg.get("webhook_url", "")
            webhook_enabled = bool(webhook_cfg.get("enabled", 0))

            for res in results:
                mid = res["monitor_id"]
                prev_mon = monitor_map[mid]
                prev_status = prev_mon["status"]
                new_status = res["status"]

                conn.execute(
                    """
                    UPDATE monitors
                    SET status = ?, last_status_code = ?, last_latency_ms = ?,
                        ssl_days_left = ?, last_checked_at = ?
                    WHERE id = ?
                    """,
                    (
                        new_status,
                        res["status_code"],
                        res["latency_ms"],
                        res["ssl_days_left"],
                        res["checked_at"],
                        mid,
                    ),
                )

                conn.execute(
                    """
                    INSERT INTO check_history (
                        monitor_id, checked_at, status_code, latency_ms, ok, error_detail, ssl_days_left
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        res["checked_at"],
                        res["status_code"],
                        res["latency_ms"],
                        1 if res["ok"] else 0,
                        res["error_detail"],
                        res["ssl_days_left"],
                    ),
                )

                # Keep last 50 check points per monitor
                conn.execute(
                    """
                    DELETE FROM check_history
                    WHERE monitor_id = ?
                      AND id NOT IN (
                          SELECT id FROM check_history
                          WHERE monitor_id = ?
                          ORDER BY id DESC
                          LIMIT 50
                      )
                    """,
                    (mid, mid),
                )

                # Incident creation / resolution on state transitions
                if new_status in ("DOWN", "DEGRADED") and prev_status != new_status:
                    severity = "CRITICAL" if new_status == "DOWN" else "WARNING"
                    title = (
                        res["error_detail"]
                        or ("Endpoint Unreachable" if new_status == "DOWN" else "High Latency Detected")
                    )
                    detail = (
                        f"Probe recorded {res['latency_ms']:.1f}ms "
                        f"(HTTP {res['status_code'] if res['status_code'] is not None else 'ERR'})."
                    )
                    payload = build_webhook_payload(
                        provider,
                        prev_mon["name"],
                        prev_mon["url"],
                        severity,
                        title,
                        detail,
                        res["status_code"],
                        res["latency_ms"],
                        res["ssl_days_left"],
                    )
                    delivered = False
                    if webhook_enabled and webhook_url:
                        delivered = await _dispatch_webhook_if_enabled(client, webhook_url, payload)

                    conn.execute(
                        """
                        INSERT INTO incidents (
                            monitor_id, monitor_name, severity, title, detail,
                            webhook_format, webhook_payload_json, delivered, created_at, resolved_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                        """,
                        (
                            mid,
                            prev_mon["name"],
                            severity,
                            title,
                            detail,
                            provider,
                            json.dumps(payload, indent=2),
                            1 if delivered else 0,
                            res["checked_at"],
                        ),
                    )
                elif new_status == "UP" and prev_status in ("DOWN", "DEGRADED"):
                    conn.execute(
                        """
                        UPDATE incidents
                        SET resolved_at = ?, severity = 'RESOLVED'
                        WHERE monitor_id = ? AND resolved_at IS NULL
                        """,
                        (res["checked_at"], mid),
                    )

            conn.commit()
        finally:
            conn.close()

    return results
