from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

_DB_LOCK = threading.Lock()
_INITIALIZED_PATHS: set[str] = set()


def get_db_path() -> str:
    custom = os.getenv("PULSEWATCH_DB_PATH")
    if custom:
        return custom

    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        return os.path.join(tempfile.gettempdir(), "pulsewatch.db")

    local_path = Path.cwd() / "pulsewatch.db"
    try:
        local_path.parent.mkdir(parents=True, exist_ok=True)
        # Test writability without leaving junk
        if os.access(local_path.parent, os.W_OK):
            return str(local_path)
    except OSError:
        pass

    return os.path.join(tempfile.gettempdir(), "pulsewatch.db")


def get_connection() -> sqlite3.Connection:
    db_path = get_db_path()
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_db(force: bool = False) -> None:
    db_path = get_db_path()
    with _DB_LOCK:
        if not force and db_path in _INITIALIZED_PATHS and os.path.exists(db_path):
            return

        conn = get_connection()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE,
                    method TEXT NOT NULL DEFAULT 'GET',
                    interval_sec INTEGER NOT NULL DEFAULT 60,
                    latency_threshold_ms INTEGER NOT NULL DEFAULT 800,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    last_status_code INTEGER,
                    last_latency_ms REAL,
                    ssl_days_left INTEGER,
                    last_checked_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS check_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    monitor_id INTEGER NOT NULL,
                    checked_at TEXT NOT NULL,
                    status_code INTEGER,
                    latency_ms REAL NOT NULL,
                    ok INTEGER NOT NULL,
                    error_detail TEXT,
                    ssl_days_left INTEGER,
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_check_history_monitor_time
                    ON check_history(monitor_id, id DESC);

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    monitor_id INTEGER NOT NULL,
                    monitor_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    webhook_format TEXT NOT NULL DEFAULT 'discord',
                    webhook_payload_json TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS webhook_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    provider TEXT NOT NULL DEFAULT 'discord',
                    webhook_url TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                """
            )

            now = datetime.now(timezone.utc)
            row = conn.execute("SELECT COUNT(*) AS cnt FROM webhook_config").fetchone()
            if row["cnt"] == 0:
                conn.execute(
                    "INSERT INTO webhook_config (id, provider, webhook_url, enabled, updated_at) VALUES (1, 'discord', '', 0, ?)",
                    (_utc_iso(now),),
                )

            mon_count = conn.execute("SELECT COUNT(*) AS cnt FROM monitors").fetchone()["cnt"]
            if mon_count == 0:
                _seed_initial_data(conn, now)

            conn.commit()
            _INITIALIZED_PATHS.add(db_path)
        finally:
            conn.close()


def _seed_initial_data(conn: sqlite3.Connection, now: datetime) -> None:
    seeds = [
        {
            "name": "GitHub Status API",
            "url": "https://www.githubstatus.com/api/v2/status.json",
            "method": "GET",
            "interval_sec": 60,
            "threshold": 800,
            "status": "UP",
            "status_code": 200,
            "ssl_days": 74,
            "latencies": [112, 98, 105, 121, 94, 89, 103, 118, 95, 92, 108, 114, 97, 91, 104, 109, 96, 93, 101, 96],
            "ok_flags": [1] * 20,
        },
        {
            "name": "Python.org Portal",
            "url": "https://www.python.org",
            "method": "HEAD",
            "interval_sec": 60,
            "threshold": 900,
            "status": "UP",
            "status_code": 200,
            "ssl_days": 142,
            "latencies": [84, 79, 91, 76, 82, 88, 74, 80, 95, 77, 83, 81, 75, 86, 79, 82, 78, 84, 77, 81],
            "ok_flags": [1] * 20,
        },
        {
            "name": "Cloudflare DNS DoH",
            "url": "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
            "method": "GET",
            "interval_sec": 30,
            "threshold": 400,
            "status": "UP",
            "status_code": 200,
            "ssl_days": 88,
            "latencies": [34, 29, 31, 38, 27, 33, 30, 36, 28, 32, 35, 29, 31, 37, 28, 30, 33, 29, 31, 29],
            "ok_flags": [1] * 20,
        },
        {
            "name": "HTTPBin Status Probe",
            "url": "https://httpbin.org/status/200",
            "method": "GET",
            "interval_sec": 60,
            "threshold": 1500,
            "status": "UP",
            "status_code": 200,
            "ssl_days": 61,
            "latencies": [210, 245, 198, 260, 224, 215, 232, 249, 205, 218, 239, 221, 208, 255, 214, 227, 219, 233, 212, 224],
            "ok_flags": [1] * 20,
        },
        {
            "name": "Edge Payment Gateway (503)",
            "url": "https://httpbin.org/status/503",
            "method": "GET",
            "interval_sec": 60,
            "threshold": 600,
            "status": "DOWN",
            "status_code": 503,
            "ssl_days": 61,
            "latencies": [230, 241, 228, 252, 239, 245, 260, 248, 251, 268, 279, 285, 312, 340, 410, 495, 520, 488, 512, 504],
            "ok_flags": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
        },
    ]

    created_iso = _utc_iso(now - timedelta(hours=6))
    inserted_ids: dict[str, int] = {}

    for item in seeds:
        cur = conn.execute(
            """
            INSERT INTO monitors (
                name, url, method, interval_sec, latency_threshold_ms,
                is_active, status, last_status_code, last_latency_ms,
                ssl_days_left, last_checked_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
            """,
            (
                item["name"],
                item["url"],
                item["method"],
                item["interval_sec"],
                item["threshold"],
                item["status"],
                item["status_code"],
                float(item["latencies"][-1]),
                item["ssl_days"],
                _utc_iso(now - timedelta(minutes=1)),
                created_iso,
            ),
        )
        monitor_id = cur.lastrowid
        inserted_ids[item["name"]] = monitor_id

        for idx, (lat, ok_flag) in enumerate(zip(item["latencies"], item["ok_flags"])):
            ts = _utc_iso(now - timedelta(minutes=(20 - idx) * 3))
            code = 200 if ok_flag else 503
            err = None if ok_flag else "HTTP 503 Service Unavailable"
            conn.execute(
                """
                INSERT INTO check_history (
                    monitor_id, checked_at, status_code, latency_ms, ok, error_detail, ssl_days_left
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (monitor_id, ts, code, float(lat), ok_flag, err, item["ssl_days"]),
            )

    # Seed realistic incidents
    edge_id = inserted_ids["Edge Payment Gateway (503)"]
    github_id = inserted_ids["GitHub Status API"]

    active_payload = json.dumps(
        {
            "username": "PulseWatch NOC",
            "embeds": [
                {
                    "title": "[CRITICAL] Edge Payment Gateway (503) is DOWN",
                    "description": "HTTP 503 Service Unavailable (504.0 ms)",
                    "color": 16007990,
                    "fields": [
                        {"name": "Target", "value": "https://httpbin.org/status/503", "inline": True},
                        {"name": "HTTP Code", "value": "503", "inline": True},
                        {"name": "SSL Remaining", "value": "61d", "inline": True},
                    ],
                }
            ],
        },
        indent=2,
    )

    resolved_payload = json.dumps(
        {
            "username": "PulseWatch NOC",
            "embeds": [
                {
                    "title": "[RESOLVED] GitHub Status API recovered",
                    "description": "Latency normalized to 96.0 ms (HTTP 200)",
                    "color": 1096065,
                }
            ],
        },
        indent=2,
    )

    conn.execute(
        """
        INSERT INTO incidents (
            monitor_id, monitor_name, severity, title, detail,
            webhook_format, webhook_payload_json, delivered, created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
        """,
        (
            edge_id,
            "Edge Payment Gateway (503)",
            "CRITICAL",
            "HTTP 503 Service Unavailable",
            "Endpoint returned HTTP 503 across 4 consecutive telemetry probes.",
            "discord",
            active_payload,
            1,
            _utc_iso(now - timedelta(minutes=12)),
        ),
    )

    conn.execute(
        """
        INSERT INTO incidents (
            monitor_id, monitor_name, severity, title, detail,
            webhook_format, webhook_payload_json, delivered, created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            github_id,
            "GitHub Status API",
            "RESOLVED",
            "Transient Latency Spike (>800ms)",
            "Brief edge routing jitter resolved automatically after 2 check cycles.",
            "discord",
            resolved_payload,
            1,
            _utc_iso(now - timedelta(hours=3)),
            _utc_iso(now - timedelta(hours=2, minutes=52)),
        ),
    )


def reset_init_cache() -> None:
    with _DB_LOCK:
        _INITIALIZED_PATHS.clear()
