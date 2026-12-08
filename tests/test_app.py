from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.db import init_db, reset_init_cache
from app.main import app
from app.prober import build_webhook_payload, probe_single_endpoint
from app.security import probe_rate_limiter, rate_limiter, sanitize_csv_cell, validate_safe_https_url


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pulsewatch.db"
    monkeypatch.setenv("PULSEWATCH_DB_PATH", str(db_file))
    monkeypatch.setenv("DEMO_MODE", "false")
    reset_init_cache()
    rate_limiter.reset()
    probe_rate_limiter.reset()
    init_db(force=True)
    yield


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def test_dashboard_html_and_security_headers(client: TestClient):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "PulseWatch" in resp.text
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in resp.headers["content-security-policy"]


def test_api_health_and_cache_control(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["demo_mode"] is False
    assert resp.headers["cache-control"] == "no-store"


def test_preseeded_monitors_and_history(client: TestClient):
    resp = client.get("/api/monitors")
    assert resp.status_code == 200
    monitors = resp.json()
    assert len(monitors) == 5
    for m in monitors:
        assert len(m["history"]) == 20
        assert 0.0 <= m["uptime_pct"] <= 100.0


def test_overview_metrics(client: TestClient):
    resp = client.get("/api/overview")
    assert resp.status_code == 200
    ov = resp.json()
    assert ov["total_monitors"] == 5
    assert ov["up_count"] == 4
    assert ov["down_count"] == 1
    assert ov["system_status"] == "DEGRADED"
    assert ov["active_incidents"] >= 1


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com",
        "file:///etc/passwd",
        "https://user:pass@example.com",
        "https://localhost/health",
        "https://metadata.internal/latest",
        "https://printer.local/api",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/status",
        "https://192.168.1.1/",
        "https://100.64.0.5/cgnat",
        "https://[::1]/",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str):
    with pytest.raises(ValueError):
        validate_safe_https_url(bad_url, resolve_dns=False)


def test_ssrf_blocks_dns_resolving_to_private_ip(monkeypatch: pytest.MonkeyPatch):
    def fake_getaddrinfo(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="blocked internal/reserved IP"):
        validate_safe_https_url("https://rebind.attacker.example/hook", resolve_dns=True)


def test_create_update_delete_monitor(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "app.main.validate_safe_https_url", lambda u, resolve_dns=True: u
    )
    monkeypatch.setattr("app.main.run_probe_sweep", AsyncMock(return_value=[]))

    create_resp = client.post(
        "/api/monitors",
        json={
            "name": "Example Health",
            "url": "https://example.com/health",
            "method": "GET",
            "interval_sec": 45,
            "latency_threshold_ms": 500,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["name"] == "Example Health"
    mid = created["id"]

    # Duplicate URL -> 409
    dup_resp = client.post(
        "/api/monitors",
        json={"name": "Dup", "url": "https://example.com/health"},
    )
    assert dup_resp.status_code == 409

    # Update
    patch_resp = client.patch(
        f"/api/monitors/{mid}",
        json={"name": "Example Renamed", "latency_threshold_ms": 650},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["name"] == "Example Renamed"
    assert patch_resp.json()["latency_threshold_ms"] == 650

    # Delete
    del_resp = client.delete(f"/api/monitors/{mid}")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True


def test_prober_classifies_up_degraded_and_down(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.prober.validate_safe_https_url", lambda u, resolve_dns=True: u)
    monkeypatch.setattr("app.prober.check_ssl_expiry", AsyncMock(return_value=90))

    monitor = {
        "id": 1,
        "url": "https://example.com/ok",
        "method": "GET",
        "latency_threshold_ms": 500,
        "ssl_days_left": 90,
    }

    async def _run():
        # 1. UP
        ok_client = AsyncMock(spec=httpx.AsyncClient)
        ok_client.request = AsyncMock(return_value=httpx.Response(200))
        res_up = await probe_single_endpoint(monitor, ok_client)
        assert res_up["status"] == "UP"
        assert res_up["ok"] is True
        assert res_up["ssl_days_left"] == 90

        # 2. DEGRADED (latency > threshold)
        async def _slow_req(*_args, **_kwargs):
            await asyncio.sleep(0.02)
            return httpx.Response(200)

        slow_client = AsyncMock(spec=httpx.AsyncClient)
        slow_client.request = _slow_req
        slow_monitor = {**monitor, "latency_threshold_ms": 5}
        res_deg = await probe_single_endpoint(slow_monitor, slow_client)
        assert res_deg["status"] == "DEGRADED"
        assert res_deg["ok"] is True

        # 3. DOWN on 503
        down_client = AsyncMock(spec=httpx.AsyncClient)
        down_client.request = AsyncMock(return_value=httpx.Response(503))
        res_down = await probe_single_endpoint(monitor, down_client)
        assert res_down["status"] == "DOWN"
        assert res_down["ok"] is False
        assert res_down["status_code"] == 503

        # 4. DOWN on Timeout
        timeout_client = AsyncMock(spec=httpx.AsyncClient)
        timeout_client.request = AsyncMock(side_effect=httpx.ReadTimeout("timeout"))
        res_to = await probe_single_endpoint(monitor, timeout_client)
        assert res_to["status"] == "DOWN"
        assert "timed out" in res_to["error_detail"].lower()

    asyncio.run(_run())


def test_demo_mode_blocks_mutations_allows_probes(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setattr("app.main.run_probe_sweep", AsyncMock(return_value=[{"monitor_id": 1, "status": "UP"}]))

    r_create = client.post("/api/monitors", json={"name": "Blocked", "url": "https://example.com"})
    assert r_create.status_code == 403

    r_del = client.delete("/api/monitors/1")
    assert r_del.status_code == 403

    r_wh = client.put("/api/webhook", json={"provider": "discord", "webhook_url": "", "enabled": False})
    assert r_wh.status_code == 403

    r_sweep = client.post("/api/check-now")
    assert r_sweep.status_code == 200


def test_payload_size_cap_returns_413(client: TestClient):
    huge_name = "A" * 20000
    resp = client.post(
        "/api/monitors",
        json={"name": huge_name, "url": "https://example.com"},
    )
    assert resp.status_code == 413


def test_rate_limiter_returns_429(client: TestClient):
    rate_limiter.max_requests = 3
    for _ in range(3):
        assert client.get("/api/health").status_code == 200
    blocked = client.get("/api/health")
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_csv_export_and_formula_injection_sanitization(client: TestClient):
    assert sanitize_csv_cell("=cmd|'/C calc'!A0") == "'=cmd|'/C calc'!A0"
    assert sanitize_csv_cell(" =SUM(A1:A2)") == "' =SUM(A1:A2)"
    assert sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert sanitize_csv_cell("GitHub Status API") == "GitHub Status API"

    resp = client.get("/api/export?fmt=csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "GitHub Status API" in resp.text

    resp_json = client.get("/api/export?fmt=json")
    assert resp_json.status_code == 200
    assert len(resp_json.json()["monitors"]) == 5


def test_webhook_payload_formats():
    for fmt in ("discord", "slack", "generic"):
        payload = build_webhook_payload(
            fmt, "API", "https://example.com", "CRITICAL", "Down", "503", 503, 120.0, 45
        )
        assert isinstance(payload, dict)
        assert len(payload) > 0


def test_frontend_has_no_unsafe_innerhtml():
    js_path = Path(__file__).resolve().parent.parent / "app" / "static" / "app.js"
    js_text = js_path.read_text(encoding="utf-8")
    assert "innerHTML" not in js_text
    assert "outerHTML" not in js_text
    assert "document.write" not in js_text
