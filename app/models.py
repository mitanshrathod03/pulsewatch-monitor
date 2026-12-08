from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


class MonitorCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    url: str = Field(..., min_length=10, max_length=512)
    method: Literal["GET", "HEAD"] = "GET"
    interval_sec: int = Field(default=60, ge=15, le=3600)
    latency_threshold_ms: int = Field(default=800, ge=50, le=15000)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = " ".join(v.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Monitor name must be at least 2 characters.")
        return cleaned


class MonitorUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=64)
    is_active: Optional[bool] = None
    interval_sec: Optional[int] = Field(default=None, ge=15, le=3600)
    latency_threshold_ms: Optional[int] = Field(default=None, ge=50, le=15000)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = " ".join(v.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Monitor name must be at least 2 characters.")
        return cleaned


class CheckPointOut(BaseModel):
    id: int
    monitor_id: int
    checked_at: str
    status_code: Optional[int] = None
    latency_ms: float
    ok: bool
    error_detail: Optional[str] = None
    ssl_days_left: Optional[int] = None


class MonitorOut(BaseModel):
    id: int
    name: str
    url: str
    method: str
    interval_sec: int
    latency_threshold_ms: int
    is_active: bool
    status: str
    last_status_code: Optional[int] = None
    last_latency_ms: Optional[float] = None
    ssl_days_left: Optional[int] = None
    last_checked_at: Optional[str] = None
    created_at: str
    uptime_pct: float
    history: list[CheckPointOut] = Field(default_factory=list)


class IncidentOut(BaseModel):
    id: int
    monitor_id: int
    monitor_name: str
    severity: str
    title: str
    detail: str
    webhook_format: str
    webhook_payload_json: str
    delivered: bool
    created_at: str
    resolved_at: Optional[str] = None


class WebhookConfigIn(BaseModel):
    provider: Literal["discord", "slack", "generic"] = "discord"
    webhook_url: str = Field(default="", max_length=512)
    enabled: bool = False


class WebhookConfigOut(BaseModel):
    provider: str
    webhook_url: str
    enabled: bool
    updated_at: str


class OverviewOut(BaseModel):
    system_status: str
    total_monitors: int
    active_monitors: int
    up_count: int
    degraded_count: int
    down_count: int
    global_uptime_pct: float
    mean_latency_ms: float
    active_incidents: int
    demo_mode: bool
    last_sweep_at: Optional[str] = None
