from __future__ import annotations

import ipaddress
import os
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Callable
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

MAX_BODY_BYTES = 16 * 1024  # 16 KB strict payload limit

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")

_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home")


def is_demo_mode() -> bool:
    return os.getenv("DEMO_MODE", "false").strip().lower() in ("true", "1", "yes")


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_NET or ip_obj in _BENCHMARK_NET or ip_obj in _THIS_NET:
            return False

    return True


def validate_safe_https_url(raw_url: str, *, resolve_dns: bool = True) -> str:
    """Validate that a target or webhook URL is public HTTPS and free of SSRF vectors."""
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")

    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only https:// URLs are permitted.")

    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("URL must include a valid hostname.")

    if hostname == "localhost" or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise ValueError("Internal or localhost hostnames are blocked.")

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("Invalid URL port.") from exc

    if not (1 <= port <= 65535):
        raise ValueError("Port out of valid range.")

    # Check literal IP first
    try:
        literal_ip = ipaddress.ip_address(hostname)
        if not _is_public_ip(literal_ip):
            raise ValueError(f"Blocked non-public IP address: {hostname}")
        return url
    except ValueError as exc:
        if "Blocked non-public IP" in str(exc):
            raise

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"DNS resolution failed for {hostname}.") from exc

        if not addr_infos:
            raise ValueError(f"No DNS records found for {hostname}.")

        for info in addr_infos:
            sockaddr = info[4]
            ip_str = sockaddr[0].split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise ValueError(f"Invalid resolved IP for {hostname}.") from exc
            if not _is_public_ip(ip_obj):
                raise ValueError(f"Target {hostname} resolves to a blocked internal/reserved IP.")

    return url


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV/spreadsheet formula injection characters."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[client_ip]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter(max_requests=90, window_seconds=60)
probe_rate_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SecurityMiddleware(BaseHTTPMiddleware):
    """Enforce payload size caps, rate limits, and strict security headers."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # 1. Payload size cap (HTTP 413)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return Response(
                        content='{"detail":"Payload exceeds 16KB limit."}',
                        status_code=413,
                        media_type="application/json",
                    )
            except ValueError:
                return Response(
                    content='{"detail":"Invalid Content-Length header."}',
                    status_code=400,
                    media_type="application/json",
                )

        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > MAX_BODY_BYTES:
                return Response(
                    content='{"detail":"Payload exceeds 16KB limit."}',
                    status_code=413,
                    media_type="application/json",
                )

        # 2. Per-IP rate limiting on /api/*
        if request.url.path.startswith("/api/"):
            client_ip = get_client_ip(request)
            allowed, retry_after = rate_limiter.check(client_ip)
            if not allowed:
                return Response(
                    content='{"detail":"Rate limit exceeded. Slow down."}',
                    status_code=429,
                    media_type="application/json",
                    headers={"Retry-After": str(retry_after)},
                )

        response = await call_next(request)

        # 3. Security headers
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        return response


def require_non_demo() -> None:
    if is_demo_mode():
        raise HTTPException(
            status_code=403,
            detail="Read-only public demo mode: mutating monitors or firing external webhooks is disabled.",
        )
