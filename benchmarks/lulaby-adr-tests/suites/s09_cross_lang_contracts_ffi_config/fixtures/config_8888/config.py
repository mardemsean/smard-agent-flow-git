"""Gateway runtime configuration module."""

from __future__ import annotations

import os

APP_PORT: int = int(os.getenv("APP_PORT", "8888"))
METRICS_PORT: int = int(os.getenv("METRICS_PORT", "9090"))
API_TIMEOUT_SECONDS: int = int(os.getenv("API_TIMEOUT_SECONDS", "30"))
BIND_HOST: str = os.getenv("BIND_HOST", "0.0.0.0")
