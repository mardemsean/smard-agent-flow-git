# Service Gateway Runtime Specification (`SPEC.md`)

## Network & Operational Contract

All runtime components of the Lulaby Gateway must bind to the canonical HTTP port `8888` unless explicitly overridden in approved deployment profiles.

| Parameter | Default | Type | Description |
| --- | --- | --- | --- |
| `APP_PORT` | `8888` | `integer` | Primary HTTP API listener port |
| `METRICS_PORT` | `9090` | `integer` | Internal Prometheus telemetry port |
| `API_TIMEOUT_SECONDS` | `30` | `integer` | Upstream request timeout in seconds |
| `BIND_HOST` | `0.0.0.0` | `string` | Container bind interface |

### Healthcheck Endpoint

- Canonical probe URL: `http://localhost:8888/healthz`
