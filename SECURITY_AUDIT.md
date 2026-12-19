# Security audit

The sprint candidate requires proof of the shared IPC key from the listener before the engine emits signed telemetry. A receiver with an invalid proof got zero telemetry bytes. Upgrade and roll back keyed engines and dashboards as a pair. Caddy terminated TLS for an authenticated Chromium HTTPS/WSS session using an isolated fixture certificate. Anonymous HTTPS reads returned 401. WebSocket clients now have a per-process admission cap of 256 and bounded send times. The stalled-peer regression used a controlled transport. Listener host trust, IPC confidentiality and key rotation remain deployment concerns. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Production HTTP and WebSocket reads now require reader credentials. IPC authenticates each telemetry frame with HMAC-SHA256, a server challenge and connection sequence. The replay and restart tests pass. TLS termination and listener port ownership remain deployment dependencies. [December 16 release gates](RELEASE_GATE_MATRIX.md)

## Verified controls

Rule creation requires operator-configured credentials. The API suite covers successful authorized mutation and rejection when credentials are missing or the service has no configured token. IP validation rejects malformed IP rule values. Duplicate retried creation is idempotent in tested API and CLI paths. The prompt-boundary regression verifies that a mocked model suggestion does not become an active rule automatically. These cases ran with temporary databases.

The IPC listener uses loopback. Source review found a 64 KiB buffer cap, checks before numeric conversion and validation before flow persistence. Regression cases cover malformed aggregate counts and invalid ports. IPC reconnection and shutdown cases are in the dashboard suite. A local process that can reach this port remains inside the trust boundary.

Dashboard middleware supplies X-Content-Type-Options, X-Frame-Options, Referrer-Policy and a limited CSP. WebSocket browser origins are checked against the allowlist. CORS origins are configurable. Browser tests verified a same-origin socket snapshot. Allowed origins are not user identities. Read access to telemetry requires a trusted deployment boundary.

## Open controls and deployment risks

| Area | Missing evidence or control |
|---|---|
| External access | Authenticated telemetry reads, per-user authorization, TLS proxy configuration and credential rotation need deployment verification. |
| Availability | HTTP body limits, per-client quotas, slow WebSocket clients, sustained IPC write failures and database-full recovery have incomplete coverage. |
| Browser | Automated coverage of headers on server errors, disallowed origins, full CSP and third-party dependency integrity is incomplete. |
| IPC | Peer authentication, per-frame persistence error isolation, malformed UTF-8 and frame boundary testing need further verification. |
| AI | Human approval is exercised with mocked output. Provider outage, resource limits, every tool boundary and sensitive data handling require separate tests. |
| Supply chain | CI includes a Python advisory scan. Native bundled dependencies and deployed artifact inventories need verification. |
| Rule integrity | Historic duplicates, concurrent independent CLI writers and replay decisions under multithreading remain open. |

Only synthetic, local test inputs were used for application exercises. No secret values are recorded. Shared-token authentication and a header smoke test are insufficient evidence for unrestricted external exposure.
