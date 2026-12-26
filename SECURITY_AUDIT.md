# Security audit

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

The baseline audit reproduced **CVE-2026-137940** on Pillow 13.0.0. The requirements listed Pillow directly and the installed ReportLab metadata also required it. [Pillow's advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) identifies an integer overflow in ImageMath operations through 13.0.0 and lists 13.1.0 as patched. [PyPI](https://pypi.org/project/pillow/) returned 13.0.0 as latest at the December 25 check. The report endpoint did not need image processing.

Commit `2128131` removed both dependencies, added a paginated text PDF renderer, and included it in the offline package. The candidate audit resolved 28 packages with no known vulnerabilities, no Pillow or ReportLab, and no scanner exceptions. Both hosted Python audits passed. The local strict PDF read verified 124 application names over three pages, including escaped delimiters, in an environment without either image dependency. Output uses Courier with WinAnsi encoding. Characters outside that repertoire become replacement question marks. HTML is the full Unicode option.

Production-mode checks cover credential expiry, rotation, revocation at the next active send, signed frame replay, HTTP body and rate limits, WebSocket capacity, and separation of analyst suggestions from operator approval. A local Caddy fixture returned 401 to anonymous HTTPS, 200 to a credentialed browser and a WSS snapshot. The fixture uses an isolated certificate. Operational key distribution, actual filesystem permissions, browser credential caching and immediate idle-session termination remain outside these tests. The receiver needs a deployment-specific receipt retention policy that preserves replay protection.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Hosted pytest passed 91 cases. The subsequent mandatory pip-audit failed on Pillow 13.0.0, CVE-2026-137940, with no fix version in the audit output. The checked package index still listed 13.0.0 as latest. Operational secret distribution and real deployment ACLs remain unverified.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

Dashboard pytest completed. The mandatory dependency audit failed for Pillow 13.0.0, CVE-2026-137940. Its report listed no fixed version. The latest published version seen in the package-index check was 13.0.0. Credential-file expiry, rotation and live-reader invalidation passed isolated tests. Production credential distribution still requires deployment evidence.


## Mission 90 candidate

A keyed listener receipt binds to the verified frame tag. Sender retries the same identity across authenticated connections. Operational rotation, expiration and active revocation gates remain open. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

Candidate browser proxy test returned anonymous HTTPS 401, authenticated reader 200 and a protected WSS snapshot. Reproduce with `python -m scripts.qa_proxy_auth <caddy> <openssl>`. Hosted dashboard dependency audit passed for its installed requirements. Automated signed-frame, replay, listener identity and reader/operator boundary regressions passed. Rotated process-environment credentials rejected old keys on new requests. SQLite storage errors returned bounded service errors in tested paths.

Credential expiry, production secret distribution, revocation of already-open sockets and production ingress rate limits have no acceptance evidence. WebSocket capacity and deadlines address distinct controls. No claim of protection against all resource exhaustion. Existing proxy evidence uses loopback and a fixture certificate.

### Earlier assessments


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
