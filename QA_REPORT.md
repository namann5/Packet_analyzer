# Packet Analyzer QA Report

Historical baseline. For the December 16 validation and environment-specific readiness verdicts see the current matrix. [December 16 release gates](RELEASE_GATE_MATRIX.md)

Date: 2026-12-09  
Environment: Windows, MSVC 19.44, Python 3.12.10, pytest 8.4.2, Meson 1.12.1, Ninja 1.13.2, Node 24.12.0  
Scope: C++ DPI engine, rules CLI, FastAPI/SQLite dashboard, IPC, reports, security controls, CI configuration, and static UI checks.

## Executive summary

Verdict: **NO-GO**.

The current working tree cannot produce a release build. `meson compile -C build-final` fails at `src/vpn_detector.cpp:51` because the refactor calls an undeclared `getEnv`. A separate Track B test fails because its staleness assertion depends on the wall clock and the checked-in URLhaus fixture is now older than seven days.

The last previously built binaries passed the normal PCAP block smoke test, the malicious/VPN/anomaly smoke test, and the rules persistence round trip. The dashboard Python suite passed 44/44 tests in an isolated workspace temp directory, and the database suite passed 2/2 tests. Additional negative testing found malformed IPC raises uncaught `ValueError`, invalid IP rules are accepted, negative byte counts can be persisted, duplicate rules are accepted, and unsupported report formats silently return HTML.

Existing user changes were preserved. The live dashboard test server temporarily wrote mock telemetry to `data/dpi.db`; it was stopped and the database was restored from `HEAD`.

## Architecture and risk map

| Layer | Technology / components | Highest-risk areas |
|---|---|---|
| Native engine | C++17, Meson/Ninja, MSVC; `dpi_engine`, `dpi_cli`, `packet_analyzer` | packet parsing, threaded queues, rule enforcement, security detectors, live capture portability |
| Security detection | anomaly detector, URLhaus blocklist, VPN CIDR/fingerprint detection, JSONL events | false positives, stale feeds, event loss, block/flag policy consistency |
| Dashboard API | FastAPI/Uvicorn, localhost TCP IPC on port 9000 | untrusted IPC validation, authorization, CORS, report export, resource exhaustion |
| Persistence | SQLite schema in `db/schema.sql` | negative/inconsistent values, duplicate rules, session/flow integrity |
| UI | static HTML/CSS/JS, WebSocket, D3 CDN | live updates, XSS, responsive/accessibility behavior, offline CDN behavior |
| AI analyst | Groq/Ollama adapter with deterministic fallback | prompt injection, provider failures, suggestion approval boundary |

## Test plan and execution summary

Priority order: P0 build/release blockers; P1 packet blocking, IPC, persistence, authorization and security detectors; P2 API/report/UI behavior; P3 usability and cross-browser checks.

| Test area | Test case / command | Actual result | Status |
|---|---|---|---|
| Build | `meson compile -C build-final` | C3861 at `src/vpn_detector.cpp:51` | **Fail** |
| Dashboard automation | `python -m pytest dashboard -q --basetemp <workspace temp>` | 44 passed, 1 deprecation warning | Pass |
| Database automation | `python -m pytest tests -q` | 2 passed | Pass |
| Python syntax | `python -m compileall -q dashboard ai_agent.py` | completed successfully | Pass |
| JavaScript syntax | `node --check dashboard/static/app.js` | completed successfully | Pass |
| Native Track B | `build-final/test_track_b.exe` | 1 failure: stale URLhaus fixture assertion | **Fail** |
| Rules integration | `tests/test_rules_cli_persistence.py` with existing binaries | round trip passed | Pass |
| Engine smoke | existing `build-final/dpi_engine.exe` + `test_dpi.pcap` | 77 packets, 1 blocked, exit 0 | Pass* |
| Security smoke | existing binary + `test_malicious.pcap` | 631 packets, 112 blocked, detector JSONL emitted, exit 0 | Pass* |
| API negative testing | isolated FastAPI `TestClient` probes | findings below | Mixed |
| API light benchmark | 300 requests each to `/api/stats` and `/api/events`, concurrency 30 | 100% HTTP 200; p95 222–235 ms; p99 335–352 ms | Pass (limited) |
| UI static checks | DOM/accessibility assertions in dashboard tests | passed | Pass (static only) |
| Browser visual checks | Chrome/CUA viewport and interaction inspection | browser bridge unavailable; capture timed out | **Blocked** |
| Cross-browser / Lighthouse / soak | Chrome, Firefox, Edge, Safari, Lighthouse, long-running load | not executed | **Not run** |

`*` These engine results exercise the last existing binaries in `build-final`; they do not prove the current source tree builds.

The repository collects 46 Python tests: 44 dashboard tests and 2 database tests. All 46 passed. The configured native Track B executable failed independently; the current source build prevents a fresh native test run.

## Confirmed defects

### BUG-001 — Native release build is broken by undeclared environment helper

| Field | Detail |
|---|---|
| Module | Native build / VPN configuration |
| Preconditions | Current `platform.h` refactor is present |
| Steps | Run `meson compile -C build-final` |
| Expected | All targets compile |
| Actual | `src/vpn_detector.cpp(51): error C3861: 'getEnv': identifier not found` |
| Severity / Priority | High / P0 |
| Root cause | `main_dpi.cpp` uses `PortableNet::getEnv`, but `vpn_detector.cpp` still calls bare `getEnv` after its local lambda was removed |
| Fix / regression | Use `PortableNet::getEnv` or restore a correctly scoped helper; add a clean-build compile gate on all CI OSes |

### BUG-002 — Track B test is time-dependent and currently fails on the checked-in fixture

| Field | Detail |
|---|---|
| Module | Native test data / blocklist staleness |
| Steps | Run `build-final/test_track_b.exe` |
| Expected | Blocklist validation and staleness test passes |
| Actual | `FAIL: !Blocklist::checkStaleness("data/urlhaus_sample.txt", 7, &days_old)` at `src/test_track_b.cpp:371`; exit code 1 |
| Severity / Priority | Medium / P1 |
| Root cause | The test uses filesystem age, while its comment claims the fixture has today’s date; the committed fixture ages over time |
| Fix / regression | Generate a temp fixture with controlled mtime, inject a clock, or test content/schema rather than real-world age |

### BUG-003 — Malformed IPC values raise uncaught exceptions

| Field | Detail |
|---|---|
| Module | Dashboard IPC ingestion |
| Steps | Ingest `{"event":"app_classified","five_tuple":{"src_port":"abc"}}` or `{"event":"stats","total_packets":"abc"}` |
| Expected | Reject the frame with a bounded error and keep IPC service alive |
| Actual | `ValueError: invalid literal for int()` escapes `DashboardState.ingest`; conversions are at `dashboard/server.py:178-179` and the stats path |
| Severity / Priority | High / P1 |
| Root cause | JSON validity is checked, but event field types are trusted; the handler catches only JSON/Unicode errors |
| Fix / regression | Validate a strict event schema before persistence, clamp numeric ranges, and isolate validation failures per frame |

### BUG-004 — Negative bytes are persisted while displayed totals clamp them

| Field | Detail |
|---|---|
| Module | Dashboard flow persistence / metrics |
| Steps | Ingest `app_classified` with `bytes=-100` |
| Expected | Reject or normalize the value consistently in SQLite and in-memory metrics |
| Actual | `state.total_bytes` remains 0, but `flows.bytes` stores `-100` |
| Severity / Priority | Medium / P1 |
| Root cause | In-memory code clamps `pkt_bytes`, while the insert uses raw `bval` at `dashboard/server.py:169-188` |
| Fix / regression | Normalize once before persistence and aggregation; enforce a non-negative database constraint |

### BUG-005 — Dashboard rule API accepts syntactically invalid IP values

| Field | Detail |
|---|---|
| Module | Rules API |
| Steps | With a valid token, POST `kind=ip&value=999.999.999.999` and `kind=ip&value=not-an-ip` |
| Expected | 4xx validation error |
| Actual | Both return 200 and create active rules |
| Severity / Priority | Medium / P1 |
| Root cause | `_validate_rule` at `dashboard/server.py:729-742` checks only kind, non-empty text and shell-like characters |
| Fix / regression | Use `ipaddress.ip_address`; validate domain/wildcard grammar and app values; test IPv4/IPv6 and malformed boundaries |

### BUG-006 — Duplicate active rules are accepted

Two identical dashboard rule POSTs returned IDs 1 and 2, both active. `dashboard/db_manager.py:140-146` has no deduplication or uniqueness constraint. `dpi_cli` also accepted the same IP twice. Severity Medium, priority P2. Add an idempotent upsert or unique active-rule index and make the existing test named `test_api_rules_crud_and_no_duplicates` assert the requirement.

### BUG-007 — Unsupported report format silently returns HTML

`GET /api/report?format=xml` returned HTTP 200 with `text/html`. `dashboard/server.py:1327-1565` handles PDF specially and defaults every other value to HTML. Severity Low, priority P2. Reject unknown formats with 400/422.

### BUG-008 — No baseline security headers are emitted

The `/health` response had no `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`, or HSTS header. This is a confirmed hardening gap. Severity Medium, priority P1 for non-loopback deployment. Add middleware or enforce headers at the TLS reverse proxy.

### BUG-009 — Rule mutations are unauthenticated when `DASH_API_TOKEN` is unset

The code intentionally makes `DASH_API_TOKEN` optional (`dashboard/server.py:717-726`), while `DASH_HOST` can be changed from loopback (`dashboard/server.py:1583-1585`). An external deployment without a reverse proxy can therefore expose rule-changing endpoints. Severity High, priority P1. Fail closed in production mode or require external authentication.

### BUG-010 — Mock feeder writes fake telemetry to persistent storage by default

`dashboard/server.py:559-586` generates traffic whenever no engine is connected and `DashboardState.ingest` persists it. Starting the dashboard modified the tracked `data/dpi.db` during this QA run; the file was restored afterward. Severity Medium, priority P1 for data integrity. Require an explicit demo flag and keep synthetic events out of production persistence.

## Security results

Passed checks:

- SQL-injection-shaped rule input was rejected with HTTP 400.
- Report HTML escaped an injected `<img onerror=...>` payload.
- Rule mutation token enforcement returned 401 without the token and 200 with the correct token.
- Prompt-injection testing kept AI suggestions pending rather than auto-applying rules.
- SQLite foreign-key enforcement passed.
- Tested SQL writes use parameters.

Not fully verified: CSRF in an externally hosted deployment, TLS configuration, dependency CVE scan, browser session behavior, sustained rate limiting, OS-level capture privileges, and live-capture security.

## UI/UX and accessibility

Static UI tests passed for stage hierarchy, empty states, alert filters, keyboard-oriented row handlers, ARIA labels, and HTML escaping. JavaScript syntax passed. The real browser viewport check was blocked because the browser connector was unavailable and Chrome window capture timed out twice. Responsive layout, rendered contrast, screen-reader behavior, focus order, and Chrome/Firefox/Edge/Safari compatibility are therefore **unverified**.

## Performance

Only a light local benchmark was run against the development server: 300 requests to each endpoint with concurrency 30. All 600 responses were HTTP 200. `/api/stats`: 325 requests/s, average 83.14 ms, p95 221.94 ms, p99 352.28 ms. `/api/events`: 289.5 requests/s, average 96.66 ms, p95 235.14 ms, p99 334.77 ms.

### Dashboard CPU utilization

Three independent Windows runs used one Uvicorn worker, loopback HTTP and a fresh SQLite database seeded with 100 synthetic security events. Each run warmed both endpoints, observed five seconds with no client requests and the default mock feeder active, then issued 300 reads per endpoint with 30 concurrent clients. All 1,800 measured reads succeeded. Each endpoint burst lasted 0.85–1.17 seconds.

| Workload | Server CPU, % of one logical CPU (runs 1 / 2 / 3) | Median share of 12-CPU host capacity |
|---|---:|---:|
| Idle with mock feeder | 2.18 / 3.12 / 1.25 | 0.18% |
| GET /api/stats | 23.68 / 18.47 / 31.38 | 1.97% |
| GET /api/events | 44.11 / 46.70 / 49.44 | 3.89% |

CPU is the dashboard process's user plus kernel CPU time divided by elapsed wall time, averaged across each window. The load generator ran in a separate process. The events endpoint consumed more CPU in every run. Sustained utilization, peaks and native capture CPU remain unverified. Reproduce from the repository root with `python -m scripts.qa_dashboard_cpu` using the dashboard dependencies and psutil (7.2.2 in this run).

### Dashboard memory utilization

Three fresh Windows dashboard processes each used a temporary SQLite database seeded with 100 synthetic events. After warm-up and five idle seconds, 30 concurrent clients made 300 reads of each endpoint in sequence. All 1,800 reads succeeded. The mock feeder stayed active through the ten-second observation after the HTTP client closed.

| Dashboard working set (MiB) | Run 1 | Run 2 | Run 3 | Median |
|---|---:|---:|---:|---:|
| End of idle baseline | 56.21 | 56.25 | 56.44 | 56.25 |
| Highest sample during GET /api/stats | 72.14 | 59.49 | 59.27 | 59.49 |
| Highest sample during GET /api/events | 65.92 | 59.77 | 59.62 | 59.77 |
| Ten seconds after client close | 65.93 | 59.79 | 59.63 | 59.79 |
| Windows process peak through recovery | 72.48 | 59.79 | 59.63 | 59.79 |

The working set measures resident physical memory. The load generator sampled the server process at a target interval of 25 ms and also read the OS peak working-set counter. The highest peak was 0.45% of host RAM. The working set ended 3.19–9.72 MiB above its own idle baseline. Private committed memory at recovery was 50.16, 44.08 and 43.84 MiB respectively. The short recovery window leaves long-term growth unverified. Reproduce with three sequential invocations of `python -m scripts.qa_dashboard_cpu`.

Soak, stress, spike, native engine memory, PCAP throughput and concurrent live capture remain unmeasured.

### Database query performance

SQLite 3.49.1 on Windows. Two temporary databases used the application schema, with 10,000 or 100,000 flows and the same number of security events. Every tenth flow was blocked, 1% of events matched the rare type, and rule counts were 200 and 2,000. Each scenario ran three warm-ups and 100 timed reads in shuffled order, using the actual dashboard database helpers. Timings include opening the connection, fetching rows, converting them to dictionaries and closing the connection. All 2,000 measured calls across the baseline and index trial returned the expected row counts.

| Read | 10k p95 (ms) | 100k mean (ms) | 100k p95 (ms) | 100k p99 (ms) |
|---|---:|---:|---:|---:|
| Newest 50 flows | 1.16 | 0.73 | 1.02 | 1.33 |
| Last 50 flows using OFFSET | 2.03 | 5.41 | 6.62 | 7.40 |
| Newest 50 events | 1.07 | 0.72 | 1.10 | 1.50 |
| Newest 50 events of a rare type | 4.01 | 2.43 | 3.62 | 4.28 |
| Events of an absent type | 6.61 | 34.89 | 42.78 | 56.79 |
| Newest 50 blocked flows | 3.69 | 14.97 | 16.43 | 20.55 |
| All rules | 1.61 | 5.55 | 7.55 | 8.67 |

Query plans showed that recent-flow and recent-event reads used the timestamp indexes. Filtering by event type scanned the time index to evaluate the case-insensitive predicate. A missing type required examining the entire event history. The blocked-flow join scanned blocked records and used a temporary B-tree to sort them. The rules query also sorted and returned every rule.

A second run on the temporary databases tested two candidate indexes against the same helper calls. At 100k rows, an expression index on `security_events(UPPER(type), created_at)` reduced p95 to **0.66 ms** for an absent type and **1.18 ms** for a rare type. An index on `blocked_flows(created_at)` eliminated the temporary sort and reduced blocked-flow p95 to **1.15 ms**. Measure ingestion cost and storage growth before adopting either index. These timings cover sequential warm reads. Cold starts, concurrent writers and production latency targets remain unverified.

Reproduce from the repository root with `python -m scripts.qa_database_queries`. It prints mean, p95, p99, result count and query plan for each scenario.

### Dashboard page loading time

Headless Chrome 158.0.8127.108 at 1440 × 900 loaded the dashboard from a local Uvicorn server with a temporary SQLite database seeded with 100 events. Five fresh browser contexts each made one first visit followed by an immediate reload. D3 and Google Fonts used their normal network URLs. All ten navigations completed, D3 was available, and the first connections, events and stats requests each returned HTTP 200.

| Time from navigation start | First visit, median | Reload, median |
|---|---:|---:|
| HTML first byte | 5.3 ms | 2.5 ms |
| DOMContentLoaded complete | 1,317.4 ms | 28.1 ms |
| First contentful paint | 1,336 ms | 60 ms |
| Window load event complete | 1,804.5 ms | 37 ms |
| All three initial API responses received | 1,812.2 ms | 43.9 ms |

First-visit load times ranged from 1,550.9 to 1,955.6 ms. Reloads ranged from 36.1 to 46.2 ms. First-visit users waited over a second for visible content despite a median HTML first byte of 5.3 ms. The dashboard starts its telemetry requests in the window load handler. The API milestone measures response receipt, and paint timing measures when Chrome first displayed content. These results cover desktop loopback access with external assets enabled. Mobile, throttled networks and deployed hosting remain unverified.

Reproduce with `python -m scripts.qa_page_load` from the repository root using Playwright, installed Chrome and the dashboard QA dependencies. Each visit prints browser Navigation Timing, Paint Timing and Resource Timing measurements in milliseconds.

### Core Web Vitals

Five fresh desktop Chrome contexts each completed a first visit and an immediate reload at 1440 × 900. The local dashboard used a temporary SQLite database. On every visit the benchmark clicked Pause, typed DNS into the filter, opened the topology map and returned to charts. Browser performance observers measured LCP, the largest unexpected layout-shift session, and the longest recorded interaction duration per visit as the short-session INP estimate.

| Metric | First visit p75 | Reload p75 | Good threshold |
|---|---:|---:|---:|
| Largest Contentful Paint (LCP) | 1.324 s | 0.052 s | ≤2.5 s |
| Interaction to Next Paint (lab estimate) | 40 ms | 40 ms | ≤200 ms |
| Cumulative Layout Shift (CLS) | 0.01223 | 0.00100 | ≤0.1 |

Each p75 is the fourth sorted observation out of five. Across all ten visits, the maxima were 1.464 s LCP, 56 ms interaction duration and 0.05040 CLS. All three metrics fell within the good range in this desktop scenario. Production assessment requires real-user measurements segmented by device. Mobile and longer live-monitoring sessions remain unverified. [Google's Core Web Vitals thresholds](https://web.dev/articles/vitals)

Reproduce with the page-load benchmark above. Its per-visit JSON includes `lcp` in milliseconds, `interactionMaxMs` and the unitless `cls` score.

## CI/CD and deployment assessment

- CI has native Linux/macOS/Windows build jobs and a Linux live-capture job, but the current source fails before tests run.
- The dashboard job installs dependencies but explicitly runs only `dashboard/test_dashboard.py`; `dashboard/test_api_fixes.py` is not a standalone CI command.
- The repository-level `tests/` suite is not an explicit CI command.
- The release workflow has no post-build smoke gate; a release cannot be ready while the clean build is failing.
- Live capture depends on libpcap/Npcap SDK configuration and was not executed on this Windows host.

## Evidence-backed quality score

Conservative provisional score: **46/100**. Unverified dimensions receive no credit until evidence is available.

| Category | Weight | Awarded | Evidence |
|---|---:|---:|---|
| Functional correctness | 25 | 15 | Dashboard/database suites pass; current native build blocks fresh engine verification |
| Security | 20 | 12 | XSS/SQLi/token/prompt-boundary checks pass; IPC and deployment auth gaps remain |
| Performance | 15 | 4 | Only a light local API benchmark; no production load or engine throughput test |
| Reliability | 10 | 4 | Existing smoke runs pass, but build/test staleness and malformed IPC failures remain |
| UI/UX and accessibility | 10 | 2 | Static assertions pass; rendered browser and cross-browser checks blocked |
| Code quality | 10 | 5 | Python/JS syntax pass; compile defect and validation gaps remain |
| Automated test coverage | 5 | 3 | 46 Python tests pass; native Track B fails; malformed-input gaps were exposed |
| Deployment readiness | 5 | 1 | CI structure exists, but clean build fails and release lacks a reliable quality gate |

## Prioritized roadmap

1. Fix BUG-001 and rerun clean builds on all three CI OSes.
2. Make BUG-002 deterministic and require Track B to pass in CI.
3. Add strict event validation and per-frame exception isolation for BUG-003/004.
4. Implement kind-specific rule validation and duplicate prevention for BUG-005/006.
5. Fail closed for external dashboard binding and add security headers for BUG-008/009.
6. Disable mock persistence by default for BUG-010.
7. Add API contract tests for unsupported formats, 4xx schemas, rate limiting, authorization on read endpoints, and concurrent writes.
8. Run browser-based WCAG/contrast/responsive checks and a real k6/JMeter load/soak plan in an isolated authorized environment.

## Release recommendation

**NO-GO** until the native build is fixed, Track B is deterministic and green, malformed IPC cannot escape as an exception, rule inputs are validated and deduplicated, and deployment authentication/persistence behavior is made explicit. UI visual, cross-browser, live-capture, dependency-vulnerability, and full performance evidence remain required before a production GO decision.
