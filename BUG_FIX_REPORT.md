# Packet Analyzer defect verification

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

| Change | Observable verification | Residual limitation |
|---|---|---|
| Replace ReportLab and Pillow with a text PDF renderer | Empty and populated report tests, multi-page extraction, escaped delimiters, clean dependency audit | WinAnsi text repertoire |
| Run SQLite event reads on a worker and encode a snapshot once per WebSocket broadcast | Authenticated multi-client timing, slow-reader removal and active credential tests | Server and generator share hardware |
| Bound durable staging by both 16,384 entries and 16 MiB of framed payload | Burst counters distinguish staging and persistence failure. Endurance now fails on any rejected offer | RAM offers become durable only after SQLite commit |
| Refuse edits to corrupt rule files, validate whole IDs and ports, check failed saves | Trigger-induced rollback preserves the old SQLite row. Invalid edits leave the JSON file unchanged | JSON file replacement is not a crash-atomic transaction |
| Guard negative tracker indices, restore explicit VPN option precedence, validate numeric options | Native lifecycle, flag parsing and policy tests | Synthetic traffic only |
| Close failed simulator sockets, expose chart values, wrap mobile messages | Simulator fault tests and three browser engines. Chrome snapshots at 390, 768 and 1,440 px | No live screen-reader transcript |

The first hosted endurance run on `2128131` returned success despite 8,441 rejections. The revised check records the drain result before failing on any rejection. The first run did not distinguish storage from staging, so a specific cause for each old rejection cannot be established.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

The Linux live-capture verifier passed with separate streams. Atomic batch rollback, receipt replay and retention checks passed. The dependency finding and p95 failure remain open.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

14 of 16 jobs passed. Three browser engines, six platform/build configurations, sanitizer jobs and Windows clean-host rollback passed. Live capture failed when the verifier decoded mixed native output as UTF-8. Commit 10365e1 separates stream capture and parses ASCII decision and counter fields as bytes. Its hosted execution must be verified separately.


## Mission 90 candidate

DET-02 and REC-02 passed their local regressions. IPC-01 now verifies durable receipts for flow and alert events while a keyed producer remains alive. Crash durability remains open. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

| Finding | Severity / priority | Reproduction and evidence | Root cause and outcome |
|---|---|---|---|
| ADV-01 Dashboard rule write stalls unrelated reads | High / P1 | PERF-01, five controlled trials before and after | SQLite persistence ran on the async request thread. dashboard/server.py now awaits off-thread storage work. Stats completed during the simulated lock in all five candidate trials. |
| ADV-02 Concurrent engine connections share session state | High / P1 | dashboard/test_telemetry_sessions.py, two simultaneous signed streams with distinct event IDs | Session ownership was global. dashboard/server.py now uses per-connection session IDs. Both 32-event streams persisted in order under their respective session IDs. |
| ADV-03 Telemetry loss under saturation and interruption | High / P1 | IPC-01, accepted marker missing at deadline | Bounded best-effort queue, no durable storage acknowledgement. src/ipc_emitter.cpp checks the complete send length. Delivery guarantee remains open. Define retention, acknowledgement and failure semantics before deciding whether a durable spool is required. |
| ADV-04 Fragment continuation receives invented UDP ports | High / P1 | DET-02, build-final/advanced-detectors.json | src/packet_parser.cpp dispatches on protocol without testing the IPv4 fragment offset. Adopt explicit fragment handling and assert continuation payload cannot supply transport fields. Open. |
| ADV-05 Telemetry recovery before offline engine exits is intermittent | High / P1 | REC-01, same fixture, two of three repeats failed | Dashboard restart succeeded in one run; exact timing cause unresolved. Regress recovery with controlled remaining traffic and a receiver-side sequence watermark. |
| ADV-06 High concurrent API tail | High / P1 | PERF-02 | The lock isolation fix addresses a specific blocking path. Root cause of multi-second 200-client tails is unverified. Instrument request admission, handler duration and client waiting separately. |

Baseline BUG-001 through BUG-010 retain their earlier regression records below.

**ADV-07, Medium / P2.** Killing an actively connected test engine raised an unhandled ConnectionResetError at dashboard/server.py:568 during writer.wait_closed(). The listener continued accepting sessions. The outer cleanup awaits an already-reset socket outside its disconnect exception handler. Handle expected transport reset during closure and regress abrupt native termination with an assertion on unhandled loop exceptions. Evidence: build-final/advanced-abrupt-engine.err.

### Earlier assessments


The fresh regression found a flaky M5 fixture: random application choices could omit the Google row required by its report assertion. Explicit labeled Google and DNS records now exercise that assertion reproducibly. [December 16 release gates](RELEASE_GATE_MATRIX.md)

Windows working tree, December 10, 2026. The baseline cases and severity assignments are in QA_REPORT.md. The following results apply to fresh fixtures.

| ID | Cause and change | Regression evidence |
|---|---|---|
| 001 | The engine entry point used an unqualified environment helper. src/main_dpi.cpp now calls the platform helper by its qualified name. | Windows MSVC Debug and Release build, engine_smoke in each. |
| 002 | The URLhaus fixture carried a dated header that took precedence over its modification time. src/test_track_b.cpp creates an isolated headerless fixture and controls its age. | track_b_unit_tests checks fresh and stale dates in both builds. |
| 003 | IPC conversion assumed numeric counters and valid nested objects. dashboard/server.py checks bounded integer counters, ports, rate and tuple shape before updating state. | test_ingest_invalid_fields_and_byte_consistency and existing IPC regressions pass. |
| 004 | SQLite insertion used a different byte conversion than the in-memory counter. Normalize the byte count before persistence. | A negative byte value yields zero in the stored flow and aggregate. Historical records were outside the test. |
| 005 | Rule kind validation accepted malformed IP text. The rule API checks IP syntax before storage. | test_invalid_ip verifies 400. |
| 006 | Retrying creation inserted another active rule. dashboard/db_manager.py serializes lookup and insertion. src/rules_store.cpp checks active matches. | API retry produces one active rule. tests/test_rules_cli_persistence.py also retries an identical rule. Concurrent CLI processes and legacy duplicates remain open. |
| 007 | Report dispatch fell back to HTML for unrecognized formats. dashboard/server.py restricts the format parameter. | XML returns 422. HTML and PDF tests pass. |
| 008 | Dashboard responses omitted baseline headers. Middleware sets nosniff, referrer, framing and CSP directives. | test_response_headers verifies nosniff on the root response. Error-response coverage remains incomplete. |
| 009 | An unset token allowed rule mutation. Mutation handlers now fail closed. | Unconfigured creation returns 503 with empty rule table, missing credentials with configured token returns 401, valid token returns 200. |
| 010 | Dashboard startup launched the synthetic feeder automatically. Lifespan now requires DASH_DEMO_MODE=1. | test_default_startup_has_no_demo_feeder observes no feeder invocation. Existing mock-feed tests pass. |

Five regression scenarios were observed failing during remediation. The initial report documents the other baseline failures. Independent before-fix execution logs for every ID are unavailable. The current regression suites pass for the listed scenarios. See TEST_COVERAGE_REPORT.md for commands.

The native shutdown path also had a fixed drain delay. src/load_balancer.cpp, src/fast_path.cpp and src/dpi_engine.cpp now drain closed queues in producer order. Load-balancer counters use atomic reads during statistics collection. Six offline replay cases validated the forwarded packet count by walking the output PCAP records. The worker-dependent enforcement result remains open.
