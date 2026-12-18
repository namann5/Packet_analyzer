# Packet Analyzer defect verification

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
