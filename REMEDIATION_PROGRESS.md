# Local remediation register

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

The branch advanced from 009eb0c through 2128131 (PDF dependency removal, dashboard scheduling, accessibility, coverage checks and benchmarks) to 2fda76a (bounded staging, strict soak accounting, rule persistence and timing instrumentation). The evidence commit documents these binaries and sources.

[CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) passed 15/17 jobs. Linux and Windows native branch coverage failed. [The endurance workflow](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230) passed 16/18. Linux failed the same threshold. Its Windows coverage job timed out during dashboard tests. The separate CI run completed Windows coverage on this SHA.

The hosted hour passed with 3,631.3 continuous seconds, 110 replays and 8,470,000 accounted packets. After the final marker, 1,489,071 durable admissions matched 1,489,071 stored receipts. Rejected offers totaled **0**. Pending events totaled 0. SQLite integrity was ok.

The full 180-run native matrix completed. Confirmation passed 20 HTTP trials with independent generators. The original single-process p95 remained just over target at 200 clients. Native branches and manual accessibility remain open. [Assessment](FINAL_RELEASE_ASSESSMENT.md) · [Coverage](TEST_COVERAGE_REPORT.md) · [Performance](PERFORMANCE_COMPARISON.md) · [Security](SECURITY_AUDIT.md) · [Reliability](RELIABILITY_TEST_REPORT.md)

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Continuous duration 3,623.8 s; longest sampling gap 32.74 s; exit 0. Across 112 native replays and 112 authenticated WebSocket snapshots, 8,624,000 packets = 6,832,672 forwarded + 1,791,328 blocked. After the final marker, 1,516,145 durable admissions = 1,516,145 stored receipts; zero rejected, zero pending, SQLite integrity ok. The dashboard restarted. API p50/p95/p99 in this endurance workload were 2.02/2.29/2.39 ms. Peak sampled dashboard RSS was 57.68 MiB. The previous hour completed 311 replays and offered more events. These were different offered rates. Neither run establishes maximum sustained capacity or leak freedom. Exact identity equality was independently checked by the three crash fixtures (24 IDs per boundary); the soak checked cumulative accounting and receiver uniqueness.

| Gate | Baseline | Candidate | Target | Status | Evidence | Remaining risk |
|---|---|---|---|---|---|---|
| IPC recovery | Accepted events volatile | Producer crash before send, during frame and after commit; 24/24 distinct IDs each | Identity-preserving restart | Pass | outbox-crashes.log | Applies after durable admission |
| END-01 | Local host interrupted | 3,623.8 continuous seconds and clean drain | 60 minutes | Pass | hour.jsonl and hour.exit | Deployment sizing |
| Delivery capacity | Earlier hour rejected 4,144,439 offers | Zero rejected in 112-replay hour | Sustain documented test workload | Pass for this run | hour.jsonl | Previous 311-replay rate unverified |
| PERF | 200-client p95 78?101 ms | 51.8?57.5 ms | <50 ms | Fail | batch-load-*.jsonl | Tail latency |
| Coverage | Four thresholds unmet | Four thresholds unmet | Python 85/75; native 80/70 | Fail | coverage JSON | Unexercised paths |
| Deployment | Live log verifier failed | Live capture, clean install and rollback passed | All mandatory gates | Partial | Hosted jobs | Dependency scan failed |
| Dependency audit | Pillow finding | Finding persists | Clean audit | Fail | Hosted Dashboard job | No published fix reported |
| Accessibility | Browser smoke | Three browser engines and keyboard checks | Manual and automated verification | Partial | browser jobs and batch-keyboard.jsonl | Screen-reader validation |


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

The hosted Ubuntu run completed 3,602.602 continuous seconds with exit 0. It accounted for 23,947,000 packets (18,972,866 forwarded and 4,974,134 blocked). Final drain stored all 65,569 durably accepted events with zero pending and SQLite integrity ok. The 4 MiB outbox rejected 4,144,439 offers before acceptance. All three producer crash tests recovered 24/24 distinct IDs.

At 200 independent clients, the three p95/p99 pairs were 42.5/55.7, 58.0/90.7 and 52.6/72.7 ms. Baseline p95 ranged from 78.4 to 101.3 ms. Two repetitions missed p95 <50 ms. All met p99 <200 ms.

14 of 16 jobs passed. Three browser engines, six platform/build configurations, sanitizer jobs and Windows clean-host rollback passed. Live capture failed when the verifier decoded mixed native output as UTF-8. Commit 10365e1 separates stream capture and parses ASCII decision and counter fields as bytes. Its hosted execution must be verified separately.


Candidate is the working tree on remediation/mission-90-dec24 based on d87db39. Baseline assessment was 79/100. All candidate evidence below is local Windows x64 evidence. The 15 hosted jobs in the baseline report exercised another tree.

| Gate | Severity | Cause | Change and observation | Remaining condition |
|---|---|---|---|---|
| IPC-01 | High | Sender popped and discarded queued frames during reconnect. Full socket writes had no database receipt. | src/ipc_emitter.cpp retains the pending frame across reconnect, signs keyed frames and verifies a listener receipt bound to the transmitted tag. dashboard/server.py and db/schema.sql commit persistent event IDs and telemetry in one transaction. Eight concurrent retries produced one flow, one blocked-flow record and one receipt. Injected insert failure rolled all three back. An outage/burst run accepted and stored 10,143 unique IDs, rejected 6,000 before acceptance, and recovered the tail within 120 s. | In-memory queue cannot survive process termination. Stats are in-memory snapshots. Shutdown reports incomplete deliveries. No disk spool or retention policy. |
| REC-02 | Medium | Closing an already reset transport escaped the authenticated handler's finalizer. | Expected connection reset handled at close. Two cleanup path regressions pass. Forced engine exit recovered to a new session in 47 ms, integrity ok, no stderr in this trial. | One abrupt-exit trial, distinct from dashboard restart. |
| DET-02 | High | IPv4 transport dispatch ignored fragment offset. | include/packet_parser.h, src/packet_parser.cpp and src/dpi_engine.cpp identify continuation fragments and issue an explicit reassembly-required rejection before port extraction. Old engine failed the labelled assertion. Fixed fixture produced identical decision digests over 50 runs with five worker counts. | No reassembly or IPv6 decoding. Initial fragments with enough transport bytes can still be classified. |
| REC-01 | High | Finite replay can exit before dashboard restart and sender backlog drainage. | Twenty-trial campaign records each exit code in build-final/mission90-restart-status.csv. Failures reproduced. | Open. |
| END-01 | High | Previous hour attempts were interrupted. | Fresh combined replay/HTTP/WS/SQLite campaign under build-final/mission90-hour.*. | Require final exit, continuous samples, exact counters and error review. |
| PERF-02/03, AUTH-02, coverage and deployment | High | See latest December 24 baseline. | Python suite now 87 passed, 79.17% statements, 65.60% branches. | No final passing candidate load, credential lifecycle, hosted sanitizer/coverage or rollout gate. |

## Reproduction

Use the project LLVM MinGW bin directory on PATH and Meson Release with sqlite enabled. Run these commands from the repository root with dashboard dependencies installed.

- meson compile -C build-final/mission90
- meson test -C build-final/mission90 --print-errorlogs
- python -m scripts.qa_detector_boundaries build-final/mission90/dpi_engine.exe 16 (repeat ten times per worker count 1, 2, 4, 8 and 16)
- python -m scripts.qa_ipc_delivery build-final/mission90/qa_ipc_sender.exe
- python -m scripts.qa_engine_crash_recovery build-final/mission90/dpi_engine.exe build-final/replay-77000.pcap
- python -m scripts.qa_active_recovery build-final/mission90/dpi_engine.exe
- python -m scripts.qa_integrated_soak build-final/mission90/dpi_engine.exe build-final/replay-77000.pcap --minutes 60
- python -m coverage run --branch --source=dashboard,ai_agent --omit="*/test_*.py" -m pytest dashboard tests test_m5_harness.py

Fixture logs and machine-readable measurements are under build-final/mission90-*. No production release recommendation. The baseline score remains the last completed assessment.

## Follow-up verification

The stronger saturation oracle required all three ordered ID lists to be identical. It passed for 10,144 accepted, acknowledged and stored events, 5,999 queue rejections and zero duplicates (build-final/mission90-accepted-ids.log).

REC-01 originally measured slow WebSocket closure before starting its replacement server. The revised test starts the replacement immediately after termination and starts its recovery clock before termination. All 20 controlled repeats received a new signed session on the same engine PID, retained the rule, passed SQLite integrity checks and accounted for 20,020,000 packets. Minimum/median/maximum recovery was 1.141/1.203/1.625 s. These observations are local bounds; no production SLA was established. The test does not establish complete telemetry delivery. Evidence: build-final/mission90-recovery-b.csv and mission90-recovery-b-*.log.

Three independent-client runs at 200 paced clients recorded p95 values of 87.0, 101.3 and 78.4 ms. P99 was 142.9, 181.2 and 145.8 ms. All missed p95 <50 ms; all passed p99 <200 ms. At 10 and 50 clients all three runs met both targets. One of three 100-client runs missed p95. No HTTP errors in any stage. See build-final/mission90-perf-{1,2,3}.jsonl.

Chrome, Firefox and WebKit each passed the isolated browser smoke and axe checks at 390, 768 and 1440 px. See build-final/mission90-ui.csv and mission90-ui-*.log. Manual screen-reader conformance is unverified.

## December 25 local verification

M90-IPC-ACK-LOSS passed. A loopback fault fixture discarded the first listener receipt after querying SQLite to verify the event had committed. The native sender reconnected; both offered fixture IDs were acknowledged and stored once, with matching identities and SQLite integrity ok. Reproduce with python -m scripts.qa_lost_receipt build-final/mission90/qa_ipc_sender.exe. Artifact: build-final/mission90-lost-receipt.log.

Windows LLVM MinGW/gcovr export measured 3,512/4,974 lines (70.61%) and 2,842/6,805 branches (41.76%). Both candidate targets failed. Snapshot from the offline Debug build, Meson tests, standalone viewer and detector fixture. Additional lost-receipt and engine restart runs occurred after the export. Artifact: build-final/mission90-native-coverage.json. Hosted GCC coverage is pending.

On December 25 the local dashboard process was absent and the endurance harness had no exit record. Last uninterrupted window: 1,342.266 seconds after a 108.906-second sampling gap. All 8,393,000 packets across the complete file were accounted for (6,649,654 forwarded, 1,743,346 blocked). This does not satisfy END-01. The native scaling sweep also stopped partway through the 10-million-record mixed workload; no full-matrix aggregate is reported.
