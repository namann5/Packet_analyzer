# Reliability test report

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

### Continuous integration workload

The hosted hour passed with 3,631.3 continuous seconds, 110 replays and 8,470,000 accounted packets. After the final marker, 1,489,071 durable admissions matched 1,489,071 stored receipts. Rejected offers totaled **0**. Pending events totaled 0. SQLite integrity was ok.

The dashboard restarted once. Compared with the 112 replays and 8,624,000 packets at 009eb0c, this run completed two fewer replays and processed 154,000 fewer packets. It preserved zero rejection and complete drain at the observed rate. The maximum sample gap was 35.71 s, sampled dashboard RSS peaked at 57.9 MiB, and API probe p95/p99 measured 2.21/2.39 ms. The engine processed 2,332.5 packets/s including harness overhead. Before the marker, staging rejected 0 offers and storage rejected 0. [Samples and drain](docs/evidence/phase3/hour.jsonl) · [Exit status](docs/evidence/phase3/hour.exit) · [Crash recovery](docs/evidence/phase3/outbox-crashes.log)

The earlier 2128131 run finished green despite 8,441 rejected offers. The new harness fails on any rejection. Staging now has two limits, 16,384 entries and 16 MiB of payload. An item becomes durable only after SQLite commits it. The [lost-receipt fixture](docs/evidence/phase3/lost.log) forced a disconnect after one commit. Two connections produced two unique stored events and two acknowledgments.

### Controlled telemetry ramp

The highest two-minute rate demonstrated without rejection or a growing final backlog on this Windows host was **4,350 offers/s**. The producer staged 522,000 alerts and all were stored. Acknowledgment backlog peaked at 7,605 and ended at zero. At 4,500/s storage rejected 5,008, with 28,273 outstanding at the last sample. A timing interruption invalidated the first 4,650/s trial. Its retry achieved 4,653.2 offers/s with 0 rejections and 2.52 s recovery. Backlog grew from 17 at ten seconds to 10,754 at the last sample, so the zero-rejection retry does not establish steady state.

At 4,800/s over 60 seconds the queue absorbed the burst, but unacknowledged rows rose from 2,080 at ten seconds to 14,688. At 5,400/s storage rejected 76,458 offers. At 20,000/s the producer offered 1,200,000 events. Staging rejected 7,680 and storage rejected 1,044,351. All 147,969 durable admissions were stored. Sampled staging peaked at 16,384, combined RSS at 62.8 MiB and spool plus journal at 4,227,648 bytes. Recovery took 13.36 s. The acknowledgment rate fell behind durable writes under load. Increasing queue capacity alone would delay overload.

[All rates, CPU, API p95, depth, storage, acknowledgment and recovery](docs/evidence/phase3/rates.csv) · [Per-second observations](docs/evidence/phase3/capacity.jsonl) · [Longer trials](docs/evidence/phase3/refine.jsonl) · [Retry](docs/evidence/phase3/rate-retry.jsonl)

The ramp isolates telemetry from packet processing. It cannot establish a universal maximum or reproduce the historical 311 native replays in an hour. The hosted hour used a slower replay cadence. The two workloads must be interpreted separately.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Continuous duration 3,623.8 s; longest sampling gap 32.74 s; exit 0. Across 112 native replays and 112 authenticated WebSocket snapshots, 8,624,000 packets = 6,832,672 forwarded + 1,791,328 blocked. After the final marker, 1,516,145 durable admissions = 1,516,145 stored receipts; zero rejected, zero pending, SQLite integrity ok. The dashboard restarted. API p50/p95/p99 in this endurance workload were 2.02/2.29/2.39 ms. Peak sampled dashboard RSS was 57.68 MiB. The previous hour completed 311 replays and offered more events. These were different offered rates. Neither run establishes maximum sustained capacity or leak freedom. Exact identity equality was independently checked by the three crash fixtures (24 IDs per boundary); the soak checked cumulative accounting and receiver uniqueness.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

The hosted Ubuntu run completed 3,602.602 continuous seconds with exit 0. It accounted for 23,947,000 packets (18,972,866 forwarded and 4,974,134 blocked). Final drain stored all 65,569 durably accepted events with zero pending and SQLite integrity ok. The 4 MiB outbox rejected 4,144,439 offers before acceptance. All three producer crash tests recovered 24/24 distinct IDs.


## Mission 90 candidate

The strengthened native test required accepted == acknowledged == stored in sequence. All 10,144 accepted events reached SQLite once. Tail marker arrived. See build-final/mission90-accepted-ids.log. Normal engine exit still reports incomplete deliveries. Dashboard restart trials reproduced failure. Endurance has experienced a 108.906 s gap and reset its observation window. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## December 24 verification

END-01 BLOCKED by repeated execution-host interruptions. The December 19 attempt recorded 2,293.719 continuous seconds, 185 replays and 14,245,000 accounted packets. The December 24 retry stopped at 109.25 seconds, nine replays and 693,000 packets (549,054 forwarded and 143,946 blocked). Neither attempt has a process exit record. The dashboard process was absent after the execution server restarted. These windows cannot be combined. A persistent runner must complete one uninterrupted hour. Evidence: build-final/advanced-continuous-soak.jsonl and build-final/endurance-20261224-184124.jsonl.


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

**IPC provides best-effort telemetry.** Native fixture offered 16,137 unique IDs. Queue accepted 10,227 and rejected 5,910. Sender witnessed 2,591 complete writes and SQLite stored 2,591 unique IDs. The sets differed by one in each direction, with zero stored duplicates. The first 32 steady IDs arrived in order. The accepted tail marker missed its 120 s deadline. Reconnection did not recover the complete stream. A successfully completed socket write does not establish storage. The missing witness for a persisted ID limits exact attribution of losses. Reproduce IPC-01 from RELEASE_GATE_MATRIX.md; evidence: build-final/advanced-id-evidence.log, transmitted.jsonl and delivery.sqlite in advanced-id-evidence/.

**Active recovery failed in two of three repeats.** In the passing run the same engine recovered in 1.078 s and accounted for all 1,001,000 packets (685,006 forwarded, 315,994 blocked). Other repeats exited before the listener received resumed telemetry. Two simultaneous signed streams each persisted all 32 fixture IDs in the correct session. Tests covered a SQLite page cap, lock, failed write, unavailable database and retries. OS-level full-volume failure and an abrupt host power loss remain unverified. Windows proactor reset callbacks were observed during high-frequency replay disconnects.

A prior interrupted run had a sampling gap of over one hour. The continuous soak harness resets its observation window after a gap longer than 90 s. See the final endurance entry above the historical assessments when available.

An abrupt engine termination test killed the native process after its first stored flow. A replacement process delivered its first committed flow in 0.079 s. The old session closed and SQLite integrity was ok (2,318 flows across the test). An unhandled socket-close exception appeared in the dashboard listener; recovery passed and clean disconnect handling failed. Reproduce with python -m scripts.qa_engine_crash_recovery build-final/sprint-rc/dpi_engine.exe build-final/replay-77000.pcap. Logs: build-final/advanced-abrupt-engine.log and .err.

### Earlier assessments


A 3,605-second integrated Windows run completed 285 engine processes and authenticated WebSocket snapshots, with exact native accounting for 21,945,000 packets. API p99 reached 1,043.67 ms on the shared host. An active dashboard restart during a separate 1,001,000-packet replay re-established signed telemetry and preserved a concurrently written rule. One run hit an HTTP timeout and its retry succeeded. IPC does not persist or acknowledge each event. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Two restarted Windows Release engines authenticated to one dashboard IPC listener. SQLite recorded completed sessions 2 and 3 with 811 flows each. The signed restart harness exited successfully. [December 16 release gates](RELEASE_GATE_MATRIX.md)

## Completed

The local dashboard completed a 30-minute mixed stats/events read soak with ten clients against a temporary database. It returned 801,460 successful requests, zero HTTP errors, 445 requests/s, p95 59.8 ms, p99 145.0 ms, sampled peak RSS 59.7 MiB and final RSS 53.2 MiB. This workload did not include sustained engine writes or WebSocket fan-out.

The native 77,000 packet replay matrix ran 50 processes across five worker counts. Each process accounted for every input packet, and forwarded record counts equaled forwarded counters. Debug and Release test suites each passed five Meson targets.

## Still unverified

Engine restart while dashboard remains connected, dashboard restart while engine remains connected, IPC recovery during active traffic, database unavailability, AI provider timeout, deliberately slow WebSocket clients, queue saturation, concurrent rule updates and storage-full handling were not run. Native sustained memory trend and Windows leak diagnostics were not measured. A local soak result does not substitute for engine-plus-dashboard endurance.

## December 25 local verification

M90-IPC-ACK-LOSS passed. A loopback fault fixture discarded the first listener receipt after querying SQLite to verify the event had committed. The native sender reconnected; both offered fixture IDs were acknowledged and stored once, with matching identities and SQLite integrity ok. Reproduce with python -m scripts.qa_lost_receipt build-final/mission90/qa_ipc_sender.exe. Artifact: build-final/mission90-lost-receipt.log.

On December 25 the local dashboard process was absent and the endurance harness had no exit record. Last uninterrupted window: 1,342.266 seconds after a 108.906-second sampling gap. All 8,393,000 packets across the complete file were accounted for (6,649,654 forwarded, 1,743,346 blocked). This does not satisfy END-01. The native scaling sweep also stopped partway through the 10-million-record mixed workload; no full-matrix aggregate is reported.
