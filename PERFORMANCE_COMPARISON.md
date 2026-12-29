# Performance comparison

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

### Dashboard

The confirmation series passed the HTTP thresholds in all 20 trials. The first series passed 19 of 20. At 200 clients all ten trials met even the 40/100 ms stretch targets. The worst 10-client result in the first series was 51.42 ms p95. Test startup overlapped the end of the isolated pytest retry by three seconds. Causation is unproven. Across 28,800 requests there were zero HTTP, JSON or database errors.

| Series | Clients | HTTP p95 ms, trials 1–5 | HTTP p99 ms, trials 1–5 | Errors |
|---|---:|---|---|---:|
| First | 10 | 51.42, 18.28, 7.3, 21.94, 18.41 | 158.81, 50.99, 54.72, 48.13, 60.32 | 0 |
| First | 50 | 18.05, 18.1, 18.06, 17.76, 17.71 | 18.88, 18.78, 18.73, 33.05, 18.52 | 0 |
| First | 100 | 19.03, 18.47, 18.07, 18.62, 18.27 | 34.56, 20.55, 24.41, 34.32, 23.8 | 0 |
| First | 200 | 33.28, 30.92, 30.31, 28.9, 27.02 | 63.96, 54.68, 48.93, 50.37, 36.81 | 0 |
| Confirmation | 10 | 43.76, 8.41, 18.31, 18.49, 18.46 | 64.94, 57.2, 52.72, 82.68, 49.96 | 0 |
| Confirmation | 50 | 17.6, 17.98, 18.29, 17.86, 11.18 | 18.63, 23.48, 18.96, 18.66, 18.71 | 0 |
| Confirmation | 100 | 18.53, 19.35, 18.3, 18.51, 18.01 | 20.82, 31.96, 20.25, 20.43, 20.45 | 0 |
| Confirmation | 200 | 26.57, 29.89, 28.62, 29.93, 25.83 | 44.08, 50.01, 43.22, 49.49, 42.37 | 0 |

Four load processes shared one host with an isolated Uvicorn process. Each client maintained an authenticated WebSocket and its own HTTP session. Requests alternated between stats and events at one request per client per second. The 200-client offered load was 200 requests/s. Time from scheduled start includes generator delay. The first confirmation trial at 10 clients measured 53.39 ms scheduled p95 versus 43.76 ms HTTP p95. The confirmation series therefore passes the HTTP metric with a scheduling caveat. Both series are preserved in [first run](docs/evidence/phase3/api.jsonl) and [confirmation](docs/evidence/phase3/api-confirmation.jsonl).

The prior candidate reported 51.8–57.5 ms HTTP p95 at 200 clients using one generator process. The current driver splits scheduling across processes. This difference prevents attributing the whole improvement to the server. The server now performs SQLite event reads off the event loop and serializes one fresh message per broadcast while retaining reader checks. The isolated diagnostics at 200 clients measured p95 of 0.021–0.023 ms for authorization, 0.035–0.039 ms for response validation and serialization, 0.59–0.78 ms for thread dispatch, 2.08–2.27 ms for connection setup and 13.55–26.60 ms for reads including setup. Full fan-out p95 was 33.01–76.04 ms. These intervals overlap. Profiling ran under additional native load and is diagnostic only. [Samples](docs/evidence/phase3/profile.jsonl)

The [original single-process comparison](docs/evidence/phase3/legacy.jsonl) measured 50.3/70.0 ms p95/p99 with 0 errors for its paced 200-client stage. Its separate unpaced spike reached 392.1/431.7 ms with 0 HTTP or response errors. These runs have different pacing from the fixed-rate trials.

### Native replay

Median input packets per second, two measured runs after one warm-up. The machine had 12 logical processors. The script uses a fixed seed to vary worker order. [Replay timings, CPU, memory and accounting](docs/evidence/phase3/replay.csv) and [all trials](docs/evidence/phase3/matrix.jsonl) cover all 60 configurations.

| Traffic | Input | 1 worker | 2 | 4 | 8 | 16 |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 77,000 | 354,455 | 323,384 | 315,359 | 321,279 | 309,841 |
| mixed | 1,000,000 | 374,100 | 369,916 | 351,290 | 345,636 | 335,976 |
| mixed | 10,000,000 | 385,129 | 365,741 | 353,787 | 345,944 | 342,837 |
| single | 77,000 | 369,475 | 360,978 | 345,731 | 361,834 | 353,252 |
| single | 1,000,000 | 404,608 | 405,819 | 403,357 | 398,353 | 397,770 |
| single | 10,000,000 | 407,857 | 406,259 | 405,585 | 403,436 | 404,559 |
| cardinality | 77,000 | 380,018 | 370,810 | 360,835 | 359,536 | 351,581 |
| cardinality | 1,000,000 | 413,139 | 403,388 | 400,029 | 404,892 | 408,485 |
| cardinality | 10,000,000 | 420,719 | 408,927 | 458,466 | 411,876 | 411,384 |
| boundary | 77,000 | 650,525 | 577,870 | 630,158 | 571,627 | 649,258 |
| boundary | 1,000,000 | 701,583 | 737,121 | 744,100 | 720,910 | 685,710 |
| boundary | 10,000,000 | 701,461 | 737,463 | 731,287 | 664,318 | 724,397 |

All 180 runs reconciled input counts and every size/distribution group matched forwarded packet identities across workers. For 10 million mixed packets, 6,762,247 were forwarded and 3,237,753 blocked. Measured mixed replays took 25.68–29.35 seconds with sampled CPU of 325–400% and peak RSS of 9.41–10.10 MiB. One worker led that workload. There is no evidence of linear scaling.

Single-flow and 65,536-source high-cardinality captures repeat a SYN to one destination, with unique timestamps. Only the first 500 packets were forwarded for each 10M case. The boundary case intentionally truncated three of every four frames. Its input rate includes 7.5 million parser rejections per 10 million records. The raw evaluated_pps field reports throughput after those rejections. Timing includes startup and output I/O. These are wall-clock replay latencies, not packet dwell-time percentiles.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Three independent-client 200-client repetitions measured p95/p99 of 57.5/80.6, 51.8/61.9 and 53.9/90.4 ms. Each missed p95 <50 ms and met p99 <200 ms. All three trials at 10, 50 and 100 clients met both deadlines. HTTP errors were zero at all measured levels. The native scaling sweep stopped during mixed 10M warm-up; no complete 10M or single-flow result is claimed.

Continuous duration 3,623.8 s; longest sampling gap 32.74 s; exit 0. Across 112 native replays and 112 authenticated WebSocket snapshots, 8,624,000 packets = 6,832,672 forwarded + 1,791,328 blocked. After the final marker, 1,516,145 durable admissions = 1,516,145 stored receipts; zero rejected, zero pending, SQLite integrity ok. The dashboard restarted. API p50/p95/p99 in this endurance workload were 2.02/2.29/2.39 ms. Peak sampled dashboard RSS was 57.68 MiB. The previous hour completed 311 replays and offered more events. These were different offered rates. Neither run establishes maximum sustained capacity or leak freedom. Exact identity equality was independently checked by the three crash fixtures (24 IDs per boundary); the soak checked cumulative accounting and receiver uniqueness.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

At 200 independent clients, the three p95/p99 pairs were 42.5/55.7, 58.0/90.7 and 52.6/72.7 ms. Baseline p95 ranged from 78.4 to 101.3 ms. Two repetitions missed p95 <50 ms. All met p99 <200 ms.


## Mission 90 candidate

The receipt protocol waits for ingestion per event. Its end-to-end performance cost and high-load API targets remain open pending comparable complete measurements. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

| Clients | Spike | Before p95 / p99 ms | After p50 / p95 / p99 ms | After req/s | CPU % / peak MiB | Loop / write p99 ms | HTTP / DB errors |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10 | False | 10.8 / 13.9 | 4.7 / 7.2 / 21.8 | 9.0 | 9.1 / 59.7 | 22.7 / 19.5 | 0 / 0 |
| 50 | False | 21.7 / 25.6 | 8.6 / 24.5 / 120.0 | 44.8 | 6.9 / 66.1 | 37.0 / 62.0 | 0 / 0 |
| 100 | False | 28.8 / 37.7 | 17.7 / 54.1 / 188.1 | 88.6 | 23.5 / 80.1 | 28.6 / 108.6 | 0 / 0 |
| 200 | False | 92.0 / 142.3 | 55.5 / 3163.6 / 4375.1 | 135.1 | 32.1 / 91.5 | 22.4 / 70.7 | 0 / 0 |
| 200 | True | 3060.9 / 4607.0 | 1087.8 / 4783.8 / 6425.3 | 110.2 | 27.7 / 113.0 | 25.2 / 36.2 | 0 / 0 |

Windows loopback, 8 s per stage, one open WS per client, one authenticated alternating stats/events read per second per client, periodic telemetry writer targeting 20/s. The spike removed read pacing. The client is closed loop; observed rate falls as latency rises. Machine load varied; results are single observations per stage. Repeat with `python -m scripts.qa_dashboard_workload --seconds 8 --tree <checkout>`. Raw before/after rows: build-final/advanced-paced-{before,after}.jsonl.

Five 400 ms isolated SQLite lock trials moved unrelated stats completion from 411.2–507.7 ms to 20.4–37.5 ms. Unpaced and paced high-load tails still worsened in these runs. The historical 1,043.67 ms p99 and five-second recovery request timeout remain distinct observations. The controlled lock result cannot attribute either historical event to a single cause.

### Load-generator sensitivity

Three runs per client configuration exercised identical candidate code and pacing in sequential shared/independent/independent/shared/shared/independent order. On each request the instrumented ASGI wrapper recorded time from application entry to response headers. The client recorded total duration. Their difference includes client scheduling, socket and server admission delay, and response transfer. Each run had the integrated soak as background load.

| 200 paced clients | Median p95 (range), ms | Median p99 (range), ms | Median req/s | HTTP errors |
|---|---:|---:|---:|---:|
| Shared HTTPX pool | 3,556.8 (2,702.0?4,557.1) | 4,960.9 (4,442.4?6,036.8) | 111.8 | 0 |
| One HTTPX pool per simulated client | 83.4 (81.8?156.4) | 132.5 (119.1?232.8) | 178.7 | 0 |

The shared client pool materially magnified the multi-second tail. All independent-pool runs still missed the 50 ms p95 target at 200 clients; one missed the 200 ms p99 target. Smaller loads also varied: one independent-pool run recorded p99 2,524 ms at 50 and 1,574 ms at 100. The initial 50-client pass is not a repeatable acceptance result. Both harnesses ran on the dashboard host. Production latency and the individual five-second recovery timeout require separate attribution.

Reproduce with python -m scripts.qa_request_timing . and the same command with --independent-clients. All route and trial rows are in build-final/advanced-timing-{1..6}-*.jsonl. The local instrumentation is QA-only and postdates the hosted candidate.

### Earlier assessments


The December 16 post-fix Windows sample is recorded in NATIVE_BENCHMARK_REPORT.md and build-final/dec16-replay.log. [December 16 release gates](RELEASE_GATE_MATRIX.md)

Windows, MSVC Release, loopback Uvicorn, Python 3.12 and temporary SQLite databases. Timings include client work where indicated. Reproduce from the repository root.

## Native offline replay

Run `python -m scripts.qa_native_replay build-qa-release/dpi_engine.exe`. The fixture repeats the original packet records, including their timestamps. Throughput includes process startup and drain. CPU percentages use one core as 100%. Memory is the maximum sampled working set.

| Packets | Workers | Packets/s | Mbps | Forwarded | Policy drops |
|---:|---:|---:|---:|---:|---:|
|77|1|2,883|1.72|76|1|
|77|4|2,809|1.67|76|1|
|7,700|1|64,116|38.22|7,402|298|
|7,700|4|71,502|42.63|7,402|298|
|77,000|1|101,357|60.42|61,006|15,994|
|77,000|4|90,300|53.83|61,088|15,912|

At 77,000 packets, sampled CPU was 222% and 271%, with peak RSS 8.90 and 9.24 MiB respectively. Before queue-drain changes the corresponding rates were 51,197 and 52,357 packets/s. The fixed wait affected those timings. This single run overlaps local HTTP load. No live-capture capacity, packet-level latency, long-term native memory trend or classifier accuracy estimate follows from it. Investigate per-source anomaly ordering across workers before release.

## Database

Run `python -m scripts.qa_database_queries --million`. Each size contains that many flows and events, 10% blocked flows. Three warm-ups precede 100 timed reads per case. Each write trial commits 100 events individually with a concurrent reader.

| Rows | Absent type p95 before → indexed ms | Blocked p95 before → indexed ms | Deep offset p95 ms | Writes/s before → indexed |
|---:|---:|---:|---:|---:|
|10,000|3.926 → 0.496|2.474 → 0.813|1.361|167.6 → 152.5|
|100,000|36.699 → 0.528|15.539 → 0.837|5.820|144.1 → 168.1|
|1,000,000|439.475 → 0.772|172.800 → 1.204|52.670|179.4 → 136.8|

At 1M rows, database size rose from 254,607,360 to 292,687,872 bytes. Write p95 rose from 13.88 to 20.97 ms. Query plans show an expression index search and removal of a temporary blocked-flow sort. Both indexes are in db/schema.sql. Deployments with heavy writes need an ingestion budget and a migration window. Keyset pagination, WAL, batched ingestion and multiwriter lock-wait distributions have no verified before/after result here.

## Dashboard

Run `python -m scripts.qa_dashboard_load --soak-seconds 1800`. One local Uvicorn worker, mixed stats/events reads, 100 seeded events, client and server on the same host. Four-second bursts.

| Clients | Requests | Errors | Requests/s | Mean / p95 / p99 ms | Server CPU | Peak RSS MiB |
|---:|---:|---:|---:|---|---:|---:|
|10|1621|0|404|24 / 81 / 162|61%|58.86|
|50|1151|0|278|177 / 470 / 725|46%|59.35|
|100|1063|0|242|394 / 1089 / 1544|42%|59.35|
|200|1053|0|224|820 / 2380 / 3413|40%|59.54|

The initial separate 30-client bursts had p95 of 222 ms for stats and 235 ms for events. Differences in concurrency and request mix preclude a direct speedup claim. Above 50 clients, latency grew while throughput fell. Server CPU alone does not identify the bottleneck. Raw local run files are build-final/qa-load.log, build-final/qa-replay.log and build-final/qa-query-writes.txt.

The initial report includes desktop Chrome lab LCP p75 of 1.324 s on first visit and 0.052 s on reload. The interaction timing measured there is a lab proxy. Field Core Web Vitals and mobile field performance remain unverified.
