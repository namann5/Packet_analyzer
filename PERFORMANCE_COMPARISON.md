# Performance comparison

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
