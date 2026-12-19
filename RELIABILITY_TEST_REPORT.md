# Reliability test report

A 3,605-second integrated Windows run completed 285 engine processes and authenticated WebSocket snapshots, with exact native accounting for 21,945,000 packets. API p99 reached 1,043.67 ms on the shared host. An active dashboard restart during a separate 1,001,000-packet replay re-established signed telemetry and preserved a concurrently written rule. One run hit an HTTP timeout and its retry succeeded. IPC does not persist or acknowledge each event. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Two restarted Windows Release engines authenticated to one dashboard IPC listener. SQLite recorded completed sessions 2 and 3 with 811 flows each. The signed restart harness exited successfully. [December 16 release gates](RELEASE_GATE_MATRIX.md)

## Completed

The local dashboard completed a 30-minute mixed stats/events read soak with ten clients against a temporary database. It returned 801,460 successful requests, zero HTTP errors, 445 requests/s, p95 59.8 ms, p99 145.0 ms, sampled peak RSS 59.7 MiB and final RSS 53.2 MiB. This workload did not include sustained engine writes or WebSocket fan-out.

The native 77,000 packet replay matrix ran 50 processes across five worker counts. Each process accounted for every input packet, and forwarded record counts equaled forwarded counters. Debug and Release test suites each passed five Meson targets.

## Still unverified

Engine restart while dashboard remains connected, dashboard restart while engine remains connected, IPC recovery during active traffic, database unavailability, AI provider timeout, deliberately slow WebSocket clients, queue saturation, concurrent rule updates and storage-full handling were not run. Native sustained memory trend and Windows leak diagnostics were not measured. A local soak result does not substitute for engine-plus-dashboard endurance.
