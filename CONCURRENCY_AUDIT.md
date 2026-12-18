# Concurrency audit

Full per-record decision rows now match across all 50 large replays, including blocked IDs. tests/replay_decisions.py independently checks expected dispositions on a threshold fixture. [December 16 release gates](RELEASE_GATE_MATRIX.md)

## Finding and change

The shared anomaly detector held mutexes around port-scan and SYN-flood state, so data races were prevented. However, fast-path workers acquired those locks in scheduler order. Packets from one source/destination pair but different destination ports can hash to different workers. A mutex protects detector maps but does not preserve packet-capture order. Window expiration and alert cooldown therefore depended on worker scheduling.

The PCAP reader now calls the stateful packet detector before enqueueing each parsed packet and stores the result in PacketJob::anomaly_drop. Fast-path workers consume that recorded decision while continuing connection tracking, DPI, VPN and rule processing concurrently. This preserves the detector's capture-order semantics without serializing downstream packet work. No arbitrary delay was added.

## Evidence

Run `python -m scripts.qa_replay_matrix build-qa-release/dpi_engine.exe build-final/replay-77000.pcap 77000`. The harness repeated 77000 captured packets ten times at each of 1, 2, 4, 8 and 16 fast-path workers. All 50 runs reported 63,504 forwarded and 13,496 dropped. Each worker count had one forwarded-record-set hash. The packet accounting invariant held, and the record count matched the forwarded counter.

Raw JSON lines are in build-final/qa-replay-matrix-77000.log. The small fixture matrix also passed ten repetitions at each worker count. Debug and Release Meson suites each passed all five targets after the change.

## Limits and follow-up

The output record-set comparison verifies packet content, including capture timestamps. It does not compare stable per-packet decision IDs for dropped packets, because dropped records are absent from output PCAP. A detector-focused fixture that crosses the port-scan threshold and exposes packet IDs and event order is still needed. The current repeated fixture's 13,496 drops are not labeled as true-positive detections. ThreadSanitizer was not run on this Windows host. Linux/macOS race sanitizer results, concurrent rule-update semantics and live source ordering remain unverified.

The shared detector's DNS query state is still called from workers. That path is separately mutex-protected and can have ordering-sensitive cooldown behavior. Do not infer its determinism from the port-scan replay matrix.
