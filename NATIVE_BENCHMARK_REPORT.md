# Native benchmark report

Warm-up and repeated one-million-record mixed replays produced median rates of 75,652 and 78,308 packets/s for one and four workers. Four workers were slower at 77,000 records. In profiled 77k runs the producer never waited on a full queue, and one and four workers shared the same 32-microsecond upper bin for p95 sampled decision latency. Worker count alone does not explain the earlier single-run gap. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Post-fix Windows Release replay with the YouTube rule enabled processed 77,000 packets at 120,460 pps with one worker and 109,812 pps with four. Both blocked 15,994 records. See the matrix for CPU and RSS. [December 16 release gates](RELEASE_GATE_MATRIX.md)

## Correctness gate

Release build, MSVC 19.44 on Windows. A fixed 77,000-record PCAP was replayed ten times each with 1, 2, 4, 8 and 16 fast-path workers. Every run accounted for 77,000 packets, forwarded 63,504 and dropped 13,496. All 50 runs produced the same forwarded-record-set hash. The result validates repeatability for this fixture, not detection accuracy or all packet mixes.

Reproduce with:

```powershell
build-final/qa-locked/Scripts/python -c "from pathlib import Path;p=Path('test_dpi.pcap').read_bytes();Path('build-final/replay-77000.pcap').write_bytes(p[:24]+p[24:]*1000)"
python -m scripts.qa_replay_matrix build-qa-release/dpi_engine.exe build-final/replay-77000.pcap 77000
```

## Measurements

The earlier 77,000 packet offline replay measured 101,357 packets/s at one worker and 90,300 at four workers before ordered anomaly evaluation. Those rates include process startup and output drain. They are not a post-fix benchmark. No comparable post-fix throughput, per-packet latency, queue occupancy, lock profile, detector on/off differential or large rule-set benchmark has been run. The earlier estimate is not used as a performance improvement claim.

## Limitations

CPU/RSS sampling and offline throughput are available in PERFORMANCE_COMPARISON.md. No live capture performance is claimed. The output PCAP writer can reorder records across workers, so this test compares the sorted set of record hashes. A packet-ID decision ledger is required to characterize dropped decisions precisely. Linux/macOS build and supported sanitizer profiles have no execution evidence here.
