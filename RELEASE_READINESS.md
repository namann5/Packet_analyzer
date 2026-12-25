# Release readiness

## Mission 90 candidate

Local engineering use GO; isolated demonstration CONDITIONAL GO; internal beta and production NO-GO. Hosted checks on d87db39 do not cover these changes. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


**19 December candidate d87db39: 79/100.** Local development GO, isolated portfolio demonstration CONDITIONAL GO, internal beta and production NO-GO. All 15 hosted jobs passed. Fragment attribution, best-effort telemetry loss, API tail latency and coverage remain open. [Current release gate matrix and scoring](RELEASE_GATE_MATRIX.md)

## Historical assessment

The local candidate scores 80/100. Development GO, isolated demonstration CONDITIONAL GO, internal beta NO-GO and production NO-GO. Windows installation and paired upgrade/rollback succeeded with the same SQLite database. Live acquisition, hosted checks for the candidate, coverage targets and reliable tail latency remain open. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Current readiness is recorded in the December 16 release-gate matrix. The original worker-count enforcement discrepancy now has a passing per-packet regression. [December 16 release gates](RELEASE_GATE_MATRIX.md)

**Verdict: NO-GO.** Windows builds and local regression suites pass. Replaying the same 77,000 packets produced different enforcement totals at one and four workers. Its operational significance, expected ordering semantics and classifier accuracy remain unresolved.

| Priority | Gate | Current evidence / exit criterion |
|---|---|---|
| P0 | Enforcement correctness | Compare per-packet decisions against a labeled, timestamp-monotonic fixture across worker counts. Explain or fix divergence. |
| P0 | Release pipeline | .github/workflows/release.yml depends on reusable CI, stages executables and runs a PCAP smoke before publishing. Obtain passing Linux, macOS and Windows runs and inspect staged artifacts. |
| P1 | Security | Verify external identity boundary, diagnostics for dependencies and reliable rejection across mutation and IPC paths. |
| P1 | Reliability | Exercise native memory/race diagnostics, sustained telemetry with simultaneous reads, engine restart and database/provider failure recovery. |
| P1 | Browser | Complete cross-engine accessibility and authenticated end-to-end workflow evidence. |
| P1 | Capacity | Agree service budgets using observed latency above 50 clients and indexed write cost. Verify under representative mixed load. |
| P2 | Coverage | Expand native and UI coverage instrumentation and publish actual line and branch totals. |

The release pipeline changes are local. No commit, push, tag, release or production migration was performed. No rollback rehearsal or hosted CI outcome was observed.
