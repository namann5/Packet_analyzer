# Release readiness

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

**NO-GO for internal beta and production.** The [assessment](FINAL_RELEASE_ASSESSMENT.md) awards 88/100. No merge or production release was performed.

[CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) passed 15/17 jobs. Linux and Windows native branch coverage failed. [The endurance workflow](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230) passed 16/18. Linux failed the same threshold. Its Windows coverage job timed out during dashboard tests. The separate CI run completed Windows coverage on this SHA.

The hosted hour passed with 3,631.3 continuous seconds, 110 replays and 8,470,000 accounted packets. After the final marker, 1,489,071 durable admissions matched 1,489,071 stored receipts. Rejected offers totaled **0**. Pending events totaled 0. SQLite integrity was ok.

Reopening requires verified native branch coverage of at least 70% on both platforms, a green full matrix with zero endurance rejections, and manual accessibility acceptance. Recheck the latency outliers and characterize the intended deployment's sustained rate before setting a capacity limit. See [gate details](RELEASE_GATE_MATRIX.md).

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Provisional engineering assessment **83/100** (formal baseline 79). Functional correctness 23/25 for verified enforcement and explicit protocol limits; security 17/20 for tested controls with an open dependency finding; performance 9/15 for improved tails with 200-client p95 misses; reliability 9/10 for durable restart and hour-long recovery with deployment-specific capacity limits; UI/UX 8/10 for three browser engines, keyboard traversal and axe on tested views, with manual screen-reader behavior unverified; code quality 9/10 for exercised sanitizer and build paths; automated coverage 4/5 for reproducible metrics below target; deployment 4/5 for verified live capture and clean-host rollback with a failing release gate. Local development GO. Isolated portfolio demonstration CONDITIONAL GO. Internal beta and production NO-GO.

Hosted pytest passed 91 cases. The subsequent mandatory pip-audit failed on Pillow 13.0.0, CVE-2026-137940, with no fix version in the audit output. The checked package index still listed 13.0.0 as latest. Operational secret distribution and real deployment ACLs remain unverified.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

14 of 16 jobs passed. Three browser engines, six platform/build configurations, sanitizer jobs and Windows clean-host rollback passed. Live capture failed when the verifier decoded mixed native output as UTF-8. Commit 10365e1 separates stream capture and parses ASCII decision and counter fields as bytes. Its hosted execution must be verified separately.

Provisional 82/100 versus the formal 79 baseline. Functional correctness 23/25 for verified classification and identity recovery; security 17/20 for access controls with an open dependency finding; performance 9/15 for improved latency with repeated misses; reliability 9/10 for crash recovery and endurance with substantial rejections; UI 7/10 for browser automation with manual accessibility open; code quality 9/10 for sanitizer-backed exercised paths; coverage 4/5 for measured shortfalls; deployment 4/5 for passing rollback and an open capture gate. Local development GO, isolated demonstration CONDITIONAL GO, internal beta and production NO-GO.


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
