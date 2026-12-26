# Release gate matrix

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

**NO-GO.** [CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) passed 15/17 jobs. Linux and Windows native branch coverage failed. [The endurance workflow](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230) passed 16/18. Linux failed the same threshold. Its Windows coverage job timed out during dashboard tests. The separate CI run completed Windows coverage on this SHA.

| Gate | Decision | Change, evidence and scope |
|---|---|---|
| Dependency audit and report export | Pass | Removed image dependencies. [Resolved packages](docs/evidence/phase3/audit.json) and [PDF check](docs/evidence/phase3/report.log). WinAnsi text only. |
| Authenticated HTTP | Qualified pass | Event reads run off-loop. [Confirmation](docs/evidence/phase3/api-confirmation.jsonl) passed 20/20. [First series](docs/evidence/phase3/api.jsonl) missed one 10-client p95. The original single generator still measured 50.3 ms at 200. |
| Regression coverage | Blocked | Independent gates enforce all four thresholds. [Coverage counts](TEST_COVERAGE_REPORT.md) show 48.38% and 48.42% native branches against 70%. |
| Continuous endurance | Passed | Bounded staging and rejection checks. [Hour log](docs/evidence/phase3/hour.jsonl) records 0 rejections. |
| Recovery | Pass for tested faults | [Crash tests](docs/evidence/phase3/outbox-crashes.log) and [lost receipt](docs/evidence/phase3/lost.log) exercise persistence across interruption. |
| Overload | Qualified | [Ramp](docs/evidence/phase3/rates.csv) reconciles rejections. 4,350/s held for two minutes. The historical 311-replay case remains unverified. |
| Native matrix | Complete | [60 configurations](docs/evidence/phase3/replay.csv) with verified forwarded identities. No per-packet latency distribution. |
| Protocol and enforcement | Limited | [Labeled boundaries](docs/evidence/phase3/detectors.json) and [security checks](SECURITY_AUDIT.md). No IPv6 or reassembly. |
| Accessibility | Open | [Browser checks](docs/evidence/phase3/browser.log) and visual review. Manual assistive-technology and keyboard acceptance outstanding. |
| Cross-platform, sanitizers, browsers, capture and installation | Passed individually | [Hosted jobs](docs/evidence/phase3/matrix-hosted.json) cover the tested runner configurations. The full matrix remains blocked. |

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

| Gate | Baseline | Candidate | Target | Status | Evidence | Remaining risk |
|---|---|---|---|---|---|---|
| IPC recovery | Accepted events volatile | Producer crash before send, during frame and after commit; 24/24 distinct IDs each | Identity-preserving restart | Pass | outbox-crashes.log | Applies after durable admission |
| END-01 | Local host interrupted | 3,623.8 continuous seconds and clean drain | 60 minutes | Pass | hour.jsonl and hour.exit | Deployment sizing |
| Delivery capacity | Earlier hour rejected 4,144,439 offers | Zero rejected in 112-replay hour | Sustain documented test workload | Pass for this run | hour.jsonl | Previous 311-replay rate unverified |
| PERF | 200-client p95 78 to 101 ms | 51.8 to 57.5 ms | <50 ms | Fail | batch-load-*.jsonl | Tail latency |
| Coverage | Four thresholds unmet | Four thresholds unmet | Python 85/75; native 80/70 | Fail | coverage JSON | Unexercised paths |
| Deployment | Live log verifier failed | Live capture, clean install and rollback passed | All mandatory gates | Partial | Hosted jobs | Dependency scan failed |
| Dependency audit | Pillow finding | Finding persists | Clean audit | Fail | Hosted Dashboard job | No published fix reported |
| Accessibility | Browser smoke | Three browser engines and keyboard checks | Manual and automated verification | Partial | browser jobs and batch-keyboard.jsonl | Screen-reader validation |

Provisional engineering assessment **83/100** (formal baseline 79). Functional correctness 23/25 for verified enforcement and explicit protocol limits; security 17/20 for tested controls with an open dependency finding; performance 9/15 for improved tails with 200-client p95 misses; reliability 9/10 for durable restart and hour-long recovery with deployment-specific capacity limits; UI/UX 8/10 for three browser engines, keyboard traversal and axe on tested views, with manual screen-reader behavior unverified; code quality 9/10 for exercised sanitizer and build paths; automated coverage 4/5 for reproducible metrics below target; deployment 4/5 for verified live capture and clean-host rollback with a failing release gate. Local development GO. Isolated portfolio demonstration CONDITIONAL GO. Internal beta and production NO-GO.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

| Gate | Baseline | Current | Target | Status | Evidence | Remaining risk |
|---|---|---|---|---|---|---|
| Durable IPC | Volatile accepted events | 24/24 unique IDs in each of three forced crashes | Exact identities after restart | Pass for durable admission | outbox-crashes.log | Precommit staging remains volatile |
| Saturation | 5,999 rejected in burst | 4,144,439 rejected over hour | Sustain offered load | Fail | hour.jsonl | Incomplete monitoring under load |
| END-01 | Interrupted local windows | 3,602.602 s, exit 0 | 60 continuous minutes | Pass | hour.exit and hour.jsonl | Tested workload only |
| PERF | Three 200-client p95 misses | Two p95 misses | p95 <50 ms and p99 <200 ms | Fail | phase2-load-*.jsonl | High concurrency |
| Coverage | Targets unmet | Targets unmet | Python 85/75, native 80/70 | Fail | Local JSON and hosted gcovr | Untested branches |
| Dependency audit | Baseline passed | Pillow finding | Clean audit | Fail | Dashboard job | Published fix unverified |
| Live capture | Earlier namespace pass | Verifier decoding error | Complete packet and session assertions | Fail | Live capture job | Corrected harness requires a new run |

Provisional 82/100 versus the formal 79 baseline. Functional correctness 23/25 for verified classification and identity recovery; security 17/20 for access controls with an open dependency finding; performance 9/15 for improved latency with repeated misses; reliability 9/10 for crash recovery and endurance with substantial rejections; UI 7/10 for browser automation with manual accessibility open; code quality 9/10 for sanitizer-backed exercised paths; coverage 4/5 for measured shortfalls; deployment 4/5 for passing rollback and an open capture gate. Local development GO, isolated demonstration CONDITIONAL GO, internal beta and production NO-GO.


## Mission 90 candidate

IPC saturation fixture passed exact identity equality with 10,144 accepted, acknowledged and stored events; 5,999 rejected at enqueue. Producer termination, continuous endurance and active dashboard restart remain open. DET-02 passed 50 synthetic replays. REC-02 passed the abrupt-engine test. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## December 24 verification

The complete local Python suite passed 84/84 in 19.25 s with one deprecation warning. Six new HTTP tests exercise analyst provider outage, alert suggestions, empty data and blank input. Coverage reached 1,120/1,413 statements (79.26%) and 276/420 branches (65.71%). The 85% and 75% targets remain open. Application revision d87db39, with local QA-only additions. Evidence: build-final/dec24-suite.xml and build-final/dec24-coverage.json.

END-01 BLOCKED by repeated execution-host interruptions. The December 19 attempt recorded 2,293.719 continuous seconds, 185 replays and 14,245,000 accounted packets. The December 24 retry stopped at 109.25 seconds, nine replays and 693,000 packets (549,054 forwarded and 143,946 blocked). Neither attempt has a process exit record. The dashboard process was absent after the execution server restarted. These windows cannot be combined. A persistent runner must complete one uninterrupted hour. Evidence: build-final/advanced-continuous-soak.jsonl and build-final/endurance-20261224-184124.jsonl.


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

**Local development GO. Portfolio demonstration CONDITIONAL GO** with isolated fixtures and disclosure of telemetry and protocol limits. **Internal beta NO-GO. Production NO-GO.**

| ID | Requirement | Reproduce | Actual result | Status | Evidence | Remaining risk |
|---|---|---|---|---|---|---|
| PERF-01 | Concurrent stats completes before 400 ms writer lock release | python -m scripts.qa_api_lock_latency | Five trials, 20.4–37.5 ms, previously 411.2–507.7 ms | Pass | advanced-lock-after.jsonl | Other request paths can still stall |
| PERF-02 | Paced reads p95 <50 ms and p99 <200 ms | python -m scripts.qa_dashboard_workload --seconds 8 | 10 and 50 clients passed both targets. At 100 clients p95 was 54 ms. At 200 clients p99 was 4,375 ms | Fail | advanced-paced-after.jsonl | High-load latency |
| IPC-01 | Accepted events reach storage with matching identities across loss and saturation | python -m scripts.qa_ipc_delivery build-final/sprint-rc/qa_ipc_sender.exe | Tail marker missing at 120 s. 5,910 enqueue rejections and one full-write identity absent from storage | Fail | advanced-id-evidence.log | No durable acknowledgement |
| REC-01 | Same live engine resumes telemetry after dashboard restart | python -m scripts.qa_active_recovery build-final/sprint-rc/dpi_engine.exe | One of three repeats resumed in 1.078 s. Two engines exited before delivering resumed telemetry | Fail | advanced-recovery-repeat-{0,1,2}.* | Recovery depends on the remaining replay duration |
| STORE-01 | Bounded storage error, consistent database, successful retry | python -m pytest dashboard/test_telemetry_sessions.py dashboard/test_api_fixes.py | SQLite page-limit, readonly/unavailable store, overlapping sessions and retry assertions passed | Pass | advanced-junit.xml | Physical disk exhaustion and sudden power loss unverified |
| DET-01 | Fixture VPN and anomaly labels agree | python -m scripts.qa_detector_boundaries build-final/sprint-rc/dpi_engine.exe | 521 labelled observations, 4 VPN positives and 2 anomaly positives, no FP or FN | Pass | advanced-detectors.json | Synthetic narrow corpus |
| DET-02 | Continuation fragments cannot supply transport ports | Same command as DET-01 | Noninitial fragment received unrelated UDP ports. Valid IPv6 was rejected as unsupported | Fail | advanced-detectors.json | Fragment flow attribution incorrect |
| COV-01 | Python >=85% statements and >=75% branches | Python coverage command in TEST_COVERAGE_REPORT.md | 76.36% statements and 59.76% branches | Fail | advanced-final-python.json | Untested failure branches |
| COV-02 | Native >=80% lines and >=70% branches | Meson b_coverage + gcovr recipe in CI | Linux 3,097/4,418 lines and 3,100/7,789 branches | Fail | advanced-hosted-coverage/native-coverage.json | Different compiler branch models |
| CI-01 | Cross-platform build, regressions, browser smoke, sanitizers and audit pass | gh run view 50507637704 | 15 of 15 jobs succeeded | Pass | [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704) | Sanitizers cover exercised paths |
| LIVE-01 | Capture, classify and apply capture-output policy on isolated veth | sudo bash scripts/qa_live_namespace.sh build/dpi_engine <python> | 175/166 received, zero reported drops in either run, 79/0 marked output packets, two signed sessions | Pass | [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704) | Passive capture. 80 offered per run across startup |
| PKG-01 | Fresh runtime install, checksum, compatible upgrade/rollback and cleanup | Windows clean-host job in .github/workflows/ci.yml | Baseline/upgrade/rollback stored 21/31/52 flows, rules 1/2/2. Integrity ok each stage | Pass | [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704) | Hosted Windows image provides tooling |
| AUTH-01 | HTTPS auth and protected WebSocket snapshot through Caddy | python -m scripts.qa_proxy_auth <caddy> <openssl> | Anonymous 401, authenticated browser 200, WSS snapshot received | Pass | Local Windows Caddy/browser run | Public deployment and credential lifecycle unverified |
| AUTH-02 | Operational credential expiry, distribution, revocation and ingress quotas | Review configuration and operational evidence | No demonstrated TTL, active-session revocation, production secret distribution or deployment rate-limit acceptance run | Not Run | SECURITY_AUDIT.md | Deployment owner evidence required |

Local evidence filenames refer to `build-final/`. Windows for local cases, Ubuntu for LIVE-01 and hosted native coverage. No additional hosted authorization is pending. Deployment owner input is required for AUTH-02.

| Category | Score | Basis |
|---|---:|---|
| Functional correctness | 22/25 | Stable offline decisions and labelled tests. Continuation fragments receive incorrect flow identities. |
| Security | 17/20 | Signed sessions, replay checks, negative reader/operator tests and HTTPS/WSS pass. Credential lifecycle and operational ingress limits remain open. |
| Performance | 8/15 | Writer-lock isolation improved. Concurrent tail latency misses both targets at 200 clients. |
| Reliability | 8/10 | Isolated storage recovery and deterministic packet accounting pass. Restart and saturated IPC delivery fail. |
| UI/UX | 7/10 | Three hosted browser smoke jobs pass. Manual accessibility remains open. |
| Code quality | 9/10 | Cross-platform compilation, static Python checks and hosted sanitizer jobs pass on exercised paths. |
| Automated coverage | 4/5 | Both languages measured. All four coverage targets remain open. |
| Deployment | 4/5 | Hosted clean Windows runtime upgrade/rollback and Linux live capture verified. Production deployment controls remain open. |
| **Total** | **79/100** | Prior assessments were 46, 63, 67, 75 and 80. Against 80, functional correctness and reliability each lose one point, and deployment gains one. |

**REC-02, abrupt engine exit on Windows.** Recovery passed (replacement telemetry at 79 ms, SQLite integrity ok); clean handling failed (unhandled reset in listener cleanup). Reproduce with python -m scripts.qa_engine_crash_recovery <engine> <77000-record replay>. See ADV-07 and build-final/advanced-abrupt-engine.{log,err}.

**PERF-03, client-pool control. Fail.** Across three 200-client trials on Windows, median p99 fell from 4,960.9 ms with a shared generator pool to 132.5 ms with independent clients. Independent-client median p95 was 83.4 ms against 50 ms. The 50-client target also proved intermittent. Commands and per-stage variance are in PERFORMANCE_COMPARISON.md.

### Earlier assessments


## Local sprint candidate

**Production NO-GO, provisional 80/100.** This is the working tree based on `c1184cf`. The 13 hosted checks below belong to that commit. The new listener handshake requires upgrading the engine and dashboard together. The paired rollback test exercised both versions with the same temporary database.

| Gate | Expected result | Command or local evidence under build-final | Observed result | Status and remaining risk |
|---|---|---|---|---|
| D3 | Identical packet decisions across worker counts | `python -m scripts.qa_replay_matrix build-final/sprint-rc/dpi_engine.exe build-final/replay-77000.pcap 77000`, sprint-final-matrix.jsonl | 50 runs. Each forwarded 61,006 and blocked 15,994. Final decision digest starts with 314a3ae269c5. | Pass for this replay |
| D4 | Detect truncated record headers and bodies while accepting clean EOF | `python tests/replay_integrity.py build-final/sprint-rc/dpi_engine.exe` | Baseline returned success on 6,995 bytes including a trailing partial header. Fixed candidate passed all five cases. | Pass |
| Q2 | Match independently generated DNS, HTTP, TLS and local blocklist labels | `python -m scripts.qa_labelled_replay build-final/sprint-rc/dpi_engine.exe`, sprint-labels.json and sprint-final-labels.json | All 16 ordinary HTTP requests were initially labelled HTTPS. Fixed hostname fallback. Final result 48/48 transport and application labels correct. Policy TP/TN/FP/FN 12/36/0/0, precision/recall/F1 1.0, FPR/FNR 0. | Pass for the synthetic corpus. VPN and real-world threat accuracy remain unquantified |
| Q3 | Resolve overlapping port-scan and IP rules deterministically | `python tests/replay_decisions.py build-final/sprint-rc/dpi_engine.exe` | Eleven labelled records across 50 runs, including one malformed record and a joint anomaly/static-rule match. Anomaly precedence verified. | Pass |
| P2 | Python regression and coverage targets | `python -m coverage run --branch --source=dashboard,ai_agent --omit='*/test_*.py' -m pytest dashboard tests test_m5_harness.py`, sprint-python.json | 74 passed. Statements 1,048/1,385 (75.67%), branches 236/410 (57.56%). | Regression pass. Coverage targets fail |
| C2 | Measure production C++ line/branch coverage and reach 80%/70% | LLVM commands below, sprint-llvm.json | 3,806/5,466 lines (69.63%), 1,612/2,941 branch outcomes (54.81%). LLVM reported mismatched function data during multi-object export. | Measurement obtained, targets fail. Windows offline configuration only |
| B2 | All local Meson targets pass | `meson test -C build-final/sprint-rc --print-errorlogs`, sprint-native.log and sprint-llvm-tests.log | 9/9 passed with MSVC Release and LLVM Debug. Tests include queue saturation/shutdown, a listener with an invalid proof and the labelled corpus. | Pass on Windows |
| A2 | Keyed engine checks listener identity before sending telemetry; reject replay | `python tests/ipc_listener_identity.py build-final/sprint-rc/dpi_engine.exe test_dpi.pcap`; dashboard/test_api_fixes.py; sprint-auth-restart.log | Listener with an invalid proof received no telemetry. Signed native sessions persisted flows. Frame replay regressions passed. | Pass for tested loopback peers. Signed telemetry has no transport encryption. Production requires controlled listener access and key distribution |
| A3 | HTTPS challenges anonymous reads; authenticated browser gets a WSS snapshot | `python -m scripts.qa_proxy_auth build-final/sprint-caddy/caddy.exe "C:/Program Files/Git/usr/bin/openssl.exe"`, sprint-proxy.json | Caddy 2.11.9 on loopback, fixture certificate, Chrome. HTTP 401 anonymously, 200 with reader credentials, authenticated WSS snapshot. | Pass in isolated proxy. Public deployment, key rotation and operational rate limits remain open |
| U2 | Browser smoke at 1,440/768/390 px with axe | `python -m scripts.qa_browser_smoke`, sprint-browser-*.log and sprint-firefox-retry.log | Chrome and WebKit passed. Firefox crashed creating a page inside the sandbox and passed all three widths on the permitted retry. | Pass for smoke. Manual accessibility remains open |
| R3 | Sustain native IPC, database writes, authorized HTTP and WS across restart | `python -m scripts.qa_integrated_soak <engine> build-final/replay-77000.pcap`, sprint-soak.jsonl and sprint-final-soak.jsonl | Initial run 3,607 s, 292 engine runs. Keyed-listener build ran 3,605 s, 285 engine runs and 285 snapshots; 21,945,000 packets = 17,386,710 forwarded + 4,558,290 blocked. Database ended at 41,848,832 bytes and 244,870 flows. | Pass for this repeated-replay workload. Dashboard restarted between replays. Long run predates HTTP-label fix. WS snapshot counts do not measure frame delivery |
| R4 | Roll back failed writes and deduplicate concurrent approvals | dashboard/test_rule_recovery.py and dashboard/test_provider_recovery.py | Temporary SQLite writer lock, write-abort trigger, retry, concurrent manual rule and approval passed. Provider timeout, 503, empty response and model availability used mock transports. | Pass for exercised cases. Physical disk-full and sustained backpressure recovery remain open |
| R5 | Keep enforcing while dashboard restarts, bound slow WebSocket sends | `python -m scripts.qa_active_recovery <installed-engine>`, sprint-active-retry.json, dashboard/test_ws_backpressure.py | A five-second HTTP request timed out under load. Retry recovered signed telemetry in 1.39 s on the same engine PID, from session 2 to 3. All 1,001,000 input packets accounted for. The unit test retained the healthy client, evicted a stalled writer and reused capacity. | Recovery demonstrated, latency failure remains open. End-to-end delivery during interruption unverified |
| L2 | Install, switch versions and roll back compatible stores | `meson install -C build-final/sprint-rc --destdir <empty-directory>`; `python -m scripts.qa_native_rollback <old-bin-dir> <installed-bin-dir> test_dpi.pcap`; `python -m scripts.qa_paired_rollback <old-engine> <installed-engine>` | Baseline/upgrade/rollback persisted 22/44/66 SQLite flows, retained both rules after rollback, passed integrity and foreign-key checks. Native rules-file SHA-256 was identical immediately before and after rollback. | Pass for staged install and extracted Windows QA archive. sprint-archive-rollback.jsonl records the paired archive test. Clean-host packaging remains open |
| L3 | Real acquisition and classification on an authorized isolated interface | `meson setup build-live -Dlive_capture=true && meson compile -C build-live && sudo bash scripts/qa_live_namespace.sh build-live/dpi_engine` on a Linux QA VM with libpcap-dev, iproute2, Python and Meson | Local Npcap build enumerated seven devices. The local WSL distro's ext4.vhdx is unavailable. The Linux harness creates its own veth pair in two temporary namespaces. | Blocked locally. Run the new hosted job or use a disposable Linux VM. Inspect both captures and native drop counters. This is passive acquisition |
| H2 | Hosted platform and sanitizer checks for this candidate | Draft PR 31 | No new candidate commit has been submitted for hosted execution. | Blocked pending authorization to commit and push the reviewed candidate |

### Performance and reliability evidence

To execute L3 on a disposable Ubuntu QA VM, run these commands from its checkout. The harness creates two temporary network namespaces, exchanges only synthetic UDP/DNS traffic across a veth pair and checks native decisions, forwarded PCAP records and signed dashboard telemetry. It prints the temporary capture/log directory for inspection.

```sh
sudo apt-get update
sudo apt-get install -y build-essential iproute2 libpcap-dev libssl-dev python3-venv
python3 -m venv /tmp/packet-qa-venv
/tmp/packet-qa-venv/bin/python -m pip install meson ninja -r dashboard/requirements.txt
PATH=/tmp/packet-qa-venv/bin:$PATH
meson setup build-live-qa --buildtype=release -Dlive_capture=true -Dsqlite=true
meson compile -C build-live-qa
sudo bash scripts/qa_live_namespace.sh build-live-qa/dpi_engine /tmp/packet-qa-venv/bin/python
```

In the warm-start matrix, each worker count had one warm-up and three timed repetitions per size/distribution. Every timed run checked packet accounting. The million-record mixed capture produced median rates of 75,652 / 78,147 / 78,308 / 75,767 / 77,261 packets/s for 1 / 2 / 4 / 8 / 16 workers. At 77,000 mixed records the respective medians were 91,056 / 101,834 / 83,719 / 100,275 / 70,929. At one million repeated single-flow records they were 87,625 / 82,180 / 84,510 / 77,781 / 87,163. Exact repetitions, ranges, CPU and sampled working sets are in sprint-scaling.jsonl. Reproduce with `python -m scripts.qa_worker_scaling <release-engine> --repeat 3`. Some runs overlapped the soak on this shared Windows host.

Profiling is opt-in with `meson setup <build> --buildtype=release -Dsqlite=true -Dreplay_profile=true`. On 77,000 mixed records, the reader's sampled anomaly checks averaged 406–441 ns (median of repetition means by worker count). No instrumented queue waited for capacity. For one and four workers the sampled reader-to-decision p95 upper bin was 32 µs for both; p99 upper bins were 64 and 128 µs respectively. Sampling occurs every 257th record; the timing excludes file read and output write. The 1M mixed throughput ordering reversed the 77k result. These observations do not establish a lock or cache bottleneck. No detector was removed and no worker-count default was changed.

During the 3,605 s signed-listener soak the sampled dashboard working set ranged from 26.85 to 53.09 MiB. Authenticated stats reads had p50/p95/p99 of 4.63/11.71/1,043.67 ms. Earlier 3,607 s run: 4.28/6.13/8.40 ms. These shared-host runs differed in concurrent workloads. IPC uses a bounded nonblocking send queue and has no durable per-event acknowledgment. Packet accounting was exact in the instrumented soak, but the receiver cannot establish complete telemetry delivery from SQLite row counts.

### Native coverage reproduction

The profiled ten-million-record mixed workload completed two timed runs per worker count across sprint-10m.jsonl and sprint-10m-resume.jsonl. The interrupted original batch preserved its completed rows. The resumed batch warmed each remaining configuration before measuring it. All ten timed runs produced 6,762,251 forwarded and 3,237,749 blocked records each. This checks totals; the separate 77k matrix checks individual decision identity. Reproduce with `python -m scripts.qa_worker_scaling <profile-engine> --distribution mixed --sizes 10000000 --repeat 2`. Shared-host variability and two observations per configuration limit scalability conclusions.

| Workers | Median packets/s | Min–max packets/s | Median sampled CPU, % of one core | Highest sampled RSS, MiB |
|---:|---:|---:|---:|---:|
| 1 | 49,601 | 48,709–50,494 | 223 | 10.4 |
| 2 | 53,525 | 41,130–65,920 | 209 | 13.1 |
| 4 | 46,121 | 44,552–47,690 | 238 | 10.2 |
| 8 | 64,890 | 50,159–79,621 | 249 | 9.7 |
| 16 | 60,851 | 53,069–68,632 | 230 | 10.0 |

### Compiler diagnostics

Fresh MSVC Debug, MSVC AddressSanitizer and LLVM UndefinedBehaviorSanitizer builds also passed all nine Meson targets. Reproduce the sanitizer builds with `--buildtype=debugoptimized -Dsqlite=true -Db_sanitize=address` on MSVC or `-Db_sanitize=undefined` on LLVM-MinGW targeting Windows 10. The UBSan run used `halt_on_error=1:print_stacktrace=1`. Logs are sprint-final-debug.log, sprint-final-asan.log and sprint-ubsan.log. TSan remains verified only on the hosted baseline.

Clang-Tidy completed core analyzer and use-after-move checks on ipc_emitter.cpp, dpi_engine.cpp, pcap_reader.cpp and fast_path.cpp with no diagnostics using the LLVM-MinGW target and its compiler include paths. Ruff E9/F821 checks passed. After the WebSocket change, all three browser smoke suites passed at each of the three viewports with axe enabled (sprint-ws-chrome.log, sprint-ws-firefox.log, sprint-ws-webkit.log).

Windows x64, LLVM-MinGW 20261215, Clang 23.1.8. Put its bin directory on PATH, set CC=clang, CXX=clang++, CXXFLAGS to `-D_WIN32_WINNT=0x0A00 -fprofile-instr-generate -fcoverage-mapping` and LDFLAGS to `-fprofile-instr-generate`. Configure a fresh Debug Meson build with SQLite enabled. Set LLVM_PROFILE_FILE to an absolute path ending in `run-%m-%p.profraw` inside a new directory. Run all Meson tests, run packet_analyzer against test_dpi.pcap, then run scripts.qa_engine_restart with the instrumented engine and 77k capture. Finally run `python -m scripts.qa_llvm_report <build> <profiles> <llvm-bin>`. Scope includes compiled project src and include files from the four binaries, excluding the test harness body, dependencies and inactive build paths.

### Release decision

The local ZIP is build-final/PacketAnalyzer-Windows-x64-RC.zip (SHA-256 `0b4ff5e9b2b053bc96afef424150bf325a927c3660ca3d2682cba60f80a5d355`). Its engine SHA-256 is `4a3eb90ab19e90e64ff0d7de677b0d9840ac7645323052e360ea62dc8b259c27`. It contains the installed engine and rules CLI, the dashboard, schema, sample feed, VPN ranges and installation documentation. The candidate was extracted into a fresh directory for the paired rollback test. The Python runtime, dashboard dependencies and Npcap runtime were already installed on the test host.

| Category | Award | Evidence |
|---|---:|---|
| Functional correctness | 23/25 | Per-ID replay, container integrity and corrected HTTP labels. Broader detector corpus open. |
| Security | 17/20 | Listener proof, replay tests and a real TLS proxy. Operational trust and resource controls open. |
| Performance | 8/15 | Repeated scaling measurements and sampled queue/latency profile. Tail latency unresolved. |
| Reliability | 9/10 | Hour-long integrated runs and transactional recovery. Complete delivery and slow-client recovery unverified. |
| UI/UX and accessibility | 7/10 | Three browser engines and viewports. Manual audit open. |
| Code quality | 9/10 | Two local compilers; sanitizer evidence on c1184cf. Candidate sanitizer matrix pending. |
| Automated coverage | 4/5 | Both languages measured; both miss line/statement and branch targets. |
| Deployment readiness | 3/5 | Paired install/upgrade/rollback exercised locally. Hosted candidate verification and live capture pending. |

Local development **GO**. Isolated portfolio demonstration **CONDITIONAL GO** with matched binaries and dashboard. Internal beta **NO-GO** pending delivery/recovery and live-environment checks. Production **NO-GO**. Prior scores were 46, 63, 67 and 75.

## Hosted verification for commit c1184cf

All 13 PR checks passed. The results below supersede the December 16 entries for hosted builds and sanitizers. [Hosted run](https://github.com/namann5/Packet_analyzer/actions/runs/50255349521)

| Gate | Reproduction | Environment | Expected and observed | Status | Remaining risk |
|---|---|---|---|---|---|
| H1 | Configure, compile and run Meson tests as specified in .github/workflows/ci.yml | Hosted Windows, Ubuntu and macOS | Debug and Release passed on all three systems | Pass | Release packaging and rollback have separate gates |
| S2 diagnostics | Configure with `-Db_sanitize=address,undefined` or `-Db_sanitize=thread`, then run `meson test -C build --print-errorlogs` using the workflow environment | Hosted Ubuntu | Both jobs passed with halt-on-error enabled and leak detection enabled in ASan | Pass | Results cover exercised paths. Native coverage remains unmeasured |
| U1 browser jobs | Run the PR browser workflow | Hosted Chromium, Firefox and WebKit | All three smoke jobs passed | Pass | Manual accessibility and external proxy deployment remain open |
| L1 build portion | Configure with `-Dlive_capture=true`, build and run Meson tests | Hosted Ubuntu with libpcap | Build and tests passed | Pass for build | Live capture on an authorized interface remains unverified |

The first hosted run detected a misaligned 32-bit TCP header read. Seven Ethernet, TCP and UDP scalar reads in src/packet_parser.cpp now copy bytes into aligned local values before byte-order conversion. The failing sanitizer suite passed on the fixed revision. [Prior run](https://github.com/namann5/Packet_analyzer/actions/runs/50254438918)

**Updated provisional score 75/100.** Code quality rises from 8 to 9 for the diagnosed alignment defect and passing sanitizer suites. Deployment readiness rises from 1 to 2 for successful hosted builds and tests. The other six category scores retain their December 16 values. Local development GO, isolated portfolio demonstration CONDITIONAL GO, internal beta NO-GO and production NO-GO.

## December 16 baseline

Production verdict **NO-GO**. All local runs used Windows x64, MSVC 19.44 and isolated fixture data.

| Gate | Requirement and expected result | Command or evidence | Actual result | Status and remaining risk |
|---|---|---|---|---|
| D1 | Exactly one decision per readable record, identical at 1/2/4/8/16 workers | `python -m scripts.qa_replay_matrix build-qa-dec16-release/dpi_engine.exe build-final/replay-77000.pcap 77000`, build-final/dec16-decisions.log | 50 runs, 61,006 forwarded and 15,994 blocked per run. One decision digest across 3,850,000 records. YouTube rule enabled | Pass for this capture. Earlier 63,504 forwarded used a different rule configuration |
| D2 | Known boundary decisions, malformed rejection, duplicates, interleaving, reverse flow, timestamp reversal | `python tests/replay_decisions.py build-qa-dec16-release/dpi_engine.exe` | Five forwards, three blocks and one rejection in each of 50 runs. Each ID occurred once | Pass. Simultaneous detector conditions and truncated PCAP containers still need an oracle |
| B1 | Clean Windows Debug and Release, passing native and dashboard suites | `meson setup build-qa-dec16-release --buildtype=release -Dsqlite=true`, then `meson test -C build-qa-dec16-release --print-errorlogs`. Substitute debug for release for Debug. Test logs under each build's meson-logs | Both profiles passed six targets, including the new decision regression | Pass |
| S1 | Native memory safety diagnostics | `meson test -C build-qa-asan --print-errorlogs`, compile_commands.json contains /fsanitize=address | Six targets passed after rebuild | Pass for Windows ASan. Race and leak detection still open |
| S2 | Linux TSan, UBSan, LSan and native coverage | `wsl -d Ubuntu-22.04 -- sh -c pwd` | Installed distro failed to attach ext4.vhdx, ERROR_PATH_NOT_FOUND | Blocked on this Linux environment |
| P1 | Python regression and 85% statements / 75% branches | Python coverage command in TEST_COVERAGE_REPORT.md, build-final/dec16-coverage.json | 56 passed. 955/1,360 statements (70.22%), 208/404 branches (51.49%) | Regression pass. Coverage target fail |
| C1 | Native 80% statement / 70% branch coverage | No instrumented native coverage export | Unmeasured | Not Run |
| A1 | Sensitive reads and mutations require separate credentials. Invalid or replayed telemetry rejected before ingestion | dashboard/test_api_fixes.py, signed restart harness | HTTP credential tests and unauthorized socket test passed. Duplicate and cross-connection frame replays rejected | Pass for tested paths. TLS termination, authenticating the listener to the engine and browser credentials through a real proxy remain unverified |
| R1 | Native restart reconnects and persists new session | `python -m scripts.qa_engine_restart build-qa-dec16-release/dpi_engine.exe build-final/replay-77000.pcap` | Two native processes, two completed SQLite sessions, 811 flow rows each | Pass. Persistence confirms receipt, not complete delivery of all IPC messages |
| R2 | 60-minute integrated soak and failure recovery | Earlier 30-minute read-only dashboard soak in RELIABILITY_TEST_REPORT.md | Combined 60-minute run, storage failure and slow-client recovery outstanding | Not Run |
| U1 | Browser smoke and axe | `python -m scripts.qa_browser_smoke` with QA_AXE and QA_BROWSER | Chrome, Firefox and WebKit passed at 1440, 768 and 390 pixels before the new reader-auth change | Pass for local smoke at that revision. Protected browser session unverified |
| F1 | Post-fix replay baseline | `python -m scripts.qa_native_replay build-qa-dec16-release/dpi_engine.exe`, build-final/dec16-replay.log | At 77k records, 1/4 workers: 120,460/109,812 pps, 71.81/65.46 Mbps, 0.639/0.701 s, 227/243% CPU, 8.99/9.24 MiB peak RSS | Pass for offline accounting. No statistically controlled before/after comparison, lock profile or latency distribution |
| Q1 | Detection labels independent of engine | tests/replay_decisions.py | Eight valid policy-labeled datagrams. Three expected blocks, five expected forwards, zero incorrect decisions. Ninth record rejected as malformed | Pass for policy fixture only. Broad detector precision and recall unverified |
| H1 | Actual hosted Debug/Release and sanitizer matrix | .github/workflows/ci.yml | Edited locally. Execution requires authorization | Blocked |
| L1 | Authorized live capture, artifact install, health and rollback | No live or rollback run for this tree | Unverified | Not Run |

## Readiness and score

**Local development GO** on the tested Windows setup. **Portfolio demonstration CONDITIONAL GO** with isolated offline PCAP and demo credentials. **Internal beta NO-GO** pending protected deployment and recovery testing. **Production NO-GO** pending the outstanding release gates.

Using the original weights, provisional score **73/100**. Functional correctness 22/25 (per-ID oracle and full replay), security 16/20 (signed frames and read credentials), performance 7/15 (offline sample), reliability 8/10 (native restart), UI/UX 7/10 (prior browser coverage), code quality 8/10 (Windows ASan), automated coverage 4/5 (measured Python shortfall, native unmeasured), deployment 1/5 (hosted results outstanding). Earlier assessments were 46, 63 and 67.

## December 25 local verification

M90-IPC-ACK-LOSS passed. A loopback fault fixture discarded the first listener receipt after querying SQLite to verify the event had committed. The native sender reconnected; both offered fixture IDs were acknowledged and stored once, with matching identities and SQLite integrity ok. Reproduce with python -m scripts.qa_lost_receipt build-final/mission90/qa_ipc_sender.exe. Artifact: build-final/mission90-lost-receipt.log.

Windows LLVM MinGW/gcovr export measured 3,512/4,974 lines (70.61%) and 2,842/6,805 branches (41.76%). Both candidate targets failed. Snapshot from the offline Debug build, Meson tests, standalone viewer and detector fixture. Additional lost-receipt and engine restart runs occurred after the export. Artifact: build-final/mission90-native-coverage.json. Hosted GCC coverage is pending.

On December 25 the local dashboard process was absent and the endurance harness had no exit record. Last uninterrupted window: 1,342.266 seconds after a 108.906-second sampling gap. All 8,393,000 packets across the complete file were accounted for (6,649,654 forwarded, 1,743,346 blocked). This does not satisfy END-01. The native scaling sweep also stopped partway through the 10-million-record mixed workload; no full-matrix aggregate is reported.
