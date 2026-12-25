# Release gates, December 18, 2026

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
