# Release gates, December 16, 2026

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
