# Test coverage and reproduction

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

| Hosted platform | Python statements ≥85% | Python branches ≥75% | Native lines ≥80% | Native branches ≥70% |
|---|---:|---:|---:|---:|
| Linux | 1,378/1,536 (89.71%) | 388/496 (78.23%) | 3,818/4,673 (81.70%) | **4,074/8,421 (48.38%)** |
| Windows | 1,378/1,536 (89.71%) | 388/496 (78.23%) | 3,839/4,687 (81.91%) | **4,086/8,439 (48.42%)** |

Three of four thresholds pass on both platforms. Both native jobs failed the explicit ratio check. Linux needs another 1,821 covered branches and Windows 1,822 at these denominators. GCC marks 2,371 and 2,383 missed edges respectively as exception paths. All remain counted. The Linux report also shows 300 missed non-throw edges in IPC emission, 225 in the DPI engine and 213 in VPN detection. The branch shortfall remains a release blocker.

The new tests exercise replay following ACK loss, partial frames, transactional rollback, quota exhaustion, outbox restart, rule persistence and precedence, clock expiry, flow eviction, simulator reconnection, and 4,096 seeded parser mutations. The CLI suite forces a failed SQLite rewrite and checks the previously stored rule. Both CI platforms preserve the full JSON and run the gate independently. A duplicate Windows job in the endurance workflow timed out in dashboard tests after 60 seconds. The separate CI job on the identical SHA completed those tests and published the Windows counts above.

The isolated Windows Python run passed 120 tests with a TestClient deprecation warning. The first local attempt had 87 setup errors from denied access to the shared pytest temporary directory. A new isolated base directory resolved that environment problem. The branch ratios here use hosted coverage.py and gcovr, with no compiler-edge filtering added.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) · [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) · [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Earlier assessments

## Candidate 009eb0c

Verified revision `009eb0cb6491ee9dedc022b4c41ac057108d3c8d`. Fifteen of sixteen hosted jobs passed. [Exact candidate run](https://github.com/namann5/Packet_analyzer/actions/runs/51771493586).

Python: 91 passed, 1206/1522 statements (79.24%), 314/478 branches (65.69%). Hosted Linux GCC: 3,129/4,609 lines (67.89%), 3,137/8,245 branches (38.05%). Windows LLVM MinGW: 3,681/5,143 lines (71.57%), 3,058/7,155 branches (42.74%). All coverage targets remain open. Local raw files: closure-py.json, closure-uncovered.txt, batch-native-coverage.json and batch-uncovered.txt under build-final.


## Phase II hosted verification

Tested revision a9b5d5424998e79dda5666a936df146945bc5c29. [Hosted execution](https://github.com/namann5/Packet_analyzer/actions/runs/51762388473).

Local Python: 90 passing cases, 79.18% statement coverage and 65.68% branch coverage. Local Meson: 9/9. Hosted GCC: 3,128/4,583 lines and 3,136/8,197 branches. All four coverage thresholds remain unmet. Build artifacts include phase2-coverage.json and p2-hosted/native-coverage/native-coverage.json under build-final.


## Mission 90 candidate

87 Python cases passed with 79.17% statements and 65.60% branches; see build-final/mission90-py.json and mission90-junit.xml. Candidate native coverage remains unverified. Working tree on remediation/mission-90-dec24, based on d87db39. See [remediation register](REMEDIATION_PROGRESS.md).


## December 24 verification

The complete local Python suite passed 84/84 in 19.25 s with one deprecation warning. Six new HTTP tests exercise analyst provider outage, alert suggestions, empty data and blank input. Coverage reached 1,120/1,413 statements (79.26%) and 276/420 branches (65.71%). The 85% and 75% targets remain open. Application revision d87db39, with local QA-only additions. Evidence: build-final/dec24-suite.xml and build-final/dec24-coverage.json.


## Candidate verification, 19 December 2026

Tested candidate `d87db3937e397030b3b3148a5f590700767dfbbc`. The change after `2ec7019` only builds the standalone viewer in the coverage workflow. Local measurements used Windows x64, isolated fixtures and SQLite stores. [Hosted execution on d87db39](https://github.com/namann5/Packet_analyzer/actions/runs/50507637704).

| Configuration | Statements or lines | Branches |
|---|---:|---:|
| Windows Python, coverage.py | 1,079/1,413 (76.36%) | 251/420 (59.76%) |
| Linux GCC, hosted gcovr | 3,097/4,418 (70.10%) | 3,100/7,789 (39.80%) |
| Windows LLVM MinGW, per-TU gcovr | 3,616/4,945 (73.12%) | 3,012/6,729 (44.76%) |

The four thresholds (85/75 Python, 80/70 native) remain unmet. The old multi-object LLVM export reported mismatched inline/unused functions; the wrapper now rejects this warning. Clean per-translation-unit gcov data supersedes that export. Compiler-specific denominators differ. The Linux job compiles all targets, tests and runs the standalone viewer before exporting the report. It measures the offline configuration.

Reproduce Python using `python -m coverage run --branch --source=dashboard,ai_agent --omit="*/test_*.py" -m pytest dashboard tests test_m5_harness.py` and `python -m coverage json`. Native: configure `meson setup build --buildtype=debug -Dsqlite=true -Db_coverage=true`, compile, run Meson tests serially, run `build/packet_analyzer test_dpi.pcap`, then execute the gcovr filters in .github/workflows/ci.yml. Artifacts: advanced-final-python.json, advanced-native-all-targets.json and advanced-hosted-coverage/native-coverage.json in build-final.

### Earlier assessments


The sprint candidate passed 74 Python tests. Measured Python coverage was 75.67% of statements and 57.56% of branches. LLVM measured 69.63% of compiled project C++ lines and 54.81% of branch outcomes in the Windows offline build. The multi-binary export warned of mismatched function data. All four engineering targets remain open. [Sprint release gates](RELEASE_GATE_MATRIX.md)

## Earlier evidence

Fresh Windows regression: 56 Python tests passed, 70.22% statement coverage and 51.49% branch coverage. Windows Debug, Release and ASan each passed six Meson targets. The local WSL Ubuntu virtual disk could not be mounted. [December 16 release gates](RELEASE_GATE_MATRIX.md)

Windows, MSVC 19.44, Python 3.12, Meson, Ninja, SQLite enabled. Run the following PowerShell commands from the repository. Choose unused paths for pytest temporary directories.

```powershell
meson setup build-qa-debug --buildtype=debug -Dsqlite=true
meson setup build-qa-release --buildtype=release -Dsqlite=true
foreach ($variant in 'debug','release') {
    $directory = "build-qa-$variant"
    meson compile -C $directory
    $env:PYTEST_ADDOPTS = "--basetemp=$((Resolve-Path $directory).Path)/qa-temp"
    meson test -C $directory --print-errorlogs
}
Remove-Item Env:PYTEST_ADDOPTS
python -m coverage run --branch --source=dashboard,ai_agent --omit='*/test_*.py' -m pytest -q dashboard tests test_m5_harness.py --basetemp=build-final/qa-report-temp
python -m coverage json
ruff check --select E9,F821 dashboard ai_agent.py scripts tests
python -m scripts.qa_browser_smoke
```

| Scope | Verified result |
|---|---|
| Windows Debug and Release | Each passed five Meson targets, including Track B, engine smoke, security smoke, CLI rule persistence and dashboard tests. |
| Python regression | 54 passed. One Starlette TestClient deprecation warning. Meson also invokes a subset of these tests. |
| Python statement coverage | 902 of 1,291 executable statements, 69.87%. |
| Python branch coverage | 191 of 378 branches, 50.53%. |
| Ruff syntax and undefined names | Passed after simplifying an existing dashboard assertion. |
| Chrome | Three viewports passed with HTTPS dependencies blocked. Verified empty state, keyboard focus, map fallback, pause and WebSocket snapshot. |
| Native replay | Six configurations accounted for all input packets and matched reported forwards to output PCAP records. |

Raw results are in build-qa-debug/meson-logs/testlog.txt, build-qa-release/meson-logs/testlog.txt and build-final/qa-coverage.json. Initial Meson dashboard runs hit access denial in the inherited pytest temporary directory. Both configurations passed on retry with separate writable fixture directories.

Python percentages cover dashboard and ai_agent only. Native and frontend line/branch coverage are unmeasured. Cross-platform CI execution, labeled classification corpus, full browser workflow matrix, accessibility with assistive technology, native leak/race diagnostics and live capture remain open. CI configuration alone supplies no execution evidence.

## December 25 local verification

Windows LLVM MinGW/gcovr export measured 3,512/4,974 lines (70.61%) and 2,842/6,805 branches (41.76%). Both candidate targets failed. Snapshot from the offline Debug build, Meson tests, standalone viewer and detector fixture. Additional lost-receipt and engine restart runs occurred after the export. Artifact: build-final/mission90-native-coverage.json. Hosted GCC coverage is pending.
