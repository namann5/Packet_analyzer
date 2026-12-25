# Test coverage and reproduction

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
