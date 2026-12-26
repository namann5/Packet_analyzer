# Phase III reproduction guide

The release candidate is [2fda76a2154e749602b29faf284698d67358fed3](https://github.com/namann5/Packet_analyzer/commit/2fda76a2154e749602b29faf284698d67358fed3). This directory records measurements of that code. Reproduce in a fresh checkout. Local JSON and JSONL logs were converted from PowerShell output to UTF-8. The local pytest path prefix was removed. Hosted job summaries retain job IDs and URLs. No validation thresholds were changed.

## Environments

Local hardware was an Intel Core i5-11400H at 2.70 GHz with 12 logical processors and 16,904,396,800 bytes of usable RAM. The host ran Windows 11 build 26300 and Python 3.12.10. Release replay used LLVM MinGW Clang 23.1.8, Meson, Ninja, bundled SQLite and the offline engine. Put the LLVM MinGW bin directory on PATH for its runtime DLLs. Hosted GCC counts come from GitHub's Ubuntu and Windows runners. Build and package steps are recorded in the exact [workflow](https://github.com/namann5/Packet_analyzer/blob/2fda76a2154e749602b29faf284698d67358fed3/.github/workflows/ci.yml).

```powershell
git switch --detach 2fda76a2154e749602b29faf284698d67358fed3
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r dashboard/requirements.txt coverage pip-audit pypdf psutil meson ninja
$env:CC="clang"
$env:CXX="clang++"
$env:CXXFLAGS="-D_WIN32_WINNT=0x0A00"
meson setup build-rc --buildtype=release -Dsqlite=true
meson compile -C build-rc
meson test -C build-rc --num-processes 1 --print-errorlogs
```

## Security, reports and coverage

Run the scanner on the requirements and their resolved dependencies. A later index resolution can differ. [audit.json](audit.json) has the measured versions. [report.log](report.log) records a separate strict pypdf check of a three-page, 124-application response. The normal suite covers report contents, hostile delimiters, pagination and cross-reference offsets. [pytest-isolated.log](pytest-isolated.log) records the Windows run. Use a new empty directory for each pytest base.

```powershell
python -m pip check
python -m pip_audit -r dashboard/requirements.txt -f json -o audit.json
python -m coverage run --branch --source=dashboard,ai_agent --omit='*/test_*.py' -m pytest dashboard tests test_m5_harness.py -q --basetemp=build-rc/new-pytest-base
python -m coverage json -o python-coverage.json
python -m scripts.qa_coverage_gate python-coverage.json
python -m scripts.qa_rule_failures build-rc
python -m scripts.qa_detector_boundaries build-rc/dpi_engine.exe
python -m scripts.qa_lost_receipt build-rc/qa_ipc_sender.exe
python -m scripts.qa_outbox_recovery build-rc/qa_ipc_sender.exe
```

[Hosted matrix](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) and [continuous verification](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230) ran on the same SHA. Download the full branch details from the native coverage artifacts and reproduce the thresholds with the commands below. The test driver exclusion in the workflow predates Phase III. No production filters or coverage overrides were added.

```powershell
gh run download 51925470278 --pattern '*coverage*' -D build-rc/hosted
python -m scripts.qa_coverage_gate build-rc/hosted/native-coverage-ubuntu-latest/native-coverage.json
python -m scripts.qa_coverage_gate build-rc/hosted/native-coverage-windows-latest/native-coverage.json
gh run download 51925466230 -n endurance-evidence -D build-rc/hour
```

Raw summaries are [Linux native](ubuntu-native.json), [Windows native](windows-native.json), [Linux Python](ubuntu-python.json) and [Windows Python](windows-python.json). [summary.json](summary.json) includes the covered and total counts and the breakdown of missing exception edges from native-details.json. Each entry in files, lines, branches with zero count and throw set is a missed exception edge. The native gates must return nonzero for the measured results.

## Performance and reliability

Run each command sequentially on an otherwise idle system. The release engine and QA sender share a build. Leave the HTTP and WebSocket policies enabled. Each API invocation runs five repetitions. For diagnostic runs only, set QA_PROFILE to 1 before starting the command. The diagnostic data includes overlapping timings for reader authentication, pool dispatch, connection setup, event reads, response serialization and broadcast. The diagnostic run overlapped native work and is excluded from the acceptance series. The uninstrumented [confirmation series](api-confirmation.jsonl) ran after the replay matrix. The original single-process comparison includes an unpaced spike after the four paced stages. [Read profiles](queries.txt) use independently seeded tables. [Lock trials](locks.jsonl) exercise concurrency during a deliberately held SQLite lock.

```powershell
python -u -m scripts.qa_fixed_rate
python -u -m scripts.qa_capacity build-rc/qa_ipc_sender.exe --seconds 60 --rates 400 1200 2400 3600 4200 4800 5400 7200 9600 20000
python -u -m scripts.qa_worker_scaling build-rc/dpi_engine.exe --repeat 2 --distribution all --sizes 77000 1000000 10000000
python -u -m scripts.qa_fixed_rate
python -u -m scripts.qa_capacity build-rc/qa_ipc_sender.exe --seconds 120 --rates 4200 4350 4500 4650
python -u -m scripts.qa_request_timing . --independent-clients
python -m scripts.qa_database_queries
python -m scripts.qa_api_lock_latency
python -u -m scripts.qa_capacity build-rc/qa_ipc_sender.exe --seconds 120 --rates 4650
python -c "from pathlib import Path; s=Path('test_dpi.pcap').read_bytes(); Path('build-rc/endurance.pcap').write_bytes(s[:24]+s[24:]*1000)"
python -u -m scripts.qa_integrated_soak build-rc/dpi_engine.exe build-rc/endurance.pcap --minutes 60
```

* [API trials](api.jsonl) use four generator processes and a separate server on loopback. Each client holds a WebSocket and its own Basic-authenticated HTTP client. Each schedules one request per second for eight seconds, alternating stats and events, with telemetry writes targeted every 50 ms. The event query in this fixture reads an initially empty alerts table. Delivery of a populated table is a separate workload. HTTP times include response decoding. Scheduled time also includes wake-up delay. Negative scheduling offsets indicate early timer wakes. No warm-up samples were removed.
* [Capacity](capacity.jsonl), [refinement](refine.jsonl) and [4,650 retry](rate-retry.jsonl) use native staged security-alert fixtures, one 100 ms offer batch at a time. Per-second samples give cumulative offered, staged, committed and acknowledged event counts, instantaneous staging depth, spool and journal bytes, CPU percent and RSS bytes in dashboard then producer order. A commit count here denotes durable event rows. The fixture does not count SQLite transaction calls. Drain time includes process exit and FIFO recovery if required. The marker is excluded from the offered workload. A 4 MiB outbox page cap excludes temporary rollback journal space. [Rates](rates.csv) preserves the interrupted 4,650 trial and its retry separately. The original took 222.49 seconds for a 120-second schedule and cannot establish sustainable capacity.
* [Native replay](matrix.jsonl) uses one load balancer and 1, 2, 4, 8 or 16 flow workers. Rep 0 is warm-up. Reps 1 and 2 are measured in seeded shuffled order. The SHA-256 bitmap identifies forwarded input indices from unique capture timestamps, independent of output order. The rejected boundary indices are known from construction. The hash cannot identify a change of reason for the same blocked input. Seconds measure full replay wall time. Sampled CPU may exceed 100% on multiple cores. Memory and CPU sampling every 10 ms can miss short peaks.
* The continuous workload replays a 77,000-packet PCAP with durable IPC and an authenticated, deliberately slow WebSocket. The harness checks accounting and integrity during replay, restarts the dashboard and requires a final authenticated marker. Its throughput is specific to that offered load.

## Browser and deployment

```powershell
python -m pip install playwright
python -m playwright install chromium firefox webkit
npm install --prefix build-rc/axe --no-save axe-core@4.10.3
$env:QA_AXE="build-rc/axe/node_modules/axe-core/axe.min.js"
$env:QA_SCREENSHOTS="build-rc/views"
$env:QA_BROWSER="chromium"
python -m scripts.qa_browser_smoke
python -m scripts.qa_proxy_auth path/to/caddy.exe path/to/openssl.exe
```

Repeat the browser command with firefox and webkit. The local [Chrome test](browser.log) and [TLS fixture](proxy.log) supplement the hosted browser jobs. The local screen review used paused data at 390, 768 and 1,440 px. No live assistive-technology session was available. The clean-host job stages the Windows offline archive, creates an empty runtime, installs the candidate, exercises upgrade and paired rollback to c1184cf and removes the staged installation. It does not validate a production host.

[Phone view](chrome-390.png) · [Tablet view](chrome-768.png) · [Desktop view](chrome-1440.png)

The JSONL exports retain structured records. Plain console diagnostics such as listener startup messages are omitted from those files. The local [original client](legacy.jsonl) ran with QA_PROFILE enabled. The [lock probes](locks.jsonl) and [query samples](queries.txt) provide additional SQLite diagnostics.
