project(
  'packet_analyzer',
  'c',
  'cpp',
  version: '1.0.0',
  default_options: [
    'cpp_std=c++17',
    'warning_level=3',
    'buildtype=release',
  ],
)

# ---------------------------------------------------------------------------
# Core engine sources (modular architecture)
# ---------------------------------------------------------------------------
engine_sources = files(
  'src/main_dpi.cpp',
  'src/dpi_engine.cpp',
  'src/pcap_reader.cpp',
  'src/packet_parser.cpp',
  'src/sni_extractor.cpp',
  'src/types.cpp',
  'src/rule_manager.cpp',
  'src/connection_tracker.cpp',
  'src/load_balancer.cpp',
  'src/fast_path.cpp',
  'src/capture_source.cpp',
  'src/rules_store.cpp',
  'src/anomaly_detector.cpp',
  'src/blocklist.cpp',
  'src/vpn_detector.cpp',
  'src/events.cpp',
  'src/ipc_emitter.cpp', 'src/telemetry_outbox.cpp',
)

extra_deps = []
if get_option('replay_profile')
  add_project_arguments('-DDPI_REPLAY_PROFILE', language: 'cpp')
endif
if host_machine.system() == 'windows'
  extra_deps += meson.get_compiler('cpp').find_library('ws2_32', required: true)
  extra_deps += meson.get_compiler('cpp').find_library('bcrypt', required: true)
elif host_machine.system() != 'darwin'
  crypto_dep = dependency('libcrypto', required: false)
  if crypto_dep.found()
    extra_deps += crypto_dep
    add_project_arguments('-DDPI_HAVE_LIBCRYPTO', language: 'cpp')
  endif
endif

# Optional bundled SQLite backend for persistent rules.  The amalgamation is
# vendored under third_party so no platform SQLite development package is
# needed.
sqlite_sources = []
sqlite_include_dirs = []
if get_option('sqlite')
  add_project_arguments('-DHAVE_BUNDLED_SQLITE=1', language: 'cpp')
  sqlite_sources = files('third_party/sqlite/sqlite3.c')
  sqlite_include_dirs = [include_directories('third_party/sqlite')]
endif

# ---------------------------------------------------------------------------
# Threads dependency (required for the multi-threaded fast-path engine)
# ---------------------------------------------------------------------------
thread_dep = dependency('threads')

# Python discovery is shared by the Npcap SDK probe and the Python tests.
py_mod = import('python')
py_inst = py_mod.find_installation('python3', required: false)
if not py_inst.found()
  py_inst = py_mod.find_installation('python', required: false)
endif
py_probe = py_inst
if not py_probe.found()
  py_probe = find_program('py', required: false)
endif
if not py_probe.found()
  py_probe = find_program('python', required: false)
endif

# ---------------------------------------------------------------------------
# Optional: libpcap for live capture (Track A). Enabled via -Dlive_capture=true
live_capture = get_option('live_capture')
pcap_dep = disabler()
pcap_deps = []
pcap_include_dirs = []
if live_capture
  npcap_sdk = get_option('npcap_sdk')
  if npcap_sdk == '' and host_machine.system() == 'windows' and py_probe.found()
    npcap_sdk = run_command(
      py_probe, '-c', 'import os; print(os.environ.get("NPcapSDK", ""))', check: false
    ).stdout().strip()
  endif
  if npcap_sdk != '' and host_machine.system() == 'windows'
    sdk_lib_dir = npcap_sdk / 'Lib' / (host_machine.cpu_family() == 'x86_64' ? 'x64' : 'x86')
    cpp = meson.get_compiler('cpp')
    packet_lib = cpp.find_library('Packet', dirs: [sdk_lib_dir], required: false)
    wpcap_lib = cpp.find_library('wpcap', dirs: [sdk_lib_dir], required: false)
    if packet_lib.found() and wpcap_lib.found()
      add_project_arguments('-DHAVE_LIBPCAP', language: 'cpp')
      pcap_dep = declare_dependency(
        dependencies: [packet_lib, wpcap_lib],
        include_directories: include_directories(npcap_sdk / 'Include'),
      )
      pcap_deps = [pcap_dep]
      pcap_include_dirs += include_directories(npcap_sdk / 'Include')
    else
      error('live_capture=true but Npcap SDK libraries were not found in ' + npcap_sdk + '. Install Npcap runtime + SDK, set NPcapSDK (or -Dnpcap_sdk=...), then reconfigure with `meson setup --reconfigure <builddir>`.')
    endif
  else
    pcap_dep = dependency('libpcap', required: host_machine.system() != 'windows')
    if not pcap_dep.found() and host_machine.system() == 'windows'
      error('live_capture=true but libpcap/Npcap SDK was not found. Install Npcap runtime + SDK, set NPcapSDK or pass -Dnpcap_sdk=<path>, then reconfigure with `meson setup --reconfigure <builddir>`.')
    endif
    if pcap_dep.found()
      add_project_arguments('-DHAVE_LIBPCAP', language: 'cpp')
      pcap_deps = [pcap_dep]
    endif
  endif
endif

win_deps = []
if host_machine.system() == 'windows'
  win_deps += meson.get_compiler('cpp').find_library('urlmon', required: false)
endif

# ---------------------------------------------------------------------------
# DPI engine executable
# ---------------------------------------------------------------------------
engine_include_dirs = [include_directories('include')]
engine_include_dirs += sqlite_include_dirs
if pcap_include_dirs.length() > 0
  engine_include_dirs += pcap_include_dirs
endif

dpi_engine = executable(
  'dpi_engine',
  engine_sources + sqlite_sources,
  dependencies: [thread_dep] + pcap_deps + extra_deps + win_deps,
  include_directories: engine_include_dirs,
  install: true,
)

# ---------------------------------------------------------------------------
# Rules CLI (persistent rule management - Track A)
# ---------------------------------------------------------------------------
dpi_cli = executable(
  'dpi_cli',
  files('src/dpi_cli.cpp', 'src/rules_store.cpp', 'src/rule_manager.cpp', 'src/types.cpp') + sqlite_sources,
  dependencies: thread_dep,
  include_directories: [include_directories('include')] + sqlite_include_dirs,
  install: true,
)

# ---------------------------------------------------------------------------
# Track B Unit & Integration test binary (only built when tests are enabled)
# ---------------------------------------------------------------------------
if get_option('tests')
  executable('qa_ipc_sender', files('tests/ipc_fixture_sender.cpp', 'src/ipc_emitter.cpp', 'src/telemetry_outbox.cpp', 'src/types.cpp') + sqlite_sources,
             dependencies: [thread_dep] + extra_deps, include_directories: [include_directories('include')] + sqlite_include_dirs,
             cpp_args: ['-DDPI_QA_IPC_WITNESS'])
  test_track_b = executable(
    'test_track_b',
    files(
      'src/connection_tracker.cpp',
      'src/rule_manager.cpp',
      'src/test_track_b.cpp',
      'src/anomaly_detector.cpp',
      'src/blocklist.cpp',
      'src/vpn_detector.cpp',
      'src/events.cpp',
      'src/ipc_emitter.cpp', 'src/telemetry_outbox.cpp',
      'src/types.cpp',
      'src/packet_parser.cpp',
    ) + sqlite_sources,
    cpp_args: ['-DDPI_TEST_STARTUP'],
    dependencies: [thread_dep] + extra_deps + win_deps,
    include_directories: [include_directories('include')] + sqlite_include_dirs,
  )
endif

# ---------------------------------------------------------------------------
# Simple packet viewer (baseline tool)
# ---------------------------------------------------------------------------
packet_analyzer = executable(
  'packet_analyzer',
  files('src/main.cpp', 'src/pcap_reader.cpp', 'src/packet_parser.cpp'),
  include_directories: include_directories('include'),
)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if get_option('tests')
  # Absolute paths make all tests independent of meson test's working dir.
  test(
    'engine_smoke',
    dpi_engine,
    args: [
      meson.current_source_dir() / 'test_dpi.pcap',
      meson.current_build_dir() / 'output_test.pcap',
      '--block-app', 'YouTube',
    ],
    timeout: 30,
  )

  if py_inst.found()
    test('labelled_replay', py_inst,
         args: ['-m', 'scripts.qa_labelled_replay', dpi_engine],
         workdir: meson.current_source_dir())
    test('replay_integrity', py_inst,
         args: [meson.current_source_dir() / 'tests' / 'replay_integrity.py', dpi_engine])
    test('ipc_listener_identity', py_inst,
         args: [meson.current_source_dir() / 'tests' / 'ipc_listener_identity.py', dpi_engine,
                meson.current_source_dir() / 'test_dpi.pcap'])
    test('replay_decisions', py_inst,
         args: [meson.current_source_dir() / 'tests' / 'replay_decisions.py', dpi_engine],
         timeout: 120)
    test(
      'rules_cli_persistence',
      py_inst,
      args: [
        meson.current_source_dir() / 'tests' / 'test_rules_cli_persistence.py',
        dpi_cli,
        dpi_engine,
        meson.current_source_dir() / 'test_dpi.pcap',
      ],
      workdir: meson.current_source_dir(),
      timeout: 30,
    )
    r = run_command(py_inst, '-c', 'import pytest', check: false)
    if r.returncode() == 0
      test(
        'dashboard_tests',
        py_inst,
        args: [
          '-m', 'pytest', '--durations=20', '-vv',
          '--basetemp', meson.current_build_dir() / 'dashboard-pytest',
          meson.current_source_dir() / 'dashboard',
        ],
        workdir: meson.current_source_dir(),
        timeout: 60,
      )
    else
      warning('dashboard_tests skipped: pytest is not importable by ' + py_inst.path())
    endif
  else
    warning('rules_cli_persistence and dashboard_tests skipped: Python interpreter not found')
  endif

  test(
    'track_b_unit_tests',
    test_track_b,
    workdir: meson.current_source_dir(),
    timeout: 30,
  )

  test(
    'security_smoke',
    dpi_engine,
    args: [
      meson.current_source_dir() / 'test_malicious.pcap',
      meson.current_build_dir() / 'output_malicious.pcap',
      '--block-vpn',
      '--urlhaus', meson.current_source_dir() / 'data' / 'urlhaus_test_sample.txt',
      '--vpn-ranges', meson.current_source_dir() / 'data' / 'vpn_ranges.json',
      '--events-out', meson.current_build_dir() / 'events_test.jsonl',
    ],
    timeout: 30,
  )

endif
