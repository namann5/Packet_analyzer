# Architecture Diagram — Packet Analyzer DPI Project

## High-Level Architecture

The system follows a modular architecture with clear separation of concerns:

```
+----------------------+       TCP 9000       +----------------------+
|  C++17 DPI Engine    | <----------------> |  Dashboard (FastAPI) |
|  (src/)              |                    |  (dashboard/)        |
+----------------------+                    +----------------------+
         |                                       |
         |  IPC Events:                          |  REST API + WebSocket
         |  - stats                              |  - /api/stats
         |  - anomaly → security_events table    |  - /api/events
         |  - security_alert                     |  - /api/blocked
         |  - app_classified → flows table       |  - /api/connections
         |  - blocklist matches                  |  - /api/rules (CRUD)
         +-------------------------------------->|  - /api/rules/approve
                                                      |  - /api/ai/summary
                                                      |  - /api/ai/suggestions
                                                      +----------------------+
                                                           |
                                                           v
                                              +----------------------+
                                              |  Browser (React/JS)  |
                                              |  (index.html + app.js)|
                                              +----------------------+
                                              |  Chart.js / D3 charts |
                                              |  WebSocket receiver   |
                                              |  Rule management UI   |
                                              |  AI Analyst chat UI   |
                                              +----------------------+
```

## Component Details

### C++17 DPI Engine (`src/`)
- **pcap_reader**: Reads PCAP files, extracts packets
- **rule_manager**: Loads and evaluates rules from JSON (`rules_store.json`)
- **anomaly_detector**: Detects PATTERN_SCAN, SYN_FLOOD, VPN anomalies
- **blocklist**: Maintains blocklist, handles block/unblock operations
- **vpn_detector**: Detects VPN/tunnel traffic patterns
- **IPC emitter**: Sends events via TCP socket to dashboard (`ipc_emitter.cpp`)
  - Uses single `std::mutex socket_mutex_` (Issue #9 regression guard)
  - Events: `stats`, `app_classified`, `anomaly`, `security_alert`

### Dashboard (FastAPI + SQLite)
- **server.py**: Main FastAPI application with all REST endpoints, WebSocket, and IPC bridge
- **db_manager.py**: SQLite database helper functions
- **ai_agent.py**: AI analyst agent with groq/ollama providers
- **IPC bridge**: Receives events from C++ engine via TCP on 127.0.0.1:9000, persists to SQLite DB, updates in-memory state

### SQLite Database (`data/dpi.db`)
- **7 tables**:
  - `capture_sessions` – session metadata
  - `flows` – classified network flows
  - `security_events` – anomaly/security event log
  - `blocked_flows` – blocked connection records
  - `rules` – firewall rules (one source of truth alongside JSON)
  - `ai_interactions` – LLM query/response log
  - `rule_suggestions` – pending AI-suggested rules awaiting approval
- **Indexes**: created_at, src_ip, type for query performance

### Frontend (static HTML/JS)
- **index.html**: Main entry point with 7 UI regions
- **app.js**: Chart.js/D3 visualizations, WebSocket client, API calls
- UI regions:
  - Packet stream display
  - Alert feed with badge styles (MALICIOUS, VPN_DETECTED, VPN_FLAGGED)
  - Throughput chart
  - App breakdown (classified applications)
  - Blocked connections bar chart
  - Network map
  - Packet inspector

### AI Agent (`ai_agent.py`)
- **Providers**: groq (default, free) / ollama (fallback)
- **Model**: llama-3.3-70b-versatile (groq) / llama3.1 (ollama)
- **Tool loop**: Hard cap of 5 steps
- **Tools**: get_stats, get_events(limit≤50), get_blocked, suggest_block_rule
- **suggest_block_rule**: Writes pending row to `rule_suggestions` table; never applies without human approval
- **fallback_analyst**: Uses deterministic rule-based analysis when LLM unavailable

## Data Flow

1. C++ engine reads PCAP → detects anomalies/blocks → emits IPC events
2. Dashboard IPC bridge receives events via TCP 9000 → persists to SQLite → broadcasts via WebSocket
3. Browser receives WebSocket updates → updates Chart.js/D3 visualizations
4. User queries REST API → data served from SQLite
5. AI analyst queries dashboard APIs → gets stats/events/blocked data → generates suggestions
6. User approves block rule → `POST /api/rules/approve` inserts rule into DB and marks suggestion as approved