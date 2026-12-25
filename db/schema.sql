-- Schema for Packet Analyzer DPI Database

CREATE TABLE IF NOT EXISTS capture_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ended_at TIMESTAMP,
    source TEXT,
    interface TEXT,
    packets INTEGER,
    dropped INTEGER
);

CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    app TEXT,
    sni TEXT,
    bytes INTEGER,
    packets INTEGER,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    blocked BOOLEAN,
    FOREIGN KEY(session_id) REFERENCES capture_sessions(id)
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    type TEXT,
    src_ip TEXT,
    severity TEXT,
    details_json TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(session_id) REFERENCES capture_sessions(id)
);

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT,
    value TEXT,
    action TEXT,
    source TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    active BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS blocked_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER,
    rule_id INTEGER,
    reason TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(flow_id) REFERENCES flows(id),
    FOREIGN KEY(rule_id) REFERENCES rules(id)
);


CREATE TABLE IF NOT EXISTS ai_interactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    question TEXT,
    answer TEXT,
    tools_used_json TEXT,
    suggestions_json TEXT,
    provider TEXT,
    model TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS rule_suggestions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT,
    value TEXT,
    reason TEXT,
    status TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    decided_at TIMESTAMP
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_flows_first_seen ON flows(first_seen);
CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_events(created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_src_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(type);
CREATE INDEX IF NOT EXISTS idx_events_folded_type_time ON security_events(UPPER(type), created_at);
CREATE INDEX IF NOT EXISTS idx_blocked_created ON blocked_flows(created_at);

-- The receipt and its telemetry row are committed in the same transaction.
CREATE TABLE IF NOT EXISTS telemetry_receipts (
    delivery_id TEXT PRIMARY KEY NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS telemetry_snapshots (
    delivery_id TEXT PRIMARY KEY REFERENCES telemetry_receipts(delivery_id),
    payload TEXT NOT NULL
) WITHOUT ROWID;
