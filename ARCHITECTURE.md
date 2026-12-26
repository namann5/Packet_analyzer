# Packet Analyzer architecture

The native capture reader parses Ethernet and IPv4, dispatches packet jobs to load balancers and flow workers, and records enforcement decisions. IPv4 continuation fragments are rejected before transport dispatch. This implementation does not reassemble fragmented datagrams. IPv6 traffic remains outside the DPI classification scope.

Without a durable outbox the IPC emitter uses a 10,000-entry queue and one pending sender item. Under keyed IPC, each emitted object carries a producer identifier and sequence. The sender authenticates the listener, signs frames per connection, and retries the same pending event after interruption. The receiver authenticates the frame and persists supported flow or security events together with their unique receipt IDs in SQLite. It replies with an authenticated receipt bound to the frame tag after ingestion. Repeated persistent IDs skip state mutation. In memory-only mode, aggregate statistics are ephemeral and snapshot acknowledgments confirm processing.

The queue counts admission failures. Orderly exit reports completed and incomplete deliveries. A crash can discard unacknowledged memory-resident events. The current receipt table has no retention policy. A keyed producer using receipts requires a receipt-capable dashboard; upgrade the dashboard first and test paired rollback. Unkeyed local mode retains its socket-write semantics.

Dashboard HTTP and WebSocket endpoints expose state and database-backed views. Optional analyst proposals require the separate operator approval path. Deployment and access evidence is maintained in SECURITY_AUDIT.md; candidate limitations and failed gates are recorded in REMEDIATION_PROGRESS.md.

## Phase III candidate `2fda76a2154e749602b29faf284698d67358fed3`

Durable IPC accepts up to 16,384 queued offers. A 16 MiB payload reservation also bounds staged frames, including the batch being written. Allocator overhead, socket buffers and the pending SQLite journal require separate space. A full staging queue and an unsuccessful outbox commit increment distinct rejection counters. The packet path does not wait for network delivery. The receiver acknowledges only after the corresponding transaction commits.

The dashboard opens, queries and closes the event database on one executor worker per read. It generates a new JSON payload for each broadcast and rechecks credentials for each connected reader before sending. The report endpoint creates either escaped HTML or a paginated, text-only PDF from the current snapshot. Its PDF path no longer generates an unused HTML document.

[Reproduction and raw evidence](docs/evidence/phase3/README.md) Â· [Hosted CI](https://github.com/namann5/Packet_analyzer/actions/runs/51925470278) Â· [Endurance](https://github.com/namann5/Packet_analyzer/actions/runs/51925466230)

## Durable admission

Set DPI_IPC_OUTBOX to a dedicated local SQLite file and configure DPI_IPC_KEY. The service account needs exclusive access to the file and its journal directory. Each process owns one outbox. Use the same path and authenticated receiver after restart. DPI_IPC_OUTBOX_MIB sets the SQLite page limit (default 64 MiB, supported 1–4096). Reserve additional disk for the temporary rollback journal. DPI_IPC_OUTBOX_RECEIPTS sets the number of optional recently retired IDs to keep (0–9999, default 0). Pending rows remain until a verified receipt; they have no time-based eviction.

Packet workers offer events to a bounded staging queue. A dedicated writer commits batches with synchronous=FULL. An offer becomes durably accepted only when that transaction commits. An abrupt exit can lose uncommitted offers. The explicit sendRawJson admission API returns success only after the outbox commits in this mode. Admission failure increments rejection accounting. Separate sender I/O retires a pending row only after a verified receiver receipt. Durable state snapshots and security events commit their receipt and data in one receiver transaction. Receiver receipt IDs must remain available across retransmissions. Configure outbox mode explicitly; older installations retain their existing delivery semantics.

DASH_CREDENTIAL_FILE selects a deployment-mounted JSON object containing reader and operator records. Each record takes a secret string, expires_at Unix timestamp and optional revoked boolean. Atomically replace this file to rotate credentials. Missing, malformed, expired or revoked records deny access. Reader authorization is checked before protected WebSocket sends. Production operators must provision filesystem ACLs, transport security and per-instance limits. DASH_HTTP_RATE configures the per-process HTTP token bucket (default 1200/s). HTTP bodies are capped at one MiB and the dashboard caps simultaneous WebSockets at 256.

## Bounded delivery batches

Durable producers send up to 64 consecutive outbox rows in one authenticated frame, bounded by the existing 64 KiB frame limit. The receiver validates every item before writing, commits the resulting rows and receipts in one SQLite transaction, and returns a batch-specific authenticated acknowledgment. A failure rolls back the entire transaction. Rows must remain pending until the batch receipt verifies; a receiver that cannot acknowledge this protocol cannot cause retirement. A graceful exit waits up to five seconds for durable delivery after packet workers stop. Remaining rows survive for the next process. Legacy individual signed frames remain supported.
