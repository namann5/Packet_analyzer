# Packet Analyzer architecture

The native capture reader parses Ethernet and IPv4, dispatches packet jobs to load balancers and flow workers, and records enforcement decisions. IPv4 continuation fragments are rejected before transport dispatch. This implementation does not reassemble fragmented datagrams. IPv6 traffic remains outside the DPI classification scope.

The IPC emitter isolates socket I/O from packet workers with a bounded 10,000-entry queue and one pending sender item. Under keyed IPC, each emitted object carries a producer identifier and sequence. The sender authenticates the listener, signs frames per connection, and retries the same pending event after interruption. The receiver authenticates the frame and persists supported flow or security events together with their unique receipt IDs in SQLite. It replies with an authenticated receipt bound to the frame tag after ingestion. Repeated persistent IDs skip state mutation. Aggregate statistics are ephemeral. Acknowledgment of a snapshot only confirms processing.

The queue counts admission failures. Orderly exit reports completed and incomplete deliveries. A crash can discard unacknowledged memory-resident events. The current receipt table has no retention policy. A keyed producer using receipts requires a receipt-capable dashboard; upgrade the dashboard first and test paired rollback. Unkeyed local mode retains its socket-write semantics.

Dashboard HTTP and WebSocket endpoints expose state and database-backed views. Optional analyst proposals require the separate operator approval path. Deployment and access evidence is maintained in SECURITY_AUDIT.md; candidate limitations and failed gates are recorded in REMEDIATION_PROGRESS.md.
