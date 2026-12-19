#include "fast_path.h"
#include "ipc_emitter.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <chrono>

namespace {

double eventTimestamp(const DPI::PacketJob& job) {
    if (!job.timestamp_valid && job.ts_sec == 0 && job.ts_usec == 0) {
        return std::chrono::duration<double>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    return static_cast<double>(job.ts_sec) +
           static_cast<double>(job.ts_usec) / 1000000.0;
}

}

namespace DPI {

// ============================================================================
// FastPathProcessor Implementation
// ============================================================================

FastPathProcessor::FastPathProcessor(int fp_id,
                                     RuleManager* rule_manager,
                                     PacketOutputCallback output_callback,
                                     AnomalyDetector* anomaly_detector,
                                     Blocklist* blocklist,
                                     VPNDetector* vpn_detector,
                                     IPCEmitter* ipc_emitter,
                                     DPIStats* engine_stats,
                                     bool block_malicious)
    : fp_id_(fp_id),
      input_queue_(10000),
      conn_tracker_(fp_id),
      rule_manager_(rule_manager),
      anomaly_detector_(anomaly_detector),
      blocklist_(blocklist),
      vpn_detector_(vpn_detector),
      output_callback_(std::move(output_callback)),
      ipc_emitter_(ipc_emitter),
      engine_stats_(engine_stats),
      block_malicious_(block_malicious) {
}

FastPathProcessor::~FastPathProcessor() {
    stop();
}

void FastPathProcessor::start() {
    if (running_) return;
    
    running_ = true;
    thread_ = std::thread(&FastPathProcessor::run, this);
    
    std::cout << "[FP" << fp_id_ << "] Started\n";
}

void FastPathProcessor::stop() {
    if (!running_) return;
    
    running_ = false;
    input_queue_.shutdown();
    
    if (thread_.joinable()) {
        thread_.join();
    }
    
    std::cout << "[FP" << fp_id_ << "] Stopped (processed " 
              << packets_processed_ << " packets)\n";
}

void FastPathProcessor::run() {
    while (true) {
        // Get packet from input queue
        auto job_opt = input_queue_.popWithTimeout(std::chrono::milliseconds(100));
        
        if (!job_opt) {
            if (input_queue_.isShutdown() && input_queue_.empty()) break;
            // Periodically cleanup stale connections
            conn_tracker_.cleanupStale(std::chrono::seconds(300));
            continue;
        }
        
        packets_processed_++;
        
        // Process the packet
        PacketAction action = processPacket(*job_opt);
        
        // Call output callback
        if (output_callback_) {
            output_callback_(*job_opt, action);
        }
        
        // Update stats
        if (action == PacketAction::DROP) {
            packets_dropped_++;
        } else {
            packets_forwarded_++;
        }
    }
}

PacketAction FastPathProcessor::processPacket(PacketJob& job) {
    // Stateful anomaly decisions are attached by the ordered capture reader.
    if (job.anomaly_drop) {
        if (job.trace) job.decision_reason = "ANOMALY";
        if (engine_stats_) {
            engine_stats_->blocked_total++;
        }
        if (ipc_emitter_) {
            ipc_emitter_->emitAppClassified(
                job.tuple, appTypeToString(AppType::UNKNOWN), true, "ANOMALY", job.data.size());
        }
        return PacketAction::DROP;
    }

    Connection* conn = conn_tracker_.getOrCreateConnection(job.tuple);
    if (!conn) {
        return PacketAction::FORWARD;
    }

    auto recordDecision = [&]() {
        if (job.trace) {
            job.classification = conn->app_type;
            job.decision_reason = conn->block_reason;
            job.matched_rule = conn->matched_rule;
        }
    };
    // Refresh activity before every security check, including already blocked
    // flows, so active traffic is not evicted as stale state.
    conn_tracker_.updateConnection(conn, job.data.size(), true);
    if (conn->state == ConnectionState::BLOCKED) {
        recordDecision();
        return PacketAction::DROP;
    }
    if (job.tuple.protocol == 6) {
        updateTCPState(conn, job.tcp_flags);
    }

    // Track B: VPN Detection
    if (vpn_detector_) {
        auto vpn_res = vpn_detector_->detect(job);
        if (vpn_res.detected) {
            bool already_vpn = conn->vpn_alerted;

                AppType vpn_app = AppType::VPN_GENERIC;
                switch (vpn_res.type) {
                    case VPNType::WIREGUARD: vpn_app = AppType::WIREGUARD; break;
                    case VPNType::OPENVPN:   vpn_app = AppType::OPENVPN; break;
                    case VPNType::IPSEC:     vpn_app = AppType::IPSEC; break;
                    default:                 vpn_app = AppType::VPN_GENERIC; break;
                }

                bool block = vpn_detector_->isBlock();

                if (!already_vpn) {
                    conn_tracker_.classifyConnection(conn, vpn_app, vpn_res.protocol_name);

                    SecurityAlert alert;
                    alert.timestamp = eventTimestamp(job);
                    alert.alert_type = "VPN_DETECTED";
                    alert.tuple = job.tuple;
                    alert.app_or_domain = vpn_res.protocol_name;
                    alert.blocked = block;
                    alert.reason = "VPN_DETECTED";
                    alert.detail = vpn_res.detail;
                    EventSink::instance().emitAlert(alert);
                    conn->vpn_alerted = true;
                }

                if (vpn_detector_->shouldBlockVPN()) {
                    bool newly_blocked = conn->state != ConnectionState::BLOCKED;
                    conn_tracker_.blockConnection(conn);
                    if (newly_blocked && engine_stats_) {
                        engine_stats_->blocked_by_vpn++;
                    }
                    // The first blocked VPN alert already accounts for the
                    // aggregate counter in EventSink. A live policy change
                    // can block an already-alerted flow, so account for that
                    // transition here only when no blocked alert was emitted.
                    if (newly_blocked && already_vpn && engine_stats_) {
                        engine_stats_->blocked_total++;
                    }
                    if (newly_blocked && already_vpn && ipc_emitter_) {
                        ipc_emitter_->emitAppClassified(
                            job.tuple, appTypeToString(vpn_app), true, "VPN_DETECTED", job.data.size());
                    }
                    conn->block_reason = "VPN";
                    recordDecision();
                    return PacketAction::DROP;
                } else {
                    // Flag-only mode: connection is marked CLASSIFIED and forwarded without blocking counters
                    if (!already_vpn && ipc_emitter_) {
                        ipc_emitter_->emitAppClassified(job.tuple, appTypeToString(vpn_app), false, "", job.data.size());
                    }
                }
            }
        }

    bool was_classified = (conn->state == ConnectionState::CLASSIFIED);

    // Track B: DNS security checks (tunneling + blocklist) must run for every
    // DNS payload on the flow, not only the first, unclassified query.
    if (job.payload_length > 0 &&
        (job.tuple.dst_port == 53 || job.tuple.src_port == 53)) {
        inspectDNSPayload(job, conn);
    }

    if (conn->state == ConnectionState::BLOCKED) {
        recordDecision();
        return PacketAction::DROP;
    }

    // If connection not yet classified, try to inspect payload
    if (!was_classified && job.payload_length > 0) {
        inspectPayload(job, conn);
    }

    if (conn->state == ConnectionState::BLOCKED) {
        recordDecision();
        return PacketAction::DROP;
    }
    
    // Check rules (even for classified connections, as rules might change)
    PacketAction action = checkRules(job, conn);
    recordDecision();

    // Emit single IPC event when connection transitions to CLASSIFIED and is not blocked
    if (!was_classified && conn->state == ConnectionState::CLASSIFIED && action != PacketAction::DROP) {
        if (ipc_emitter_) {
            ipc_emitter_->emitAppClassified(job.tuple, appTypeToString(conn->app_type), false, "", job.data.size());
        }
    }

    return action;
}

void FastPathProcessor::inspectPayload(PacketJob& job, Connection* conn) {
    if (job.payload_length == 0 || job.payload_offset >= job.data.size()) {
        return;
    }
    
    // QUIC/HTTP3 is UDP/443 and has a different packet envelope from TLS/TCP.
    if (tryExtractQUICSNI(job, conn)) {
        return;
    }

    // Try TLS SNI extraction first (most common for HTTPS)
    if (tryExtractSNI(job, conn)) {
        return;
    }
    
    // Try HTTP Host header extraction
    if (tryExtractHTTPHost(job, conn)) {
        return;
    }

    // DNS handling lives in inspectDNSPayload(), invoked for every DNS packet
    // from processPacket(). Basic port-based classification as fallback:
    if (job.tuple.dst_port == 80) {
        conn_tracker_.classifyConnection(conn, AppType::HTTP, "");
        if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(AppType::HTTP)]++;
    } else if (job.tuple.dst_port == 443) {
        conn_tracker_.classifyConnection(conn, AppType::HTTPS, "");
        if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(AppType::HTTPS)]++;
    }
}

void FastPathProcessor::inspectDNSPayload(PacketJob& job, Connection* conn) {
    if (job.payload_length == 0 || job.payload_offset >= job.data.size()) {
        return;
    }

    const uint8_t* payload = job.data.data() + job.payload_offset;
    auto domain = DNSExtractor::extractQuery(payload, job.payload_length);
    if (!domain) {
        return;
    }

    bool first_classification = (conn->state != ConnectionState::CLASSIFIED);
    conn_tracker_.classifyConnection(conn, AppType::DNS, *domain);

    // Track B: DNS Tunneling Heuristics (run for every query on the flow)
    if (anomaly_detector_) {
        anomaly_detector_->inspectDNSQuery(job, *domain);
    }

    // Track B: Malicious Domain Blocklist (URLhaus)
    if (blocklist_ && blocklist_->size() > 0) {
        std::string matched_rule;
        if (blocklist_->isBlocked(*domain, &matched_rule)) {
            if (block_malicious_) {
                    if (job.trace) { conn->block_reason = "MALICIOUS"; conn->matched_rule = matched_rule; }
                conn_tracker_.blockConnection(conn);
                if (engine_stats_) {
                    engine_stats_->blocked_by_malicious++;
                }
            }
            SecurityAlert alert;
            alert.timestamp = eventTimestamp(job);
            alert.alert_type = "MALICIOUS";
            alert.tuple = job.tuple;
            alert.app_or_domain = *domain;
            alert.blocked = block_malicious_;
            alert.reason = "MALICIOUS";
            alert.detail = "Matched URLhaus rule: " + matched_rule;
            EventSink::instance().emitAlert(alert);
        }
    }

    if (first_classification && engine_stats_) {
        engine_stats_->app_counts[static_cast<size_t>(AppType::DNS)]++;
    }
}

bool FastPathProcessor::tryExtractQUICSNI(const PacketJob& job, Connection* conn) {
    if (job.tuple.protocol != 17 ||
        (job.tuple.dst_port != 443 && job.tuple.src_port != 443) ||
        job.payload_offset >= job.data.size() || job.payload_length == 0) {
        return false;
    }

    const uint8_t* payload = job.data.data() + job.payload_offset;
    if (!QUICSNIExtractor::isQUICInitial(payload, job.payload_length)) {
        return false;
    }

    auto sni = QUICSNIExtractor::extract(payload, job.payload_length);
    if (!sni) {
        conn_tracker_.classifyConnection(conn, AppType::QUIC, "");
        if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(AppType::QUIC)]++;
        return true;
    }

    sni_extractions_++;
    AppType app = sniToAppType(*sni);
    if (app == AppType::UNKNOWN) app = AppType::QUIC;
    conn_tracker_.classifyConnection(conn, app, *sni);

    if (blocklist_ && blocklist_->size() > 0) {
        std::string matched_rule;
        if (blocklist_->isBlocked(*sni, &matched_rule)) {
            if (block_malicious_) {
                    if (job.trace) { conn->block_reason = "MALICIOUS"; conn->matched_rule = matched_rule; }
                conn_tracker_.blockConnection(conn);
                if (engine_stats_) engine_stats_->blocked_by_malicious++;
            }
            SecurityAlert alert;
            alert.timestamp = eventTimestamp(job);
            alert.alert_type = "MALICIOUS";
            alert.tuple = job.tuple;
            alert.app_or_domain = *sni;
            alert.blocked = block_malicious_;
            alert.reason = "MALICIOUS";
            alert.detail = "Matched URLhaus rule in QUIC Initial: " + matched_rule;
            EventSink::instance().emitAlert(alert);
        }
    }
    if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(app)]++;
    if (app != AppType::QUIC) classification_hits_++;
    return true;
}

bool FastPathProcessor::tryExtractSNI(const PacketJob& job, Connection* conn) {
    // Only for port 443 (HTTPS) or if it looks like TLS
    if (job.tuple.dst_port != 443 && job.payload_length < 50) {
        return false;
    }
    
    if (job.payload_offset >= job.data.size() || job.payload_length == 0) {
        return false;
    }
    
    const uint8_t* payload = job.data.data() + job.payload_offset;
    auto sni = SNIExtractor::extract(payload, job.payload_length);
    if (sni) {
        sni_extractions_++;
        
        // Map SNI to app type
        AppType app = sniToAppType(*sni);
        conn_tracker_.classifyConnection(conn, app, *sni);

        // Track B: Malicious Domain Blocklist (URLhaus) on TLS SNI
        if (blocklist_ && blocklist_->size() > 0) {
            std::string matched_rule;
            if (blocklist_->isBlocked(*sni, &matched_rule)) {
                if (block_malicious_) {
                    if (job.trace) { conn->block_reason = "MALICIOUS"; conn->matched_rule = matched_rule; }
                    conn_tracker_.blockConnection(conn);
                    if (engine_stats_) {
                        engine_stats_->blocked_by_malicious++;
                    }
                }
                SecurityAlert alert;
                alert.timestamp = eventTimestamp(job);
                alert.alert_type = "MALICIOUS";
                alert.tuple = job.tuple;
                alert.app_or_domain = *sni;
                alert.blocked = block_malicious_;
                alert.reason = "MALICIOUS";
                alert.detail = "Matched URLhaus rule: " + matched_rule;
                EventSink::instance().emitAlert(alert);
            }
        }
        if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(app)]++;
        
        if (app != AppType::UNKNOWN && app != AppType::HTTPS) {
            classification_hits_++;
        }
        
        return true;
    }
    
    return false;
}

bool FastPathProcessor::tryExtractHTTPHost(const PacketJob& job, Connection* conn) {
    // Only for port 80 (HTTP)
    if (job.tuple.dst_port != 80) {
        return false;
    }
    
    if (job.payload_offset >= job.data.size() || job.payload_length == 0) {
        return false;
    }
    
    const uint8_t* payload = job.data.data() + job.payload_offset;
    auto host = HTTPHostExtractor::extract(payload, job.payload_length);
    if (host) {
        AppType app = sniToAppType(*host, AppType::HTTP);
        conn_tracker_.classifyConnection(conn, app, *host);

        // Track B: Malicious Domain Blocklist (URLhaus) on HTTP Host
        if (blocklist_ && blocklist_->size() > 0) {
            std::string matched_rule;
            if (blocklist_->isBlocked(*host, &matched_rule)) {
                if (block_malicious_) {
                    if (job.trace) { conn->block_reason = "MALICIOUS"; conn->matched_rule = matched_rule; }
                    conn_tracker_.blockConnection(conn);
                    if (engine_stats_) {
                        engine_stats_->blocked_by_malicious++;
                    }
                }
                SecurityAlert alert;
                alert.timestamp = eventTimestamp(job);
                alert.alert_type = "MALICIOUS";
                alert.tuple = job.tuple;
                alert.app_or_domain = *host;
                alert.blocked = block_malicious_;
                alert.reason = "MALICIOUS";
                alert.detail = "Matched URLhaus rule: " + matched_rule;
                EventSink::instance().emitAlert(alert);
            }
        }
        if (engine_stats_) engine_stats_->app_counts[static_cast<size_t>(app)]++;
        
        if (app != AppType::UNKNOWN && app != AppType::HTTP) {
            classification_hits_++;
        }
        
        return true;
    }
    
    return false;
}

PacketAction FastPathProcessor::checkRules(const PacketJob& job, Connection* conn) {
    if (!rule_manager_) {
        return PacketAction::FORWARD;
    }
    
    // Parse source IP from tuple
    uint32_t src_ip = job.tuple.src_ip;
    
    // Check blocking rules
    auto block_reason = rule_manager_->shouldBlock(
        src_ip,
        job.tuple.dst_port,
        conn->app_type,
        conn->sni
    );
    
    if (block_reason) {
        // Log the block
        std::ostringstream ss;
        ss << "[FP" << fp_id_ << "] BLOCKED packet: ";
        std::string reason_str = "OTHER";
        
        switch (block_reason->type) {
            case RuleManager::BlockReason::BLOCK_IP:
                ss << "IP " << block_reason->detail;
                reason_str = "IP";
                if (engine_stats_) engine_stats_->blocked_by_ip++;
                break;
            case RuleManager::BlockReason::BLOCK_APP:
                ss << "App " << block_reason->detail;
                reason_str = "APP";
                if (engine_stats_) engine_stats_->blocked_by_app++;
                break;
            case RuleManager::BlockReason::BLOCK_DOMAIN:
                ss << "Domain " << block_reason->detail;
                reason_str = "DOMAIN";
                if (engine_stats_) engine_stats_->blocked_by_domain++;
                break;
            case RuleManager::BlockReason::BLOCK_PORT:
                ss << "Port " << block_reason->detail;
                reason_str = "PORT";
                if (engine_stats_) engine_stats_->blocked_by_port++;
                break;
            case RuleManager::BlockReason::BLOCK_MALICIOUS:
                ss << "Malicious " << block_reason->detail;
                reason_str = "MALICIOUS";
                if (engine_stats_) engine_stats_->blocked_by_malicious++;
                break;
            case RuleManager::BlockReason::BLOCK_VPN:
                ss << "VPN " << block_reason->detail;
                reason_str = "VPN_DETECTED";
                if (engine_stats_) engine_stats_->blocked_by_vpn++;
                break;
            case RuleManager::BlockReason::BLOCK_ANOMALY:
                ss << "Anomaly " << block_reason->detail;
                reason_str = "ANOMALY";
                break;
        }
        if (engine_stats_) engine_stats_->blocked_total++;
        if (ipc_emitter_) {
            ipc_emitter_->emitAppClassified(job.tuple, appTypeToString(conn->app_type), true, reason_str, job.data.size());
        }
        
        std::cout << ss.str() << std::endl;
        
        if (job.trace) { conn->block_reason = reason_str; conn->matched_rule = block_reason->detail; }
        // Mark connection as blocked
        conn_tracker_.blockConnection(conn);
        
        return PacketAction::DROP;
    }
    
    return PacketAction::FORWARD;
}

void FastPathProcessor::updateTCPState(Connection* conn, uint8_t tcp_flags) {
    constexpr uint8_t SYN = 0x02;
    constexpr uint8_t ACK = 0x10;
    constexpr uint8_t FIN = 0x01;
    constexpr uint8_t RST = 0x04;
    
    if (tcp_flags & SYN) {
        if (tcp_flags & ACK) {
            conn->syn_ack_seen = true;
        } else {
            conn->syn_seen = true;
        }
    }
    
    if (conn->syn_seen && conn->syn_ack_seen && (tcp_flags & ACK)) {
        if (conn->state == ConnectionState::NEW) {
            conn->state = ConnectionState::ESTABLISHED;
        }
    }
    
    if (tcp_flags & FIN) {
        conn->fin_seen = true;
    }
    
    if (tcp_flags & RST) {
        conn->state = ConnectionState::CLOSED;
    }
    
    if (conn->fin_seen && (tcp_flags & ACK)) {
        conn->state = ConnectionState::CLOSED;
    }
}

FastPathProcessor::FPStats FastPathProcessor::getStats() const {
    FPStats stats;
    stats.packets_processed = packets_processed_.load();
    stats.packets_forwarded = packets_forwarded_.load();
    stats.packets_dropped = packets_dropped_.load();
    stats.connections_tracked = conn_tracker_.getActiveCount();
    stats.sni_extractions = sni_extractions_.load();
    stats.classification_hits = classification_hits_.load();
    return stats;
}

// ============================================================================
// FPManager Implementation
// ============================================================================

FPManager::FPManager(int num_fps,
                     RuleManager* rule_manager,
                     PacketOutputCallback output_callback,
                     AnomalyDetector* anomaly_detector,
                     Blocklist* blocklist,
                     VPNDetector* vpn_detector,
                     IPCEmitter* ipc_emitter,
                     DPIStats* engine_stats,
                     bool block_malicious) {
    
    // Create FP processors (each has its own input queue)
    for (int i = 0; i < num_fps; i++) {
        auto fp = std::make_unique<FastPathProcessor>(
            i, rule_manager, output_callback, anomaly_detector, blocklist, vpn_detector,
            ipc_emitter, engine_stats, block_malicious);
        fps_.push_back(std::move(fp));
    }
    
    std::cout << "[FPManager] Created " << num_fps << " fast path processors\n";
}

FPManager::~FPManager() {
    stopAll();
}

void FPManager::startAll() {
    for (auto& fp : fps_) {
        fp->start();
    }
}

void FPManager::stopAll() {
    // Stop all FPs (they'll shutdown their own queues)
    for (auto& fp : fps_) {
        fp->stop();
    }
}

FPManager::AggregatedStats FPManager::getAggregatedStats() const {
    AggregatedStats stats = {0, 0, 0, 0};
    
    for (const auto& fp : fps_) {
        auto fp_stats = fp->getStats();
        stats.total_processed += fp_stats.packets_processed;
        stats.total_forwarded += fp_stats.packets_forwarded;
        stats.total_dropped += fp_stats.packets_dropped;
        stats.total_connections += fp_stats.connections_tracked;
    }
    
    return stats;
}

std::string FPManager::generateClassificationReport() const {
    // Aggregate app distribution across all FPs
    std::unordered_map<AppType, size_t> app_counts;
    std::unordered_map<std::string, size_t> domain_counts;
    size_t total_classified = 0;
    size_t total_unknown = 0;
    
    for (const auto& fp : fps_) {
        fp->getConnectionTracker().forEach([&](const Connection& conn) {
            app_counts[conn.app_type]++;
            
            if (conn.app_type == AppType::UNKNOWN) {
                total_unknown++;
            } else {
                total_classified++;
            }
            
            if (!conn.sni.empty()) {
                domain_counts[conn.sni]++;
            }
        });
    }
    
    std::ostringstream ss;
    ss << "\n╔══════════════════════════════════════════════════════════════╗\n";
    ss << "║                 APPLICATION CLASSIFICATION REPORT             ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    size_t total = total_classified + total_unknown;
    double classified_pct = total > 0 ? (100.0 * total_classified / total) : 0;
    double unknown_pct = total > 0 ? (100.0 * total_unknown / total) : 0;
    
    ss << "║ Total Connections:    " << std::setw(10) << total << "                           ║\n";
    ss << "║ Classified:           " << std::setw(10) << total_classified 
       << " (" << std::fixed << std::setprecision(1) << classified_pct << "%)                  ║\n";
    ss << "║ Unidentified:         " << std::setw(10) << total_unknown
       << " (" << std::fixed << std::setprecision(1) << unknown_pct << "%)                  ║\n";
    
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    ss << "║                    APPLICATION DISTRIBUTION                   ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    // Sort apps by count
    std::vector<std::pair<AppType, size_t>> sorted_apps(
        app_counts.begin(), app_counts.end());
    std::sort(sorted_apps.begin(), sorted_apps.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    
    for (const auto& pair : sorted_apps) {
        double pct = total > 0 ? (100.0 * pair.second / total) : 0;
        
        // Create a simple bar graph
        int bar_len = static_cast<int>(pct / 5);  // 20 chars max
        std::string bar(bar_len, '#');
        
        ss << "║ " << std::setw(15) << std::left << appTypeToString(pair.first)
           << std::setw(8) << std::right << pair.second
           << " " << std::setw(5) << std::fixed << std::setprecision(1) << pct << "% "
           << std::setw(20) << std::left << bar << "   ║\n";
    }
    
    ss << "╚══════════════════════════════════════════════════════════════╝\n";
    
    return ss.str();
}

} // namespace DPI
