#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include "types.h"
#include "pcap_reader.h"
#include "packet_parser.h"
#include "load_balancer.h"
#include "fast_path.h"
#include "rule_manager.h"
#include "connection_tracker.h"
#include "capture_source.h"
#include "anomaly_detector.h"
#include "blocklist.h"
#include "vpn_detector.h"
#include "events.h"
#include "ipc_emitter.h"
#include <memory>
#include <thread>
#include <atomic>
#include <fstream>
#include <mutex>

namespace DPI {

// ============================================================================
// DPI Engine - Main orchestrator
// ============================================================================
//
// Architecture Overview:
//
//   +------------------+
//   |   PCAP Reader    |  (Reads packets from input file)
//   +--------+---------+
//            |
//            v (hash to select LB)
//   +--------+----------+
//   |   Load Balancers  |  (2 LB threads)
//   |   LB0      LB1    |
//   +----+--------+-----+
//        |        |
//        v        v (hash to select FP within LB's pool)
//   +----+--------+-----+
//   |  Fast Path Procs  |  (4 FP threads, 2 per LB)
//   |  FP0 FP1  FP2 FP3 |
//   +----+--------+-----+
//        |        |
//        v        v
//   +----+--------+-----+
//   |   Output Queue    |  (Packets to forward)
//   +----+--------+-----+
//        |
//        v
//   +----+--------+-----+
//   |   Output Writer   |  (Writes to output PCAP)
//   +-------------------+
//
// ============================================================================

class DPIEngine {
public:
    // Configuration
    struct BlockedDomain {
        std::string src_ip;
        std::string dst_ip;
        std::string app_or_domain;
        bool blocked;
        std::string reason;
    };

    struct Config {
        int num_load_balancers = 2;
        int fps_per_lb = 2;
        size_t queue_size = 10000;
        std::string rules_file;
        bool verbose = false;

        // Track B: Security configuration
        // Empty by default: the bundled synthetic list is an explicit test
        // fixture, not production threat intelligence.
        std::string blocklist_file;
        bool download_urlhaus = false;
        uint32_t urlhaus_refresh_interval_sec = 86400; // 24h default refresh
        size_t urlhaus_max_size = 50000;              // 50k domains bounded memory limit
        // VPN ranges are also opt-in because the repository file contains
        // synthetic/demo ranges.
        std::string vpn_ranges_file;
        bool block_malicious = true;
        VPNAction vpn_action = VPNAction::FLAG_ONLY;   // First-class VPN action
        bool block_vpn = false;                        // Backward-compatible flag
        size_t port_scan_threshold = 15;
        double port_scan_window_sec = 5.0;
        size_t syn_flood_threshold = 500;
        double syn_flood_window_sec = 1.0;
        std::string events_output_file;

        // Track A: IPC telemetry
        bool enable_ipc = false;
        std::string ipc_host = "127.0.0.1";
        uint16_t ipc_port = 9000;

        // Live capture tuning (bytes; 0 = LiveCapture default of 2 MiB).
        uint32_t pcap_buffer_bytes = 0;
        // Auto-stop live capture after N seconds (0 = run until Ctrl+C).
        uint32_t duration_sec = 0;
    };

    DPIEngine(const Config& config);
    ~DPIEngine();

    // Initialize the engine (create threads, queues)
    bool initialize();

    // Process a PCAP file
    // input_file: Path to input PCAP (user traffic)
    // output_file: Path to output PCAP (forwarded traffic)
    bool processFile(const std::string& input_file,
                     const std::string& output_file);

    // Capture live traffic from an interface.
    // interface: network device name (e.g. "eth0")
    // output_file: optional output PCAP (empty string = no capture output)
    bool processLive(const std::string& iface_name,
                     const std::string& output_file = "");

    // Start the engine (starts all threads)
    void start();

    // Stop the engine (stops all threads)
    void stop();

    // Request a graceful stop of live capture (safely callable from a
    // signal handler - only flips an atomic flag).
    void stopCapture() { stop_capture_ = true; }

    // Check if live capture has been requested to stop.
    bool captureStopped() const { return stop_capture_.load(); }

    // Wait for processing to complete
    void waitForCompletion();

    // ========== Rule Management ==========

    // Block an IP address
    void blockIP(const std::string& ip);

    // Unblock an IP address
    void unblockIP(const std::string& ip);

    // Block an application
    void blockApp(AppType app);
    void blockApp(const std::string& app_name);

    // Unblock an application
    void unblockApp(AppType app);
    void unblockApp(const std::string& app_name);

    // Block a domain
    void blockDomain(const std::string& domain);

    // Unblock a domain
    void unblockDomain(const std::string& domain);

    // Load rules from file
    bool loadRules(const std::string& filename);

    // Save rules to file
    bool saveRules(const std::string& filename);

    // ========== Reporting ==========

    // Generate full statistics report
    std::string generateReport() const;

    // Generate classification report (app distribution)
    std::string generateClassificationReport() const;

    // Get real-time statistics
    const DPIStats& getStats() const;

    // Print live status
    void printStatus() const;

    // ========== Accessors ==========

    RuleManager& getRuleManager() { return *rule_manager_; }
    AnomalyDetector& getAnomalyDetector() { return *anomaly_detector_; }
    Blocklist& getBlocklist() { return *blocklist_; }
    VPNDetector& getVPNDetector() { return *vpn_detector_; }
    const Config& getConfig() const { return config_; }
    bool isRunning() const { return running_; }
    IPCEmitter* getIPCEmitter() { return ipc_emitter_.get(); }

    void loadBlocklist(const std::string& path);
    void downloadBlocklist();
    void loadVPNRanges(const std::string& path);
    void setBlockVPN(bool block);

    // AI Analyst Agent endpoints (expose telemetry to Python/dashboard)
    // These are called via FastAPI routes /api/ai/stats, /api/ai/events, /api/ai/blocked
    const DPIStats& get_stats() const;
    std::vector<SecurityAlert> get_events(int limit = 100) const;
    std::vector<BlockedDomain> get_blocked() const;

private:
    Config config_;

    // Shared components
    std::unique_ptr<RuleManager> rule_manager_;
    std::unique_ptr<AnomalyDetector> anomaly_detector_;
    std::unique_ptr<Blocklist> blocklist_;
    std::unique_ptr<VPNDetector> vpn_detector_;
    std::unique_ptr<GlobalConnectionTable> global_conn_table_;
    std::unique_ptr<IPCEmitter> ipc_emitter_;

    // Thread pools
    std::unique_ptr<FPManager> fp_manager_;
    std::unique_ptr<LBManager> lb_manager_;

    // Output handling
    ThreadSafeQueue<PacketJob> output_queue_;
    std::thread output_thread_;
    std::ofstream output_file_;
    std::mutex output_mutex_;

    // Statistics
    DPIStats stats_;

    // Snapshot capture-layer statistics while the source is still alive.
    // Never retain a pointer to processFile/processLive's stack-local source.
    CaptureStats capture_stats_{};

    // AI Analyst Agent endpoints (expose telemetry to Python/dashboard)
    mutable std::mutex engine_stats_mutex_;
    mutable std::mutex events_mutex_;
    mutable std::mutex blocked_mutex_;
    DPIStats engine_stats_;
    std::vector<SecurityAlert> events_;
    std::vector<BlockedDomain> blocked_domains_;

    bool capture_stats_available_{false};

    // Control
    std::atomic<bool> running_{false};
    std::atomic<bool> processing_complete_{false};
    std::atomic<bool> stop_capture_{false};
    std::atomic<bool> reader_finished_{false};
#ifdef DPI_REPLAY_PROFILE
    std::atomic<uint64_t> decision_us_bins_[32]{};
    std::chrono::nanoseconds sampled_anomaly_time_{};
    uint64_t sampled_jobs_ = 0;
#endif

    // Reader thread (separate for PCAP input)
    std::thread reader_thread_;
    std::thread ipc_thread_;

    // Output & IPC handling
    void outputThreadFunc();
    void ipcThreadFunc();
    void handleOutput(const PacketJob& job, PacketAction action);

    // Write PCAP header to output file
    bool writeOutputHeader(const PacketAnalyzer::PcapGlobalHeader& header);

    // Write a packet to output file
    void writeOutputPacket(const PacketJob& job);

    // Shared processing entry for file and live sources.
    bool runCapture(CaptureSource& source, const std::string& output_file);

    // Reader loop generic over the capture source.
    void readerThreadLoop(CaptureSource* source);

    // Convert ParsedPacket to PacketJob
    PacketJob createPacketJob(const CapturePacket& raw,
                               const PacketAnalyzer::ParsedPacket& parsed,
                               uint64_t packet_id);
};

} // namespace DPI

#endif // DPI_ENGINE_H
