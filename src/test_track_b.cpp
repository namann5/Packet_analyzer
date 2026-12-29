#include <iostream>
#include <cstdlib>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <future>
#include <random>
#include <vector>
#include <string>
#include "anomaly_detector.h"
#include "blocklist.h"
#include "vpn_detector.h"
#include "events.h"
#include "packet_parser.h"
#include "thread_safe_queue.h"
#include "rule_manager.h"
#include "connection_tracker.h"
#include "telemetry_outbox.h"
#include "ipc_transfer.h"
#include "ipc_emitter.h"
#ifdef HAVE_BUNDLED_SQLITE
#include <sqlite3.h>
#endif

using namespace DPI;

// Custom check that is always active, even in release builds (the standard
// assert() macro is compiled out under NDEBUG, silently disabling all checks).
static int g_failures = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "  FAIL: " << #cond << " (" << __FILE__ << ":"        \
                      << __LINE__ << ")\n";                                    \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

void testShannonEntropy() {
    const int failures_before = g_failures;
    std::cout << "[TEST] Shannon Entropy...\n";
    // Empty string
    CHECK(AnomalyDetector::calculateShannonEntropy("") == 0.0);

    // Uniform string: all same char has 0 entropy
    CHECK(AnomalyDetector::calculateShannonEntropy("aaaaaaa") == 0.0);

    // Two equal characters: -2 * (0.5 * log2(0.5)) = 1.0
    double e2 = AnomalyDetector::calculateShannonEntropy("ab");
    CHECK(std::abs(e2 - 1.0) < 0.001);

    // High entropy random hex/base64 string
    std::string high_entropy = "a9f8b7c6d5e4f3a2b1c0d9e8f7a6b5c4";
    double e_high = AnomalyDetector::calculateShannonEntropy(high_entropy);
    std::cout << "  Entropy of hex payload: " << e_high << "\n";
    CHECK(e_high > 3.5);

    if (g_failures == failures_before) {
        std::cout << "  PASS: Shannon Entropy\n";
    } else {
        std::cout << "  PARTIAL: Shannon Entropy (failures detected)\n";
    }
}

void testDomainDepthAndLabels() {
    const int failures_before = g_failures;
    std::cout << "[TEST] Domain Depth and Labels...\n";

    auto labels = AnomalyDetector::splitDomainLabels("a.b.c.d.example.com");
    CHECK(labels.size() == 6);
    if (labels.size() >= 6) {
        CHECK(labels[0] == "a");
        CHECK(labels[5] == "com");
    }

    size_t depth = AnomalyDetector::calculateDomainDepth("data.tunnel.sub.evilcorp.com");
    CHECK(depth == 4);

    if (g_failures == failures_before) {
        std::cout << "  PASS: Domain Depth\n";
    } else {
        std::cout << "  PARTIAL: Domain Depth (failures detected)\n";
    }
}

void testDNSTunnelHeuristics() {
    const int failures_before = g_failures;
    std::cout << "[TEST] DNS Tunneling Heuristics...\n";

    AnomalyDetector::Config cfg;
    cfg.dns_tunnel_min_depth = 4;
    cfg.dns_tunnel_min_label_len = 20;
    cfg.dns_tunnel_min_entropy = 3.8;
    AnomalyDetector detector(cfg);

    PacketJob normal_job;
    normal_job.tuple.src_ip = 0x0101A8C0; // 192.168.1.1
    normal_job.tuple.dst_ip = 0x08080808; // 8.8.8.8
    normal_job.ts_sec = 1000;
    normal_job.ts_usec = 0;

    // Normal query (depth 2) -> false
    CHECK(!detector.inspectDNSQuery(normal_job, "www.google.com"));

    // Tunnel query (depth 4, long hex label > 20 chars with high entropy)
    std::string tunnel_query = "a9f8b7c6d5e4f3a2b1c0d9e8f7a6.v1.tunnel.badactor.com";
    bool tunnel_detected = detector.inspectDNSQuery(normal_job, tunnel_query);
    CHECK(tunnel_detected);

    if (g_failures == failures_before) {
        std::cout << "  PASS: DNS Tunneling Detection\n";
    } else {
        std::cout << "  PARTIAL: DNS Tunneling Detection (failures detected)\n";
    }
}

void testPortScanDetector() {
    const int failures_before = g_failures;
    std::cout << "[TEST] Port Scan Detector...\n";

    AnomalyDetector::Config cfg;
    cfg.port_scan_window_sec = 5.0;
    cfg.port_scan_threshold = 15;
    AnomalyDetector detector(cfg);

    uint32_t attacker_ip = 0x0A000001; // 1.0.0.10
    uint32_t target_ip = 0x0A000002;   // 2.0.0.10

    // Send 15 packets to different ports (<= threshold)
    for (uint16_t port = 1; port <= 15; port++) {
        PacketJob job;
        job.tuple.src_ip = attacker_ip;
        job.tuple.dst_ip = target_ip;
        job.tuple.src_port = 50000;
        job.tuple.dst_port = port;
        job.tuple.protocol = 6;
        job.ts_sec = 100;
        job.ts_usec = port * 1000;
        CHECK(!detector.processPacket(job));
    }

    // 16th port breaches threshold (> 15 distinct ports) -> triggers PORT_SCAN
    PacketJob job16;
    job16.tuple.src_ip = attacker_ip;
    job16.tuple.dst_ip = target_ip;
    job16.tuple.src_port = 50000;
    job16.tuple.dst_port = 16;
    job16.tuple.protocol = 6;
    job16.ts_sec = 100;
    job16.ts_usec = 16000;

    bool breach = detector.processPacket(job16);
    CHECK(breach);
    CHECK(detector.isIPAutoBlocked(attacker_ip));

    if (g_failures == failures_before) {
        std::cout << "  PASS: Port Scan Detection\n";
    } else {
        std::cout << "  PARTIAL: Port Scan Detection (failures detected)\n";
    }
}

void testSYNFloodDetector() {
    const int failures_before = g_failures;
    std::cout << "[TEST] SYN Flood Detector...\n";

    AnomalyDetector::Config cfg;
    cfg.syn_flood_window_sec = 1.0;
    cfg.syn_flood_threshold = 50; // Use 50 for quick unit test
    AnomalyDetector detector(cfg);

    uint32_t target_ip = 0x0A000064; // 100.0.0.10

    for (int i = 0; i < 50; i++) {
        PacketJob job;
        job.tuple.src_ip = 0x0A000001 + i;
        job.tuple.dst_ip = target_ip;
        job.tuple.src_port = static_cast<uint16_t>(40000 + i);
        job.tuple.dst_port = 80;
        job.tuple.protocol = 6;
        job.tcp_flags = static_cast<uint16_t>(0x02); // SYN only
        job.payload_length = 0;
        job.ts_sec = 200;
        job.ts_usec = i * 10000;
        CHECK(!detector.processPacket(job));
    }

    // 51st SYN breaches threshold (> 50 in 1s)
    PacketJob trigger_job;
    trigger_job.tuple.src_ip = 0x0A0000FE;
    trigger_job.tuple.dst_ip = target_ip;
    trigger_job.tuple.src_port = 45000;
    trigger_job.tuple.dst_port = 80;
    trigger_job.tuple.protocol = 6;
    trigger_job.tcp_flags = static_cast<uint16_t>(0x02); // SYN only
    trigger_job.payload_length = 0;
    trigger_job.ts_sec = 200;
    trigger_job.ts_usec = 510000;

    bool flooded = detector.processPacket(trigger_job);
    CHECK(flooded);

    if (g_failures == failures_before) {
        std::cout << "  PASS: SYN Flood Detection\n";
    } else {
        std::cout << "  PARTIAL: SYN Flood Detection (failures detected)\n";
    }
}

void testBlocklistTrieAndMatching() {
    const int failures_before = g_failures;
    std::cout << "[TEST] URLhaus Blocklist & Domain Trie...\n";

    Blocklist bl;
    bl.addDomain("malicious-domain.com");
    bl.addURL("http://evil-c2.org/download/trojan.exe");
    bl.addDomain("phishing-bank.net");

    // Exact matches
    CHECK(bl.isBlocked("malicious-domain.com"));
    CHECK(bl.isBlocked("evil-c2.org"));
    CHECK(bl.isBlocked("phishing-bank.net"));

    // Subdomain matches via Trie
    CHECK(bl.isBlocked("sub.malicious-domain.com"));
    CHECK(bl.isBlocked("payload.cdn.evil-c2.org"));

    // Unblocked domains
    CHECK(!bl.isBlocked("google.com"));
    CHECK(!bl.isBlocked("example.com"));

    // URL normalization
    CHECK(Blocklist::extractDomainFromURL("https://c2.test.com:8443/api?x=1") == "c2.test.com");
    CHECK(Blocklist::extractDomainFromURL("http://user:pass@evil.example/path") == "evil.example");
    CHECK(Blocklist::normalizeDomain(".com").empty());

    if (g_failures == failures_before) {
        std::cout << "  PASS: Blocklist & Trie Matching\n";
    } else {
        std::cout << "  PARTIAL: Blocklist & Trie Matching (failures detected)\n";
    }
}

void testVPNDetection() {
    const int failures_before = g_failures;
    std::cout << "[TEST] VPN Protocol Fingerprinting...\n";

    VPNDetector vpn;
    vpn.addCIDR("10.8.0.0/24", "OpenVPN Subnet");

    // 1. WireGuard Handshake Initiation packet (UDP 51820, type 1, 3 zero reserved bytes, >= 32 bytes)
    std::vector<uint8_t> wg_data(148, 0x00);
    wg_data[0] = 0x01; // Type 1: Handshake initiation
    wg_data[1] = 0x00; // Reserved
    wg_data[2] = 0x00; // Reserved
    wg_data[3] = 0x00; // Reserved

    PacketJob wg_job;
    wg_job.tuple.protocol = 17; // UDP
    wg_job.tuple.src_port = 51820;
    wg_job.tuple.dst_port = 51820;
    wg_job.payload_data = wg_data.data();
    wg_job.payload_length = wg_data.size();

    auto wg_res = vpn.detect(wg_job);
    CHECK(wg_res.detected);
    CHECK(wg_res.type == VPNType::WIREGUARD);

    // 2. OpenVPN Reset packet (UDP 1194, opcode 0x38)
    std::vector<uint8_t> ovpn_data = {0x38, 0x01, 0x02, 0x03, 0x04};
    PacketJob ovpn_job;
    ovpn_job.tuple.protocol = 17;
    ovpn_job.tuple.src_port = 1194;
    ovpn_job.tuple.dst_port = 1194;
    ovpn_job.payload_data = ovpn_data.data();
    ovpn_job.payload_length = ovpn_data.size();

    auto ovpn_res = vpn.detect(ovpn_job);
    CHECK(ovpn_res.detected);
    CHECK(ovpn_res.type == VPNType::OPENVPN);

    // TCP OpenVPN records are length-prefixed byte streams and may be split
    // across segments. The first fragment must remain undecided; the second
    // completes and detects the record.
    std::vector<uint8_t> tcp_part1 = {0x00, 0x05, 0x38};
    std::vector<uint8_t> tcp_part2 = {0x01, 0x02, 0x03, 0x04};
    PacketJob tcp_job;
    tcp_job.tuple.protocol = 6;
    tcp_job.tuple.src_ip = 0x0100000A;
    tcp_job.tuple.dst_ip = 0x0200000A;
    tcp_job.tuple.src_port = 1194;
    tcp_job.tuple.dst_port = 50000;
    tcp_job.payload_data = tcp_part1.data();
    tcp_job.payload_length = tcp_part1.size();
    CHECK(!vpn.detect(tcp_job).detected);
    tcp_job.payload_data = tcp_part2.data();
    tcp_job.payload_length = tcp_part2.size();
    CHECK(vpn.detect(tcp_job).detected);

    std::vector<uint8_t> short_udp = {0x38};
    PacketJob short_udp_job;
    short_udp_job.tuple.protocol = 17;
    short_udp_job.tuple.src_port = 1194;
    short_udp_job.payload_data = short_udp.data();
    short_udp_job.payload_length = short_udp.size();
    CHECK(!vpn.detect(short_udp_job).detected);

    // 3. IPSec ESP (Protocol 50)
    PacketJob esp_job;
    esp_job.tuple.protocol = 50;
    auto esp_res = vpn.detect(esp_job);
    CHECK(esp_res.detected);
    CHECK(esp_res.type == VPNType::IPSEC);

    // 4. IPSec AH (Protocol 51)
    PacketJob ah_job;
    ah_job.tuple.protocol = 51;
    auto ah_res = vpn.detect(ah_job);
    CHECK(ah_res.detected);
    CHECK(ah_res.type == VPNType::IPSEC);

    // 5. VPN CIDR Range match (10.8.0.50 matching 10.8.0.0/24)
    PacketJob cidr_job;
    // 10.8.0.50 in little endian = 10 | (8<<8) | (0<<16) | (50<<24) = 0x3200080A
    cidr_job.tuple.src_ip = 0x3200080A;
    cidr_job.tuple.dst_ip = 0x08080808;
    cidr_job.tuple.protocol = 6;
    auto cidr_res = vpn.detect(cidr_job);
    CHECK(cidr_res.detected);
    CHECK(cidr_res.type == VPNType::VPN_IP_RANGE);

    if (g_failures == failures_before) {
        std::cout << "  PASS: VPN Detection\n";
    } else {
        std::cout << "  PARTIAL: VPN Detection (failures detected)\n";
    }
}

void testBlocklistValidationAndBounds() {
    const int failures_before = g_failures;
    std::cout << "[TEST] Blocklist Domain Validation, Bounded Capacity & Staleness...\n";

    // 1. Validation checks
    CHECK(Blocklist::isValidMaliciousDomain("bad-domain.com"));
    CHECK(Blocklist::isValidMaliciousDomain("c2.evil-corp.ru"));
    CHECK(Blocklist::isValidMaliciousDomain("sub.payload-drop.org"));
    CHECK(Blocklist::isValidMaliciousDomain("185.196.8.220")); // public IP

    // Over-aggressive matching guards:
    // Rejects bare TLDs
    CHECK(!Blocklist::isValidMaliciousDomain("com"));
    CHECK(!Blocklist::isValidMaliciousDomain("org"));
    CHECK(!Blocklist::isValidMaliciousDomain("ru"));
    CHECK(!Blocklist::isValidMaliciousDomain("top"));
    CHECK(!Blocklist::isValidMaliciousDomain("xyz"));

    // Rejects single label / invalid tokens
    CHECK(!Blocklist::isValidMaliciousDomain("localhost"));
    CHECK(!Blocklist::isValidMaliciousDomain("malware"));

    // Rejects core platform whitelisted root domains to prevent catastrophic over-blocking
    CHECK(!Blocklist::isValidMaliciousDomain("google.com"));
    CHECK(!Blocklist::isValidMaliciousDomain("github.com"));
    CHECK(!Blocklist::isValidMaliciousDomain("cloudflare.com"));
    CHECK(!Blocklist::isValidMaliciousDomain("microsoft.com"));
    CHECK(!Blocklist::isValidMaliciousDomain("apple.com"));

    // Rejects private and loopback IPs
    CHECK(!Blocklist::isValidMaliciousDomain("127.0.0.1"));
    CHECK(!Blocklist::isValidMaliciousDomain("10.0.0.1"));
    CHECK(!Blocklist::isValidMaliciousDomain("192.168.1.1"));
    CHECK(!Blocklist::isValidMaliciousDomain("172.16.0.1"));

    // 2. Bounded capacity check
    Blocklist capped(3);
    CHECK(capped.addDomain("malware1.com"));
    CHECK(capped.addDomain("malware2.com"));
    CHECK(capped.addDomain("malware3.com"));
    // 4th and 5th should be rejected because capacity is 3
    CHECK(!capped.addDomain("malware4.com"));
    CHECK(!capped.addDomain("malware5.com"));
    CHECK(capped.size() == 3);

    // 3. Staleness check
    int days_old = 0;
    namespace fs = std::filesystem;
    auto directory = fs::temp_directory_path() / ("dpi-staleness-" + std::to_string(std::random_device{}()));
    if (!fs::create_directory(directory)) {
        CHECK(false);
        return;
    }
    auto fixture = directory / "feed.txt";
    std::ofstream(fixture) << "sample.example\n";
    auto now = fs::file_time_type::clock::now();
    fs::last_write_time(fixture, now - std::chrono::hours(36));
    CHECK(!Blocklist::checkStaleness(fixture.string(), 7, &days_old));
    CHECK(days_old == 1);
    fs::last_write_time(fixture, now - std::chrono::hours(204));
    CHECK(Blocklist::checkStaleness(fixture.string(), 7, &days_old));
    CHECK(days_old == 8);
    fs::remove(fixture);
    fs::remove(directory);

    if (g_failures == failures_before) {
        std::cout << "  PASS: Blocklist Domain Validation, Bounded Capacity & Staleness\n";
    } else {
        std::cout << "  PARTIAL: Blocklist Domain Validation, Bounded Capacity & Staleness (failures detected)\n";
    }
}

void testVPNActionsAndCuratedRanges() {
    const int failures_before = g_failures;
    std::cout << "[TEST] VPN Action (Flag-Only vs Block) & Curated CIDRs...\n";

    // 1. VPN Action modes
    VPNDetector::Config cfg;
    cfg.action = VPNAction::FLAG_ONLY;
    VPNDetector detector_flag(cfg);
    CHECK(!detector_flag.isBlock());
    CHECK(detector_flag.getAction() == VPNAction::FLAG_ONLY);

    detector_flag.setAction(VPNAction::BLOCK);
    CHECK(detector_flag.isBlock());
    CHECK(detector_flag.getAction() == VPNAction::BLOCK);

    detector_flag.setBlockVPN(false);
    CHECK(!detector_flag.isBlock());

    // 2. Curated CIDR detection from data/vpn_ranges.json
    VPNDetector curated_vpn;
    bool loaded = curated_vpn.loadVPNRanges("data/vpn_ranges.json");
    CHECK(loaded);
    CHECK(curated_vpn.getRangeCount() >= 10);

    // Helper to build IP in little endian (matches parseIPv4 layout)
    auto makeIP = [](uint8_t a, uint8_t b, uint8_t c, uint8_t d) -> uint32_t {
        return static_cast<uint32_t>(a) |
               (static_cast<uint32_t>(b) << 8) |
               (static_cast<uint32_t>(c) << 16) |
               (static_cast<uint32_t>(d) << 24);
    };

    // Test Mullvad (193.138.218.45 in 193.138.218.0/24)
    PacketJob job_mullvad;
    job_mullvad.tuple.src_ip = makeIP(193, 138, 218, 45);
    job_mullvad.tuple.dst_ip = makeIP(8, 8, 8, 8);
    job_mullvad.tuple.protocol = 6;
    auto res_m = curated_vpn.detect(job_mullvad);
    CHECK(res_m.detected);
    CHECK(res_m.type == VPNType::VPN_IP_RANGE);

    // Test ProtonVPN (185.159.157.10 in 185.159.157.0/24)
    PacketJob job_proton;
    job_proton.tuple.src_ip = makeIP(185, 159, 157, 10);
    job_proton.tuple.dst_ip = makeIP(8, 8, 8, 8);
    job_proton.tuple.protocol = 6;
    auto res_p = curated_vpn.detect(job_proton);
    CHECK(res_p.detected);

    // Test NordVPN (185.220.101.5 in 185.220.101.0/24)
    PacketJob job_nord;
    job_nord.tuple.src_ip = makeIP(185, 220, 101, 5);
    job_nord.tuple.dst_ip = makeIP(8, 8, 8, 8);
    job_nord.tuple.protocol = 6;
    auto res_n = curated_vpn.detect(job_nord);
    CHECK(res_n.detected);

    // Test Non-VPN regular IP (142.250.190.46 - Google)
    PacketJob job_normal;
    job_normal.tuple.src_ip = makeIP(142, 250, 190, 46);
    job_normal.tuple.dst_ip = makeIP(192, 168, 1, 10);
    job_normal.tuple.protocol = 6;
    auto res_norm = curated_vpn.detect(job_normal);
    CHECK(!res_norm.detected);

    if (g_failures == failures_before) {
        std::cout << "  PASS: VPN Action Modes & Curated CIDRs\n";
    } else {
        std::cout << "  PARTIAL: VPN Action Modes & Curated CIDRs (failures detected)\n";
    }
}

void testEventTelemetryCounters() {
    const int failures_before = g_failures;
    std::cout << "[TEST] Event telemetry counters...\n";

    DPIStats engine_stats;
    EventSink& sink = EventSink::instance();
    sink.setConsoleAlerts(false);
    sink.configureTelemetry(nullptr, &engine_stats);

    AnomalyEvent anomaly;
    anomaly.timestamp = 1000.0;
    anomaly.type = AnomalyType::PORT_SCAN;
    anomaly.src_ip = "10.0.0.1";
    anomaly.target_ip = "10.0.0.2";
    anomaly.count = 16;
    anomaly.detail = "test";
    sink.emitAnomaly(anomaly);

    SecurityAlert alert{};
    alert.timestamp = 1000.0;
    alert.alert_type = "MALICIOUS";
    alert.tuple = {0x0100000A, 0x0200000A, 1234, 80, 6};
    alert.app_or_domain = "bad.example";
    alert.blocked = true;
    alert.reason = "MALICIOUS";
    alert.detail = "test rule";
    sink.emitAlert(alert);

    CHECK(engine_stats.scan_alerts == 1);
    CHECK(engine_stats.blocked_total == 1);

    sink.configureTelemetry(nullptr, nullptr);
    sink.setConsoleAlerts(true);
    if (g_failures == failures_before) {
        std::cout << "  PASS: Event telemetry counters\n";
    } else {
        std::cout << "  PARTIAL: Event telemetry counters (failures detected)\n";
    }
}

static void testQueueShutdown() {
    ThreadSafeQueue<int> queue(1);
    CHECK(queue.tryPush(7));
    CHECK(!queue.tryPush(8));
    auto producer = std::async(std::launch::async, [&queue] { queue.push(8); });
    CHECK(queue.pop() == 7);
    producer.get();
    queue.shutdown();
    CHECK(queue.pop() == 8);
    CHECK(!queue.pop());
    CHECK(!queue.tryPush(9));

    ThreadSafeQueue<int> empty(1);
    auto consumer = std::async(std::launch::async, [&empty] { return empty.pop(); });
    empty.shutdown();
    CHECK(!consumer.get());
}

static void testRuleRoundTrip() {
    namespace fs = std::filesystem;
    auto directory = fs::temp_directory_path() / ("dpi-rules-" + std::to_string(std::random_device{}()));
    if (!fs::create_directory(directory)) {
        CHECK(false);
        return;
    }
    const auto path = (directory / "rules.txt").string();
    RuleManager source;
    CHECK(!source.loadRules(path));
    source.blockIP("192.0.2.1");
    source.blockApp(AppType::YOUTUBE);
    source.blockPort(443);
    source.blockDomain("*.example.org");
    source.blockDomain("exact.test");
    CHECK(source.saveRules(path));
    RuleManager rules;
    CHECK(rules.loadRules(path));
    CHECK(rules.getBlockedIPs() == std::vector<std::string>{"192.0.2.1"});
    CHECK(rules.getBlockedApps() == std::vector<AppType>{AppType::YOUTUBE});
    CHECK(rules.isDomainBlocked("example.org"));
    CHECK(!rules.isDomainBlocked("notexample.org"));
    CHECK(rules.isDomainBlocked("exact.test"));
    auto decision = [&] { return rules.shouldBlock(0x010200c0, 443, AppType::YOUTUBE, "a.example.org"); };
    using Reason = RuleManager::BlockReason;
    CHECK(decision() && decision()->type == Reason::BLOCK_IP);
    rules.unblockIP("192.0.2.1");
    CHECK(decision() && decision()->type == Reason::BLOCK_PORT);
    rules.unblockPort(443);
    CHECK(decision() && decision()->type == Reason::BLOCK_APP);
    rules.unblockApp(AppType::YOUTUBE);
    CHECK(decision() && decision()->type == Reason::BLOCK_DOMAIN);
    rules.unblockDomain("*.example.org");
    CHECK(!decision());
    rules.unblockDomain("exact.test");
    CHECK(rules.getBlockedDomains().empty());
    source.clearAll();
    CHECK(!source.shouldBlock(0x010200c0, 443, AppType::YOUTUBE, "example.org"));
    fs::remove(path);
    fs::remove(directory);
}

static void testFlowLifecycle() {
    ConnectionTracker tracker(0, 2);
    GlobalConnectionTable table(2);
    table.registerTracker(-1, &tracker);
    table.registerTracker(2, &tracker);
    table.registerTracker(0, &tracker);
    FiveTuple a{1, 2, 123, 443, 6}, b{1, 3, 321, 443, 6}, c{1, 4, 320, 53, 17};
    auto first = tracker.getOrCreateConnection(a);
    CHECK(first == tracker.getOrCreateConnection(a));
    CHECK(first == tracker.getConnection(a.reverse()));
    tracker.updateConnection(first, 125, true);
    tracker.updateConnection(first, 1024, false);
    CHECK(first->bytes_out == 125 && first->bytes_in == 1024);
    tracker.classifyConnection(first, AppType::YOUTUBE, "example.org");
    tracker.classifyConnection(first, AppType::YOUTUBE, "ignored.test");
    CHECK(tracker.getStats().classified_connections == 1);
    tracker.blockConnection(first);
    tracker.blockConnection(first);
    CHECK(first->action == PacketAction::DROP && tracker.getStats().blocked_connections == 1);
    auto second = tracker.getOrCreateConnection(b);
    tracker.classifyConnection(second, AppType::YOUTUBE, "test.org");
    auto stats = table.getGlobalStats();
    CHECK(stats.total_active_connections == 2 && stats.app_distribution[AppType::YOUTUBE] == 2);
    CHECK(stats.top_domains.size() == 2);
    CHECK(table.generateReport().find("example.org") != std::string::npos);
    first->last_seen -= std::chrono::seconds(60);
    tracker.getOrCreateConnection(c);
    CHECK(!tracker.getConnection(a) && tracker.getConnection(b) == second);
    CHECK(tracker.getAllConnections().size() == 2);
    tracker.closeConnection(b);
    CHECK(tracker.cleanupStale() == 1 && !tracker.getConnection(b));
    tracker.getConnection(c)->last_seen -= std::chrono::seconds(600);
    CHECK(tracker.cleanupStale() == 1);
    tracker.getOrCreateConnection(a);
    tracker.clear();
    CHECK(tracker.getActiveCount() == 0 && table.getGlobalStats().total_connections_seen == 4);
}

static void testParserBoundaries() {
    using namespace PacketAnalyzer;
    RawPacket raw{};
    ParsedPacket parsed{};
    raw.data.resize(54);
    raw.data[12] = 8;
    raw.data[14] = 0x45;
    raw.data[17] = 40;
    raw.data[23] = 6;
    raw.data[46] = 0x50;
    CHECK(PacketParser::parse(raw, parsed) && parsed.has_tcp);
    raw.data[21] = 1;
    CHECK(PacketParser::parse(raw, parsed) && parsed.is_continuation_fragment);
    CHECK(!parsed.has_tcp && !parsed.has_udp && !parsed.payload_data);
    raw.data[21] = 0;
    raw.data[23] = 1;
    CHECK(PacketParser::parse(raw, parsed) && parsed.has_ip && !parsed.has_tcp && !parsed.has_udp);
    raw.data[23] = 6;
    const auto seed = raw.data;
    for (size_t n = 0; n < seed.size(); ++n) {
        raw.data.assign(seed.begin(), seed.begin() + n);
        CHECK(!PacketParser::parse(raw, parsed));
    }
    // Deterministic mutation corpus for sanitizer runs. Never reuse a prior payload.
    std::mt19937 rng(7716);
    for (int i = 0; i < 4096; ++i) {
        raw.data = seed;
        raw.data.resize(14 + rng() % 100);
        if (raw.data.size() > 23) raw.data[23] = i % 2 ? 6 : 17;
        raw.data[rng() % raw.data.size()] = static_cast<uint8_t>(rng());
        if (!PacketParser::parse(raw, parsed)) continue;
        CHECK(!(parsed.has_tcp && parsed.has_udp));
        if (parsed.is_continuation_fragment) CHECK(!parsed.has_tcp && !parsed.has_udp);
        if (parsed.payload_length) {
            CHECK(parsed.payload_length <= raw.data.size());
            CHECK(parsed.payload_data == raw.data.data() + (raw.data.size() - parsed.payload_length));
        } else CHECK(!parsed.payload_data);
    }
}

#ifdef HAVE_BUNDLED_SQLITE
static void testOutboxRecovery() {
    namespace fs = std::filesystem;
    auto directory = fs::temp_directory_path() / ("dpi-spool-" + std::to_string(std::random_device{}()));
    if (!fs::create_directory(directory)) {
        CHECK(false);
        return;
    }
    const auto path = (directory / "pending.db").string();
    std::vector<std::string> frames;
    for (int i = 0; i < 65; ++i)
        frames.push_back("{\"delivery_id\":\"" + std::to_string(i) + "\"}");
    {
        TelemetryOutbox spool(path, 1);
        CHECK(spool.waitUntilEmpty(std::chrono::milliseconds(1)));
        CHECK(spool.append(frames));
        CHECK(!spool.append({frames[0], std::string(1100000, 'x')}));
        CHECK(!spool.waitUntilEmpty(std::chrono::milliseconds(1)));
        bool locked = false;
        try { TelemetryOutbox competing(path, 1); }
        catch (const std::runtime_error&) { locked = true; }
        CHECK(locked);
    }
    {
        TelemetryOutbox spool(path, 1);
        std::int64_t id = 0;
        std::vector<std::string> rows;
        CHECK(spool.oldest(id, rows));
        CHECK(rows == std::vector<std::string>(frames.begin(), frames.begin()+64));
        CHECK(!spool.acknowledge(0));
        CHECK(spool.acknowledge(id));
        CHECK(!spool.acknowledge(id));
        rows.clear();
        CHECK(spool.oldest(id, rows) && rows == std::vector<std::string>{frames.back()});
        auto waiter = std::async(std::launch::async, [&] {
            return spool.waitUntilEmpty(std::chrono::seconds(2));
        });
        CHECK(spool.acknowledge(id));
        CHECK(waiter.get());
        rows.clear();
        CHECK(!spool.oldest(id, rows));
        const std::string large(40000, 'x');
        const size_t remaining = 65536 - std::string("{\"delivery_batch\":[]}\n").size()
                               - large.size() - 1;
        for (size_t excess : {0u, 1u}) {
            std::string tail(remaining + excess, 'y');
            CHECK(spool.append({large, tail}));
            rows.clear();
            CHECK(spool.oldest(id, rows));
            CHECK(rows == (excess ? std::vector<std::string>{large}
                                  : std::vector<std::string>{large, tail}));
            CHECK(spool.acknowledge(id));
            if (excess) {
                rows.clear();
                CHECK(spool.oldest(id, rows) && rows == std::vector<std::string>{tail});
                CHECK(spool.acknowledge(id));
            }
        }
        for (const auto& invalid : {std::string(), std::string(65536, 'z')}) {
            CHECK(spool.append({invalid}));
            rows.clear();
            bool failed = false;
            try { spool.oldest(id, rows); }
            catch (const std::runtime_error&) { failed = true; }
            CHECK(failed && rows.empty() && !spool.waitUntilEmpty(std::chrono::milliseconds(0)));
            // Recover the deliberately invalid row before exercising the next case.
            CHECK(spool.acknowledge(1));
        }
        // Fill the one-MiB database with readable batches. A refused retry must
        // leave the existing head intact, and a retired head must free reusable pages.
        const std::string payload(50000, 'p');
        size_t admitted = 0;
        while (admitted < 32 && spool.append({payload})) ++admitted;
        CHECK(admitted > 0 && admitted < 32);
        CHECK(!spool.append({payload}, std::chrono::milliseconds(2)));
        rows.clear();
        CHECK(spool.oldest(id, rows) && rows == std::vector<std::string>{payload});
        auto admission = std::async(std::launch::async, [&] {
            return spool.append({payload}, std::chrono::seconds(2));
        });
        CHECK(spool.acknowledge(id));
        CHECK(admission.get());
        size_t drained = 0;
        rows.clear();
        while (spool.oldest(id, rows)) {
            CHECK(rows == std::vector<std::string>{payload});
            if (!spool.acknowledge(id)) { CHECK(false); break; }
            ++drained;
            rows.clear();
        }
        CHECK(drained == admitted);
    }
    fs::remove(path);
    fs::remove(directory);
}
#endif

static void testTransferAndVPNBoundaries() {
    for (int terminal : {-1, 0, 3, 4}) {
        int calls = 0;
        const bool ok = transferExact(5, [&](size_t offset, size_t remaining) {
            CHECK(offset == (calls ? 2u : 0u));
            CHECK(remaining == 5 - offset);
            return calls++ ? terminal : 2;
        });
        CHECK(ok == (terminal == 3));
        CHECK(calls == 2);
    }
    VPNDetector vpn;
    for (auto bad : {"", "/0", "1.2.3.4", "1.2.3.4/", "1.2.3.4/999", "1.2.3.4/-1",
                     "1.2.3.4/33", "1..2.3/8", "1.2.3.4.5/8", "256.0.0.0/8",
                     "1.2.a.4/8", "1.2.3./8", "1.2.3/8"})
        CHECK(!vpn.addCIDR(bad));
    CHECK(vpn.getRangeCount() == 0);
    CHECK(vpn.addCIDR("192.0.2.128/25", "upper"));
    std::string label;
    CHECK(!vpn.matchesVPNRange(0x7f0200c0));
    CHECK(vpn.matchesVPNRange(0x800200c0, &label) && label == "upper (192.0.2.128/25)");
    CHECK(vpn.matchesVPNRange(0xff0200c0));
    VPNDetector::Config cfg;
    cfg.action = VPNAction::BLOCK;
    vpn.setConfig(cfg);
    CHECK(vpn.getRangeCount() == 0 && vpn.getConfig().block_vpn && vpn.isBlock());
    CHECK(vpn.addCIDR("0.0.0.0/0") && vpn.matchesVPNRange(0xffffffff));
    for (auto action : {"BLOCK", "True", "1", "drop"})
        CHECK(stringToVPNAction(action) == VPNAction::BLOCK);
    CHECK(stringToVPNAction("unknown") == VPNAction::FLAG_ONLY);
}

#if defined(DPI_TEST_STARTUP) && defined(HAVE_BUNDLED_SQLITE)
static void testStartupRollback() {
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() / ("dpi-start-" + std::to_string(std::random_device{}()));
    if (!fs::create_directory(dir)) { CHECK(false); return; }
    const auto path = (dir / "startup.db").string();
    auto env = [](const char* name, const std::string& value) {
#ifdef _WIN32
        CHECK(_putenv_s(name, value.c_str()) == 0);
#else
        CHECK(setenv(name, value.c_str(), 1) == 0);
#endif
    };
    env("DPI_IPC_OUTBOX", path);
    env("DPI_IPC_KEY", "isolated-test-key");
    env("DPI_IPC_OUTBOX_RECEIPTS", "2");
    for (auto limit : {"0", "4097", "12345", "1x"}) {
        env("DPI_IPC_OUTBOX_MIB", limit);
        try { IPCEmitter emitter; CHECK(false); }
        catch (const std::runtime_error& e) {
            CHECK(std::string(e.what()).find("OUTBOX_MIB") != std::string::npos);
        }
    }
    env("DPI_IPC_OUTBOX_MIB", "1");
    IPCEmitter::beforeSenderStart = [] { throw std::bad_alloc(); };
    try { IPCEmitter emitter; CHECK(false); }
    catch (const std::bad_alloc&) {}
    IPCEmitter::beforeSenderStart = nullptr;
    {
        IPCEmitter emitter;
        for (const std::string& invalid : std::vector<std::string>{"", " \t", "[]", std::string(60001, 'x')})
            CHECK(!emitter.offerRawJson(invalid));
    }
    auto execute = [&](const char* sql) {
        sqlite3* db = nullptr;
        CHECK(sqlite3_open(path.c_str(), &db) == SQLITE_OK);
        CHECK(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK);
        CHECK(sqlite3_close(db) == SQLITE_OK);
    };
    execute("CREATE TRIGGER fail BEFORE INSERT ON retired BEGIN SELECT RAISE(ROLLBACK,'full'); END");
    std::vector<std::string> expected = {R"({"delivery_id":"A"})", R"({"delivery_id":"B"})", R"({"delivery_id":"C"})"};
    for (bool failing : {true, false}) {
        if (!failing) execute("DROP TRIGGER fail");
        TelemetryOutbox spool(path, 1);
        if (failing) CHECK(spool.append(expected));
        std::int64_t id = 0;
        std::vector<std::string> rows;
        CHECK(spool.oldest(id, rows) && rows == expected);
        CHECK(spool.acknowledge(id) == !failing);
        CHECK(spool.waitUntilEmpty(std::chrono::milliseconds(0)) == !failing);
    }
    execute("CREATE TABLE verify(v TEXT NOT NULL CHECK(v='BC')); INSERT INTO verify SELECT group_concat(delivery_id,'') FROM (SELECT delivery_id FROM retired ORDER BY seq)");
    fs::remove(path);
    fs::remove(dir);
}
#endif

static void testEventEncoding() {
    // Verify the serialized field, including recovery after an invalid sequence.
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"\b\f\n\r\t\"\\", R"(\b\f\n\r\t\"\\)"},
        {std::string("\0\x1f", 2), R"(\u0000\u001f)"},
        {"\xc2\x80\xe0\xa0\x80\xf4\x8f\xbf\xbf", "\xc2\x80\xe0\xa0\x80\xf4\x8f\xbf\xbf"},
        {"\xc0\x80", R"(\u00c0\u0080)"},
        {"\xe0\x9f\x80", R"(\u00e0\u009f\u0080)"},
        {"\xed\xa0\x80", R"(\u00ed\u00a0\u0080)"},
        {"\xf0\x8f\x80\x80", R"(\u00f0\u008f\u0080\u0080)"},
        {"\xf4\x90\x80\x80", R"(\u00f4\u0090\u0080\u0080)"},
        {"\xf5X", R"(\u00f5X)"}, {"\xe2\x82", R"(\u00e2\u0082)"},
        {"\xe2X\x80", R"(\u00e2X\u0080)"},
    };
    for (const auto& entry : cases) {
        SecurityAlert alert{};
        alert.detail = entry.first;
        CHECK(alert.toJSON().find("\"detail\":\"" + entry.second + "\"}") != std::string::npos);
    }
}

int main() {
    testEventEncoding();
    testTransferAndVPNBoundaries();
    testParserBoundaries();
#ifdef HAVE_BUNDLED_SQLITE
    testOutboxRecovery();
#ifdef DPI_TEST_STARTUP
    testStartupRollback();
#endif
#endif
    testRuleRoundTrip();
    testFlowLifecycle();
    testQueueShutdown();
    std::cout << "========================================\n";
    std::cout << "Running Track B Unit & Integration Tests\n";
    std::cout << "========================================\n";

    testShannonEntropy();
    testDomainDepthAndLabels();
    testDNSTunnelHeuristics();
    testPortScanDetector();
    testSYNFloodDetector();
    testBlocklistTrieAndMatching();
    testBlocklistValidationAndBounds();
    testVPNDetection();
    testVPNActionsAndCuratedRanges();
    testEventTelemetryCounters();

    if (g_failures != 0) {
        std::cerr << "\n" << g_failures << " TRACK B TEST(S) FAILED\n";
        return 1;
    }
    std::cout << "\nALL TRACK B UNIT TESTS PASSED SUCCESSFULLY!\n";
    return 0;
}
