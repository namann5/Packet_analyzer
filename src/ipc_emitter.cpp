#include "ipc_emitter.h"
#include "ipc_transfer.h"
#include "platform.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <cstdlib>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <bcrypt.h>
  #pragma comment(lib, "ws2_32.lib")
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <sys/time.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#if defined(__APPLE__)
#include <CommonCrypto/CommonHMAC.h>
#elif defined(DPI_HAVE_LIBCRYPTO)
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

namespace DPI {

static std::string engineNonce() {
    unsigned char bytes[32];
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
#elif defined(__APPLE__)
    arc4random_buf(bytes, sizeof(bytes));
#elif defined(DPI_HAVE_LIBCRYPTO)
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) return {};
#else
    return {};
#endif
    std::ostringstream hex;
    for (auto byte : bytes) hex << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
    return hex.str();
}

static std::string signFrame(const std::string& key, const std::string& message) {
    unsigned char digest[32]{};
#if defined(_WIN32)
    BCRYPT_ALG_HANDLE algorithm{};
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) return {};
    auto bytes = [](const std::string& value) {
        return reinterpret_cast<PUCHAR>(const_cast<char*>(value.data()));
    };
    const NTSTATUS status = BCryptHash(algorithm, bytes(key), static_cast<ULONG>(key.size()),
                                       bytes(message), static_cast<ULONG>(message.size()), digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) return {};
#elif defined(__APPLE__)
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), message.data(), message.size(), digest);
#elif defined(DPI_HAVE_LIBCRYPTO)
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
              reinterpret_cast<const unsigned char*>(message.data()), message.size(), digest, &size)
        || size != sizeof(digest)) return {};
#else
    return {};
#endif
    std::ostringstream hex;
    for (auto byte : digest) hex << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
    return hex.str();
}

#ifdef _WIN32
void IPCEmitter::initWSA() {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        throw std::runtime_error("Cannot initialize Winsock");
}
#endif

IPCEmitter::IPCEmitter() : auth_key_(PortableNet::getEnv("DPI_IPC_KEY")),
    producer_id_(engineNonce().substr(0, 32)),
    queue_(PortableNet::getEnv("DPI_IPC_OUTBOX").empty() ? 10000 : 16384) {
    const auto path = PortableNet::getEnv("DPI_IPC_OUTBOX");
    if (!path.empty()) {
        if (auth_key_.empty()) throw std::runtime_error("A telemetry outbox requires authenticated IPC");
        auto limit = PortableNet::getEnv("DPI_IPC_OUTBOX_MIB");
        if (limit.empty()) limit = "64";
        if (limit.size() > 4 || limit.find_first_not_of("0123456789") != std::string::npos ||
            std::stoul(limit) < 1 || std::stoul(limit) > 4096)
            throw std::runtime_error("DPI_IPC_OUTBOX_MIB must be 1..4096");
        outbox_ = std::make_unique<TelemetryOutbox>(path, static_cast<unsigned>(std::stoul(limit)));
    }
#ifdef _WIN32
    initWSA();
#endif
    try {
        if (outbox_) spool_writer_ = std::thread(&IPCEmitter::persistOffers, this);
#ifdef DPI_TEST_STARTUP
        if (beforeSenderStart) beforeSenderStart();
#endif
        sender_thread_ = std::thread(&IPCEmitter::senderLoop, this);
    } catch (...) {
        queue_.shutdown();
        if (spool_writer_.joinable()) spool_writer_.join();
#ifdef _WIN32
        WSACleanup();
#endif
        throw;
    }
}

IPCEmitter::~IPCEmitter() {
    queue_.shutdown();
    if (spool_writer_.joinable()) {
        spool_writer_.join();
        // Capture is already stopped. Allow one SQLite busy-timeout interval
        // to retire committed rows, then leave any remainder for restart.
        if (!outbox_->waitUntilEmpty(std::chrono::seconds(5)))
            std::clog << "[ipc] shutdown deadline reached; retaining pending rows\n";
    }
    running_ = false;
    closeSocket();
    if (sender_thread_.joinable()) {
        sender_thread_.join();
    }
    std::clog << "[ipc] accepted=" << accepted_ << " rejected=" << rejected_
              << " completed_deliveries=" << written_
              << " staging_rejected=" << staging_rejected_
              << " storage_rejected=" << storage_rejected_
              << " incomplete_at_exit="
              << (outbox_ ? "see-outbox" : std::to_string(accepted_.load() - written_.load())) << '\n';
#ifdef _WIN32
    WSACleanup();
#endif
}

std::string IPCEmitter::escapeJSONString(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out += c;
                }
                break;
        }
    }
    return out;
}

bool IPCEmitter::connect(const std::string& host, uint16_t port) {
    std::lock_guard<std::mutex> lock(socket_mutex_);
    if (host_ == host && port_ == port && connected_) {
        return true;
    }
    endpoint_ready_ = true;
    host_ = host;
    port_ = port;
    closeSocketUnlocked();
    return true;
}

void IPCEmitter::disconnect() {
    closeSocket();
}

void IPCEmitter::closeSocket() {
    std::lock_guard<std::mutex> lock(socket_mutex_);
    closeSocketUnlocked();
}

// Assumes socket_mutex_ is held by the caller.
void IPCEmitter::closeSocketUnlocked() {
#ifdef _WIN32
    if (sock_ != ~0ULL) {
        ::closesocket(static_cast<SOCKET>(sock_));
        sock_ = ~0ULL;
    }
#else
    if (sock_ >= 0) {
        ::close(sock_);
        sock_ = -1;
    }
#endif
    connected_ = false;
}

bool IPCEmitter::internalConnect() {
    std::lock_guard<std::mutex> lock(socket_mutex_);
    if (connected_) return true;
    if (auth_key_.empty() && PortableNet::getEnv("DASH_MODE") == "production") return false;
    if (!auth_key_.empty() && host_ != "127.0.0.1") return false;

    struct addrinfo hints{}, *res = nullptr;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    std::string port_str = std::to_string(port_);
    if (getaddrinfo(host_.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }

#ifdef _WIN32
    SOCKET s = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        return false;
    }
    // Set 200ms send timeout so slow consumer won't hang sender thread
    DWORD timeout = 200;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
    sock_ = static_cast<uintptr_t>(s);
#else
    int s = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0) {
        freeaddrinfo(res);
        return false;
    }
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const void*)&tv, sizeof(tv));
    sock_ = s;
#endif

#ifdef _WIN32
    if (::connect(static_cast<SOCKET>(sock_), res->ai_addr, static_cast<int>(res->ai_addrlen)) < 0) {
        freeaddrinfo(res);
        ::closesocket(static_cast<SOCKET>(sock_));
        sock_ = ~0ULL;
        connected_ = false;
        return false;
    }
#else
    if (::connect(sock_, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) < 0) {
        freeaddrinfo(res);
        ::close(sock_);
        sock_ = -1;
        connected_ = false;
        return false;
    }
#endif

    freeaddrinfo(res);
    if (!auth_key_.empty()) {
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
#ifdef _WIN32
                       reinterpret_cast<const char*>(&timeout), sizeof(timeout)
#else
                       &tv, sizeof(tv)
#endif
            ) != 0) {
            closeSocketUnlocked();
            return false;
        }
        const auto nonce = engineNonce();
        const auto hello = nonce + "\n";
        if (nonce.empty()) { closeSocketUnlocked(); return false; }
        size_t sent = 0;
        while (sent < hello.size()) {
            auto count = ::send(s, hello.data() + sent, static_cast<int>(hello.size() - sent), MSG_NOSIGNAL);
            if (count <= 0) { closeSocketUnlocked(); return false; }
            sent += count;
        }
        // Fixed-width server nonce, separator, HMAC proof and newline.
        char challenge[130];
        size_t received = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (received < sizeof(challenge)) {
            if (std::chrono::steady_clock::now() >= deadline) { closeSocketUnlocked(); return false; }
            auto count = ::recv(s, challenge + received, static_cast<int>(sizeof(challenge) - received), 0);
            if (count <= 0) { closeSocketUnlocked(); return false; }
            received += count;
        }
        challenge_.assign(challenge, 64);
        const auto proof = signFrame(auth_key_, "listener-v1:" + nonce + ":" + challenge_);
        unsigned difference = 0;
        if (proof.size() == 64) {
            for (size_t i = 0; i < proof.size(); ++i) difference |= proof[i] ^ challenge[65+i];
        }
        if (proof.size() != 64 || difference || challenge[64] != ' ' || challenge[129] != '\n' ||
            challenge_.find_first_not_of("0123456789abcdef") != std::string::npos) {
            closeSocketUnlocked();
            return false;
        }
        frame_number_ = 0;
    }
    connected_ = true;
    return true;
}

bool IPCEmitter::internalSend(const std::string& line, bool batch) {
    std::lock_guard<std::mutex> lock(socket_mutex_);
    if (!connected_) return false;
    std::string signed_frame;
    if (!auth_key_.empty()) {
        const auto tag = signFrame(auth_key_, challenge_ + ":" + std::to_string(frame_number_++) + ":" + line);
        if (tag.empty()) return false;
        signed_frame = tag + " " + line;
    }
    const std::string& frame = auth_key_.empty() ? line : signed_frame;

    if (!transferExact(frame.size(), [&](size_t offset, size_t remaining) -> int {
            if (!running_) return -1;
            return static_cast<int>(::send(sock_, frame.data() + offset,
                                           static_cast<int>(remaining), MSG_NOSIGNAL));
        })) {
        connected_ = false;
        return false;
    }
    if (auth_key_.empty()) return true;
    const auto proof = signFrame(auth_key_, (batch ? "batch-receipt-v1:" : "receipt-v1:") + signed_frame.substr(0, 64));
    if (proof.size() != 64) return false;
    std::string ack(65, '\0');
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    if (!transferExact(ack.size(), [&](size_t offset, size_t remaining) -> int {
            if (!running_ || std::chrono::steady_clock::now() >= deadline) return -1;
            return static_cast<int>(::recv(sock_, &ack[offset], static_cast<int>(remaining), 0));
        })) return false;
    return ack == proof + "\n";
}

void IPCEmitter::senderLoop() {
#ifdef DPI_QA_IPC_WITNESS
    const bool profile = PortableNet::getEnv("DPI_QA_BATCH_PROFILE") == "1";
    using Clock = std::chrono::steady_clock;
    Clock::duration receiptTime{}, retirementTime{};
    uint64_t batches = 0;
#endif
    while (running_) {
        std::string line;
        std::vector<std::string> frames;
        std::int64_t row = 0;
        if (outbox_) {
            try {
                if (!endpoint_ready_ || !outbox_->oldest(row, frames)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    continue;
                }
                line = "{\"delivery_batch\":[";
                for (size_t i = 0; i < frames.size(); ++i) {
                    if (i) line += ',';
                    line += frames[i];
                }
                line += "]}";
            } catch (const std::runtime_error& error) {
                std::clog << error.what() << '\n';
                std::this_thread::sleep_for(std::chrono::seconds(1));
                continue;
            }
        } else {
            auto item = queue_.popWithTimeout(std::chrono::milliseconds(50));
            if (!item) continue;
            line = std::move(*item);
        }
        line += '\n';
        // Keep the head item across reconnection. Producers continue using bounded tryPush.
        while (running_) {
#ifdef DPI_QA_IPC_WITNESS
            const auto start = profile ? Clock::now() : Clock::time_point{};
#endif
            if (internalConnect() && internalSend(line, bool(outbox_))) {
#ifdef DPI_QA_IPC_WITNESS
                const auto receipt = profile ? Clock::now() : Clock::time_point{};
#endif
                if (outbox_ && !outbox_->acknowledge(row)) {
                    std::clog << "[ipc] failed to retire committed outbox event\n";
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
                written_ += outbox_ ? frames.size() : 1;
#ifdef DPI_QA_IPC_WITNESS
                if (profile) {
                    receiptTime += receipt - start;
                    retirementTime += Clock::now() - receipt;
                    ++batches;
                } else if (outbox_) {
                    for (const auto& frame : frames) std::clog << frame << '\n';
                } else std::clog << line;
#endif
                break;
            }
            closeSocket();
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
#ifdef DPI_QA_IPC_WITNESS
    if (profile) {
        using Milliseconds = std::chrono::duration<double, std::milli>;
        std::clog << "[profile] batches=" << batches << " receipt_ms=" << Milliseconds(receiptTime).count()
                  << " retirement_ms=" << Milliseconds(retirementTime).count() << '\n';
    }
#endif
}

std::string IPCEmitter::prepareFrame(const std::string& json_str) {
    if (json_str.size() > 60000) return {};
    std::string line = json_str;
    if (!auth_key_.empty()) {
        const auto start = line.find_first_not_of(" \r\n\t");
        if (producer_id_.empty() || start == std::string::npos || line[start] != '{') {
            return {};
        }
        const auto id = producer_id_ + ":" + std::to_string(sequence_.fetch_add(1));
        const auto next = line.find_first_not_of(" \r\n\t", start + 1);
        const std::string mode = outbox_ ? "\"durable\":true," : "\"delivery_ack\":true,";
        line.insert(start + 1, mode + "\"delivery_id\":\"" + id + "\"" +
                    (next != std::string::npos && line[next] == '}' ? "" : ","));
    }
    return line;
}

void IPCEmitter::persistOffers() {
    while (auto item = queue_.pop()) {
        std::vector<std::string> batch;
        batch.push_back(std::move(*item));
        while (batch.size() < 256) {
            auto next = queue_.popWithTimeout(std::chrono::milliseconds(0));
            if (!next) break;
            batch.push_back(std::move(*next));
        }
        size_t bytes = 0;
        for (const auto& line : batch) bytes += line.size();
        // Capture continues into bounded staging while the sender frees spool pages.
        if (outbox_->append(batch, std::chrono::milliseconds(100))) accepted_ += batch.size();
        else {
            storage_rejected_ += batch.size();
            rejected_ += batch.size();
        }
        staging_bytes_ -= bytes;
    }
}

bool IPCEmitter::offerRawJson(const std::string& json_str) {
    if (!outbox_) return sendRawJson(json_str);
    auto line = prepareFrame(json_str);
    if (running_ && !line.empty()) {
        const size_t bytes = line.size();
        const auto reserved = staging_bytes_.fetch_add(bytes);
        if (reserved <= staging_limit - bytes && queue_.tryPush(std::move(line))) return true;
        staging_bytes_ -= bytes;
        ++staging_rejected_;
    }
    ++rejected_;
    return false;
}

bool IPCEmitter::sendRawJson(const std::string& json_str) {
    auto line = prepareFrame(json_str);
    if (running_ && !line.empty()) {
        if (outbox_ ? outbox_->append({line}) : queue_.tryPush(std::move(line))) {
            ++accepted_;
            return true;
        }
        if (outbox_) ++storage_rejected_;
        else ++staging_rejected_;
    }
    ++rejected_;
    return false;
}

void IPCEmitter::emitAppClassified(const FiveTuple& tuple,
                                   const std::string& app,
                                   bool blocked,
                                   const std::string& reason,
                                   size_t packet_bytes) {
    double ts = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    std::string safe_app = escapeJSONString(app.empty() ? "Unknown" : app);
    std::string safe_reason = reason.empty() ? "" : escapeJSONString(reason);

    std::ostringstream ss;
    ss << "{\"event\":\"app_classified\","
       << "\"ts\":" << std::fixed << std::setprecision(3) << ts << ","
       << "\"five_tuple\":{"
       << "\"src_ip\":\"" << escapeJSONString(formatIP(tuple.src_ip)) << "\","
       << "\"src_port\":" << tuple.src_port << ","
       << "\"dst_ip\":\"" << escapeJSONString(formatIP(tuple.dst_ip)) << "\","
       << "\"dst_port\":" << tuple.dst_port << ","
       << "\"proto\":\"" << (tuple.protocol == 6 ? "TCP" : (tuple.protocol == 17 ? "UDP" : "OTHER")) << "\""
       << "},"
       << "\"app\":\"" << safe_app << "\","
       << "\"bytes\":" << packet_bytes << ","
       << "\"blocked\":" << (blocked ? "true" : "false") << ","
       << "\"reason\":" << (safe_reason.empty() ? "null" : ("\"" + safe_reason + "\""))
       << "}";

    offerRawJson(ss.str());
}

void IPCEmitter::emitAnomaly(const std::string& type,
                             const std::string& src_ip,
                             const std::string& target_ip,
                             int ports_seen) {
    double ts = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    std::ostringstream ss;
    ss << "{\"event\":\"anomaly\","
       << "\"ts\":" << std::fixed << std::setprecision(3) << ts << ","
       << "\"type\":\"" << escapeJSONString(type) << "\","
       << "\"detail\":{"
       << "\"src_ip\":\"" << escapeJSONString(src_ip) << "\","
       << "\"target\":\"" << escapeJSONString(target_ip) << "\","
       << "\"ports_seen\":" << ports_seen
       << "}}";

    offerRawJson(ss.str());
}

void IPCEmitter::emitStats(const DPIStats& stats, double throughput_bps) {
    double ts = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    std::ostringstream ss;
    ss << "{\"event\":\"stats\","
       << "\"ts\":" << std::fixed << std::setprecision(1) << ts << ","
       << "\"total_packets\":" << stats.total_packets.load() << ","
       << "\"total_bytes\":" << stats.total_bytes.load() << ","
       << "\"throughput_bps\":" << std::fixed << std::setprecision(2) << throughput_bps << ","
       << "\"telemetry_rejected\":" << rejected_.load() << ","
       << "\"telemetry_completed\":" << written_.load() << ","
       << "\"telemetry_staging_depth\":" << queue_.size() << ","
       << "\"app_breakdown\":{";

    bool first = true;
    for (size_t i = 0; i < static_cast<size_t>(AppType::APP_COUNT); ++i) {
        uint64_t count = stats.app_counts[i].load();
        if (count > 0) {
            if (!first) ss << ",";
            ss << "\"" << escapeJSONString(appTypeToString(static_cast<AppType>(i))) << "\":" << count;
            first = false;
        }
    }
    if (first) {
        ss << "\"Unknown\":0";
    }
    ss << "},"
       << "\"blocked_total\":" << stats.blocked_total.load() << ","
       << "\"blocked_reasons\":{"
       << "\"IP\":" << stats.blocked_by_ip.load() << ","
       << "\"PORT\":" << stats.blocked_by_port.load() << ","
       << "\"APP\":" << stats.blocked_by_app.load() << ","
       << "\"DOMAIN\":" << stats.blocked_by_domain.load() << ","
       << "\"MALICIOUS\":" << stats.blocked_by_malicious.load() << ","
       << "\"VPN_DETECTED\":" << stats.blocked_by_vpn.load()
       << "},"
       << "\"scan_alerts\":" << stats.scan_alerts.load() << ","
       << "\"syn_flood_alerts\":" << stats.syn_flood_alerts.load() << ","
       << "\"dns_tunnel_alerts\":" << stats.dns_tunnel_alerts.load()
       << "}";

    offerRawJson(ss.str());
}

} // namespace DPI
