#ifndef DPI_IPC_EMITTER_H
#define DPI_IPC_EMITTER_H

#include "types.h"
#include "telemetry_outbox.h"
#include <memory>
#include "thread_safe_queue.h"
#include <string>
#include <mutex>
#include <atomic>
#include <thread>
#include <cstdint>

namespace DPI {

class IPCEmitter {
public:
#ifdef DPI_TEST_STARTUP
    inline static thread_local void (*beforeSenderStart)() = nullptr;
#endif
    IPCEmitter();
    ~IPCEmitter();

    // Configure connection endpoint (default 127.0.0.1:9000)
    bool connect(const std::string& host = "127.0.0.1", uint16_t port = 9000);
    void disconnect();
    bool isConnected() const { return connected_.load(); }

    // Enqueue a pre-formatted JSON string (non-blocking for fast-path, drops if queue full)
    bool sendRawJson(const std::string& json_str);

    bool offerRawJson(const std::string& json_str);
#ifdef DPI_QA_IPC_WITNESS
    size_t stagingDepth() const { return queue_.size(); }
    uint64_t durableCount() const { return accepted_.load(); }
    uint64_t rejectedCount() const { return rejected_.load(); }
    uint64_t completedCount() const { return written_.load(); }
#endif

    // JSON string escaping helper
    static std::string escapeJSONString(const std::string& input);

    // Emit per-connection classification event (§4.2 schema) - non-blocking
    void emitAppClassified(const FiveTuple& tuple,
                           const std::string& app,
                           bool blocked,
                           const std::string& reason = "",
                           size_t packet_bytes = 0);

    // Emit security anomaly alert (§4.2 schema) - non-blocking
    void emitAnomaly(const std::string& type,
                     const std::string& src_ip,
                     const std::string& target_ip,
                     int ports_seen);

    // Emit aggregate statistics update (§4.3 schema) - non-blocking
    void emitStats(const DPIStats& stats, double throughput_bps);

private:
    std::string host_{"127.0.0.1"};
    const std::string auth_key_;
    const std::string producer_id_;
    std::atomic<uint64_t> sequence_{0}, accepted_{0}, rejected_{0}, written_{0};
    std::string challenge_;
    uint64_t frame_number_{0};
    uint16_t port_{9000};
    std::atomic<bool> connected_{false};
    std::atomic<bool> running_{true};
    mutable std::mutex socket_mutex_;

    // Hold one 13,537-event replay burst even if the writer is descheduled.
    // Bound durable staging by both payload bytes and item count.
    static constexpr size_t staging_limit = 16 * 1024 * 1024;
    std::atomic<size_t> staging_bytes_{0};
    std::atomic<uint64_t> staging_rejected_{0}, storage_rejected_{0};
    ThreadSafeQueue<std::string> queue_;
    std::thread sender_thread_;

    std::unique_ptr<TelemetryOutbox> outbox_;
    std::thread spool_writer_;
    std::atomic<bool> endpoint_ready_{false};
    std::string prepareFrame(const std::string& json_str);
    void persistOffers();
    void senderLoop();
    bool internalSend(const std::string& line, bool batch);
    bool internalConnect();
    void closeSocket();
    // Assumes socket_mutex_ is already held by the caller.
    void closeSocketUnlocked();

#ifdef _WIN32
    uintptr_t sock_{~0ULL}; // INVALID_SOCKET
    static void initWSA();
#else
    int sock_{-1};
#endif
};

} // namespace DPI

#endif // DPI_IPC_EMITTER_H
