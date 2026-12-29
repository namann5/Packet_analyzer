#pragma once

#include <cstdint>
#include <mutex>
#include <chrono>
#include <condition_variable>
#include <string>
#include <vector>

struct sqlite3;

namespace DPI {
class TelemetryOutbox {
public:
    TelemetryOutbox(const std::string& path, unsigned maxMiB);
    ~TelemetryOutbox();
    TelemetryOutbox(const TelemetryOutbox&) = delete;
    TelemetryOutbox& operator=(const TelemetryOutbox&) = delete;
    bool append(const std::vector<std::string>& events,
                std::chrono::milliseconds spaceBudget = std::chrono::milliseconds(0));
    bool oldest(std::int64_t& id, std::vector<std::string>& events);
    bool acknowledge(std::int64_t id);
    bool waitUntilEmpty(std::chrono::milliseconds budget);
private:
    int appendTransaction(const std::vector<std::string>& events);
    std::uint64_t retirements_{0};
    sqlite3* db_{nullptr};
    unsigned retained_{0};
    std::mutex mutex_;
    std::condition_variable changed_;
};
}
