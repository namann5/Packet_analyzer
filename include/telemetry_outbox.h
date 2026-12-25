#pragma once

#include <cstdint>
#include <mutex>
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
    bool append(const std::vector<std::string>& events);
    bool oldest(std::int64_t& id, std::string& event);
    bool acknowledge(std::int64_t id);
private:
    sqlite3* db_{nullptr};
    unsigned retained_{0};
    std::mutex mutex_;
};
}
