#include "telemetry_outbox.h"
#include <stdexcept>
#include "platform.h"
#ifdef HAVE_BUNDLED_SQLITE
#include <sqlite3.h>
#endif

namespace DPI {
#ifdef HAVE_BUNDLED_SQLITE
namespace {
struct Statement {
    sqlite3_stmt* value = nullptr;
    ~Statement() { sqlite3_finalize(value); }
};
}
TelemetryOutbox::TelemetryOutbox(const std::string& path, unsigned maxMiB) {
    auto keep = PortableNet::getEnv("DPI_IPC_OUTBOX_RECEIPTS");
    if (!keep.empty()) {
        if (keep.size() > 4 || keep.find_first_not_of("0123456789") != std::string::npos)
            throw std::runtime_error("DPI_IPC_OUTBOX_RECEIPTS must be 0..9999");
        retained_ = static_cast<unsigned>(std::stoul(keep));
    }
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK) {
        // One owning process per spool. FULL sync makes a successful commit the admission boundary.
        std::string setup = "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=DELETE;"
            "PRAGMA synchronous=FULL; PRAGMA page_size=4096; PRAGMA max_page_count=" +
            std::to_string(maxMiB * 256ULL) +
            "; BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY, frame TEXT NOT NULL); CREATE TABLE IF NOT EXISTS retired(seq INTEGER PRIMARY KEY, delivery_id TEXT NOT NULL); COMMIT;";
        if (sqlite3_exec(db_, setup.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK) return;
    }
    sqlite3_close(db_);
    throw std::runtime_error("Cannot open exclusive telemetry outbox");
}
TelemetryOutbox::~TelemetryOutbox() { sqlite3_close(db_); }
bool TelemetryOutbox::append(const std::vector<std::string>& events, std::chrono::milliseconds spaceBudget) {
    std::unique_lock<std::mutex> guard(mutex_);
    const auto deadline = std::chrono::steady_clock::now() + spaceBudget;
    for (;;) {
        const int status = appendTransaction(events);
        if (status != SQLITE_FULL || std::chrono::steady_clock::now() >= deadline) return status == SQLITE_OK;
        const auto previous = retirements_;
        if (!changed_.wait_until(guard, deadline, [&] { return retirements_ != previous; })) return false;
    }
}
int TelemetryOutbox::appendTransaction(const std::vector<std::string>& events) {
    const int begin = sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr);
    if (begin != SQLITE_OK) return begin;
    Statement insert;
    bool ok = sqlite3_prepare_v2(db_, "INSERT INTO pending(frame) VALUES(?)", -1, &insert.value, nullptr) == SQLITE_OK;
    for (const auto& event : events) {
        if (!ok) break;
        ok = sqlite3_bind_text(insert.value, 1, event.data(), static_cast<int>(event.size()), SQLITE_TRANSIENT) == SQLITE_OK
            && sqlite3_step(insert.value) == SQLITE_DONE && sqlite3_reset(insert.value) == SQLITE_OK;
    }
    if (ok && sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK) return SQLITE_OK;
    const int failure = sqlite3_errcode(db_);
    if (!sqlite3_get_autocommit(db_) && sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr) != SQLITE_OK)
        return SQLITE_ERROR;
    return failure;
}
bool TelemetryOutbox::oldest(std::int64_t& id, std::vector<std::string>& events) {
    std::lock_guard<std::mutex> guard(mutex_);
    Statement row;
    if (sqlite3_prepare_v2(db_, "SELECT id,frame FROM pending ORDER BY id LIMIT 64", -1, &row.value, nullptr) != SQLITE_OK)
        throw std::runtime_error("Telemetry outbox read failed");
    // The receiver budgets 64 KiB for JSON including its newline, plus a separate tag.
    size_t bytes = sizeof("{\"delivery_batch\":[]}\n") - 1;
    int status;
    while ((status = sqlite3_step(row.value)) == SQLITE_ROW) {
        const int size = sqlite3_column_bytes(row.value, 1);
        const size_t extra = static_cast<size_t>(size) + !events.empty();
        if (bytes + extra > 65536) {
            if (events.empty()) throw std::runtime_error("Oversized telemetry outbox row");
            break;
        }
        const auto* frame = sqlite3_column_text(row.value, 1);
        if (!frame || size == 0) throw std::runtime_error("Empty or unreadable telemetry outbox row");
        events.emplace_back(reinterpret_cast<const char*>(frame), size);
        id = sqlite3_column_int64(row.value, 0);
        bytes += extra;
    }
    if (status != SQLITE_ROW && status != SQLITE_DONE) throw std::runtime_error("Telemetry outbox read failed");
    return !events.empty();
}
bool TelemetryOutbox::acknowledge(std::int64_t id) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    Statement remove;
    // Retain only a bounded diagnostic history. Pending frames are never age-evicted.
    if (retained_) {
        Statement archive, trim;
        // Fail closed. SQLite may roll back the entire transaction on a full disk.
        // Never issue a standalone DELETE following a failed archive operation.
        if (sqlite3_prepare_v2(db_, "INSERT INTO retired(delivery_id) SELECT json_extract(frame,'$.delivery_id') FROM pending WHERE id<=? ORDER BY id ASC", -1, &archive.value, nullptr) != SQLITE_OK ||
            sqlite3_bind_int64(archive.value, 1, id) != SQLITE_OK ||
            sqlite3_step(archive.value) != SQLITE_DONE ||
            sqlite3_prepare_v2(db_, "DELETE FROM retired WHERE seq NOT IN (SELECT seq FROM retired ORDER BY seq DESC LIMIT ?)", -1, &trim.value, nullptr) != SQLITE_OK ||
            sqlite3_bind_int(trim.value, 1, static_cast<int>(retained_)) != SQLITE_OK ||
            sqlite3_step(trim.value) != SQLITE_DONE) {
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
            return false;
        }
    }
    const bool removed = sqlite3_prepare_v2(db_, "DELETE FROM pending WHERE id<=?", -1, &remove.value, nullptr) == SQLITE_OK
        && sqlite3_bind_int64(remove.value, 1, id) == SQLITE_OK && sqlite3_step(remove.value) == SQLITE_DONE
        && sqlite3_changes(db_) > 0;
    if (removed && sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK) {
        ++retirements_;
        changed_.notify_all();
        return true;
    }
    sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    return false;
}
bool TelemetryOutbox::waitUntilEmpty(std::chrono::milliseconds budget) {
    std::unique_lock<std::mutex> guard(mutex_);
    return changed_.wait_for(guard, budget, [this] {
        Statement probe;
        return sqlite3_prepare_v2(db_, "SELECT 1 FROM pending LIMIT 1", -1, &probe.value, nullptr) == SQLITE_OK &&
               sqlite3_step(probe.value) == SQLITE_DONE;
    });
}
#else
TelemetryOutbox::TelemetryOutbox(const std::string&, unsigned) { throw std::runtime_error("Telemetry outbox requires a SQLite build"); }
TelemetryOutbox::~TelemetryOutbox() = default;
bool TelemetryOutbox::append(const std::vector<std::string>&, std::chrono::milliseconds) { return false; }
bool TelemetryOutbox::oldest(std::int64_t&, std::vector<std::string>&) { return false; }
bool TelemetryOutbox::acknowledge(std::int64_t) { return false; }
bool TelemetryOutbox::waitUntilEmpty(std::chrono::milliseconds) { return false; }
#endif
}
