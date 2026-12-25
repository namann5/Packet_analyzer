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
bool TelemetryOutbox::append(const std::vector<std::string>& events) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    Statement insert;
    bool ok = sqlite3_prepare_v2(db_, "INSERT INTO pending(frame) VALUES(?)", -1, &insert.value, nullptr) == SQLITE_OK;
    for (const auto& event : events) {
        if (!ok) break;
        ok = sqlite3_bind_text(insert.value, 1, event.data(), static_cast<int>(event.size()), SQLITE_TRANSIENT) == SQLITE_OK
            && sqlite3_step(insert.value) == SQLITE_DONE && sqlite3_reset(insert.value) == SQLITE_OK;
    }
    if (ok && sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK) return true;
    sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    return false;
}
bool TelemetryOutbox::oldest(std::int64_t& id, std::string& event) {
    std::lock_guard<std::mutex> guard(mutex_);
    Statement row;
    if (sqlite3_prepare_v2(db_, "SELECT id,frame FROM pending ORDER BY id LIMIT 1", -1, &row.value, nullptr) != SQLITE_OK)
        throw std::runtime_error("Telemetry outbox read failed");
    int status = sqlite3_step(row.value);
    if (status == SQLITE_DONE) return false;
    if (status != SQLITE_ROW) throw std::runtime_error("Telemetry outbox read failed");
    id = sqlite3_column_int64(row.value, 0);
    event.assign(reinterpret_cast<const char*>(sqlite3_column_text(row.value, 1)), sqlite3_column_bytes(row.value, 1));
    return true;
}
bool TelemetryOutbox::acknowledge(std::int64_t id) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    Statement remove;
    // Retain only a bounded diagnostic history. Pending frames are never age-evicted.
    if (retained_) {
        const auto prune = "DELETE FROM retired WHERE seq NOT IN (SELECT seq FROM retired ORDER BY seq DESC LIMIT " +
                           std::to_string(retained_-1) + ")";
        if (sqlite3_exec(db_, prune.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK) {
            Statement archive;
            if (sqlite3_prepare_v2(db_, "INSERT INTO retired(delivery_id) SELECT json_extract(frame,'$.delivery_id') FROM pending WHERE id=?", -1, &archive.value, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(archive.value, 1, id);
                sqlite3_step(archive.value);
            }
        }
    }
    const bool removed = sqlite3_prepare_v2(db_, "DELETE FROM pending WHERE id=?", -1, &remove.value, nullptr) == SQLITE_OK
        && sqlite3_bind_int64(remove.value, 1, id) == SQLITE_OK && sqlite3_step(remove.value) == SQLITE_DONE
        && sqlite3_changes(db_) == 1;
    if (removed && sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK) return true;
    sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    return false;
}
#else
TelemetryOutbox::TelemetryOutbox(const std::string&, unsigned) { throw std::runtime_error("Telemetry outbox requires a SQLite build"); }
TelemetryOutbox::~TelemetryOutbox() = default;
bool TelemetryOutbox::append(const std::vector<std::string>&) { return false; }
bool TelemetryOutbox::oldest(std::int64_t&, std::string&) { return false; }
bool TelemetryOutbox::acknowledge(std::int64_t) { return false; }
#endif
}
