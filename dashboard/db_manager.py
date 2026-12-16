import sqlite3
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "dpi.db"


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(schema_path: Path | None = None) -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    schema = schema_path or (Path(__file__).resolve().parent.parent / "db" / "schema.sql")
    conn = get_db_connection()
    try:
        with open(schema, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        # Ensure a default session exists for standalone ingestion/tests
        cur = conn.cursor()
        cur.execute("SELECT id FROM capture_sessions WHERE id = 1")
        if cur.fetchone() is None:
            cur.execute(
                "INSERT INTO capture_sessions (id, started_at, source, interface) VALUES (1, CURRENT_TIMESTAMP, 'default', 'n/a')"
            )
        conn.commit()
    finally:
        conn.close()


def _clamp_limit(limit: Any, default: int = 50, max_limit: int = 500) -> int:
    try:
        lim = int(limit)
    except Exception:
        lim = default
    if lim < 1:
        lim = 1
    if lim > max_limit:
        lim = max_limit
    return lim


def _clamp_offset(offset: Any, default: int = 0) -> int:
    try:
        off = int(offset)
    except Exception:
        off = default
    if off < 0:
        off = 0
    return off


def get_recent_events(
    limit: int = 50,
    offset: int = 0,
    event_type: str | None = None,
    src_ip: str | None = None,
) -> list[dict[str, Any]]:
    limit = _clamp_limit(limit)
    offset = _clamp_offset(offset)
    where = []
    params: list[Any] = []
    if event_type:
        where.append("UPPER(type) = UPPER(?)")
        params.append(event_type)
    if src_ip:
        where.append("src_ip LIKE ?")
        params.append(f"{src_ip}%")
    sql = "SELECT * FROM security_events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    conn = get_db_connection()
    try:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_recent_flows(limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
    limit = _clamp_limit(limit)
    offset = _clamp_offset(offset)
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM flows ORDER BY first_seen DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        flows = []
        for row in rows:
            d = dict(row)
            d["blocked"] = bool(d.get("blocked"))
            flows.append(d)
        return flows
    finally:
        conn.close()


def get_blocked_flows(limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
    limit = _clamp_limit(limit)
    offset = _clamp_offset(offset)
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT f.*, b.reason, b.created_at AS blocked_at FROM flows f "
            "JOIN blocked_flows b ON f.id = b.flow_id "
            "ORDER BY b.created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        flows = []
        for row in rows:
            d = dict(row)
            d["blocked"] = bool(d.get("blocked"))
            flows.append(d)
        return flows
    finally:
        conn.close()


def get_rules() -> list[dict[str, Any]]:
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM rules ORDER BY created_at DESC, id DESC").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["active"] = bool(d.get("active"))
            returnable = d
            result.append(returnable)
        return result
    finally:
        conn.close()


def ensure_active_rule(cur, kind, value, action, source):
    """Caller holds an IMMEDIATE transaction throughout lookup and insertion."""
    row = cur.execute("SELECT id FROM rules WHERE kind=? AND value=? AND action=? AND active=1 ORDER BY id LIMIT 1",
                      (kind, value, action)).fetchone()
    if row:
        return row["id"]
    cur.execute("INSERT INTO rules(kind,value,action,source,active) VALUES(?,?,?,?,1)",
                (kind, value, action, source))
    return cur.lastrowid


def add_rule(kind: str, value: str, action: str, source: str = "manual") -> dict[str, Any]:
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        rule_id = ensure_active_rule(cur, kind, value, action, source)
        conn.commit()
        row = cur.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
        d = dict(row) if row else {"id": rule_id, "kind": kind, "value": value, "action": action, "source": source, "active": True}
        d["active"] = bool(d.get("active", True))
        return d
    finally:
        conn.close()


def delete_rule(rule_id: int) -> bool:
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE rules SET active = 0 WHERE id = ?", (rule_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def get_rule_suggestions() -> list[dict[str, Any]]:
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM rule_suggestions WHERE status = 'pending' ORDER BY created_at DESC, id DESC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_rule_suggestion(kind: str, value: str, reason: str) -> dict[str, Any]:
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO rule_suggestions (kind, value, reason, status, created_at) VALUES (?, ?, ?, 'pending', CURRENT_TIMESTAMP)",
            (kind, value, reason),
        )
        sid = cur.lastrowid
        conn.commit()
        row = cur.execute("SELECT * FROM rule_suggestions WHERE id = ?", (sid,)).fetchone()
        return dict(row) if row else {"id": sid, "kind": kind, "value": value, "reason": reason, "status": "pending"}
    finally:
        conn.close()


def approve_rule_suggestion(suggestion_id: int) -> dict[str, Any]:
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        row = cur.execute(
            "SELECT * FROM rule_suggestions WHERE id = ? AND status = 'pending'",
            (suggestion_id,),
        ).fetchone()
        if not row:
            return {"approved": False, "suggestion_id": suggestion_id}
        suggestion = dict(row)
        rule_id = ensure_active_rule(cur, suggestion["kind"], suggestion["value"], "block", "ai_approved")
        cur.execute(
            "UPDATE rule_suggestions SET status = 'approved', decided_at = CURRENT_TIMESTAMP WHERE id = ?",
            (suggestion_id,),
        )
        conn.commit()
        return {
            "approved": True,
            "suggestion_id": suggestion_id,
            "rule_id": rule_id,
            "kind": suggestion["kind"],
            "value": suggestion["value"],
        }
    finally:
        conn.close()


def create_capture_session(source: str | None = None, interface: str | None = None) -> int:
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO capture_sessions (source, interface, started_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
            (source, interface),
        )
        sid = cur.lastrowid
        conn.commit()
        return int(sid)
    finally:
        conn.close()


def end_capture_session(session_id: int, packets: int | None = None, dropped: int | None = None) -> None:
    conn = get_db_connection()
    try:
        conn.execute(
            "UPDATE capture_sessions SET ended_at=CURRENT_TIMESTAMP, packets=COALESCE(?, packets), dropped=COALESCE(?, dropped) WHERE id=?",
            (packets, dropped, session_id),
        )
        conn.commit()
    finally:
        conn.close()
