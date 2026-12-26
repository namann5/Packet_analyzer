from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3
import threading

import pytest

from dashboard import db_manager as db


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "rules.sqlite")
    db.init_db()
    return db.DB_PATH


def test_concurrent_manual_rule_and_approval(store):
    value = "192.0.2.11"
    suggestion = db.add_rule_suggestion("ip", value, "fixture")
    barrier = threading.Barrier(2, timeout=5)

    def approve():
        barrier.wait()
        return db.approve_rule_suggestion(suggestion["id"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        approval = pool.submit(approve)
        barrier.wait()
        manual = db.add_rule("ip", value, "block")
        assert approval.result(timeout=10)["rule_id"] == manual["id"]
    assert [r["id"] for r in db.get_rules() if r["active"]] == [manual["id"]]
    assert not db.approve_rule_suggestion(suggestion["id"])["approved"]
    assert db.get_rule_suggestions() == []


def test_writer_lock_and_retry(store, monkeypatch):
    connect = db.get_db_connection

    def immediate_connection():
        conn = connect()
        conn.execute("PRAGMA busy_timeout = 0")
        return conn

    # The owning thread cannot release its lock until the attempted write returns.
    monkeypatch.setattr(db, "get_db_connection", immediate_connection)
    with closing(sqlite3.connect(store)) as locker:
        locker.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            db.add_rule("ip", "192.0.2.12", "block")
        assert db.get_rules() == []
        locker.rollback()
    assert db.add_rule("ip", "192.0.2.12", "block")["active"]
    assert len(db.get_rules()) == 1


def test_approval_rolls_back_on_storage_error(store):
    proposal = db.add_rule_suggestion("domain", "example.test", "fixture")
    with closing(sqlite3.connect(store)) as conn:
        conn.execute("""CREATE TRIGGER fail_update BEFORE UPDATE ON rule_suggestions
                        BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="simulated write failure"):
            db.approve_rule_suggestion(proposal["id"])
        assert db.get_rules() == []
        assert [r["id"] for r in db.get_rule_suggestions()] == [proposal["id"]]
        conn.execute("DROP TRIGGER fail_update")
    assert db.approve_rule_suggestion(proposal["id"])["approved"]
