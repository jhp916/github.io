"""SQLite 저장소. 단일 파일 DB, 스레드 간 공유는 락으로 직렬화한다."""
import json
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator'          -- admin | operator
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY,
    serial TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL,                             -- rf_detector | jammer
    model TEXT NOT NULL DEFAULT '',
    room_id INTEGER REFERENCES rooms(id) ON DELETE SET NULL,
    api_key_hash TEXT NOT NULL,
    last_seen REAL,
    online INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT '{}',               -- 장비가 보고한 최신 상태(JSON)
    manual_override INTEGER NOT NULL DEFAULT 0      -- 1이면 스케줄이 재머를 건드리지 않음
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    room_id INTEGER,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,                         -- info | warning | critical
    message TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}',
    acked_by TEXT,
    acked_at REAL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',         -- pending | delivered | done | failed
    created_at REAL NOT NULL,
    delivered_at REAL,
    result TEXT,
    issued_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY,
    room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    weekdays TEXT NOT NULL,                         -- "0,1,2,3,4" (월=0)
    start TEXT NOT NULL,                            -- "HH:MM"
    end TEXT NOT NULL,
    level INTEGER NOT NULL DEFAULT 3,               -- 재머 출력 단계 1~5
    enabled INTEGER NOT NULL DEFAULT 1
);
"""


class Database:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.lock = threading.RLock()
        with self.tx() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        with self.lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def all(self, sql, params=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql, params=()):
        with self.lock:
            r = self.conn.execute(sql, params).fetchone()
            return dict(r) if r else None


def loads(s):
    return json.loads(s) if s else {}
