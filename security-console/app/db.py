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
CREATE TABLE IF NOT EXISTS device_models (          -- OEM 장비 모델 카탈로그
    id INTEGER PRIMARY KEY,
    vendor TEXT NOT NULL,                           -- OEM 제조사
    model TEXT NOT NULL,                            -- 제조사 모델명
    brand_name TEXT NOT NULL DEFAULT '',            -- 당사 상표 모델명
    kind TEXT NOT NULL,                             -- rf_detector | jammer
    protocol TEXT NOT NULL DEFAULT 'agent_https',   -- agent_https(규격 직접 지원) | gateway(어댑터 경유)
    commands TEXT NOT NULL DEFAULT '[]',            -- 지원 명령 목록(JSON)
    level_max INTEGER NOT NULL DEFAULT 5,           -- 출력/감도 최대 단계
    ota_supported INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'candidate',       -- candidate | evaluating | approved | rejected
    notes TEXT NOT NULL DEFAULT '',
    UNIQUE(vendor, model)
);
CREATE TABLE IF NOT EXISTS firmware (               -- OTA 펌웨어 패키지
    id INTEGER PRIMARY KEY,
    model_id INTEGER NOT NULL REFERENCES device_models(id),
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    signature TEXT NOT NULL,                        -- Ed25519 서명(base64), sha256 다이제스트에 대한 서명
    notes TEXT NOT NULL DEFAULT '',
    uploaded_by TEXT NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE(model_id, version)
);
CREATE TABLE IF NOT EXISTS ota_campaigns (          -- 단계적 배포 캠페인
    id INTEGER PRIMARY KEY,
    firmware_id INTEGER NOT NULL REFERENCES firmware(id),
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',          -- active | paused | done | cancelled
    batch_size INTEGER NOT NULL DEFAULT 1,          -- 동시에 업데이트할 장비 수
    max_failures INTEGER NOT NULL DEFAULT 1,        -- 실패가 이만큼 쌓이면 자동 일시정지
    created_by TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ota_targets (
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL REFERENCES ota_campaigns(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued',          -- queued | sent | downloading | installing | success | failed | skipped
    message TEXT NOT NULL DEFAULT '',
    command_id INTEGER,
    updated_at REAL NOT NULL,
    UNIQUE(campaign_id, device_id)
);
CREATE TABLE IF NOT EXISTS audit (                  -- 운영자 행위 감사 로그
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}'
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
            # v0.1 → v0.2: 장비에 OEM 모델 연결
            cols = {r[1] for r in c.execute("PRAGMA table_info(devices)")}
            if "model_id" not in cols:
                c.execute("ALTER TABLE devices ADD COLUMN model_id INTEGER REFERENCES device_models(id)")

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
