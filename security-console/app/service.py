"""관제 비즈니스 로직: 장비 등록/상태, 이벤트, 원격 명령, 회의 스케줄.

장비 통신은 '장비가 서버로 접속하는(pull)' 방식이다. 공공기관 내부망은 대개
인바운드 연결이 막혀 있으므로, 장비가 주기적으로 heartbeat 를 보내고 그 응답으로
대기 중인 명령을 받아 간다. 자세한 규격은 docs/device-protocol.md 참고.
"""
import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from .db import Database, loads

KST = ZoneInfo("Asia/Seoul")
OFFLINE_AFTER = 60          # 초. heartbeat 가 이 시간 이상 없으면 오프라인 처리
DEVICE_KINDS = {"rf_detector", "jammer"}
SEVERITIES = {"info", "warning", "critical"}

# 장비가 보고할 수 있는 이벤트 유형 → 기본 심각도
DEVICE_EVENT_TYPES = {
    "rf_detected": "critical",      # 의심 무선 신호 탐지
    "rf_cleared": "info",
    "tamper": "critical",           # 함체 개방/위치 이동
    "jammer_fault": "warning",      # 재머 출력 이상
    "power": "warning",             # 전원 이상
    "info": "info",
}

ALLOWED_COMMANDS = {
    "rf_detector": {"start_sweep", "set_sensitivity", "reboot"},
    "jammer": {"jammer_on", "jammer_off", "set_level", "reboot"},
}
INTERNAL_COMMANDS = {"ota_update"}      # 운영자가 직접 보낼 수 없고 OTA 캠페인만 발행
MODEL_PROTOCOLS = {"agent_https", "gateway"}
MODEL_STATUSES = {"candidate", "evaluating", "approved", "rejected"}


def _key_hash(key: str) -> str:
    # 장비 키는 32바이트 난수라 빠른 해시로 충분하다(heartbeat 마다 검증).
    return hashlib.sha256(key.encode()).hexdigest()


class ConsoleService:
    def __init__(self, db: Database, notify=None, clock=time.time):
        self.db = db
        self.notify = notify or (lambda kind, payload: None)
        self.clock = clock

    # ---------------- 회의실 ----------------
    def create_room(self, name, location=""):
        with self.db.tx() as c:
            rid = c.execute("INSERT INTO rooms(name, location) VALUES (?, ?)", (name, location)).lastrowid
        return self.db.one("SELECT * FROM rooms WHERE id=?", (rid,))

    def list_rooms(self):
        rooms = self.db.all("SELECT * FROM rooms ORDER BY id")
        devices = self.list_devices()
        open_alarms = self.db.all(
            "SELECT room_id, COUNT(*) n FROM events WHERE acked_at IS NULL AND severity='critical' GROUP BY room_id")
        alarm_map = {a["room_id"]: a["n"] for a in open_alarms}
        for r in rooms:
            r["devices"] = [d for d in devices if d["room_id"] == r["id"]]
            r["open_alarms"] = alarm_map.get(r["id"], 0)
        return rooms

    def delete_room(self, room_id):
        with self.db.tx() as c:
            return c.execute("DELETE FROM rooms WHERE id=?", (room_id,)).rowcount > 0

    # ---------------- OEM 장비 모델 카탈로그 ----------------
    def create_model(self, vendor, model, kind, brand_name="", protocol="agent_https", commands=None,
                     level_max=5, ota_supported=False, status="candidate", notes=""):
        if kind not in DEVICE_KINDS:
            raise ValueError(f"unknown device kind: {kind}")
        if protocol not in MODEL_PROTOCOLS:
            raise ValueError(f"protocol 은 {sorted(MODEL_PROTOCOLS)} 중 하나여야 합니다")
        if status not in MODEL_STATUSES:
            raise ValueError(f"status 는 {sorted(MODEL_STATUSES)} 중 하나여야 합니다")
        cmds = sorted(set(commands)) if commands is not None else sorted(ALLOWED_COMMANDS[kind])
        bad = set(cmds) - ALLOWED_COMMANDS[kind]
        if bad:
            raise ValueError(f"{kind} 장비가 지원할 수 없는 명령: {sorted(bad)}")
        if not isinstance(level_max, int) or not 1 <= level_max <= 10:
            raise ValueError("level_max 는 1~10 정수여야 합니다")
        with self.db.tx() as c:
            mid = c.execute(
                "INSERT INTO device_models(vendor, model, brand_name, kind, protocol, commands, level_max, "
                "ota_supported, status, notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (vendor, model, brand_name, kind, protocol, json.dumps(cmds), level_max,
                 int(ota_supported), status, notes)).lastrowid
        return self.get_model(mid)

    def get_model(self, model_id):
        m = self.db.one("SELECT * FROM device_models WHERE id=?", (model_id,))
        return self._model(m) if m else None

    def list_models(self):
        rows = [self._model(m) for m in self.db.all("SELECT * FROM device_models ORDER BY kind, vendor, model")]
        counts = {r["model_id"]: r["n"] for r in self.db.all(
            "SELECT model_id, COUNT(*) n FROM devices WHERE model_id IS NOT NULL GROUP BY model_id")}
        for m in rows:
            m["device_count"] = counts.get(m["id"], 0)
        return rows

    def update_model(self, model_id, **fields):
        allowed = {"brand_name", "protocol", "level_max", "ota_supported", "status", "notes", "commands"}
        m = self.get_model(model_id)
        if not m:
            raise LookupError("model not found")
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k == "status" and v not in MODEL_STATUSES:
                raise ValueError(f"status 는 {sorted(MODEL_STATUSES)} 중 하나여야 합니다")
            if k == "protocol" and v not in MODEL_PROTOCOLS:
                raise ValueError(f"protocol 은 {sorted(MODEL_PROTOCOLS)} 중 하나여야 합니다")
            if k == "commands":
                bad = set(v) - ALLOWED_COMMANDS[m["kind"]]
                if bad:
                    raise ValueError(f"{m['kind']} 장비가 지원할 수 없는 명령: {sorted(bad)}")
                v = json.dumps(sorted(set(v)))
            if k == "ota_supported":
                v = int(v)
            if k == "level_max" and (not isinstance(v, int) or not 1 <= v <= 10):
                raise ValueError("level_max 는 1~10 정수여야 합니다")
            sets.append(f"{k}=?"); params.append(v)
        if sets:
            with self.db.tx() as c:
                c.execute(f"UPDATE device_models SET {', '.join(sets)} WHERE id=?", (*params, model_id))
        return self.get_model(model_id)

    def delete_model(self, model_id):
        if self.db.one("SELECT 1 FROM devices WHERE model_id=? LIMIT 1", (model_id,)):
            raise ValueError("이 모델로 등록된 장비가 있어 삭제할 수 없습니다")
        if self.db.one("SELECT 1 FROM firmware WHERE model_id=? LIMIT 1", (model_id,)):
            raise ValueError("이 모델의 펌웨어가 있어 삭제할 수 없습니다")
        with self.db.tx() as c:
            return c.execute("DELETE FROM device_models WHERE id=?", (model_id,)).rowcount > 0

    @staticmethod
    def _model(m):
        m = dict(m)
        m["commands"] = json.loads(m["commands"])
        m["ota_supported"] = bool(m["ota_supported"])
        return m

    def _capabilities(self, dev_row):
        """장비에 허용된 명령과 최대 단계. 모델이 지정되지 않았으면 종류별 기본값."""
        if dev_row.get("model_id"):
            m = self.get_model(dev_row["model_id"])
            if m:
                cmds = set(m["commands"])
                if m["ota_supported"]:
                    cmds.add("ota_update")
                return cmds, m["level_max"]
        return set(ALLOWED_COMMANDS[dev_row["kind"]]), 5

    # ---------------- 장비 ----------------
    def register_device(self, serial, kind, model="", room_id=None, model_id=None):
        """장비 등록. 장비에 설정할 API 키를 반환한다(이후 다시 조회 불가)."""
        if kind not in DEVICE_KINDS:
            raise ValueError(f"unknown device kind: {kind}")
        if model_id is not None:
            m = self.get_model(model_id)
            if not m:
                raise LookupError("model not found")
            if m["kind"] != kind:
                raise ValueError("장비 종류와 모델 종류가 다릅니다")
            if m["status"] == "rejected":
                raise ValueError("부적합 판정된 모델로는 장비를 등록할 수 없습니다")
            model = model or m["brand_name"] or f"{m['vendor']} {m['model']}"
        key = secrets.token_urlsafe(32)
        with self.db.tx() as c:
            did = c.execute(
                "INSERT INTO devices(serial, kind, model, model_id, room_id, api_key_hash) VALUES (?,?,?,?,?,?)",
                (serial, kind, model, model_id, room_id, _key_hash(key))).lastrowid
        dev = self.get_device(did)
        self.notify("device", dev)
        return dev, key

    def get_device(self, device_id):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (device_id,))
        return self._public_device(d) if d else None

    def list_devices(self):
        return [self._public_device(d) for d in self.db.all("SELECT * FROM devices ORDER BY id")]

    def update_device(self, device_id, room_id=..., manual_override=None, model_id=...):
        if model_id is not ... and model_id is not None:
            dev = self.db.one("SELECT kind FROM devices WHERE id=?", (device_id,))
            m = self.get_model(model_id)
            if not m:
                raise LookupError("model not found")
            if dev and m["kind"] != dev["kind"]:
                raise ValueError("장비 종류와 모델 종류가 다릅니다")
        with self.db.tx() as c:
            if model_id is not ...:
                c.execute("UPDATE devices SET model_id=? WHERE id=?", (model_id, device_id))
            if room_id is not ...:
                c.execute("UPDATE devices SET room_id=? WHERE id=?", (room_id, device_id))
            if manual_override is not None:
                c.execute("UPDATE devices SET manual_override=? WHERE id=?", (int(manual_override), device_id))
        dev = self.get_device(device_id)
        if dev:
            self.notify("device", dev)
        return dev

    def delete_device(self, device_id):
        with self.db.tx() as c:
            return c.execute("DELETE FROM devices WHERE id=?", (device_id,)).rowcount > 0

    @staticmethod
    def _public_device(d):
        d = dict(d)
        d.pop("api_key_hash", None)
        d["state"] = loads(d["state"])
        d["online"] = bool(d["online"])
        d["manual_override"] = bool(d["manual_override"])
        return d

    def authenticate_device(self, serial, key):
        d = self.db.one("SELECT * FROM devices WHERE serial=?", (serial,))
        if not d or not key or not hmac.compare_digest(d["api_key_hash"], _key_hash(key)):
            return None
        return d

    # ---------------- 장비 → 서버 ----------------
    def heartbeat(self, device_row, state: dict):
        """상태 갱신 후, 대기 중인 명령을 delivered 로 바꿔 반환한다."""
        now = self.clock()
        was_online = bool(device_row["online"])
        with self.db.tx() as c:
            c.execute("UPDATE devices SET last_seen=?, online=1, state=? WHERE id=?",
                      (now, json.dumps(state or {}), device_row["id"]))
            cmds = [dict(r) for r in c.execute(
                "SELECT id, name, args FROM commands WHERE device_id=? AND status='pending' ORDER BY id",
                (device_row["id"],)).fetchall()]
            if cmds:
                c.execute(
                    f"UPDATE commands SET status='delivered', delivered_at=? WHERE id IN ({','.join('?' * len(cmds))})",
                    (now, *[x["id"] for x in cmds]))
        if not was_online:
            self.add_event("device_online", "info", f"{device_row['serial']} 연결됨",
                           device_id=device_row["id"], room_id=device_row["room_id"])
        self.notify("device", self.get_device(device_row["id"]))
        return [{"id": x["id"], "name": x["name"], "args": loads(x["args"])} for x in cmds]

    def device_event(self, device_row, type_, message="", data=None, severity=None):
        if type_ not in DEVICE_EVENT_TYPES:
            raise ValueError(f"unknown event type: {type_}")
        sev = severity if severity in SEVERITIES else DEVICE_EVENT_TYPES[type_]
        return self.add_event(type_, sev, message or type_, device_id=device_row["id"],
                              room_id=device_row["room_id"], data=data)

    def command_result(self, device_row, command_id, ok: bool, result=None):
        new_state = (result or {}).get("state") if ok else None
        with self.db.tx() as c:
            n = c.execute("UPDATE commands SET status=?, result=? WHERE id=? AND device_id=?",
                          ("done" if ok else "failed", json.dumps(result or {}), command_id,
                           device_row["id"])).rowcount
            # 장비가 명령 적용 후 상태를 함께 보내면 즉시 반영(다음 heartbeat 까지 기다리지 않음)
            if n and isinstance(new_state, dict):
                c.execute("UPDATE devices SET state=? WHERE id=?", (json.dumps(new_state), device_row["id"]))
        if n and isinstance(new_state, dict):
            self.notify("device", self.get_device(device_row["id"]))
        if n and not ok:
            self.add_event("command_failed", "warning", f"명령 #{command_id} 실패",
                           device_id=device_row["id"], room_id=device_row["room_id"], data=result)
        return n > 0

    # ---------------- 운영자 → 장비 ----------------
    def issue_command(self, device_id, name, args=None, issued_by="system", internal=False):
        dev = self.db.one("SELECT * FROM devices WHERE id=?", (device_id,))
        if not dev:
            raise LookupError("device not found")
        if name in INTERNAL_COMMANDS and not internal:
            raise ValueError(f"'{name}' 은 OTA 캠페인으로만 보낼 수 있습니다")
        allowed, level_max = self._capabilities(dev)
        if name not in allowed:
            raise ValueError(f"이 장비 모델은 '{name}' 명령을 지원하지 않습니다")
        needs_level = name == "set_level" or (name in ("set_sensitivity", "jammer_on") and "level" in (args or {}))
        if needs_level:
            lvl = (args or {}).get("level")
            if not isinstance(lvl, int) or not 1 <= lvl <= level_max:
                raise ValueError(f"level 은 1~{level_max} 정수여야 합니다")
        with self.db.tx() as c:
            cid = c.execute(
                "INSERT INTO commands(device_id, name, args, created_at, issued_by) VALUES (?,?,?,?,?)",
                (device_id, name, json.dumps(args or {}), self.clock(), issued_by)).lastrowid
        cmd = self.db.one("SELECT * FROM commands WHERE id=?", (cid,))
        cmd["args"] = loads(cmd["args"])
        self.add_event("command", "info", f"{dev['serial']} ← {name} ({issued_by})",
                       device_id=device_id, room_id=dev["room_id"], data={"command_id": cid, "args": args or {}})
        return cmd

    def list_commands(self, device_id, limit=50):
        rows = self.db.all("SELECT * FROM commands WHERE device_id=? ORDER BY id DESC LIMIT ?", (device_id, limit))
        for r in rows:
            r["args"] = loads(r["args"])
            r["result"] = loads(r["result"])
        return rows

    # ---------------- 이벤트 ----------------
    def add_event(self, type_, severity, message, device_id=None, room_id=None, data=None):
        with self.db.tx() as c:
            eid = c.execute(
                "INSERT INTO events(ts, device_id, room_id, type, severity, message, data) VALUES (?,?,?,?,?,?,?)",
                (self.clock(), device_id, room_id, type_, severity, message, json.dumps(data or {}))).lastrowid
        ev = self._event(self.db.one("SELECT * FROM events WHERE id=?", (eid,)))
        self.notify("event", ev)
        return ev

    def list_events(self, limit=100, room_id=None, unacked_only=False, severity=None):
        sql, p = "SELECT * FROM events WHERE 1=1", []
        if room_id is not None:
            sql += " AND room_id=?"; p.append(room_id)
        if unacked_only:
            sql += " AND acked_at IS NULL"
        if severity:
            sql += " AND severity=?"; p.append(severity)
        sql += " ORDER BY id DESC LIMIT ?"; p.append(limit)
        return [self._event(e) for e in self.db.all(sql, p)]

    def ack_event(self, event_id, username):
        with self.db.tx() as c:
            n = c.execute("UPDATE events SET acked_by=?, acked_at=? WHERE id=? AND acked_at IS NULL",
                          (username, self.clock(), event_id)).rowcount
        if n:
            ev = self._event(self.db.one("SELECT * FROM events WHERE id=?", (event_id,)))
            self.notify("event_ack", ev)
            return ev
        return None

    @staticmethod
    def _event(e):
        e = dict(e)
        e["data"] = loads(e["data"])
        return e

    # ---------------- 스케줄 ----------------
    def create_schedule(self, room_id, weekdays, start, end, level=3, enabled=True):
        _validate_schedule(weekdays, start, end, level)
        with self.db.tx() as c:
            sid = c.execute(
                "INSERT INTO schedules(room_id, weekdays, start, end, level, enabled) VALUES (?,?,?,?,?,?)",
                (room_id, ",".join(map(str, sorted(set(weekdays)))), start, end, level, int(enabled))).lastrowid
        return self._schedule(self.db.one("SELECT * FROM schedules WHERE id=?", (sid,)))

    def list_schedules(self, room_id=None):
        if room_id is None:
            rows = self.db.all("SELECT * FROM schedules ORDER BY room_id, start")
        else:
            rows = self.db.all("SELECT * FROM schedules WHERE room_id=? ORDER BY start", (room_id,))
        return [self._schedule(r) for r in rows]

    def delete_schedule(self, schedule_id):
        with self.db.tx() as c:
            return c.execute("DELETE FROM schedules WHERE id=?", (schedule_id,)).rowcount > 0

    @staticmethod
    def _schedule(s):
        s = dict(s)
        s["weekdays"] = [int(x) for x in s["weekdays"].split(",") if x != ""]
        s["enabled"] = bool(s["enabled"])
        return s

    def active_level(self, room_id, now: datetime):
        """해당 시각 회의실 재머가 켜져 있어야 하면 출력 단계, 아니면 None."""
        hm = now.strftime("%H:%M")
        best = None
        for s in self.list_schedules(room_id):
            if s["enabled"] and now.weekday() in s["weekdays"] and s["start"] <= hm < s["end"]:
                best = max(best or 0, s["level"])
        return best

    # ---------------- 주기 작업 ----------------
    def tick(self, now_ts=None):
        """오프라인 감지 + 스케줄에 따른 재머 제어. 백그라운드 루프에서 주기 호출."""
        now_ts = now_ts if now_ts is not None else self.clock()
        self._check_offline(now_ts)
        self._apply_schedules(datetime.fromtimestamp(now_ts, KST))

    def _check_offline(self, now_ts):
        stale = self.db.all("SELECT * FROM devices WHERE online=1 AND (last_seen IS NULL OR last_seen < ?)",
                            (now_ts - OFFLINE_AFTER,))
        for d in stale:
            with self.db.tx() as c:
                c.execute("UPDATE devices SET online=0 WHERE id=?", (d["id"],))
            self.add_event("device_offline", "critical", f"{d['serial']} 통신 두절",
                           device_id=d["id"], room_id=d["room_id"])
            self.notify("device", self.get_device(d["id"]))

    def _apply_schedules(self, now: datetime):
        ids = [r["id"] for r in self.db.all(
            "SELECT id FROM devices WHERE kind='jammer' AND room_id IS NOT NULL AND manual_override=0")]
        for jid in ids:
            # 상태 조회 → 판단 → 명령 발행을 한 락 안에서 처리해야 장비의 명령 결과 보고와
            # 경합해 같은 명령이 두 번 나가지 않는다.
            with self.db.lock:
                j = self.db.one("SELECT * FROM devices WHERE id=? AND manual_override=0", (jid,))
                if not j or j["room_id"] is None:
                    continue
                pending = self.db.one(
                    "SELECT 1 FROM commands WHERE device_id=? AND status IN ('pending','delivered') "
                    "AND issued_by='scheduler' LIMIT 1", (jid,))
                if pending:
                    continue  # 이전 스케줄 명령의 결과를 기다리는 중
                want = self.active_level(j["room_id"], now)
                if want:
                    want = min(want, self._capabilities(j)[1])   # 모델 최대 단계를 넘지 않게
                state = loads(j["state"])
                is_on = bool(state.get("jamming"))
                if want and (not is_on or state.get("level") != want):
                    self.issue_command(jid, "jammer_on", {"level": want}, issued_by="scheduler")
                elif not want and is_on:
                    self.issue_command(jid, "jammer_off", {}, issued_by="scheduler")


    # ---------------- 감사 로그 ----------------
    def audit(self, username, action, target="", detail=None):
        with self.db.tx() as c:
            c.execute("INSERT INTO audit(ts, username, action, target, detail) VALUES (?,?,?,?,?)",
                      (self.clock(), username, action, str(target), json.dumps(detail or {}, ensure_ascii=False)))

    def list_audit(self, limit=200):
        rows = self.db.all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["detail"] = loads(r["detail"])
        return rows


def _validate_schedule(weekdays, start, end, level):
    if not weekdays or any(not isinstance(d, int) or not 0 <= d <= 6 for d in weekdays):
        raise ValueError("weekdays 는 0(월)~6(일) 정수 목록이어야 합니다")
    for t in (start, end):
        try:
            datetime.strptime(t, "%H:%M")
        except (TypeError, ValueError):
            raise ValueError("시간은 HH:MM 형식이어야 합니다") from None
        if len(t) != 5:
            raise ValueError("시간은 HH:MM 형식이어야 합니다")
    if start >= end:
        raise ValueError("종료 시각이 시작 시각보다 늦어야 합니다")
    if not isinstance(level, int) or not 1 <= level <= 5:
        raise ValueError("level 은 1~5 정수여야 합니다")
