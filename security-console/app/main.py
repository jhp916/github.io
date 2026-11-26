"""회의실 음성보안 통합 관제 서버 (FastAPI).

실행: uvicorn app.main:app --host 0.0.0.0 --port 8000
환경변수:
  CONSOLE_DB              SQLite 파일 경로 (기본 console.db)
  CONSOLE_ADMIN_PASSWORD  최초 실행 시 admin 계정 비밀번호 (미지정 시 무작위 생성 후 로그 출력)
  CONSOLE_TICK_SECONDS    오프라인 감지·스케줄 적용 주기 (기본 15)
"""
import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth
from .db import Database
from .service import ConsoleService

log = logging.getLogger("console")
STATIC = Path(__file__).resolve().parent.parent / "static"


# ---------------- 실시간 푸시 ----------------
class Hub:
    """운영자 대시보드 WebSocket 으로 이벤트/장비 상태를 브로드캐스트."""

    def __init__(self):
        self.clients: set[WebSocket] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None

    def publish(self, kind, payload):
        if not self.loop or not self.clients:
            return
        msg = {"kind": kind, "data": payload}
        for ws in list(self.clients):
            asyncio.run_coroutine_threadsafe(self._send(ws, msg), self.loop)

    async def _send(self, ws, msg):
        try:
            await ws.send_json(msg)
        except Exception:
            self.clients.discard(ws)


def create_app(db_path: Optional[str] = None, tick_seconds: Optional[float] = None) -> FastAPI:
    db = Database(db_path or os.environ.get("CONSOLE_DB", "console.db"))
    hub = Hub()
    svc = ConsoleService(db, notify=hub.publish)
    tick = tick_seconds if tick_seconds is not None else float(os.environ.get("CONSOLE_TICK_SECONDS", 15))
    _ensure_admin(db)

    @asynccontextmanager
    async def lifespan(app):
        hub.loop = asyncio.get_running_loop()
        task = asyncio.create_task(_ticker()) if tick > 0 else None
        yield
        if task:
            task.cancel()

    async def _ticker():
        while True:
            try:
                await asyncio.to_thread(svc.tick)
            except Exception:
                log.exception("tick failed")
            await asyncio.sleep(tick)

    app = FastAPI(title="회의실 음성보안 통합 관제", version="0.1.0", lifespan=lifespan)
    app.state.svc = svc
    app.state.db = db

    # ---------------- 인증 ----------------
    def current_user(authorization: str = Header(default="")):
        token = authorization.removeprefix("Bearer ").strip()
        return _user_for_token(db, token)

    def admin_user(user=Depends(current_user)):
        if user["role"] != "admin":
            raise HTTPException(403, "관리자 권한이 필요합니다")
        return user

    def device_auth(x_device_serial: str = Header(default=""), x_device_key: str = Header(default="")):
        d = svc.authenticate_device(x_device_serial, x_device_key)
        if not d:
            raise HTTPException(401, "장비 인증 실패")
        return d

    def guard(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except LookupError as e:
            raise HTTPException(404, str(e))

    class LoginIn(BaseModel):
        username: str
        password: str

    @app.post("/api/login")
    def login(body: LoginIn):
        u = db.one("SELECT * FROM users WHERE username=?", (body.username,))
        if not u or not auth.verify_secret(body.password, u["password_hash"]):
            raise HTTPException(401, "아이디 또는 비밀번호가 올바르지 않습니다")
        token = auth.new_token()
        with db.tx() as c:
            c.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
            c.execute("INSERT INTO sessions(token, user_id, expires_at) VALUES (?,?,?)",
                      (token, u["id"], auth.session_expiry()))
        return {"token": token, "username": u["username"], "role": u["role"]}

    @app.post("/api/logout")
    def logout(authorization: str = Header(default="")):
        with db.tx() as c:
            c.execute("DELETE FROM sessions WHERE token=?", (authorization.removeprefix("Bearer ").strip(),))
        return {"ok": True}

    @app.get("/api/me")
    def me(user=Depends(current_user)):
        return {"username": user["username"], "role": user["role"]}

    class PasswordIn(BaseModel):
        current: str
        new: str = Field(min_length=8)

    @app.post("/api/me/password")
    def change_password(body: PasswordIn, user=Depends(current_user)):
        if not auth.verify_secret(body.current, user["password_hash"]):
            raise HTTPException(400, "현재 비밀번호가 올바르지 않습니다")
        with db.tx() as c:
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (auth.hash_secret(body.new), user["id"]))
            c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        return {"ok": True}

    class UserIn(BaseModel):
        username: str = Field(min_length=3, max_length=32)
        password: str = Field(min_length=8)
        role: Literal["admin", "operator"] = "operator"

    @app.post("/api/users", status_code=201)
    def create_user(body: UserIn, _=Depends(admin_user)):
        if db.one("SELECT 1 FROM users WHERE username=?", (body.username,)):
            raise HTTPException(409, "이미 존재하는 아이디입니다")
        with db.tx() as c:
            c.execute("INSERT INTO users(username, password_hash, role) VALUES (?,?,?)",
                      (body.username, auth.hash_secret(body.password), body.role))
        return {"username": body.username, "role": body.role}

    # ---------------- 대시보드 요약 ----------------
    @app.get("/api/summary")
    def summary(_=Depends(current_user)):
        devices = svc.list_devices()
        return {
            "rooms": len(db.all("SELECT id FROM rooms")),
            "devices": len(devices),
            "online": sum(d["online"] for d in devices),
            "jamming": sum(1 for d in devices if d["kind"] == "jammer" and d["state"].get("jamming")),
            "open_alarms": len(svc.list_events(limit=1000, unacked_only=True, severity="critical")),
        }

    # ---------------- 회의실 ----------------
    class RoomIn(BaseModel):
        name: str = Field(min_length=1, max_length=64)
        location: str = ""

    @app.get("/api/rooms")
    def rooms(_=Depends(current_user)):
        return svc.list_rooms()

    @app.post("/api/rooms", status_code=201)
    def create_room(body: RoomIn, _=Depends(admin_user)):
        return svc.create_room(body.name, body.location)

    @app.delete("/api/rooms/{room_id}")
    def delete_room(room_id: int, _=Depends(admin_user)):
        if not svc.delete_room(room_id):
            raise HTTPException(404, "회의실이 없습니다")
        return {"ok": True}

    # ---------------- 장비 ----------------
    class DeviceIn(BaseModel):
        serial: str = Field(min_length=1, max_length=64)
        kind: Literal["rf_detector", "jammer"]
        model: str = ""
        room_id: Optional[int] = None

    class DevicePatch(BaseModel):
        room_id: Optional[int] = None
        manual_override: Optional[bool] = None

    @app.get("/api/devices")
    def devices(_=Depends(current_user)):
        return svc.list_devices()

    @app.post("/api/devices", status_code=201)
    def register_device(body: DeviceIn, _=Depends(admin_user)):
        if db.one("SELECT 1 FROM devices WHERE serial=?", (body.serial,)):
            raise HTTPException(409, "이미 등록된 시리얼입니다")
        dev, key = guard(svc.register_device, body.serial, body.kind, body.model, body.room_id)
        return {"device": dev, "api_key": key}

    @app.patch("/api/devices/{device_id}")
    def patch_device(device_id: int, body: DevicePatch, _=Depends(admin_user)):
        fields = body.model_dump(exclude_unset=True)
        dev = svc.update_device(device_id, room_id=fields.get("room_id", ...),
                                manual_override=fields.get("manual_override"))
        if not dev:
            raise HTTPException(404, "장비가 없습니다")
        return dev

    @app.delete("/api/devices/{device_id}")
    def delete_device(device_id: int, _=Depends(admin_user)):
        if not svc.delete_device(device_id):
            raise HTTPException(404, "장비가 없습니다")
        return {"ok": True}

    class CommandIn(BaseModel):
        name: str
        args: dict = {}

    @app.post("/api/devices/{device_id}/commands", status_code=201)
    def command(device_id: int, body: CommandIn, user=Depends(current_user)):
        return guard(svc.issue_command, device_id, body.name, body.args, issued_by=user["username"])

    @app.get("/api/devices/{device_id}/commands")
    def commands(device_id: int, _=Depends(current_user)):
        return svc.list_commands(device_id)

    # ---------------- 이벤트 ----------------
    @app.get("/api/events")
    def events(limit: int = Query(100, le=1000), room_id: Optional[int] = None,
               unacked: bool = False, severity: Optional[str] = None, _=Depends(current_user)):
        return svc.list_events(limit, room_id, unacked, severity)

    @app.post("/api/events/{event_id}/ack")
    def ack(event_id: int, user=Depends(current_user)):
        ev = svc.ack_event(event_id, user["username"])
        if not ev:
            raise HTTPException(404, "이벤트가 없거나 이미 확인되었습니다")
        return ev

    # ---------------- 스케줄 ----------------
    class ScheduleIn(BaseModel):
        room_id: int
        weekdays: list[int]
        start: str
        end: str
        level: int = 3
        enabled: bool = True

    @app.get("/api/schedules")
    def schedules(room_id: Optional[int] = None, _=Depends(current_user)):
        return svc.list_schedules(room_id)

    @app.post("/api/schedules", status_code=201)
    def create_schedule(body: ScheduleIn, _=Depends(admin_user)):
        if not db.one("SELECT 1 FROM rooms WHERE id=?", (body.room_id,)):
            raise HTTPException(404, "회의실이 없습니다")
        return guard(svc.create_schedule, **body.model_dump())

    @app.delete("/api/schedules/{schedule_id}")
    def delete_schedule(schedule_id: int, _=Depends(admin_user)):
        if not svc.delete_schedule(schedule_id):
            raise HTTPException(404, "스케줄이 없습니다")
        return {"ok": True}

    # ---------------- 장비 에이전트 API ----------------
    class HeartbeatIn(BaseModel):
        state: dict = {}

    class DeviceEventIn(BaseModel):
        type: str
        message: str = ""
        severity: Optional[str] = None
        data: dict = {}

    class CommandResultIn(BaseModel):
        ok: bool
        result: dict = {}

    @app.post("/api/agent/heartbeat")
    def agent_heartbeat(body: HeartbeatIn, dev=Depends(device_auth)):
        return {"commands": svc.heartbeat(dev, body.state), "server_time": time.time()}

    @app.post("/api/agent/events", status_code=201)
    def agent_event(body: DeviceEventIn, dev=Depends(device_auth)):
        return guard(svc.device_event, dev, body.type, body.message, body.data, body.severity)

    @app.post("/api/agent/commands/{command_id}/result")
    def agent_result(command_id: int, body: CommandResultIn, dev=Depends(device_auth)):
        if not svc.command_result(dev, command_id, body.ok, body.result):
            raise HTTPException(404, "명령이 없습니다")
        return {"ok": True}

    # ---------------- WebSocket / 정적 파일 ----------------
    @app.websocket("/ws")
    async def ws(websocket: WebSocket, token: str = ""):
        try:
            _user_for_token(db, token)
        except HTTPException:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        hub.clients.add(websocket)
        try:
            while True:
                await websocket.receive_text()   # 클라이언트 keepalive
        except WebSocketDisconnect:
            pass
        finally:
            hub.clients.discard(websocket)

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def _user_for_token(db, token):
    if not token:
        raise HTTPException(401, "로그인이 필요합니다")
    row = db.one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?",
                 (token, time.time()))
    if not row:
        raise HTTPException(401, "세션이 만료되었습니다")
    return row


def _ensure_admin(db):
    if db.one("SELECT 1 FROM users LIMIT 1"):
        return
    pw = os.environ.get("CONSOLE_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    with db.tx() as c:
        c.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', ?, 'admin')",
                  (auth.hash_secret(pw),))
    if not os.environ.get("CONSOLE_ADMIN_PASSWORD"):
        log.warning("초기 관리자 계정 생성: admin / %s  (로그인 후 변경하세요)", pw)
        print(f"[console] 초기 관리자 계정: admin / {pw}", flush=True)


app = create_app() if os.environ.get("CONSOLE_NO_AUTOAPP") != "1" else None
