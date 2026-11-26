import os
from datetime import datetime

os.environ["CONSOLE_NO_AUTOAPP"] = "1"
os.environ["CONSOLE_ADMIN_PASSWORD"] = "admin-pass-123"

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.service import KST, OFFLINE_AFTER


@pytest.fixture
def ctx(tmp_path):
    app = create_app(str(tmp_path / "t.db"), tick_seconds=0)
    with TestClient(app) as c:
        tok = c.post("/api/login", json={"username": "admin", "password": "admin-pass-123"}).json()["token"]
        c.headers["Authorization"] = f"Bearer {tok}"
        yield c, app.state.svc


def add_device(c, serial, kind, room_id=None):
    r = c.post("/api/devices", json={"serial": serial, "kind": kind, "room_id": room_id})
    assert r.status_code == 201, r.text
    return r.json()["device"], {"X-Device-Serial": serial, "X-Device-Key": r.json()["api_key"]}


def test_login_required_and_bad_password(ctx):
    c, _ = ctx
    assert c.get("/api/rooms", headers={"Authorization": ""}).status_code == 401
    assert c.post("/api/login", json={"username": "admin", "password": "wrong"}).status_code == 401


def test_operator_cannot_register_devices(ctx):
    c, _ = ctx
    assert c.post("/api/users", json={"username": "op1", "password": "op-pass-123"}).status_code == 201
    tok = c.post("/api/login", json={"username": "op1", "password": "op-pass-123"}).json()["token"]
    r = c.post("/api/devices", json={"serial": "X", "kind": "jammer"}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_device_auth_heartbeat_and_rf_alarm(ctx):
    c, _ = ctx
    room = c.post("/api/rooms", json={"name": "대회의실", "location": "본관 3층"}).json()
    dev, h = add_device(c, "RF-001", "rf_detector", room["id"])
    assert c.post("/api/agent/heartbeat", json={"state": {}},
                  headers={**h, "X-Device-Key": "bad"}).status_code == 401
    r = c.post("/api/agent/heartbeat", json={"state": {"alarm": False}}, headers=h)
    assert r.status_code == 200 and r.json()["commands"] == []
    assert c.get("/api/devices").json()[0]["online"] is True

    r = c.post("/api/agent/events", json={"type": "rf_detected", "data": {"freq_mhz": 433.92}}, headers=h)
    assert r.status_code == 201 and r.json()["severity"] == "critical"
    assert c.get("/api/summary").json()["open_alarms"] == 1
    assert c.get("/api/rooms").json()[0]["open_alarms"] == 1

    ev_id = r.json()["id"]
    assert c.post(f"/api/events/{ev_id}/ack").json()["acked_by"] == "admin"
    assert c.post(f"/api/events/{ev_id}/ack").status_code == 404
    assert c.get("/api/summary").json()["open_alarms"] == 0
    assert c.post("/api/agent/events", json={"type": "bogus"}, headers=h).status_code == 400


def test_command_roundtrip_and_validation(ctx):
    c, _ = ctx
    dev, h = add_device(c, "JM-001", "jammer")
    assert c.post(f"/api/devices/{dev['id']}/commands", json={"name": "start_sweep"}).status_code == 400
    assert c.post(f"/api/devices/{dev['id']}/commands",
                  json={"name": "set_level", "args": {"level": 9}}).status_code == 400
    cmd = c.post(f"/api/devices/{dev['id']}/commands", json={"name": "jammer_on", "args": {"level": 4}}).json()
    cmds = c.post("/api/agent/heartbeat", json={"state": {}}, headers=h).json()["commands"]
    assert [x["id"] for x in cmds] == [cmd["id"]] and cmds[0]["args"] == {"level": 4}
    # 한 번 전달된 명령은 다시 내려가지 않는다
    assert c.post("/api/agent/heartbeat", json={"state": {}}, headers=h).json()["commands"] == []
    assert c.post(f"/api/agent/commands/{cmd['id']}/result", json={"ok": True}, headers=h).status_code == 200
    assert c.get(f"/api/devices/{dev['id']}/commands").json()[0]["status"] == "done"


def test_offline_detection(ctx):
    c, svc = ctx
    dev, h = add_device(c, "RF-002", "rf_detector")
    c.post("/api/agent/heartbeat", json={"state": {}}, headers=h)
    last = svc.get_device(dev["id"])["last_seen"]
    svc.tick(now_ts=last + OFFLINE_AFTER + 1)
    assert svc.get_device(dev["id"])["online"] is False
    assert c.get("/api/events?severity=critical").json()[0]["type"] == "device_offline"
    svc.tick(now_ts=last + OFFLINE_AFTER + 30)   # 중복 경보 없음
    assert len(c.get("/api/events?severity=critical").json()) == 1


def test_schedule_turns_jammer_on_and_off(ctx):
    c, svc = ctx
    room = c.post("/api/rooms", json={"name": "임원회의실"}).json()
    dev, h = add_device(c, "JM-002", "jammer", room["id"])
    assert c.post("/api/schedules", json={"room_id": room["id"], "weekdays": [0], "start": "10:00",
                                          "end": "09:00"}).status_code == 400
    assert c.post("/api/schedules", json={"room_id": room["id"], "weekdays": [0, 1, 2, 3, 4],
                                          "start": "10:00", "end": "11:30", "level": 4}).status_code == 201

    monday_in = datetime(2026, 11, 23, 10, 15, tzinfo=KST).timestamp()
    monday_after = datetime(2026, 11, 23, 11, 45, tzinfo=KST).timestamp()

    def device_runs():
        cmds = c.post("/api/agent/heartbeat", json={"state": state}, headers=h).json()["commands"]
        for cmd in cmds:
            if cmd["name"] == "jammer_on":
                state.update(jamming=True, level=cmd["args"]["level"])
            elif cmd["name"] == "jammer_off":
                state["jamming"] = False
            c.post(f"/api/agent/commands/{cmd['id']}/result",
                   json={"ok": True, "result": {"state": dict(state)}}, headers=h)
        return [x["name"] for x in cmds]

    state = {"jamming": False, "level": 3}
    c.post("/api/agent/heartbeat", json={"state": state}, headers=h)
    svc.tick(now_ts=monday_in)
    assert device_runs() == ["jammer_on"] and state == {"jamming": True, "level": 4}
    svc.tick(now_ts=monday_in + 30)
    assert device_runs() == []                   # 이미 켜져 있으면 재전송 안 함

    # 수동 우선 모드에서는 스케줄이 개입하지 않는다
    c.patch(f"/api/devices/{dev['id']}", json={"manual_override": True})
    svc.tick(now_ts=monday_after)
    assert device_runs() == []
    c.patch(f"/api/devices/{dev['id']}", json={"manual_override": False})
    svc.tick(now_ts=monday_after)
    assert device_runs() == ["jammer_off"] and state["jamming"] is False


def test_websocket_requires_token(ctx):
    c, _ = ctx
    with pytest.raises(Exception):
        with c.websocket_connect("/ws?token=bad") as ws:
            ws.receive_json()


def test_websocket_receives_events(ctx):
    c, _ = ctx
    tok = c.headers["Authorization"].split()[1]
    _, h = add_device(c, "RF-009", "rf_detector")
    with c.websocket_connect(f"/ws?token={tok}") as ws:
        c.post("/api/agent/events", json={"type": "tamper", "message": "함체 개방"}, headers=h)
        kinds = set()
        for _ in range(3):
            m = ws.receive_json()
            kinds.add(m["kind"])
            if m["kind"] == "event":
                assert m["data"]["type"] == "tamper"
                break
        assert "event" in kinds
