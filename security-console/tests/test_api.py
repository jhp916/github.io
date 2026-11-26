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


def test_oem_model_catalog_limits_commands_and_levels(ctx):
    c, svc = ctx
    m = svc.create_model("OEM-A", "UJ-300", "jammer", brand_name="MES-JAM24",
                         commands=["jammer_on", "jammer_off"], level_max=3, status="evaluating")
    with pytest.raises(ValueError):
        svc.create_model("OEM-A", "RF-1", "rf_detector", commands=["jammer_on"])
    dev, key = svc.register_device("JM-777", "jammer", model_id=m["id"])
    assert dev["model"] == "MES-JAM24" and dev["model_id"] == m["id"]
    with pytest.raises(ValueError):          # 모델이 지원하지 않는 명령
        svc.issue_command(dev["id"], "set_level", {"level": 2})
    with pytest.raises(ValueError):          # 모델 최대 단계 초과
        svc.issue_command(dev["id"], "jammer_on", {"level": 4})
    svc.issue_command(dev["id"], "jammer_on", {"level": 3})
    with pytest.raises(ValueError):          # OTA 명령은 운영자가 직접 보낼 수 없음
        svc.issue_command(dev["id"], "ota_update", {})
    with pytest.raises(ValueError):          # 종류가 다른 모델로는 등록 불가
        svc.register_device("RF-777", "rf_detector", model_id=m["id"])
    svc.update_model(m["id"], status="rejected")
    with pytest.raises(ValueError):          # 부적합 판정 모델로 신규 등록 불가
        svc.register_device("JM-778", "jammer", model_id=m["id"])
    with pytest.raises(ValueError):          # 장비가 연결된 모델은 삭제 불가
        svc.delete_model(m["id"])
    assert svc.list_models()[0]["device_count"] == 1


def test_scheduler_clamps_level_to_model_max(ctx):
    c, svc = ctx
    room = svc.create_room("소회의실")
    m = svc.create_model("OEM-B", "UJ-100", "jammer", level_max=2)
    dev, key = svc.register_device("JM-900", "jammer", room_id=room["id"], model_id=m["id"])
    svc.create_schedule(room["id"], [0], "10:00", "11:00", level=5)
    h = {"X-Device-Serial": "JM-900", "X-Device-Key": key}
    c.post("/api/agent/heartbeat", json={"state": {"jamming": False}}, headers=h)
    svc.tick(now_ts=datetime(2026, 11, 23, 10, 15, tzinfo=KST).timestamp())
    cmds = c.post("/api/agent/heartbeat", json={"state": {"jamming": False}}, headers=h).json()["commands"]
    assert cmds[0]["name"] == "jammer_on" and cmds[0]["args"]["level"] == 2
