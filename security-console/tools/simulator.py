"""OEM 장비 시뮬레이터. 실제 장비가 오기 전 관제 SW 를 시험하기 위한 가상 장비.

사용:
  python tools/simulator.py --server http://localhost:8000 --serial RF-001 --key <API키> --kind rf_detector
  python tools/simulator.py --server http://localhost:8000 --serial JM-001 --key <API키> --kind jammer

rf_detector 는 일정 확률로 의심 신호(rf_detected) 이벤트를 보낸다.
jammer 는 서버 명령(jammer_on/off, set_level)을 받아 상태를 바꾸고 결과를 보고한다.
"""
import argparse
import random
import time

import httpx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://localhost:8000")
    ap.add_argument("--serial", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--kind", choices=["rf_detector", "jammer"], required=True)
    ap.add_argument("--interval", type=float, default=10)
    ap.add_argument("--detect-prob", type=float, default=0.05, help="heartbeat 당 RF 탐지 확률")
    a = ap.parse_args()

    headers = {"X-Device-Serial": a.serial, "X-Device-Key": a.key}
    state = {"fw": "sim-1.0", "temp_c": 38.0}
    if a.kind == "jammer":
        state.update(jamming=False, level=3)
    else:
        state.update(sensitivity=3, alarm=False)

    with httpx.Client(base_url=a.server, headers=headers, timeout=10) as c:
        while True:
            state["temp_c"] = round(36 + random.random() * 6, 1)
            try:
                r = c.post("/api/agent/heartbeat", json={"state": state})
                r.raise_for_status()
                for cmd in r.json()["commands"]:
                    ok, result = apply(cmd, state)
                    c.post(f"/api/agent/commands/{cmd['id']}/result", json={"ok": ok, "result": result})
                    print(f"[{a.serial}] cmd {cmd['name']} {cmd['args']} -> {ok}")
                if a.kind == "rf_detector":
                    if not state["alarm"] and random.random() < a.detect_prob:
                        freq = random.choice([433.92, 868.0, 915.0, 1880.0, 2412.0])
                        state["alarm"] = True
                        c.post("/api/agent/events", json={
                            "type": "rf_detected", "message": f"의심 신호 {freq} MHz",
                            "data": {"freq_mhz": freq, "rssi_dbm": random.randint(-70, -30)}})
                        print(f"[{a.serial}] RF detected {freq} MHz")
                    elif state["alarm"] and random.random() < 0.3:
                        state["alarm"] = False
                        c.post("/api/agent/events", json={"type": "rf_cleared", "message": "신호 소멸"})
            except httpx.HTTPError as e:
                print(f"[{a.serial}] 통신 오류: {e}")
            time.sleep(a.interval)


def apply(cmd, state):
    n, args = cmd["name"], cmd["args"]
    if n == "jammer_on":
        state["jamming"] = True
        state["level"] = args.get("level", state.get("level", 3))
    elif n == "jammer_off":
        state["jamming"] = False
    elif n == "set_level":
        state["level"] = args["level"]
    elif n == "set_sensitivity":
        state["sensitivity"] = args.get("level", 3)
    elif n in ("start_sweep", "reboot"):
        pass
    else:
        return False, {"error": "unsupported"}
    return True, {"state": dict(state)}


if __name__ == "__main__":
    main()
