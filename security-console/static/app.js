"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const DAYS = ["월", "화", "수", "목", "금", "토", "일"];
const KIND = { rf_detector: "도청탐지기", jammer: "녹음방지기" };
const S = { token: null, user: null, rooms: [], devices: [], events: [], schedules: [], ws: null };

try { S.token = localStorage.getItem("console.token"); } catch {}

async function api(path, opts = {}) {
  const r = await fetch(path, {
    method: opts.method || "GET",
    headers: { "Content-Type": "application/json", Authorization: S.token ? `Bearer ${S.token}` : "" },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (r.status === 401 && path !== "/api/login") { logout(); throw new Error("로그인이 필요합니다"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail ? (typeof data.detail === "string" ? data.detail : "입력값을 확인하세요") : r.statusText);
  return data;
}

function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("show"), 2500);
}

// ---------- 로그인 ----------
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    const r = await api("/api/login", { method: "POST", body: { username: f.get("username"), password: f.get("password") } });
    S.token = r.token;
    try { localStorage.setItem("console.token", r.token); } catch {}
    start();
  } catch (err) { $("#loginErr").textContent = err.message; }
});
$("#logout").onclick = async () => { try { await api("/api/logout", { method: "POST" }); } catch {} logout(); };

function logout() {
  S.token = null;
  try { localStorage.removeItem("console.token"); } catch {}
  if (S.ws) S.ws.close();
  $("#app").classList.add("hidden"); $("#login").classList.remove("hidden");
}

async function start() {
  try { S.user = await api("/api/me"); } catch { return logout(); }
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  $("#who").textContent = `${S.user.username} (${S.user.role === "admin" ? "관리자" : "운영자"})`;
  document.querySelectorAll(".admin-only").forEach((el) => el.classList.toggle("hidden", S.user.role !== "admin"));
  await refresh();
  connectWs();
}

async function refresh() {
  [S.rooms, S.devices, S.events, S.schedules] = await Promise.all([
    api("/api/rooms"), api("/api/devices"), api("/api/events?limit=200"), api("/api/schedules"),
  ]);
  render();
}

// ---------- 실시간 ----------
function connectWs() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(S.token)}`);
  S.ws = ws;
  ws.onopen = () => { $("#conn").textContent = "실시간"; $("#conn").classList.add("live"); ws.ping = setInterval(() => ws.send("ping"), 25000); };
  ws.onclose = () => {
    clearInterval(ws.ping); $("#conn").textContent = "재연결 중"; $("#conn").classList.remove("live");
    if (S.token && S.ws === ws) setTimeout(() => { connectWs(); refresh().catch(() => {}); }, 3000);
  };
  ws.onmessage = (m) => {
    const { kind, data } = JSON.parse(m.data);
    if (kind === "device") {
      const i = S.devices.findIndex((d) => d.id === data.id);
      if (i >= 0) S.devices[i] = data; else S.devices.push(data);
    } else if (kind === "event") {
      S.events.unshift(data); S.events.length = Math.min(S.events.length, 300);
      data._new = true;
      if (data.severity === "critical") toast(`⚠ ${data.message}`);
    } else if (kind === "event_ack") {
      const i = S.events.findIndex((e) => e.id === data.id);
      if (i >= 0) S.events[i] = data;
    }
    render();
  };
}

// ---------- 렌더 ----------
function openAlarms(roomId) {
  return S.events.filter((e) => e.severity === "critical" && !e.acked_at && (roomId === undefined || e.room_id === roomId)).length;
}

function render() {
  const online = S.devices.filter((d) => d.online).length;
  const jamming = S.devices.filter((d) => d.kind === "jammer" && d.state.jamming).length;
  const alarms = openAlarms();
  $("#kpis").innerHTML = [
    ["회의실", S.rooms.length], ["장비 온라인", `${online} / ${S.devices.length}`],
    ["녹음방지 작동", jamming], ["미확인 경보", alarms, alarms ? "alarm" : ""],
  ].map(([l, v, c = ""]) => `<div class="kpi ${c}"><b>${v}</b><span>${l}</span></div>`).join("");

  $("#rooms").innerHTML = S.rooms.map((r) => {
    const devs = S.devices.filter((d) => d.room_id === r.id);
    const n = openAlarms(r.id);
    const scheds = S.schedules.filter((s) => s.room_id === r.id);
    return `<div class="room ${n ? "alarm" : ""}">
      <div class="room-head"><b>${esc(r.name)}</b><span class="muted">${esc(r.location)}</span>
        ${n ? `<span class="badge">경보 ${n}</span>` : ""}<span class="spacer"></span>
        <button class="admin-btn" data-act="sched" data-room="${r.id}">+ 회의 스케줄</button>
        <button class="admin-btn danger" data-act="delroom" data-room="${r.id}">삭제</button></div>
      <div class="sched">${scheds.length ? scheds.map((s) =>
        `<span>🗓 ${s.weekdays.map((d) => DAYS[d]).join("")} ${s.start}–${s.end} · ${s.level}단계
          <button class="admin-btn" data-act="delsched" data-id="${s.id}">×</button></span>`).join("") : "회의 스케줄 없음"}</div>
      ${devs.map(deviceRow).join("") || '<div class="muted">장비 없음</div>'}
    </div>`;
  }).join("") || '<p class="muted">회의실을 추가하세요.</p>';

  const un = S.devices.filter((d) => !d.room_id);
  $("#unassigned").innerHTML = un.map(deviceRow).join("") || '<p class="muted">없음</p>';
  document.querySelectorAll(".admin-btn").forEach((el) => el.classList.toggle("hidden", S.user?.role !== "admin"));

  const onlyOpen = $("#onlyOpen").checked;
  const evs = S.events.filter((e) => !onlyOpen || (e.severity === "critical" && !e.acked_at)).slice(0, 150);
  const roomName = (id) => S.rooms.find((r) => r.id === id)?.name;
  $("#events").innerHTML = evs.map((e) => {
    const html = `<li class="${e._new ? "new" : ""}"><span class="sev ${e.severity}"></span>
      <div>${esc(e.message)}${roomName(e.room_id) ? ` <span class="muted">· ${esc(roomName(e.room_id))}</span>` : ""}
        <time>${new Date(e.ts * 1000).toLocaleString("ko-KR", { timeZone: "Asia/Seoul" })}</time></div>
      <div>${e.acked_at ? `<span class="acked">확인: ${esc(e.acked_by)}</span>`
        : e.severity !== "info" ? `<button data-act="ack" data-id="${e.id}">확인</button>` : ""}</div></li>`;
    e._new = false;
    return html;
  }).join("") || '<li class="muted">이벤트 없음</li>';
}

function deviceRow(d) {
  const alarm = d.kind === "rf_detector" && d.state.alarm;
  let meta = `${KIND[d.kind]} · ${esc(d.model || d.serial)} · ${d.online ? "온라인" : "오프라인"}`;
  if (d.kind === "jammer") meta += d.state.jamming ? ` · <span class="jam-on">작동 ${d.state.level ?? ""}단계</span>` : " · 정지";
  if (d.kind === "rf_detector") meta += alarm ? " · <b>의심 신호</b>" : "";
  if (d.manual_override) meta += " · 수동";
  const acts = d.kind === "jammer"
    ? `<button data-act="cmd" data-cmd="jammer_on" data-id="${d.id}">켜기</button>
       <button data-act="cmd" data-cmd="jammer_off" data-id="${d.id}">끄기</button>
       <button data-act="level" data-id="${d.id}">출력</button>
       <button class="admin-btn" data-act="override" data-id="${d.id}">${d.manual_override ? "스케줄 복귀" : "수동 고정"}</button>`
    : `<button data-act="cmd" data-cmd="start_sweep" data-id="${d.id}">정밀 스캔</button>`;
  return `<div class="dev"><span class="dot ${alarm ? "alarm" : d.online ? "on" : ""}"></span>
    <span class="name">${esc(d.serial)}</span><span class="meta">${meta}</span>
    <span class="actions">${acts}<button class="admin-btn" data-act="move" data-id="${d.id}">배정</button></span></div>`;
}

// ---------- 동작 ----------
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-act]");
  if (!b) return;
  const id = Number(b.dataset.id), room = Number(b.dataset.room);
  try {
    switch (b.dataset.act) {
      case "ack": await api(`/api/events/${id}/ack`, { method: "POST" }); break;
      case "cmd": {
        const args = b.dataset.cmd === "jammer_on" ? { level: S.devices.find((d) => d.id === id)?.state.level || 3 } : {};
        await api(`/api/devices/${id}/commands`, { method: "POST", body: { name: b.dataset.cmd, args } });
        toast("명령 전송됨 (장비 다음 접속 시 적용)"); break;
      }
      case "level": {
        const v = await form("출력 단계", `<label>단계 (1~5)<input name="level" type="number" min="1" max="5" value="3" required></label>`);
        if (v) { await api(`/api/devices/${id}/commands`, { method: "POST", body: { name: "set_level", args: { level: Number(v.level) } } }); toast("명령 전송됨"); }
        break;
      }
      case "override": {
        const d = S.devices.find((x) => x.id === id);
        await api(`/api/devices/${id}`, { method: "PATCH", body: { manual_override: !d.manual_override } }); break;
      }
      case "move": {
        const v = await form("회의실 배정", `<label>회의실<select name="room"><option value="">(미배정)</option>
          ${S.rooms.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("")}</select></label>`);
        if (v) { await api(`/api/devices/${id}`, { method: "PATCH", body: { room_id: v.room ? Number(v.room) : null } }); await refresh(); }
        break;
      }
      case "delroom":
        if (confirm("회의실을 삭제할까요? (장비는 미배정으로 이동)")) { await api(`/api/rooms/${room}`, { method: "DELETE" }); await refresh(); }
        break;
      case "sched": {
        const v = await form("회의 스케줄 (이 시간에 녹음방지기 자동 작동)", `
          <div>${DAYS.map((d, i) => `<label class="inline"><input type="checkbox" name="d${i}" ${i < 5 ? "checked" : ""}>${d}</label>`).join(" ")}</div>
          <label>시작<input name="start" type="time" value="10:00" required></label>
          <label>종료<input name="end" type="time" value="11:00" required></label>
          <label>출력 단계 (1~5)<input name="level" type="number" min="1" max="5" value="3" required></label>`);
        if (v) {
          const weekdays = DAYS.map((_, i) => i).filter((i) => v[`d${i}`]);
          await api("/api/schedules", { method: "POST", body: { room_id: room, weekdays, start: v.start, end: v.end, level: Number(v.level) } });
          await refresh();
        }
        break;
      }
      case "delsched": await api(`/api/schedules/${id}`, { method: "DELETE" }); await refresh(); break;
    }
  } catch (err) { toast(err.message); }
});

$("#onlyOpen").onchange = render;
$("#addRoom").onclick = async () => {
  const v = await form("회의실 추가", `<label>이름<input name="name" required></label><label>위치<input name="location"></label>`);
  if (v) { try { await api("/api/rooms", { method: "POST", body: v }); await refresh(); } catch (e) { toast(e.message); } }
};
$("#addDevice").onclick = async () => {
  const v = await form("장비 등록", `
    <label>시리얼<input name="serial" required></label>
    <label>종류<select name="kind"><option value="rf_detector">도청탐지기 (RF)</option><option value="jammer">녹음방지기</option></select></label>
    <label>모델명<input name="model"></label>
    <label>회의실<select name="room"><option value="">(미배정)</option>${S.rooms.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("")}</select></label>`);
  if (!v) return;
  try {
    const r = await api("/api/devices", { method: "POST", body: { serial: v.serial, kind: v.kind, model: v.model, room_id: v.room ? Number(v.room) : null } });
    await refresh();
    await form("장비 API 키", `<p>장비 설정에 아래 키를 입력하세요. <b>이 화면을 닫으면 다시 볼 수 없습니다.</b></p>
      <div class="keybox">${esc(r.api_key)}</div>`, "닫기");
  } catch (e) { toast(e.message); }
};

function form(title, body, okLabel = "확인") {
  const dlg = $("#dlg"), f = $("#dlgForm");
  f.innerHTML = `<h3>${esc(title)}</h3>${body}<div class="row">
    ${okLabel === "닫기" ? "" : '<button value="cancel" formnovalidate>취소</button>'}<button class="primary" value="ok">${okLabel}</button></div>`;
  return new Promise((res) => {
    dlg.onclose = () => {
      if (dlg.returnValue !== "ok") return res(null);
      const out = {};
      f.querySelectorAll("input, select").forEach((el) => { out[el.name] = el.type === "checkbox" ? el.checked : el.value; });
      res(out);
    };
    dlg.returnValue = ""; dlg.showModal();
  });
}

if (S.token) start(); else $("#login").classList.remove("hidden");
