/* c2p dashboard — vanilla JS, no build step. */
"use strict";

const $ = (id) => document.getElementById(id);
let logCount = 0;
let busy = false;

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    data = {};
  }
  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

function setMessage(text, kind = "") {
  const node = $("engine-message");
  node.textContent = text || "";
  node.className = `message ${kind}`.trim();
}

function setBusy(next) {
  busy = next;
  ["find-btn", "start-btn", "stop-btn", "test-proxy-btn"].forEach((id) => {
    const button = $(id);
    if (!button) return;
    if (id === "start-btn" || id === "stop-btn") return;
    button.disabled = next;
  });
}

function proxyPayload() {
  const port = Number($("proxy-port").value || 0);
  return {
    kind: $("proxy-kind").value,
    host: $("proxy-host").value.trim(),
    port,
    username: $("proxy-user").value.trim(),
    password: $("proxy-pass").value,
  };
}

function renderMatches(matches) {
  const box = $("matches");
  box.textContent = "";
  if (!matches || matches.length === 0) {
    const empty = document.createElement("div");
    empty.className = "message muted";
    empty.textContent = "برنامه‌ای پیدا نشد. مطمئن شوید نام درست و در حال اجرا باشد.";
    box.appendChild(empty);
    return;
  }
  matches.forEach((item) => {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "match";
    row.innerHTML = `
      <span>
        <span class="pid">PID ${item.pid}</span><br>
        <span class="name">${escapeHtml(item.name)}</span>
        ${item.path ? `<div class="path">${escapeHtml(item.path)}</div>` : ""}
      </span>`;
    row.addEventListener("click", () => {
      document.querySelectorAll(".match").forEach((node) => node.classList.remove("selected"));
      row.classList.add("selected");
      $("selected-pid").value = String(item.pid);
      $("find-message").textContent = `انتخاب شد: ${item.name} (PID ${item.pid})`;
      $("find-message").className = "message ok";
    });
    box.appendChild(row);
  });
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

async function findProgram() {
  const name = $("program-name").value.trim();
  if (!name) {
    $("find-message").textContent = "نام برنامه را وارد کنید.";
    $("find-message").className = "message error";
    return;
  }
  try {
    const data = await api(`/api/find?name=${encodeURIComponent(name)}`);
    renderMatches(data.matches || []);
    $("selected-pid").value = "";
  } catch (error) {
    $("find-message").textContent = error.message;
    $("find-message").className = "message error";
  }
}

async function startSession() {
  const name = $("program-name").value.trim();
  const pidValue = $("selected-pid").value;
  if (!name && !pidValue) {
    setMessage("اول برنامه را پیدا کنید یا نامش را وارد کنید.", "error");
    return;
  }
  const payload = {
    name: name || null,
    pid: pidValue ? Number(pidValue) : null,
    proxy: proxyPayload(),
    port: Number($("local-port").value || 0),
    block_quic: $("block-quic").checked,
  };
  setBusy(true);
  setMessage("در حال اتصال…");
  try {
    const result = await api("/api/start", { method: "POST", body: JSON.stringify(payload) });
    setMessage(
      `متصل شد: ${payload.name || `PID ${payload.pid}`} — پروکسی ${result.proxy} — رله 127.0.0.1:${result.local_port}`,
      "ok",
    );
    await refreshState();
  } catch (error) {
    setMessage(error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function stopSession() {
  setBusy(true);
  try {
    await api("/api/stop", { method: "POST", body: "{}" });
    setMessage("اتصال قطع شد.", "ok");
    await refreshState();
  } catch (error) {
    setMessage(error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function testProxy() {
  const node = $("proxy-test-result");
  node.textContent = "در حال تست…";
  node.className = "message muted";
  try {
    const result = await api("/api/test-proxy", { method: "POST", body: JSON.stringify({ proxy: proxyPayload() }) });
    node.textContent = result.ok ? "اتصال با پروکسی موفق بود." : `خطا: ${result.error}`;
    node.className = `message ${result.ok ? "ok" : "error"}`;
  } catch (error) {
    node.textContent = `خطا: ${error.message}`;
    node.className = "message error";
  }
}

async function refreshState() {
  try {
    const status = await api("/api/state");
    const pill = $("status-pill");
    const running = Boolean(status.running);
    pill.textContent = running ? "در حال اتصال" : "متوقف";
    pill.className = `pill ${running ? "live" : "idle"}`;
    $("start-btn").disabled = running || busy;
    $("stop-btn").disabled = !running || busy;
    if (running) {
      const target = status.target === null || status.target === undefined ? "برنامه" : status.target;
      const pids = (status.pids || []).join(", ");
      const summary = `${target}${pids ? ` (PID ${pids})` : ""} — پروکسی: ${status.proxy} — رله: 127.0.0.1:${status.local_port}`;
      if (!$("engine-message").textContent || !$("engine-message").classList.contains("ok")) {
        setMessage(summary, "ok");
      }
    }
  } catch (error) {
    /* dashboard stopped */
  }
}

async function refreshLog() {
  try {
    const data = await api("/api/log?n=400");
    const lines = data.lines || [];
    if (lines.length !== logCount) {
      $("log").textContent = lines.join("\n");
      logCount = lines.length;
      $("log").scrollTop = $("log").scrollHeight;
    }
  } catch (error) {
    /* dashboard stopped */
  }
}

// --------------------------------------------------------------------- wiring
$("find-btn").addEventListener("click", findProgram);
$("program-name").addEventListener("keydown", (event) => {
  if (event.key === "Enter") findProgram();
});
$("start-btn").addEventListener("click", startSession);
$("stop-btn").addEventListener("click", stopSession);
$("test-proxy-btn").addEventListener("click", testProxy);
$("clear-log").addEventListener("click", async () => {
  try {
    await api("/api/log/clear", { method: "POST", body: "{}" });
  } catch (error) {
    /* ignore */
  }
  $("log").textContent = "";
  logCount = 0;
});

refreshState();
refreshLog();
setInterval(refreshState, 2000);
setInterval(refreshLog, 1500);
