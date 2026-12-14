/* c2p dashboard — vanilla JS, no build step. */
"use strict";

const $ = (id) => document.getElementById(id);
let logCount = 0;
let busy = false;
let selectedPids = new Set();
let currentMatches = [];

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
  if (!node) return;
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
  const portField = $("proxy-port");
  const kindField = $("proxy-kind");
  const hostField = $("proxy-host");
  const userField = $("proxy-user");
  const passField = $("proxy-pass");
  return {
    kind: kindField ? kindField.value : "http",
    host: hostField ? hostField.value.trim() : "",
    port: portField ? Number(portField.value || 0) : 0,
    username: userField ? userField.value.trim() : "",
    password: passField ? passField.value : "",
  };
}

function renderMatches(matches) {
  const box = $("matches");
  if (!box) return;
  currentMatches = Array.isArray(matches) ? matches.slice() : [];
  selectedPids = new Set();
  box.textContent = "";
  if (currentMatches.length === 0) {
    const empty = document.createElement("div");
    empty.className = "message muted";
    empty.textContent = "No matching program found. Check the name and make sure it is running.";
    box.appendChild(empty);
    syncSelection();
    return;
  }
  currentMatches.forEach((item) => {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "match";
    row.dataset.pid = String(item.pid);
    row.innerHTML = `
      <span>
        <span class="pid">PID ${item.pid}</span><br>
        <span class="name">${escapeHtml(item.name)}</span>
        ${item.path ? `<div class="path">${escapeHtml(item.path)}</div>` : ""}
      </span>`;
    row.addEventListener("click", () => {
      const pid = Number(item.pid);
      if (selectedPids.has(pid)) selectedPids.delete(pid);
      else selectedPids.add(pid);
      syncSelection();
    });
    box.appendChild(row);
  });
  syncSelection();
}

function syncSelection() {
  document.querySelectorAll(".match").forEach((node) => {
    node.classList.toggle("selected", selectedPids.has(Number(node.dataset.pid)));
  });
  const all = $("select-all");
  if (all) {
    all.checked = currentMatches.length > 0 && currentMatches.every((item) => selectedPids.has(item.pid));
  }
  const count = $("selection-count");
  if (count) {
    count.textContent = selectedPids.size ? `${selectedPids.size} of ${currentMatches.length} selected` : "";
  }
  const pidField = $("selected-pid");
  if (pidField) {
    const first = currentMatches.find((item) => selectedPids.has(item.pid));
    pidField.value = first ? String(first.pid) : "";
  }
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[char]));
}

async function findProgram() {
  const nameField = $("program-name");
  const name = nameField ? nameField.value.trim() : "";
  const message = $("find-message");
  if (!name) {
    if (message) {
      message.textContent = "Enter a program name or path.";
      message.className = "message error";
    }
    return;
  }
  try {
    const data = await api(`/api/find?name=${encodeURIComponent(name)}`);
    renderMatches(data.matches || []);
  } catch (error) {
    if (message) {
      message.textContent = error.message;
      message.className = "message error";
    }
  }
}

async function startSession() {
  const nameField = $("program-name");
  const name = nameField ? nameField.value.trim() : "";
  const pids = Array.from(selectedPids).sort((a, b) => a - b);
  if (!name && pids.length === 0) {
    setMessage("Find the program first or enter its name.", "error");
    return;
  }
  const payload = {
    name: name || null,
    pid: pids.length === 1 ? pids[0] : null,
    pids: pids.length ? pids : null,
    proxy: proxyPayload(),
    port: Number(($("local-port") || {}).value || 0),
    block_quic: Boolean($("block-quic") && $("block-quic").checked),
  };
  setBusy(true);
  setMessage("Connecting…");
  try {
    const result = await api("/api/start", { method: "POST", body: JSON.stringify(payload) });
    const label = pids.length > 1
      ? `${pids.length} selected programs`
      : (payload.name || `PID ${pids[0]}`);
    setMessage(`Connected: ${label} — proxy ${result.proxy} — relay 127.0.0.1:${result.local_port}`, "ok");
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
    setMessage("Connection closed.", "ok");
    await refreshState();
  } catch (error) {
    setMessage(error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function testProxy() {
  const node = $("proxy-test-result");
  if (!node) return;
  node.textContent = "Testing…";
  node.className = "message muted";
  try {
    const result = await api("/api/test-proxy", { method: "POST", body: JSON.stringify({ proxy: proxyPayload() }) });
    node.textContent = result.ok ? "Proxy connection succeeded." : `Error: ${result.error}`;
    node.className = `message ${result.ok ? "ok" : "error"}`;
  } catch (error) {
    node.textContent = `Error: ${error.message}`;
    node.className = "message error";
  }
}

async function refreshState() {
  try {
    const status = await api("/api/state");
    const pill = $("status-pill");
    const running = Boolean(status.running);
    if (pill) {
      pill.textContent = running ? "Connected" : "Stopped";
      pill.className = `pill ${running ? "live" : "idle"}`;
    }
    $("start-btn").disabled = running || busy;
    $("stop-btn").disabled = !running || busy;
    if (running) {
      const target = status.target === null || status.target === undefined ? "program" : status.target;
      const pids = (status.pids || []).join(", ");
      const summary = `${target}${pids ? ` (PID ${pids})` : ""} — proxy: ${status.proxy} — relay: 127.0.0.1:${status.local_port}`;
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

$("select-all").addEventListener("change", (event) => {
  if (event.target.checked) {
    currentMatches.forEach((item) => selectedPids.add(item.pid));
  } else {
    selectedPids.clear();
  }
  syncSelection();
});

refreshState();
refreshLog();
setInterval(refreshState, 2000);
setInterval(refreshLog, 1500);
