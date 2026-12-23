// ONLINE DEMO: runs only on github.io, so the laptop Flask version is unchanged.
if (location.hostname.endsWith("github.io")) {
  const realFetch = window.fetch.bind(window);
  const events = [];
  const status = { security: "NOT_RUN", agent: "IDLE", eve: "NOT_TESTED", sessions: 0, accepted: 0, rejected: 0 };
  let agent = { mode: "rule-based checks (browser demo)", status: "IDLE", summary: "Waiting for the first session.", findings: [], recommended_actions: ["Run a session to begin."] };
  const bit = () => crypto.getRandomValues(new Uint8Array(1))[0] & 1;
  const reply = (body, code = 200) => new Response(JSON.stringify(body), { status: code, headers: { "Content-Type": "application/json" } });
  const log = (type, message, severity) => events.unshift({ time: new Date().toISOString(), type, message, severity });

  const relabel = (id, from, to) => {
    const el = document.getElementById(id);
    if (el) new MutationObserver(() => { if (el.innerHTML.includes(from)) el.innerHTML = el.innerHTML.replace(from, to); })
      .observe(el, { childList: true, subtree: true });
  };
  relabel("resultMetrics", "<b>ML-KEM-768</b><small>Key encapsulation</small>", "<b>BB84</b><small>Demo key source</small>");
  relabel("cryptoHealth", "Available", "Browser demo");

  async function communicate({ message, simulate_eve }) {
    const eve = !!simulate_eve, qubits = [], keyBits = [];
    let sifted = 0, errors = 0;
    for (let i = 0; i < 1024; i++) {
      const a = bit(), aBase = bit(), bBase = bit();
      let value = a, base = aBase;
      if (eve) { const e = bit(); if (e !== base) value = bit(); base = e; }
      const b = bBase === base ? value : bit();
      const kept = aBase === bBase, error = a !== b;
      if (kept) { sifted++; if (error) errors++; else keyBits.push(a); }
      if (i < 32) qubits.push({ id: i + 1, aliceBit: a, aliceBasis: aBase ? "×" : "+", eveBasis: eve ? "Yes" : null, bobBasis: bBase ? "×" : "+", bobBit: b, kept, error });
    }
    const qber = errors / sifted, ok = qber <= 0.11;
    const bb84 = { qber_percent: +(qber * 100).toFixed(2), threshold_percent: 11, qubit_table: { qubits, produced: 1024, sifted, qber } };
    agent = { mode: agent.mode, status: ok ? "MONITORING" : "ALERT",
      summary: ok ? "Session accepted after available checks." : "Session was rejected.",
      findings: [ok ? "BB84 QBER is within the threshold." : "BB84 QBER exceeded the threshold."],
      recommended_actions: [ok ? "Continue monitoring." : "Reject the session and discard the key."] };
    status.sessions++; status.agent = agent.status; status.security = ok ? "PROTECTED" : "ALERT";
    status.eve = ok ? "NO_INTERCEPTION_INDICATOR" : "SESSION_REJECTED";
    if (!ok) {
      status.rejected++; log("Threat analysis", "Session rejected: QBER above 11%.", "high");
      return reply({ bb84, agent, eve: { status: status.eve }, message: "Session rejected: BB84 disturbance threshold exceeded. No message was delivered." }, 409);
    }
    const hash = await crypto.subtle.digest("SHA-256", new Uint8Array(keyBits));
    const key = await crypto.subtle.importKey("raw", hash, "AES-GCM", false, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(message));
    const received = new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, sealed));
    status.accepted++; log("Secure delivery", "Message decrypted by the simulated receiver.", "success");
    return reply({ bb84, agent, eve: { status: status.eve }, receiver_message: received, message: "Message encrypted and decrypted by the simulated receiver." });
  }

  window.fetch = async (url, options) => {
    const path = String(url);
    if (path.endsWith("/api/health")) return reply({ mlkem_available: true });
    if (path.endsWith("/api/dashboard")) return reply({ status, agent, recent_events: events.slice(0, 8) });
    if (path.endsWith("/api/events")) return reply({ events });
    if (path.endsWith("/api/communicate")) return communicate(JSON.parse(options.body));
    return realFetch(url, options);
  };
}

const API_URL = ["5500", "5501"].includes(location.port) ? "http://127.0.0.1:5000" : "";
const $ = (id) => document.getElementById(id);

function setDot(id, state) {
  const el = $(id); if (!el) return;
  el.className = `health-dot ${state || "neutral"}`;
}
function safeText(value) { return String(value ?? ""); }
function renderEvents(container, events) {
  if (!events || !events.length) { container.innerHTML = '<p class="muted">No events recorded yet.</p>'; return; }
  container.innerHTML = events.map(event => `<div class="event-item"><span class="event-mark ${event.severity === "high" ? "danger" : event.severity === "success" ? "success" : ""}"></span><div><b>${escapeHtml(event.type)}</b><p>${escapeHtml(event.message)}</p><small>${escapeHtml(new Date(event.time).toLocaleString())}</small></div></div>`).join("");
}
function escapeHtml(value) { return safeText(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }

async function checkBackend() {
  try {
    const response = await fetch(`${API_URL}/api/health`);
    if (!response.ok) throw new Error("API unavailable");
    const data = await response.json();
    $("apiStatus").textContent = "API online"; $("statusDot").classList.add("online");
    $("backendHealth").textContent = "Connected"; setDot("backendDot", "good");
    $("cryptoHealth").textContent = data.mlkem_available ? "Available" : "Install required";
    setDot("cryptoDot", data.mlkem_available ? "good" : "warn");
    if (!data.mlkem_available) $("securityHint").textContent = "Install the ML-KEM dependency before sending";
  } catch (error) {
    $("apiStatus").textContent = "API offline"; $("statusDot").classList.remove("online");
    $("backendHealth").textContent = "Offline"; setDot("backendDot", "bad");
  }
}

async function refreshDashboard() {
  try {
    const response = await fetch(`${API_URL}/api/dashboard`); if (!response.ok) return;
    const data = await response.json(), s = data.status;
    $("securityStatus").textContent = s.security === "NOT_RUN" ? "Not run" : s.security;
    $("securityHint").textContent = s.security === "PROTECTED" ? "Latest session passed its checks" : "Latest backend security result";
    $("agentStatus").textContent = s.agent; $("sessionCount").textContent = s.sessions; $("rejectedCount").textContent = s.rejected;
    $("eveHealth").textContent = s.eve; setDot("eveDot", s.eve === "SESSION_REJECTED" ? "bad" : "good");
    renderEvents($("recentEvents"), data.recent_events);
    renderAgent(data.agent);
    const logResponse = await fetch(`${API_URL}/api/events`);
    if (logResponse.ok) { const logData = await logResponse.json(); renderEvents($("allEvents"), logData.events); }
  } catch (_) { /* health indicator already reports connection state */ }
}

function renderAgent(agent) {
  if (!agent) return;
  const list = (items, empty) =>
    (items || []).map(x => `<li>${escapeHtml(x)}</li>`).join("") || `<li>${empty}</li>`;
  const put = (id, html) => { const el = $(id); if (el) el.innerHTML = html; };

  put("agentStateText", escapeHtml(`${agent.status} · ${agent.mode}`));
  setDot("agentDot", agent.status === "ALERT" ? "bad" : "good");
  put("agentFindingsMain", list(agent.findings, "No findings."));
  put("agentActions", list(agent.recommended_actions, "No recommendations."));
  put("agentSummary", escapeHtml(agent.summary));
  put("agentFindings", list(agent.findings, "No findings."));
}
async function startCommunication() {
  $("simulateEve").checked = Math.random() < 0.5;   // ← new line
  const message = $("message").value.trim(), button = $("sendButton"), status = $("messageStatus");
  if (!message) { status.textContent = "Enter a message first."; status.className = "inline-status error"; return; }
  button.disabled = true; button.textContent = "Running security checks…"; status.textContent = "Establishing keys and checking the channel…"; status.className = "inline-status";
  $("sessionResult").classList.add("hidden");
  try {
    const response = await fetch(`${API_URL}/api/communicate`, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({message, simulate_eve:$("simulateEve").checked})});
    const data = await response.json();
    $("sessionResult").classList.remove("hidden");
    if (!response.ok) {
      $("resultTitle").textContent = "Session rejected"; $("resultBadge").textContent = "Blocked"; $("resultBadge").className = "tag tag-red";
      $("resultMessage").textContent = data.message || data.error || "Session could not complete.";
      $("receiverMessage").textContent = "Not delivered — session did not pass security checks.";
      $("resultMetrics").innerHTML = data.bb84 ? `<div><b>${data.bb84.qber_percent}%</b><small>Sample QBER</small></div><div><b>${data.bb84.threshold_percent}%</b><small>Threshold</small></div><div><b>Rejected</b><small>Session decision</small></div>` : "";
      status.textContent = "Session blocked by security checks."; status.className = "inline-status error";
      renderAgent(data.agent);
      $("securityStatus").textContent = "ALERT"; $("agentStatus").textContent = data.agent?.status || "ALERT";
      $("eveHealth").textContent = data.eve?.status || "Review required"; setDot("eveDot", "bad");
      $("integrityHealth").textContent = "Not reached"; setDot("integrityDot", "neutral");
    } else {
      $("resultTitle").textContent = "Message delivered to Bob"; $("resultBadge").textContent = "Protected"; $("resultBadge").className = "tag tag-green";
      $("resultMessage").textContent = data.message;
      $("receiverMessage").textContent = data.receiver_message;
      $("resultMetrics").innerHTML = `<div><b>${data.bb84.qber_percent}%</b><small>Sample QBER</small></div><div><b>ML-KEM-768</b><small>Key encapsulation</small></div><div><b>AES-256-GCM</b><small>Authenticated encryption</small></div>`;
      status.textContent = "Success: receiver authentication and decryption completed."; status.className = "inline-status success";
      renderAgent(data.agent); $("securityStatus").textContent = "PROTECTED"; $("agentStatus").textContent = data.agent.status;
      $("eveHealth").textContent = data.eve.status; setDot("eveDot", "good"); $("integrityHealth").textContent = "Verified"; setDot("integrityDot", "good");
    }
    await refreshDashboard();
  } catch (error) {
    status.textContent = `Could not complete: ${error.message}. Check that the Flask backend and dependencies are running.`; status.className = "inline-status error";
  } finally { button.disabled = false; button.innerHTML = 'Encrypt and send message <span>→</span>'; }
}

$("message").addEventListener("input", e => $("charCount").textContent = `${e.target.value.length} / 2000`);
$("sendButton").addEventListener("click", startCommunication);
$("refreshButton").addEventListener("click", refreshDashboard);
document.querySelectorAll(".nav-link").forEach(link => link.addEventListener("click", () => { document.querySelectorAll(".nav-link").forEach(x => x.classList.remove("active")); link.classList.add("active"); }));
checkBackend(); refreshDashboard(); setInterval(refreshDashboard, 10000);
function showQubits(data) {
  if (!data) return;
  document.getElementById("qubit-summary").textContent =
    `Produced: ${data.produced} | Sifted: ${data.sifted} | QBER: ${(data.qber * 100).toFixed(1)}%`;
  document.getElementById("qubit-rows").innerHTML = data.qubits.map(q => `
    <tr><td>${q.id}</td><td>${q.aliceBit}</td><td>${q.aliceBasis}</td>
    <td>${q.eveBasis ?? "-"}</td><td>${q.bobBasis}</td><td>${q.bobBit}</td>
    <td>${!q.kept ? "Discarded" : q.error ? "Error" : "Match"}</td></tr>`).join("");
}

const originalFetch = window.fetch.bind(window);
window.fetch = async (...args) => {
  const response = await originalFetch(...args);
  response.clone().json()
    .then(result => showQubits(result?.bb84?.qubit_table))
    .catch(() => {});
  return response;
};