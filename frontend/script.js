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