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
