from __future__ import annotations
from collections import deque
from datetime import datetime, timezone
import uuid

from flask import Flask, jsonify, request
from flask_cors import CORS

from ai_agent import SecurityAgent
from bb84 import run_bb84
from encryption import encrypt_message, decrypt_message
from eve import assess_interception
from hybrid import derive_hybrid_key
from mlkem import encapsulate_mlkem768
from alert import send_alert, send_to_friend
app = Flask(__name__)

@app.after_request
def alert_on_block(response):
    if request.method == "POST" and request.path == "/api/communicate":
        data = request.get_json(silent=True) or {}
        print("EMAIL CHECK:", response.status_code, list(data.keys()), flush=True)
        if response.status_code == 409:
            send_alert()
        elif response.status_code == 200 and data.get("message"):
            send_to_friend(data["message"])
    return response
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
CORS(app, resources={r"/api/*": {"origins": [
    "http://localhost:5500", "http://127.0.0.1:5500",
    "http://localhost:5501", "http://127.0.0.1:5501",
]}})
agent = SecurityAgent()
events = deque(maxlen=100)
last_status = {"security": "NOT_RUN", "agent": "IDLE", "eve": "NOT_TESTED", "sessions": 0, "accepted": 0, "rejected": 0}
last_agent = {"agent": "Local Security Analysis Agent", "mode": "transparent rule-based security analysis",
              "status": "IDLE", "summary": "Waiting for the first communication session.",
              "findings": [], "recommended_actions": ["Run a session to begin security analysis."], "timestamp": None}


def log_event(event_type: str, message: str, severity: str = "info") -> None:
    events.appendleft({"time": datetime.now(timezone.utc).isoformat(), "type": event_type,
                       "message": message, "severity": severity})


@app.get("/")
def home():
    return jsonify({"project": "Quantum Security Simulator", "status": "running", "dashboard": "/api/dashboard"})


@app.get("/api/health")
def health():
    try:
        from pqcrypto.kem import ml_kem_768  # noqa: F401
        mlkem_available = True
    except ImportError:
        mlkem_available = False
    return jsonify({"status": "online", "project": "Hybrid Quantum-Safe Communication Simulator",
                    "mlkem_available": mlkem_available,
                    "message": "Backend online" if mlkem_available else "Backend online; ML-KEM dependency needs installation"})


@app.get("/api/dashboard")
def dashboard():
    return jsonify({"status": last_status, "recent_events": list(events)[:8],
                    "agent": last_agent,
                    "disclaimer": "Educational software simulation; not a production secure email service."})


@app.get("/api/events")
def get_events():
    return jsonify({"events": list(events)})


@app.post("/api/communicate")
def communicate():
    global last_agent
    body = request.get_json(silent=True) or {}
    message = body.get("message")
    eve_simulated = bool(body.get("simulate_eve", False))
    if not isinstance(message, str) or not message.strip():
        return jsonify({"error": "Please enter a message."}), 400
    if len(message) > 2000:
        return jsonify({"error": "Message must be 2000 characters or fewer."}), 400

    session_id = str(uuid.uuid4())
    last_status["sessions"] += 1
    try:
        bb84 = run_bb84(eve_present=eve_simulated)
        eve = assess_interception(bb84["qber"], 0.11, eve_simulated)
        risk = agent.ml_probability(bb84["qber_percent"])
        if not bb84["secure"] or (risk is not None and risk >= 0.5):
            analysis = agent.analyze(qber_percent=bb84["qber_percent"], threshold_percent=11.0,
                                     integrity_verified=None, mlkem_ready=False,
                                     eve_simulated=eve_simulated, session_accepted=False)
            last_agent = analysis
            last_status.update({"security": "ALERT", "agent": "ALERT", "eve": eve["status"], "rejected": last_status["rejected"] + 1})
            log_event("Threat analysis", "Session rejected because BB84 QBER exceeded the threshold.", "high")
            return jsonify({"session_id": session_id, "accepted": False,
                            "bb84": {k: v for k, v in bb84.items() if k != "key_material"},
                            "eve": eve, "agent": analysis,
                            "message": "Session rejected: BB84 disturbance threshold exceeded. No message was encrypted or delivered."}), 409

        mlkem_ciphertext, mlkem_secret = encapsulate_mlkem768()
        key = derive_hybrid_key(bb84["key_material"], mlkem_secret)
        aad = session_id.encode("ascii")
        encrypted = encrypt_message(key, message, aad)
        # Receiver-side verification/decryption within this local educational simulator.
        received = decrypt_message(key, encrypted, aad)
        integrity_verified = received == message
        analysis = agent.analyze(qber_percent=bb84["qber_percent"], threshold_percent=11.0,
                                 integrity_verified=integrity_verified, mlkem_ready=True,
                                 eve_simulated=eve_simulated, session_accepted=integrity_verified)
        last_agent = analysis
        if not integrity_verified:
            last_status.update({"security": "ALERT", "agent": "ALERT", "eve": eve["status"], "rejected": last_status["rejected"] + 1})
            log_event("Integrity failure", "AES-GCM receiver verification failed.", "high")
            return jsonify({"accepted": False, "eve": eve, "agent": analysis, "message": "Receiver integrity verification failed."}), 409

        last_status.update({"security": "PROTECTED", "agent": "MONITORING", "eve": eve["status"], "accepted": last_status["accepted"] + 1})
        log_event("Secure delivery", "Encrypted message authenticated and decrypted by the simulated receiver.", "success")
        log_event("Key establishment", "BB84 and ML-KEM-768 contributions combined using HKDF-SHA256.", "info")
        return jsonify({
            "session_id": session_id, "accepted": True,
            "sender": "Alice", "receiver": "Bob",
            "message": "Message successfully encrypted, authenticated and decrypted by the simulated receiver.",
            "receiver_message": received,
            "integrity_verified": integrity_verified,
            "bb84": {k: v for k, v in bb84.items() if k != "key_material"},
            "mlkem": {"algorithm": "ML-KEM-768", "encapsulation_completed": True,
                      "ciphertext_bytes": len(mlkem_ciphertext)},
            "encryption": {"algorithm": "AES-256-GCM", "authenticated": True},
            "eve": eve, "agent": analysis,
        })
    except Exception as exc:
        last_status.update({"security": "ERROR", "agent": "ALERT"})
        log_event("System error", str(exc), "high")
        return jsonify({"error": str(exc), "message": "The communication workflow could not complete."}), 503


import os
from flask import send_from_directory

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend")

@app.get("/")
def show_dashboard():
    return send_from_directory(FRONTEND_DIR, "index.html")

@app.get("/<path:filename>")
def dashboard_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
