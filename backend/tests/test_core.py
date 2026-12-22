import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from bb84 import run_bb84
from eve import assess_interception
from encryption import encrypt_message, decrypt_message
from ai_agent import SecurityAgent


def test_bb84_no_eve_produces_usable_material():
    result = run_bb84(eve_present=False)
    assert result["secure"] is True
    assert result["key_material"]


def test_eve_assessment_reports_threshold_breach():
    result = assess_interception(0.25, 0.11, True)
    assert result["detected"] is True
    assert result["status"] == "SESSION_REJECTED"


def test_aes_gcm_round_trip():
    key, aad, message = os.urandom(32), b"test-session", "hello receiver"
    encrypted = encrypt_message(key, message, aad)
    assert decrypt_message(key, encrypted, aad) == message


def test_agent_explains_rejected_session():
    result = SecurityAgent().analyze(qber_percent=24, threshold_percent=11,
        integrity_verified=None, mlkem_ready=False, eve_simulated=True, session_accepted=False)
    assert result["status"] == "ALERT"
    assert result["recommended_actions"]


def test_communication_api_completes_with_stubbed_kem(monkeypatch):
    import pytest
    pytest.importorskip("flask")
    pytest.importorskip("flask_cors")
    import app as backend_app
    monkeypatch.setattr(backend_app, "encapsulate_mlkem768", lambda: (b"kem-ciphertext", b"m" * 32))
    client = backend_app.app.test_client()
    response = client.post("/api/communicate", json={"message": "hello Bob", "simulate_eve": False})
    assert response.status_code == 200
    data = response.get_json()
    assert data["accepted"] is True
    assert data["receiver_message"] == "hello Bob"
    assert data["integrity_verified"] is True
    assert "key_material" not in str(data)
    assert "shared_secret" not in str(data)


def test_communication_api_rejects_qber_breach(monkeypatch):
    import pytest
    pytest.importorskip("flask")
    pytest.importorskip("flask_cors")
    import app as backend_app
    monkeypatch.setattr(backend_app, "run_bb84", lambda **kwargs: {
        "secure": False, "qber": 0.25, "qber_percent": 25.0,
        "threshold_percent": 11.0, "sample_bits": 128, "sifted_bits": 512,
        "remaining_key_bits": 384, "eve_simulated": True,
        "key_material": None, "implementation": "test simulation",
        "explanation": "threshold exceeded",
    })
    client = backend_app.app.test_client()
    response = client.post("/api/communicate", json={"message": "do not deliver", "simulate_eve": True})
    assert response.status_code == 409
    data = response.get_json()
    assert data["accepted"] is False
    assert "receiver_message" not in data
    assert data["agent"]["status"] == "ALERT"
