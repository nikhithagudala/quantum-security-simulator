# QSecure — Quantum Security Simulator

An educational local simulator demonstrating a software-modeled BB84 workflow, ML-KEM-768 key encapsulation, HKDF-SHA256 hybrid key derivation, AES-256-GCM authenticated encryption, Eve disturbance simulation, and a transparent local security analysis agent.

## Requirements
- Python 3.11 or newer
- Internet access for the first dependency installation

## Windows PowerShell setup
Run these commands from the `Quantum_Security_Simulator` project root:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r backend\requirements.txt
python backend\app.py
```

Open a second terminal and serve the frontend from the project root:

```powershell
py -m http.server 5500 --directory frontend
```

Open http://127.0.0.1:5500 in your browser. Keep both terminals running.

## Features
1. **Dashboard** — live backend and ML-KEM dependency status, session totals, recent events.
2. **AI security agent** — local, transparent rule-based analysis of BB84 QBER, ML-KEM completion and AES-GCM authentication. No external AI service receives message content.
3. **Secure communication** — Alice message → BB84 model/QBER assessment → ML-KEM-768 → HKDF-SHA256 → AES-256-GCM → simulated Bob verification/decryption.
4. **How it works** — explains each stage and the limitations.

Use the “Simulate Eve interception” toggle to run an educational intercept-resend simulation. Due to statistical sampling, an individual run is not guaranteed to cross the QBER threshold.

## Tests
From the project root:

```powershell
python -m pip install pytest
python -m pytest backend\tests -q
```

## Important limitations
- BB84 uses Qiskit Statevector software simulation; this does not use a physical quantum channel or quantum hardware.
- Alice and Bob are simulated in one local Flask process. This is not an email client or Gmail integration.
- The AI agent is a deterministic, auditable security analysis agent, not a generative AI model. Its checks and recommendations are visible in the dashboard.
- This project is an educational demonstration, not a production-certified secure messaging system. Do not use it to protect sensitive real-world messages.
- Raw keys and shared secrets are never returned by the API or displayed in the frontend.
