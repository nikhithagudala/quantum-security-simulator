"""Local security analysis agent: explicit rules plus a local ML check."""
from __future__ import annotations
from datetime import datetime, timezone

from ml_model import MODEL_PATH, predict_eve


class SecurityAgent:
    def ml_probability(self, qber_percent):
        if qber_percent is None or not MODEL_PATH.exists():
            return None
        return predict_eve(qber_percent)

    def analyze(self, *, qber_percent: float | None, threshold_percent: float,
                integrity_verified: bool | None, mlkem_ready: bool,
                eve_simulated: bool, session_accepted: bool) -> dict:
        findings = []
        actions = []
        if qber_percent is not None and qber_percent > threshold_percent:
            findings.append("BB84 sample QBER exceeded the configured threshold.")
            actions.append("Reject the session and discard its derived key material.")
        elif qber_percent is not None:
            findings.append("BB84 sample QBER is within the configured threshold.")
        if integrity_verified is False:
            findings.append("Message authentication failed.")
            actions.append("Do not display or trust the received plaintext.")
        elif integrity_verified is True:
            findings.append("AES-GCM message authentication succeeded.")
        if not mlkem_ready:
            findings.append("ML-KEM key establishment was not completed.")
            actions.append("Do not continue without a valid ML-KEM shared secret.")
        if eve_simulated:
            findings.append("Eve intercept-resend simulation was enabled for this run.")

        risk = self.ml_probability(qber_percent)
        ml_alert = risk is not None and risk >= 0.5
        if risk is not None:
            findings.append(f"ML model estimate of Eve: {risk:.0%}.")
        if ml_alert:
            actions.append("Reject the session: the ML model flagged it.")

        if session_accepted and not actions:
            actions.append("Allow this educational session to complete; continue monitoring subsequent sessions.")
        if not actions:
            actions.append("Keep the session blocked until all required checks pass.")
        alert = ((qber_percent is not None and qber_percent > threshold_percent)
                 or integrity_verified is False or not mlkem_ready or ml_alert)
        return {
            "agent": "Local Security Analysis Agent",
            "mode": "rule-based checks with an ML-assisted QBER check",
            "status": "ALERT" if alert else "MONITORING",
            "summary": "Session accepted after available checks." if session_accepted else "Session requires attention or was rejected.",
            "findings": findings,
            "recommended_actions": actions,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }