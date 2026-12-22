"""Eve simulation and transparent QBER-based assessment."""
from __future__ import annotations


def assess_interception(qber: float, threshold: float, simulated: bool) -> dict:
    detected = qber > threshold
    if detected:
        level, status = "high", "SESSION_REJECTED"
        explanation = "The sampled quantum bit error rate is above the configured threshold. This is evidence of channel disturbance, not proof of a particular attacker."
    elif simulated:
        level, status = "low", "NO_INTERCEPTION_INDICATOR"
        explanation = "Interception was enabled in the simulation, but this sample did not cross the threshold. BB84 detection is statistical and is not guaranteed in every run."
    else:
        level, status = "low", "NO_INTERCEPTION_INDICATOR"
        explanation = "No Eve interception was enabled, and the sampled QBER did not cross the threshold. This is not a guarantee against all threats."
    return {"detected": detected, "severity": level, "status": status, "explanation": explanation}
