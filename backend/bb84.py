"""Educational BB84 protocol simulation using Qiskit Statevector when installed.

This is a software simulation, not a physical quantum channel or quantum hardware.
"""
from __future__ import annotations
import secrets


def _rand_bit() -> int:
    return secrets.randbelow(2)


def _measure_with_qiskit(alice_bit: int, alice_basis: int, bob_basis: int,
                         eve_present: bool) -> int:
    from qiskit.quantum_info import Statevector
    from qiskit.circuit.library import XGate, HGate

    state = Statevector.from_label("0")
    if alice_bit:
        state = state.evolve(XGate())
    if alice_basis:
        state = state.evolve(HGate())

    if eve_present:
        eve_basis = _rand_bit()
        if eve_basis:
            state = state.evolve(HGate())
        eve_result, _collapsed = state.measure([0])
        # Eve resends the state corresponding to the result and basis she used.
        state = Statevector.from_label("0")
        if eve_result == "1":
            state = state.evolve(XGate())
        if eve_basis:
            state = state.evolve(HGate())

    if bob_basis:
        state = state.evolve(HGate())
    bob_result, _collapsed = state.measure([0])
    return int(bob_result)


def _measure_software_fallback(alice_bit: int, alice_basis: int, bob_basis: int,
                               eve_present: bool) -> int:
    """Probability-equivalent fallback for environments without Qiskit."""
    if eve_present:
        eve_basis = _rand_bit()
        eve_result = alice_bit if eve_basis == alice_basis else _rand_bit()
        return eve_result if bob_basis == eve_basis else _rand_bit()
    return alice_bit if bob_basis == alice_basis else _rand_bit()


def run_bb84(bit_count: int = 2048, eve_present: bool = False,
             qber_threshold: float = 0.11) -> dict:
    if bit_count < 512:
        raise ValueError("bit_count must be at least 512 for a useful demonstration")
    try:
        from qiskit.quantum_info import Statevector  # noqa: F401
        from qiskit.circuit.library import XGate, HGate  # noqa: F401
        measure = _measure_with_qiskit
        implementation = "Qiskit Statevector"
    except Exception:
        measure = _measure_software_fallback
        implementation = "software fallback (Qiskit unavailable)"

    alice_bits = [_rand_bit() for _ in range(bit_count)]
    alice_bases = [_rand_bit() for _ in range(bit_count)]
    bob_bases = [_rand_bit() for _ in range(bit_count)]
    bob_bits = [measure(alice_bits[i], alice_bases[i], bob_bases[i], eve_present)
                for i in range(bit_count)]

    sifted = [i for i in range(bit_count) if alice_bases[i] == bob_bases[i]]
    if len(sifted) < 128:
        raise RuntimeError("Insufficient sifted bits; please run the simulation again")

    sample_count = max(64, len(sifted) // 4)
    sample_indices = set(secrets.SystemRandom().sample(sifted, sample_count))
    errors = sum(alice_bits[i] != bob_bits[i] for i in sample_indices)
    qber = errors / sample_count
    remaining = [i for i in sifted if i not in sample_indices]
    secret_bits = [alice_bits[i] for i in remaining]
    if len(secret_bits) < 256:
        raise RuntimeError("Insufficient key material after QBER sampling")

    key_material = bytes(
        sum(secret_bits[j + k] << (7 - k) for k in range(8))
        for j in range(0, len(secret_bits) - 7, 8)
    )
    secure = qber <= qber_threshold

    qubits = []
    for i in range(32):  # show the first 32 qubits
        kept = alice_bases[i] == bob_bases[i]
        hide = secure and kept and i not in sample_indices  # protect key bits
        qubits.append({
            "id": i + 1,
            "aliceBit": "•" if hide else alice_bits[i],
            "aliceBasis": "×" if alice_bases[i] else "+",
            "eveBasis": "Yes" if eve_present else None,
            "bobBasis": "×" if bob_bases[i] else "+",
            "bobBit": "•" if hide else bob_bits[i],
            "kept": kept,
            "error": alice_bits[i] != bob_bits[i],
        })

    return {
        "qubit_table": {"qubits": qubits, "produced": bit_count,
                        "sifted": len(sifted), "qber": qber},
        "secure": secure,
        "implementation": implementation,
        "qber": round(qber, 4),
        "qber_percent": round(qber * 100, 2),
        "threshold_percent": round(qber_threshold * 100, 2),
        "sample_bits": sample_count,
        "sifted_bits": len(sifted),
        "remaining_key_bits": len(secret_bits),
        "eve_simulated": eve_present,
        "key_material": key_material if secure else None,
        "explanation": (
            "The sampled QBER is within the configured threshold. The remaining sifted bits can contribute to the hybrid key."
            if secure else
            "The sampled QBER exceeds the configured threshold. The session was rejected; do not use this BB84 output as key material."
        ),
    }
    