"""Hybrid BB84 + ML-KEM key derivation."""
from __future__ import annotations
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_hybrid_key(bb84_material: bytes, mlkem_secret: bytes) -> bytes:
    if not bb84_material or not mlkem_secret:
        raise ValueError("Both key-establishment contributions are required")
    salt = secrets.token_bytes(32)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"Quantum-Safe-Simulator-v1|AES-256-GCM").derive(bb84_material + mlkem_secret)
