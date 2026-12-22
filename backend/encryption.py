"""Authenticated message encryption helpers."""
from __future__ import annotations
import base64
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_message(key: bytes, message: str, associated_data: bytes) -> dict:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, message.encode("utf-8"), associated_data)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_message(key: bytes, payload: dict, associated_data: bytes) -> str:
    nonce = base64.b64decode(payload["nonce"], validate=True)
    ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data).decode("utf-8")
