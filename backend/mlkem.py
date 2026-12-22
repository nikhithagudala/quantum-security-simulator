"""ML-KEM-768 wrapper using the current pqcrypto KEM API (no toy fallback)."""
from __future__ import annotations
import hmac


def encapsulate_mlkem768() -> tuple[bytes, bytes]:
    try:
        from pqcrypto.kem.ml_kem_768 import keygen, encaps, decaps
    except ImportError as exc:
        raise RuntimeError(
            "ML-KEM-768 dependency is unavailable. Install backend requirements with pip install -r backend/requirements.txt."
        ) from exc
    public_key, secret_key = keygen()
    ciphertext, sender_shared_secret = encaps(public_key)
    receiver_shared_secret = decaps(secret_key, ciphertext)
    if not hmac.compare_digest(sender_shared_secret, receiver_shared_secret):
        raise RuntimeError("ML-KEM shared-secret verification failed")
    return ciphertext, sender_shared_secret
