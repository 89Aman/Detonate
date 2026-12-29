"""AES-256-GCM envelope encryption primitives for BYOK API key vault."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_BYTES = 32
_NONCE_BYTES = 12


@dataclass(frozen=True)
class EnvelopeCiphertext:
    """Envelope-encrypted secret payload."""

    wrapped_dek: str
    nonce: str
    ciphertext: str
    last4: str


def generate_kek() -> str:
    """Generate a random base64-encoded 32-byte AES-256 Key Encryption Key (KEK)."""
    return base64.b64encode(os.urandom(_KEY_BYTES)).decode("ascii")


def decode_kek(kek_b64: str) -> bytes:
    """Decode and validate a base64-encoded 32-byte KEK."""
    cleaned = kek_b64.strip()
    if not cleaned:
        raise ValueError("BYOK master KEK is empty.")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 encoding for BYOK master KEK.") from exc
    if len(raw) != _KEY_BYTES:
        raise ValueError(f"BYOK master KEK must decode to {_KEY_BYTES} bytes, got {len(raw)}.")
    return raw


def extract_last4(secret: str) -> str:
    """Return the last 4 characters of a secret (or masked if shorter)."""
    cleaned = secret.strip()
    if len(cleaned) < 4:
        return "*" * len(cleaned)
    return cleaned[-4:]


def mask_secret(secret: str) -> str:
    """Return a display-safe masked representation showing only the last 4 characters."""
    return f"••••{extract_last4(secret)}"


def encrypt_secret(
    plaintext: str,
    kek_b64: str,
    *,
    aad: bytes = b"",
) -> EnvelopeCiphertext:
    """Encrypt a plaintext API key using a random 32-byte DEK wrapped by the master KEK."""
    cleaned = plaintext.strip()
    if not cleaned:
        raise ValueError("Cannot encrypt an empty secret.")

    kek = decode_kek(kek_b64)
    dek = os.urandom(_KEY_BYTES)
    data_nonce = os.urandom(_NONCE_BYTES)
    wrap_nonce = os.urandom(_NONCE_BYTES)

    data_ct = AESGCM(dek).encrypt(data_nonce, cleaned.encode("utf-8"), aad)
    wrapped_dek_ct = AESGCM(kek).encrypt(wrap_nonce, dek, aad)

    return EnvelopeCiphertext(
        wrapped_dek=base64.b64encode(wrap_nonce + wrapped_dek_ct).decode("ascii"),
        nonce=base64.b64encode(data_nonce).decode("ascii"),
        ciphertext=base64.b64encode(data_ct).decode("ascii"),
        last4=extract_last4(cleaned),
    )


def decrypt_secret(
    *,
    wrapped_dek_b64: str,
    nonce_b64: str,
    ciphertext_b64: str,
    kek_b64: str,
    aad: bytes = b"",
) -> str:
    """Unwrap DEK with KEK and decrypt the plaintext API key."""
    kek = decode_kek(kek_b64)
    raw_wrapped = base64.b64decode(wrapped_dek_b64, validate=True)
    if len(raw_wrapped) <= _NONCE_BYTES:
        raise ValueError("Malformed wrapped DEK payload.")

    wrap_nonce = raw_wrapped[:_NONCE_BYTES]
    wrapped_dek_ct = raw_wrapped[_NONCE_BYTES:]
    dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek_ct, aad)

    data_nonce = base64.b64decode(nonce_b64, validate=True)
    data_ct = base64.b64decode(ciphertext_b64, validate=True)
    plaintext_bytes = AESGCM(dek).decrypt(data_nonce, data_ct, aad)
    return plaintext_bytes.decode("utf-8")
