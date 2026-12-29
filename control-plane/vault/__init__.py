"""Control-plane BYOK Vault with AES-256-GCM envelope encryption."""

from control_plane.vault.crypto import (
    EnvelopeCiphertext,
    decode_kek,
    decrypt_secret,
    encrypt_secret,
    extract_last4,
    generate_kek,
    mask_secret,
)
from control_plane.vault.service import SUPPORTED_VAULT_PROVIDERS, VaultService

__all__ = [
    "EnvelopeCiphertext",
    "SUPPORTED_VAULT_PROVIDERS",
    "VaultService",
    "decode_kek",
    "decrypt_secret",
    "encrypt_secret",
    "extract_last4",
    "generate_kek",
    "mask_secret",
]
