"""IV-A master-key separation using HKDF-SHA256.

Derivation convention shared with the ESP32 implementation:
    K_MAC   = HKDF-SHA256(K_m, salt=None, info=ID_i || MASTER-MAC)
    K_AEAD  = HKDF-SHA256(K_m, salt=None, info=ID_i || MASTER-AEAD)
    K_REKEY = HKDF-SHA256(K_m, salt=None, info=ID_i || MASTER-REKEY)
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32


def _derive(master_key: bytes, device_id: str, label: bytes) -> bytes:
    if not isinstance(master_key, bytes) or len(master_key) != KEY_SIZE:
        raise ValueError("Master key must be exactly 32 bytes")

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
    ):
        raise ValueError("Invalid device ID")

    device_id_bytes = device_id.encode("utf-8")

    if not 1 <= len(device_id_bytes) <= 64:
        raise ValueError("Device ID must contain 1 to 64 UTF-8 bytes")

    info = device_id_bytes + label

    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=info,
    ).derive(master_key)


def derive_master_keys(master_key: bytes, device_id: str) -> dict:
    """Derive independent MAC, AEAD, and rekey master subkeys."""
    return {
        "k_mac": _derive(master_key, device_id, b"MASTER-MAC"),
        "k_aead": _derive(master_key, device_id, b"MASTER-AEAD"),
        "k_rekey": _derive(master_key, device_id, b"MASTER-REKEY"),
    }


def clear_master_keys(keys: dict) -> None:
    """Best-effort clearing of mutable key buffers."""
    if not isinstance(keys, dict):
        return

    for value in keys.values():
        if isinstance(value, bytearray):
            for index in range(len(value)):
                value[index] = 0
