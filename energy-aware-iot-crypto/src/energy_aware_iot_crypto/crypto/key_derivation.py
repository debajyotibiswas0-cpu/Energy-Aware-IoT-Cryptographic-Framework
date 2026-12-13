"""Domain-separated operational key derivation for EA-IoT.

Implements HKDF-SHA256 (RFC 5869) and derives independent application
and ACK AEAD keys and their corresponding nonce keys.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict


HASH_LENGTH = 32
AEAD_KEY_LENGTH = 32
NONCE_KEY_LENGTH = 32
WHITENING_KEY_LENGTH = 32
DECISION_KEY_LENGTH = 32

_LABEL_PREFIX = b"EA-IOT-v1/KEY-DERIVATION/"


def hkdf_sha256(
    ikm: bytes,
    *,
    salt: bytes = b"",
    info: bytes,
    length: int = HASH_LENGTH,
) -> bytes:
    """Derive key material using HKDF-SHA256 (RFC 5869)."""
    if not isinstance(ikm, bytes) or not ikm:
        raise ValueError("ikm must be non-empty bytes")
    if not isinstance(salt, bytes):
        raise TypeError("salt must be bytes")
    if not isinstance(info, bytes):
        raise TypeError("info must be bytes")
    if (
        not isinstance(length, int)
        or isinstance(length, bool)
        or not 1 <= length <= 255 * HASH_LENGTH
    ):
        raise ValueError("length is outside the HKDF-SHA256 limit")

    actual_salt = salt if salt else bytes(HASH_LENGTH)
    pseudorandom_key = hmac.new(
        actual_salt, ikm, hashlib.sha256
    ).digest()

    output = bytearray()
    previous_block = b""
    counter = 1

    while len(output) < length:
        previous_block = hmac.new(
            pseudorandom_key,
            previous_block + info + bytes((counter,)),
            hashlib.sha256,
        ).digest()
        output.extend(previous_block)
        counter += 1

    return bytes(output[:length])



def derive_rekey_material(
    old_shared_secret: bytes,
    *,
    transaction_nonce: bytes,
    rekey_counter: int,
    device_id: str,
    session_id: str,
    transcript_hash: bytes,
) -> Dict[str, bytes]:
    """Derive independent replacement-root and transaction-confirmation keys."""
    if not isinstance(old_shared_secret, bytes) or len(old_shared_secret) < 16:
        raise ValueError("old_shared_secret must contain at least 16 bytes")
    if not isinstance(transaction_nonce, bytes) or len(transaction_nonce) != 12:
        raise ValueError("transaction_nonce must be exactly 12 bytes")
    if (
        not isinstance(rekey_counter, int)
        or isinstance(rekey_counter, bool)
        or not 0 <= rekey_counter < (1 << 64)
    ):
        raise ValueError("rekey_counter must be a uint64")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != HASH_LENGTH:
        raise ValueError("transcript_hash must be exactly 32 bytes")

    device = device_id.encode("utf-8")
    session = session_id.encode("utf-8")
    context = (
        len(device).to_bytes(4, "big") + device
        + len(session).to_bytes(4, "big") + session
        + rekey_counter.to_bytes(8, "big")
        + transaction_nonce
        + transcript_hash
    )

    salt = hashlib.sha256(
        b"EA-IOT-v1/ROOT-REKEY/EXTRACT/" + context
    ).digest()

    def derive(purpose: bytes) -> bytes:
        return hkdf_sha256(
            old_shared_secret,
            salt=salt,
            info=b"EA-IOT-v1/ROOT-REKEY/" + purpose + b"/" + context,
            length=HASH_LENGTH,
        )

    return {
        "new_shared_secret": derive(b"NEW-SHARED-SECRET"),
        "new_authentication_key": derive(b"NEW-AUTHENTICATION-KEY"),
        "confirmation_key": derive(b"TRANSACTION-CONFIRMATION"),
    }


def derive_operational_keys(
    epoch_key_material: bytes,
    *,
    device_id: str,
    session_id: str,
    epoch: int,
    transcript_hash: bytes,
) -> Dict[str, bytes]:
    """Derive context-bound application and ACK operational keys.

    The canonical HKDF context binds the device, session, epoch, and
    session transcript. Distinct purpose labels separate application
    protection from ACK protection.
    """
    if not isinstance(epoch_key_material, bytes) or not epoch_key_material:
        raise ValueError("epoch_key_material must be non-empty bytes")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")
    if (
        not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not 0 <= epoch < (1 << 64)
    ):
        raise ValueError("epoch must be a uint64")
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != HASH_LENGTH:
        raise ValueError("transcript_hash must be exactly 32 bytes")

    device = device_id.encode("utf-8")
    session = session_id.encode("utf-8")
    context = (
        len(device).to_bytes(4, "big") + device
        + len(session).to_bytes(4, "big") + session
        + epoch.to_bytes(8, "big")
        + transcript_hash
    )

    def derive(label: bytes) -> bytes:
        return hkdf_sha256(
            epoch_key_material,
            info=_LABEL_PREFIX + b"OPERATIONAL/" + context + b"/" + label,
            length=HASH_LENGTH,
        )

    return {
        "aead_key": derive(b"APPLICATION-AEAD"),
        "enc_nonce_key": derive(b"APPLICATION-ENC-NONCE"),
        "ack_aead_key": derive(b"ACK-AEAD"),
        "ack_nonce_key": derive(b"ACK-NONCE"),
    }
