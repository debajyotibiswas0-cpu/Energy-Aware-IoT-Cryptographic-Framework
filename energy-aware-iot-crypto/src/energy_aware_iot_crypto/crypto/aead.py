"""ChaCha20-Poly1305 application-data protection.

IV-E: data encryption and nonce derivation use independent keys.
The nonce is reconstructed locally and is not transmitted.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

NONCE_LENGTH = 12
TAG_LENGTH = 16
KEY_LENGTH = 32

_NONCE_LABEL = b"EA-IOT-v1/ENC-NONCE/"
_AAD_LABEL = b"EA-IOT-v1/CHACHA20-AAD/"
DATA_DIRECTION = b"DEVICE_TO_CONTROLLER"


def _uint64(name: str, value: int) -> bytes:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value < (1 << 64)
    ):
        raise ValueError("{} must be a uint64".format(name))
    return value.to_bytes(8, "big")


def _identity(value: str, name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("{} must be non-empty".format(name))
    encoded = value.encode("utf-8")
    if len(encoded) >= (1 << 32):
        raise ValueError("{} is too long".format(name))
    return len(encoded).to_bytes(4, "big") + encoded


def _validate_keys(aead_key: bytes, nonce_key: bytes) -> None:
    if not isinstance(aead_key, bytes) or len(aead_key) != KEY_LENGTH:
        raise ValueError("aead_key must contain exactly 32 bytes")
    if not isinstance(nonce_key, bytes) or len(nonce_key) != KEY_LENGTH:
        raise ValueError("nonce_key must contain exactly 32 bytes")


def derive_packet_nonce(
    nonce_key: bytes,
    *,
    transcript_hash: bytes,
    device_id: str,
    sequence: int,
) -> bytes:
    """Derive the device-to-controller nonce from independent nonce key."""
    if not isinstance(nonce_key, bytes) or len(nonce_key) != KEY_LENGTH:
        raise ValueError("nonce_key must contain exactly 32 bytes")
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
        raise ValueError("transcript_hash must contain exactly 32 bytes")

    context = (
        transcript_hash
        + _identity(device_id, "device_id")
        + DATA_DIRECTION
        + _uint64("sequence", sequence)
    )
    return hmac.new(
        nonce_key, _NONCE_LABEL + context, hashlib.sha256
    ).digest()[:NONCE_LENGTH]


def packet_associated_data(
    *,
    device_id: str,
    session_id: str,
    transcript_hash: bytes,
    epoch: int,
    sequence: int,
    state_digest: bytes,
) -> bytes:
    """Encode session, direction, epoch and packet state as authenticated data."""
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
        raise ValueError("transcript_hash must contain exactly 32 bytes")
    if not isinstance(state_digest, bytes) or len(state_digest) != 32:
        raise ValueError("state_digest must contain exactly 32 bytes")

    return (
        _AAD_LABEL
        + _identity(device_id, "device_id")
        + _identity(session_id, "session_id")
        + transcript_hash
        + _uint64("epoch", epoch)
        + _uint64("sequence", sequence)
        + DATA_DIRECTION
        + state_digest
    )


def encrypt_packet(
    plaintext: bytes,
    aead_key: bytes,
    nonce_key: bytes,
    *,
    device_id: str,
    session_id: str,
    transcript_hash: bytes,
    epoch: int,
    sequence: int,
    state_digest: bytes,
) -> Tuple[bytes, bytes]:
    """Return ciphertext and tag; nonce is reconstructed by the receiver."""
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    _validate_keys(aead_key, nonce_key)

    nonce = derive_packet_nonce(
        nonce_key,
        transcript_hash=transcript_hash,
        device_id=device_id,
        sequence=sequence,
    )
    aad = packet_associated_data(
        device_id=device_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
        state_digest=state_digest,
    )
    sealed = ChaCha20Poly1305(aead_key).encrypt(nonce, plaintext, aad)
    return sealed[:-TAG_LENGTH], sealed[-TAG_LENGTH:]


def decrypt_packet(
    ciphertext: bytes,
    tag: bytes,
    aead_key: bytes,
    nonce_key: bytes,
    *,
    device_id: str,
    session_id: str,
    transcript_hash: bytes,
    epoch: int,
    sequence: int,
    state_digest: bytes,
) -> bytes:
    """Reconstruct the nonce, authenticate metadata, and decrypt the packet."""
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    if not isinstance(tag, bytes) or len(tag) != TAG_LENGTH:
        raise ValueError("tag must contain exactly 16 bytes")
    _validate_keys(aead_key, nonce_key)

    nonce = derive_packet_nonce(
        nonce_key,
        transcript_hash=transcript_hash,
        device_id=device_id,
        sequence=sequence,
    )
    aad = packet_associated_data(
        device_id=device_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
        state_digest=state_digest,
    )
    return ChaCha20Poly1305(aead_key).decrypt(
        nonce, ciphertext + tag, aad
    )
