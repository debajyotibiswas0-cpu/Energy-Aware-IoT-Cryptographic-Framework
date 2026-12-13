"""Authenticated ACK protection using its dedicated ACK AEAD key."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_LENGTH = 32
NONCE_LENGTH = 12
TAG_LENGTH = 16

_NONCE_LABEL = b"EA-IOT-v1/ACK-NONCE/"
_AAD_LABEL = b"EA-IOT-v1/ACK-AAD/"
ACK_DIRECTION = b"CONTROLLER_TO_DEVICE"
_ALLOWED_STATUSES = ("accepted", "rejected")


def _uint64(name, value):
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value < (1 << 64)
    ):
        raise ValueError("{} must be a uint64".format(name))
    return value.to_bytes(8, "big")


def _identity(value, name):
    if not isinstance(value, str) or not value:
        raise ValueError("{} must be non-empty".format(name))
    encoded = value.encode("utf-8")
    if len(encoded) >= (1 << 32):
        raise ValueError("{} is too long".format(name))
    return len(encoded).to_bytes(4, "big") + encoded


def _validate(
    ack_aead_key, nonce_key, device_id, session_id,
    transcript_hash, epoch, sequence, state_digest
):
    if not isinstance(ack_aead_key, bytes) or len(ack_aead_key) != KEY_LENGTH:
        raise ValueError("ack_aead_key must contain exactly 32 bytes")
    if not isinstance(nonce_key, bytes) or len(nonce_key) != KEY_LENGTH:
        raise ValueError("nonce_key must contain exactly 32 bytes")
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
        raise ValueError("transcript_hash must contain exactly 32 bytes")
    if not isinstance(state_digest, bytes) or len(state_digest) != 32:
        raise ValueError("state_digest must contain exactly 32 bytes")
    _identity(device_id, "device_id")
    _identity(session_id, "session_id")
    _uint64("epoch", epoch)
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 1 <= sequence < (1 << 64):
        raise ValueError("sequence must be a positive uint64")


def _ack_nonce(
    nonce_key, *, device_id, transcript_hash, epoch, sequence
):
    context = (
        transcript_hash
        + _identity(device_id, "device_id")
        + ACK_DIRECTION
        + _uint64("epoch", epoch)
        + _uint64("sequence", sequence)
    )
    return hmac.new(
        nonce_key, _NONCE_LABEL + context, hashlib.sha256
    ).digest()[:NONCE_LENGTH]


def _ack_aad(
    *, device_id, session_id, transcript_hash,
    epoch, sequence, state_digest
):
    return (
        _AAD_LABEL
        + _identity(device_id, "device_id")
        + _identity(session_id, "session_id")
        + transcript_hash
        + _uint64("epoch", epoch)
        + _uint64("sequence", sequence)
        + ACK_DIRECTION
        + state_digest
    )


def encrypt_ack(
    status,
    ack_aead_key,
    nonce_key,
    *,
    device_id,
    session_id,
    transcript_hash,
    epoch,
    sequence,
    state_digest,
):
    """Return ACK ciphertext and tag; ACK nonce is not transmitted."""
    if status not in _ALLOWED_STATUSES:
        raise ValueError("unsupported ACK status")
    _validate(
        ack_aead_key, nonce_key, device_id, session_id,
        transcript_hash, epoch, sequence, state_digest
    )
    nonce = _ack_nonce(
        nonce_key,
        device_id=device_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
    )
    aad = _ack_aad(
        device_id=device_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
        state_digest=state_digest,
    )
    sealed = ChaCha20Poly1305(ack_aead_key).encrypt(
        nonce, status.encode("ascii"), aad
    )
    return sealed[:-TAG_LENGTH], sealed[-TAG_LENGTH:]


def decrypt_ack(
    ciphertext,
    tag,
    ack_aead_key,
    nonce_key,
    *,
    device_id,
    session_id,
    transcript_hash,
    epoch,
    sequence,
    state_digest,
):
    """Reconstruct the ACK nonce, authenticate it, and recover its status."""
    if not isinstance(ciphertext, bytes):
        raise TypeError("ACK ciphertext must be bytes")
    if not isinstance(tag, bytes) or len(tag) != TAG_LENGTH:
        raise ValueError("ACK tag must contain exactly 16 bytes")
    _validate(
        ack_aead_key, nonce_key, device_id, session_id,
        transcript_hash, epoch, sequence, state_digest
    )
    nonce = _ack_nonce(
        nonce_key,
        device_id=device_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
    )
    aad = _ack_aad(
        device_id=device_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
        epoch=epoch,
        sequence=sequence,
        state_digest=state_digest,
    )
    plaintext = ChaCha20Poly1305(ack_aead_key).decrypt(
        nonce, ciphertext + tag, aad
    )
    try:
        status = plaintext.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("invalid ACK status encoding")
    if status not in _ALLOWED_STATUSES:
        raise ValueError("unsupported authenticated ACK status")
    return status
