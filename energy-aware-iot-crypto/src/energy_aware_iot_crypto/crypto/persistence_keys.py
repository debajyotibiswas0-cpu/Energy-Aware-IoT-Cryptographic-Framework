"""Stable, role-separated persistence keys for IV-F.

Persistence authentication keys are derived from the device-specific
master rekey key K_m,i, not from the replaceable bootstrap seed Seed_i.

The device, receiver, and generator use independent key domains. The
keys remain stable across a successful partial rekey within the same
authenticated session.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict


_HASH_LENGTH = 32
_LABEL = b"EA-IOT-v1/IV-F/PERSISTENCE/"


def _hkdf_sha256(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = _HASH_LENGTH,
) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    if not isinstance(ikm, bytes) or len(ikm) < 16:
        raise ValueError("master_rekey_key must contain at least 16 bytes")
    if not isinstance(salt, bytes):
        raise TypeError("salt must be bytes")
    if not isinstance(info, bytes) or not info:
        raise ValueError("info must be non-empty bytes")
    if (
        not isinstance(length, int)
        or isinstance(length, bool)
        or not 1 <= length <= 255 * _HASH_LENGTH
    ):
        raise ValueError("invalid HKDF output length")

    effective_salt = salt if salt else bytes(_HASH_LENGTH)
    pseudorandom_key = hmac.new(
        effective_salt,
        ikm,
        hashlib.sha256,
    ).digest()

    output = bytearray()
    previous = b""
    counter = 1

    while len(output) < length:
        previous = hmac.new(
            pseudorandom_key,
            previous + info + bytes([counter]),
            hashlib.sha256,
        ).digest()
        output.extend(previous)
        counter += 1

    return bytes(output[:length])


def derive_persistence_key(
    master_rekey_key: bytes,
    *,
    device_id: str,
    session_id: str,
    role: str,
    purpose: str,
    session_binding: bytes,
) -> bytes:
    """Derive one stable persistence key for a role and purpose.

    Args:
        master_rekey_key: Device-specific K_m,i from IV-A.
        device_id: Authenticated device identity.
        session_id: Established session identifier.
        role: A role label, such as ``device``, ``receiver``, or
            ``generator``.
        purpose: A key-purpose label, such as ``checkpoint-auth``.
        session_binding: T_sess.

    Returns:
        A 32-byte persistence authentication key.
    """
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be a non-empty string")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be a non-empty string")
    if not isinstance(role, str) or not role:
        raise ValueError("role must be a non-empty string")
    if not isinstance(purpose, str) or not purpose:
        raise ValueError("purpose must be a non-empty string")
    if (
        not isinstance(session_binding, bytes)
        or len(session_binding) != _HASH_LENGTH
    ):
        raise ValueError("session_binding must be exactly 32 bytes")

    fields = (
        device_id.encode("utf-8"),
        session_id.encode("utf-8"),
        role.encode("ascii"),
        purpose.encode("ascii"),
    )

    context = bytearray(_LABEL)
    for field in fields:
        context.extend(len(field).to_bytes(4, "big"))
        context.extend(field)
    context.extend(session_binding)

    return _hkdf_sha256(
        master_rekey_key,
        salt=session_binding,
        info=bytes(context),
    )


def derive_persistence_key_set(
    master_rekey_key: bytes,
    *,
    device_id: str,
    session_id: str,
    session_binding: bytes,
) -> Dict[str, bytes]:
    """Derive independent persistence keys for all three state owners."""
    return {
        "device_checkpoint": derive_persistence_key(
            master_rekey_key,
            device_id=device_id,
            session_id=session_id,
            role="device",
            purpose="checkpoint-auth",
            session_binding=session_binding,
        ),
        "receiver_checkpoint": derive_persistence_key(
            master_rekey_key,
            device_id=device_id,
            session_id=session_id,
            role="receiver",
            purpose="checkpoint-auth",
            session_binding=session_binding,
        ),
        "generator_checkpoint": derive_persistence_key(
            master_rekey_key,
            device_id=device_id,
            session_id=session_id,
            role="generator",
            purpose="checkpoint-auth",
            session_binding=session_binding,
        ),
    }
