"""Canonical IV-A session transcript encoding."""

import hashlib
import struct

NONCE_SIZE = 12
PUBLIC_KEY_SIZE = 32
MAX_FIELD_SIZE = 256


def _length16(value: bytes) -> bytes:
    if not 0 < len(value) <= 64:
        raise ValueError("Identity length must be between 1 and 64 bytes")
    return struct.pack(">H", len(value)) + value


def _length32(value: bytes) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= MAX_FIELD_SIZE:
        raise ValueError("Invalid session ciphertext-body length")
    return struct.pack(">I", len(value)) + value


def build_session_transcript(
    device_id: str,
    center_id: str,
    device_session_counter: int,
    center_session_counter: int,
    device_nonce: bytes,
    center_nonce: bytes,
    device_public_key: bytes,
    center_public_key: bytes,
    request_ciphertext: bytes,
    response_ciphertext: bytes,
) -> bytes:
    """Encode T_hs fields in the manuscript's specified order.

    The ciphertext arguments exclude their 16-byte AEAD authentication tags.
    Length prefixes are an implementation convention for unambiguous encoding.
    """
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("Invalid device identity")
    if not isinstance(center_id, str) or not center_id:
        raise ValueError("Invalid center identity")

    for value, name in (
        (device_session_counter, "device session counter"),
        (center_session_counter, "center session counter"),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 1 <= value <= 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError(f"Invalid {name}")

    for value, name, expected in (
        (device_nonce, "device nonce", NONCE_SIZE),
        (center_nonce, "center nonce", NONCE_SIZE),
        (device_public_key, "device public key", PUBLIC_KEY_SIZE),
        (center_public_key, "center public key", PUBLIC_KEY_SIZE),
    ):
        if not isinstance(value, bytes) or len(value) != expected:
            raise ValueError(f"{name} must contain exactly {expected} bytes")

    device = device_id.encode("utf-8")
    center = center_id.encode("utf-8")

    def _simulation_field(value):
        return len(value).to_bytes(4, "big") + value

    return (
        b"EA-IOT-v1/HANDSHAKE-TRANSCRIPT/"
        + (_length16(device))
        + (_length16(center))
        + (struct.pack(">Q", device_session_counter))
        + (struct.pack(">Q", center_session_counter))
        + _simulation_field(device_nonce)
        + _simulation_field(center_nonce)
        + _simulation_field(device_public_key)
        + _simulation_field(center_public_key)
        + (_length32(request_ciphertext))
        + (_length32(response_ciphertext))
    )


def session_transcript_hash(*args, **kwargs) -> bytes:
    return hashlib.sha256(
        build_session_transcript(*args, **kwargs)
    ).digest()
