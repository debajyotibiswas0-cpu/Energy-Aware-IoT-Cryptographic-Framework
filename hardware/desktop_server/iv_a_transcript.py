"""Canonical byte encoding for the IV-A X25519 handshake."""

import hashlib
import struct

DOMAIN = b"IV-A-X25519-HANDSHAKE-v1"
MAX_SAFE_JSON_INTEGER = 9007199254740991


def build_transcript(
    device_id: str,
    boot_counter: int,
    tx_sequence: int,
    client_nonce: bytes,
    server_nonce: bytes,
    client_public_key: bytes,
    server_public_key: bytes,
) -> bytes:
    device = device_id.encode("utf-8")

    if not device or len(device) > 64:
        raise ValueError("Invalid device ID length")

    for value, name in (
        (boot_counter, "boot counter"),
        (tx_sequence, "TX sequence"),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value <= MAX_SAFE_JSON_INTEGER
        ):
            raise ValueError(f"Invalid {name}")

    for name, value in (
        ("client nonce", client_nonce),
        ("server nonce", server_nonce),
        ("client public key", client_public_key),
        ("server public key", server_public_key),
    ):
        if not isinstance(value, bytes) or len(value) != 32:
            raise ValueError(f"{name} must contain exactly 32 bytes")

    return (
        DOMAIN
        + struct.pack(">H", len(device))
        + device
        + struct.pack(">Q", boot_counter)
        + struct.pack(">Q", tx_sequence)
        + client_nonce
        + server_nonce
        + client_public_key
        + server_public_key
    )


def transcript_hash(*args, **kwargs) -> bytes:
    return hashlib.sha256(
        build_transcript(*args, **kwargs)
    ).digest()


if __name__ == "__main__":
    values = (
        "DEVICE_01",
        7,
        1024,
        bytes(range(32)),
        bytes(range(32, 64)),
        bytes(range(64, 96)),
        bytes(range(96, 128)),
    )

    encoded = build_transcript(*values)
    digest = transcript_hash(*values)

    assert len(digest) == 32
    assert digest == hashlib.sha256(encoded).digest()

    changed = list(values)
    changed[1] += 1
    assert transcript_hash(*changed) != digest

    print("PASS: deterministic transcript encoding")
    print("PASS: SHA-256 transcript hash")
    print("PASS: boot-counter modification changes transcript hash")
    print("Transcript bytes:", len(encoded))
    print("Transcript SHA-256:", digest.hex())
