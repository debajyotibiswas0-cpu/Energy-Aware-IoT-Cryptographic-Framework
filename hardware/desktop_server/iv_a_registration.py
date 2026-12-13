"""IV-A registration cryptographic helpers.

The binary AAD format is an implementation convention:
IV-A-REG-v1 || len(ID_i)||ID_i || len(ID_C)||ID_C ||
len(type)||type || direction || uint64_be(counter).

Registration nonces use the first 12 bytes of HMAC-SHA256.
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_DATA_SIZE = 256
MAX_AAD_SIZE = 184


def derive_registration_nonce(k_mac: bytes, domain: bytes, counter: int) -> bytes:
    if not isinstance(k_mac, bytes) or len(k_mac) != KEY_SIZE:
        raise ValueError("K_MAC must be exactly 32 bytes")
    if not isinstance(domain, bytes) or not domain or len(domain) > 64:
        raise ValueError("Invalid registration nonce domain")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 0 <= counter <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("Invalid registration counter")

    message = domain + struct.pack(">Q", counter)
    return hmac.new(k_mac, message, hashlib.sha256).digest()[:NONCE_SIZE]


def build_registration_aad(
    device_id: str,
    center_id: str,
    message_type: str,
    counter: int,
    direction: int,
) -> bytes:
    if not all(
        isinstance(x, str) and x and "\x00" not in x
        for x in (device_id, center_id, message_type)
    ):
        raise ValueError("Invalid registration identities or message type")

    try:
        device = device_id.encode("utf-8")
        center = center_id.encode("utf-8")
        msg_type = message_type.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Registration message type must be ASCII") from exc

    if len(device) > 64 or len(center) > 64 or len(msg_type) > 32:
        raise ValueError("Registration AAD field too long")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 0 <= counter <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("Invalid registration counter")
    if (
        not isinstance(direction, int)
        or isinstance(direction, bool)
        or direction not in (0, 1)
    ):
        raise ValueError("Invalid registration direction")

    return (
        b"IV-A-REG-v1"
        + bytes((len(device),)) + device
        + bytes((len(center),)) + center
        + bytes((len(msg_type),)) + msg_type
        + bytes((direction,))
        + struct.pack(">Q", counter)
    )


def registration_encrypt(k_aead: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    if (
        not isinstance(k_aead, bytes)
        or len(k_aead) != KEY_SIZE
        or not isinstance(nonce, bytes)
        or len(nonce) != NONCE_SIZE
        or not isinstance(aad, bytes)
        or not 0 < len(aad) <= MAX_AAD_SIZE
    ):
        raise ValueError("Invalid AEAD key, nonce, or AAD")
    if not isinstance(plaintext, bytes) or not 0 < len(plaintext) <= MAX_DATA_SIZE:
        raise ValueError("Invalid registration plaintext length")

    return ChaCha20Poly1305(k_aead).encrypt(nonce, plaintext, aad)


def registration_decrypt(k_aead: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    if (
        not isinstance(k_aead, bytes)
        or len(k_aead) != KEY_SIZE
        or not isinstance(nonce, bytes)
        or len(nonce) != NONCE_SIZE
        or not isinstance(aad, bytes)
        or not 0 < len(aad) <= MAX_AAD_SIZE
    ):
        raise ValueError("Invalid AEAD key, nonce, or AAD")
    if (
        not isinstance(ciphertext, bytes)
        or not TAG_SIZE < len(ciphertext) <= MAX_DATA_SIZE + TAG_SIZE
    ):
        raise ValueError("Invalid registration ciphertext")

    return ChaCha20Poly1305(k_aead).decrypt(nonce, ciphertext, aad)
