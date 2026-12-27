"""IV-E authenticated partial-rekey wire protocol.

This module mirrors hardware/esp32_firmware/main/rekey_protocol.c
and rekey.c. It deliberately does not allocate persistent counters:
the caller must obtain the controller counter from the atomic
persistence transaction before constructing a response.
"""

import hashlib
import hmac
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MAGIC = b"PR"
VERSION = 2
MESSAGE_REQUEST = 1
MESSAGE_RESPONSE = 2

NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
MAX_ID_SIZE = 64
MAX_UINT64 = (1 << 64) - 1

LABEL_MAC_KEY = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/MAC-KEY"
LABEL_AEAD_KEY = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/AEAD-KEY"
LABEL_REQUEST_AAD = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/REQUEST-AAD"
LABEL_RESPONSE_AAD = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/RESPONSE-AAD"
LABEL_NEW_SEED = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/NEW-SEED"

DEVICE_NONCE_LABEL = b"PARTIAL-REKEY-D"
CONTROLLER_NONCE_LABEL = b"PARTIAL-REKEY-C"
SEED_SUFFIX = b"PARTIAL-REKEY"

DEVICE_DIRECTION = b"DEVICE_TO_CONTROLLER"
CONTROLLER_DIRECTION = b"CONTROLLER_TO_DEVICE"


class PartialRekeyProtocolError(Exception):
    """Malformed, stale, or unauthenticated IV-E protocol message."""


def _identity(device_id):
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    encoded = device_id.encode("utf-8")
    if not 1 <= len(encoded) <= MAX_ID_SIZE:
        raise ValueError("Device identity must contain 1 to 64 UTF-8 bytes")
    return encoded


def _u64(value):
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= MAX_UINT64
    ):
        raise ValueError("Counter must be an unsigned 64-bit integer")
    return struct.pack(">Q", value)


def _hkdf(ikm, salt, info):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_protocol_keys(k_m_i):
    """Derive distinct HMAC and AEAD keys directly from K_m_i."""
    if not isinstance(k_m_i, bytes) or len(k_m_i) != KEY_SIZE:
        raise ValueError("K_m_i must be exactly 32 bytes")

    zero_salt = bytes(32)
    return {
        "mac": _hkdf(k_m_i, zero_salt, LABEL_MAC_KEY),
        "aead": _hkdf(k_m_i, zero_salt, LABEL_AEAD_KEY),
    }



def _field(value):
    return struct.pack(">I", len(value)) + value


def _session_identity(device_id_bytes, t_sess):
    return (
        _field(device_id_bytes)
        + _field(t_sess.hex().encode("ascii"))
    )


def _derive_nonce(mac_key, t_sess, device_id_bytes, counter, label):
    if len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")

    message = (
        label
        + _session_identity(device_id_bytes, t_sess)
        + _u64(counter)
        + _field(t_sess)
    )
    return hmac.new(mac_key, message, hashlib.sha256).digest()[:NONCE_SIZE]


def _request_aad(device_id_bytes, device_counter, t_sess):
    return (
        LABEL_REQUEST_AAD
        + _session_identity(device_id_bytes, t_sess)
        + _u64(device_counter)
        + _field(t_sess)
        + DEVICE_DIRECTION
    )


def _response_aad(
    device_id_bytes, device_counter, controller_counter,
    nonce_device, nonce_controller, t_sess
):
    return (
        LABEL_RESPONSE_AAD
        + _session_identity(device_id_bytes, t_sess)
        + _u64(device_counter)
        + _u64(controller_counter)
        + _field(nonce_device)
        + _field(nonce_controller)
        + _field(t_sess)
        + CONTROLLER_DIRECTION
    )

def parse_request(k_m_i, t_sess, expected_device_id, frame):
    """Authenticate and decode the ESP32 PR/type-1 request frame."""
    identity = _identity(expected_device_id)

    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")
    if not isinstance(frame, bytes):
        raise ValueError("Request frame must be bytes")

    # Header + ID + device counter + device nonce +
    # encrypted(uint32 ID length + ID + counter + nonce) + tag.
    expected_length = 8 + len(identity) + 8 + 12 + (4 + len(identity) + 8 + 4 + 12) + 16
    if len(frame) != expected_length:
        raise PartialRekeyProtocolError("Invalid request frame length")

    if frame[:4] != MAGIC + bytes((VERSION, MESSAGE_REQUEST)):
        raise PartialRekeyProtocolError("Invalid request magic, version, or type")

    wire_id_length = struct.unpack(">I", frame[4:8])[0]
    if wire_id_length != len(identity):
        raise PartialRekeyProtocolError("Request identity length mismatch")

    offset = 8
    wire_identity = frame[offset:offset + wire_id_length]
    offset += wire_id_length
    if not hmac.compare_digest(wire_identity, identity):
        raise PartialRekeyProtocolError("Request device identity mismatch")

    device_counter = struct.unpack(">Q", frame[offset:offset + 8])[0]
    offset += 8
    nonce_device = frame[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    if device_counter == 0:
        raise PartialRekeyProtocolError("Zero device counter")

    ciphertext_and_tag = frame[offset:]
    keys = derive_protocol_keys(k_m_i)

    expected_nonce = _derive_nonce(
        keys["mac"], t_sess, identity, device_counter, DEVICE_NONCE_LABEL
    )
    if not hmac.compare_digest(nonce_device, expected_nonce):
        raise PartialRekeyProtocolError("Invalid device request nonce")

    aad = _request_aad(identity, device_counter, t_sess)

    try:
        plaintext = ChaCha20Poly1305(keys["aead"]).decrypt(
            nonce_device, ciphertext_and_tag, aad
        )
    except InvalidTag as exc:
        raise PartialRekeyProtocolError(
            "Partial-rekey request authentication failed"
        ) from exc

    expected_plaintext = (
        struct.pack(">I", len(identity))
        + identity
        + _u64(device_counter)
        + _field(nonce_device)
    )
    if not hmac.compare_digest(plaintext, expected_plaintext):
        raise PartialRekeyProtocolError("Request plaintext binding mismatch")

    return {
        "device_counter": device_counter,
        "nonce_device": nonce_device,
        "device_id_bytes": identity,
    }


def derive_new_seed(
    k_m_i, t_sess, nonce_device, nonce_controller,
    device_counter, controller_counter
):
    """Derive the replacement seed using the provisioned master key."""
    if not isinstance(k_m_i, bytes) or len(k_m_i) != KEY_SIZE:
        raise ValueError("K_m_i must be exactly 32 bytes")
    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")
    if len(nonce_device) != NONCE_SIZE or len(nonce_controller) != NONCE_SIZE:
        raise ValueError("Both protocol nonces must be 12 bytes")

    info = (
        LABEL_NEW_SEED
        + _field(nonce_device)
        + _field(nonce_controller)
        + _u64(device_counter)
        + _u64(controller_counter)
        + _field(t_sess)
        + SEED_SUFFIX
    )
    return _hkdf(k_m_i, t_sess, info)


def build_response(
    k_m_i, t_sess, device_id, device_counter,
    nonce_device, controller_counter
):
    """Build the exact ESP32 PR/type-2 response and replacement seed."""
    identity = _identity(device_id)

    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")
    if len(nonce_device) != NONCE_SIZE:
        raise ValueError("Device nonce must be exactly 12 bytes")

    if device_counter == 0 or controller_counter == 0:
        raise ValueError("Partial-rekey counters must be non-zero")

    keys = derive_protocol_keys(k_m_i)
    nonce_controller = _derive_nonce(
        keys["mac"], t_sess, identity,
        controller_counter, CONTROLLER_NONCE_LABEL
    )

    aad = _response_aad(
        identity, device_counter, controller_counter,
        nonce_device, nonce_controller, t_sess
    )
    plaintext = (
        _field(nonce_device)
        + _u64(controller_counter)
        + _field(nonce_controller)
    )

    encrypted = ChaCha20Poly1305(keys["aead"]).encrypt(
        nonce_controller, plaintext, aad
    )
    ciphertext = encrypted[:-TAG_SIZE]
    tag = encrypted[-TAG_SIZE:]

    # C response layout:
    # prefix | ID | device_ctr | controller_ctr |
    # nonce_device | nonce_controller | ciphertext(32) | tag(16)
    frame = (
        MAGIC
        + bytes((VERSION, MESSAGE_RESPONSE))
        + struct.pack(">I", len(identity))
        + identity
        + _u64(device_counter)
        + _u64(controller_counter)
        + nonce_device
        + nonce_controller
        + ciphertext
        + tag
    )

    expected_length = 104 + len(identity)
    if len(frame) != expected_length:
        raise PartialRekeyProtocolError("Internal response length mismatch")

    new_seed = derive_new_seed(
        k_m_i, t_sess, nonce_device, nonce_controller,
        device_counter, controller_counter
    )

    return frame, new_seed
