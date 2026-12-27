"""IV-D: HKDF-based session-key derivation and forward evolution."""

import hashlib
import hmac

HASH_LENGTH = 32
MAX_EPOCH = (1 << 64) - 1


def _require_bytes(name, value):
    if not isinstance(value, bytes) or not value:
        raise ValueError("{} must be non-empty bytes".format(name))


def _encode_field(value):
    _require_bytes("field", value)
    return len(value).to_bytes(4, "big") + value


def _encode_epoch(epoch):
    if (not isinstance(epoch, int) or isinstance(epoch, bool)
            or not 0 <= epoch <= MAX_EPOCH):
        raise ValueError("epoch must be uint64")
    return epoch.to_bytes(8, "big")


def hkdf_sha256(ikm, salt, info, length=HASH_LENGTH):
    """RFC 5869 HKDF-SHA256."""
    _require_bytes("ikm", ikm)
    _require_bytes("salt", salt)

    if not isinstance(info, bytes):
        raise TypeError("info must be bytes")
    if not 1 <= length <= 255 * HASH_LENGTH:
        raise ValueError("invalid HKDF output length")

    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = bytearray()
    previous = b""
    counter = 1

    while len(output) < length:
        previous = hmac.new(
            prk, previous + info + bytes([counter]), hashlib.sha256
        ).digest()
        output.extend(previous)
        counter += 1

    return bytes(output[:length])


def derive_initial_session_key(
    shared_secret_z,
    temporary_material_0,
    session_binding,
    device_id,
    controller_id,
):
    """Derive Ks(0) using Z, K_temp(0), T_sess and epoch zero."""
    _require_bytes("shared_secret_z", shared_secret_z)
    _require_bytes("temporary_material_0", temporary_material_0)
    _require_bytes("session_binding", session_binding)

    info = (
        _encode_field(device_id.encode("utf-8"))
        + _encode_field(controller_id.encode("utf-8"))
        + _encode_epoch(0)
        + b"SESSION-KEY"
    )

    return hkdf_sha256(
        shared_secret_z + temporary_material_0,
        session_binding,
        info,
    )


def derive_partial_rekey_session_key(
    new_seed,
    temporary_material_0,
    session_binding,
    device_id,
    controller_id,
):
    """Derive the epoch-zero session key after authenticated IV-E partial rekey."""
    _require_bytes("new_seed", new_seed)
    _require_bytes("temporary_material_0", temporary_material_0)
    _require_bytes("session_binding", session_binding)

    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be a non-empty string")
    if not isinstance(controller_id, str) or not controller_id:
        raise ValueError("controller_id must be a non-empty string")

    info = (
        b"IV-A/"
        + device_id.encode("utf-8")
        + b"/"
        + controller_id.encode("utf-8")
        + b"/"
        + _encode_epoch(0)
        + b"/PARTIAL-REKEY-SESSION-KEY"
    )

    return hkdf_sha256(
        new_seed + temporary_material_0,
        session_binding,
        info,
    )


def evolve_session_key(
    previous_session_key,
    temporary_material,
    session_binding,
    next_epoch,
):
    """Derive Ks(t+1) using the manuscript's forward-evolution equation."""
    _require_bytes("previous_session_key", previous_session_key)
    _require_bytes("temporary_material", temporary_material)
    _require_bytes("session_binding", session_binding)

    if len(previous_session_key) != HASH_LENGTH:
        raise ValueError("session key must be 32 bytes")

    info = _encode_epoch(next_epoch) + b"KEY-UPDATE"

    return hkdf_sha256(
        previous_session_key + temporary_material,
        session_binding,
        info,
    )
