"""IV-F: Authenticated two-message partial-rekey protocol.

K_m,i is the dedicated long-term master rekey key obtained during
authenticated bootstrap. Independent MAC and AEAD subkeys are derived
from it using distinct HKDF labels.

The device and controller each maintain their own persistent partial-rekey
counter. Counters must be allocated/accepted by the persistent store outside
this module; this module never rolls a counter back.

Encoding:
- uint64 values: eight-byte big-endian
- variable-length fields: four-byte big-endian length prefix
- nonce: 96-bit HMAC-SHA256 truncation
- AEAD: ChaCha20-Poly1305
- KDF: HKDF-SHA256
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from energy_aware_iot_crypto.crypto.key_derivation import hkdf_sha256


_HASH_LEN = 32
_KEY_LEN = 32
_NONCE_LEN = 12
_MAX_UINT64 = (1 << 64) - 1

_LABEL_MAC_KEY = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/MAC-KEY"
_LABEL_AEAD_KEY = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/AEAD-KEY"
_LABEL_DEVICE_NONCE = b"PARTIAL-REKEY-D"
_LABEL_CONTROLLER_NONCE = b"PARTIAL-REKEY-C"
_LABEL_NEW_SEED = b"EA-IOT-v1/IV-F/PARTIAL-REKEY/NEW-SEED"


class PartialRekeyError(Exception):
    """Base class for partial-rekey protocol failures."""


class PartialRekeyAuthenticationError(PartialRekeyError):
    """Raised when a partial-rekey message fails authentication."""


def _require_bytes(name: str, value: bytes, length=None) -> None:
    if not isinstance(value, bytes) or not value:
        raise ValueError("{} must be non-empty bytes".format(name))
    if length is not None and len(value) != length:
        raise ValueError(
            "{} must contain exactly {} bytes".format(name, length)
        )


def _uint64(name: str, value: int) -> bytes:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= _MAX_UINT64
    ):
        raise ValueError("{} must be uint64".format(name))
    return value.to_bytes(8, "big")


def _field(value: bytes) -> bytes:
    _require_bytes("field", value)
    return len(value).to_bytes(4, "big") + value


def _identity(device_id: str, session_id: str) -> bytes:
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")
    return (
        _field(device_id.encode("utf-8"))
        + _field(session_id.encode("utf-8"))
    )


@dataclass(frozen=True)
class PartialRekeyRequest:
    device_id: str
    session_id: str
    device_counter: int
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class PartialRekeyResponse:
    device_id: str
    session_id: str
    device_counter: int
    controller_counter: int
    device_nonce: bytes
    controller_nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class PartialRekeyResult:
    new_seed: bytes
    device_counter: int
    controller_counter: int
    device_nonce: bytes
    controller_nonce: bytes


def derive_partial_rekey_keys(master_rekey_key: bytes) -> dict:
    """Derive independent MAC and AEAD keys from K_m,i."""
    _require_bytes("master_rekey_key", master_rekey_key, _KEY_LEN)

    return {
        "mac": hkdf_sha256(
            master_rekey_key,
            salt=bytes(_HASH_LEN),
            info=_LABEL_MAC_KEY,
            length=_KEY_LEN,
        ),
        "aead": hkdf_sha256(
            master_rekey_key,
            salt=bytes(_HASH_LEN),
            info=_LABEL_AEAD_KEY,
            length=_KEY_LEN,
        ),
    }


def _derive_nonce(
    mac_key: bytes,
    *,
    label: bytes,
    device_id: str,
    session_id: str,
    counter: int,
    session_binding: bytes,
) -> bytes:
    message = (
        label
        + _identity(device_id, session_id)
        + _uint64("counter", counter)
        + _field(session_binding)
    )
    return hmac.new(mac_key, message, hashlib.sha256).digest()[:_NONCE_LEN]


def _request_aad(
    *,
    device_id: str,
    session_id: str,
    device_counter: int,
    session_binding: bytes,
) -> bytes:
    return (
        b"EA-IOT-v1/IV-F/PARTIAL-REKEY/REQUEST-AAD"
        + _identity(device_id, session_id)
        + _uint64("device_counter", device_counter)
        + _field(session_binding)
        + b"DEVICE_TO_CONTROLLER"
    )


def _response_aad(
    *,
    device_id: str,
    session_id: str,
    device_counter: int,
    controller_counter: int,
    device_nonce: bytes,
    controller_nonce: bytes,
    session_binding: bytes,
) -> bytes:
    return (
        b"EA-IOT-v1/IV-F/PARTIAL-REKEY/RESPONSE-AAD"
        + _identity(device_id, session_id)
        + _uint64("device_counter", device_counter)
        + _uint64("controller_counter", controller_counter)
        + _field(device_nonce)
        + _field(controller_nonce)
        + _field(session_binding)
        + b"CONTROLLER_TO_DEVICE"
    )


def create_partial_rekey_request(
    *,
    master_rekey_key: bytes,
    session_binding: bytes,
    device_id: str,
    session_id: str,
    device_counter: int,
) -> PartialRekeyRequest:
    """Create M_d3 after the caller persistently allocates device_counter."""
    _require_bytes("master_rekey_key", master_rekey_key, _KEY_LEN)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _uint64("device_counter", device_counter)
    if device_counter == 0:
        raise ValueError("device_counter must be non-zero")

    keys = derive_partial_rekey_keys(master_rekey_key)

    nonce = _derive_nonce(
        keys["mac"],
        label=_LABEL_DEVICE_NONCE,
        device_id=device_id,
        session_id=session_id,
        counter=device_counter,
        session_binding=session_binding,
    )

    aad = _request_aad(
        device_id=device_id,
        session_id=session_id,
        device_counter=device_counter,
        session_binding=session_binding,
    )

    plaintext = (
        _field(device_id.encode("utf-8"))
        + _uint64("device_counter", device_counter)
        + _field(nonce)
    )

    ciphertext = ChaCha20Poly1305(keys["aead"]).encrypt(
        nonce, plaintext, aad
    )

    return PartialRekeyRequest(
        device_id=device_id,
        session_id=session_id,
        device_counter=device_counter,
        nonce=nonce,
        ciphertext=ciphertext,
    )



def authenticate_partial_rekey_request(
    *,
    request: PartialRekeyRequest,
    master_rekey_key: bytes,
    session_binding: bytes,
    expected_device_id: str,
    expected_session_id: str,
) -> None:
    """Authenticate M_d3 without allocating or consuming a controller counter."""
    if not isinstance(request, PartialRekeyRequest):
        raise TypeError("request must be PartialRekeyRequest")

    if request.device_id != expected_device_id:
        raise PartialRekeyAuthenticationError("device identity mismatch")
    if request.session_id != expected_session_id:
        raise PartialRekeyAuthenticationError("session identity mismatch")

    _require_bytes("master_rekey_key", master_rekey_key, _KEY_LEN)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _uint64("device_counter", request.device_counter)

    if request.device_counter == 0:
        raise PartialRekeyAuthenticationError("zero device counter")

    keys = derive_partial_rekey_keys(master_rekey_key)

    expected_nonce = _derive_nonce(
        keys["mac"],
        label=_LABEL_DEVICE_NONCE,
        device_id=request.device_id,
        session_id=request.session_id,
        counter=request.device_counter,
        session_binding=session_binding,
    )
    if not hmac.compare_digest(expected_nonce, request.nonce):
        raise PartialRekeyAuthenticationError("request nonce mismatch")

    aad = _request_aad(
        device_id=request.device_id,
        session_id=request.session_id,
        device_counter=request.device_counter,
        session_binding=session_binding,
    )

    try:
        plaintext = ChaCha20Poly1305(keys["aead"]).decrypt(
            request.nonce, request.ciphertext, aad
        )
    except InvalidTag as exc:
        raise PartialRekeyAuthenticationError(
            "partial-rekey request authentication failed"
        ) from exc

    expected_plaintext = (
        _field(request.device_id.encode("utf-8"))
        + _uint64("device_counter", request.device_counter)
        + _field(request.nonce)
    )
    if not hmac.compare_digest(plaintext, expected_plaintext):
        raise PartialRekeyAuthenticationError(
            "partial-rekey request content mismatch"
        )


def accept_partial_rekey_request(
    *,
    request: PartialRekeyRequest,
    master_rekey_key: bytes,
    session_binding: bytes,
    expected_device_id: str,
    expected_session_id: str,
    controller_counter: int,
) -> PartialRekeyResponse:
    """Authenticate M_d3 and create M_s3.

    The caller must first authenticate the request and then persistently
    accept its device counter. controller_counter must be allocated
    persistently before calling this function.
    """
    if not isinstance(request, PartialRekeyRequest):
        raise TypeError("request must be PartialRekeyRequest")

    if request.device_id != expected_device_id:
        raise PartialRekeyAuthenticationError("device identity mismatch")
    if request.session_id != expected_session_id:
        raise PartialRekeyAuthenticationError("session identity mismatch")

    _require_bytes("master_rekey_key", master_rekey_key, _KEY_LEN)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _uint64("device_counter", request.device_counter)
    _uint64("controller_counter", controller_counter)

    if request.device_counter == 0 or controller_counter == 0:
        raise ValueError("partial-rekey counters must be non-zero")

    keys = derive_partial_rekey_keys(master_rekey_key)

    expected_nonce = _derive_nonce(
        keys["mac"],
        label=_LABEL_DEVICE_NONCE,
        device_id=request.device_id,
        session_id=request.session_id,
        counter=request.device_counter,
        session_binding=session_binding,
    )
    if not hmac.compare_digest(expected_nonce, request.nonce):
        raise PartialRekeyAuthenticationError("request nonce mismatch")

    aad = _request_aad(
        device_id=request.device_id,
        session_id=request.session_id,
        device_counter=request.device_counter,
        session_binding=session_binding,
    )

    try:
        plaintext = ChaCha20Poly1305(keys["aead"]).decrypt(
            request.nonce, request.ciphertext, aad
        )
    except InvalidTag as exc:
        raise PartialRekeyAuthenticationError(
            "partial-rekey request authentication failed"
        ) from exc

    expected_plaintext = (
        _field(request.device_id.encode("utf-8"))
        + _uint64("device_counter", request.device_counter)
        + _field(request.nonce)
    )
    if not hmac.compare_digest(plaintext, expected_plaintext):
        raise PartialRekeyAuthenticationError(
            "partial-rekey request content mismatch"
        )

    controller_nonce = _derive_nonce(
        keys["mac"],
        label=_LABEL_CONTROLLER_NONCE,
        device_id=request.device_id,
        session_id=request.session_id,
        counter=controller_counter,
        session_binding=session_binding,
    )

    response_aad = _response_aad(
        device_id=request.device_id,
        session_id=request.session_id,
        device_counter=request.device_counter,
        controller_counter=controller_counter,
        device_nonce=request.nonce,
        controller_nonce=controller_nonce,
        session_binding=session_binding,
    )

    response_plaintext = (
        _field(request.nonce)
        + _uint64("controller_counter", controller_counter)
        + _field(controller_nonce)
    )

    response_ciphertext = ChaCha20Poly1305(keys["aead"]).encrypt(
        controller_nonce,
        response_plaintext,
        response_aad,
    )

    return PartialRekeyResponse(
        device_id=request.device_id,
        session_id=request.session_id,
        device_counter=request.device_counter,
        controller_counter=controller_counter,
        device_nonce=request.nonce,
        controller_nonce=controller_nonce,
        ciphertext=response_ciphertext,
    )


def complete_partial_rekey(
    *,
    response: PartialRekeyResponse,
    request: PartialRekeyRequest,
    master_rekey_key: bytes,
    session_binding: bytes,
) -> PartialRekeyResult:
    """Authenticate M_s3 and derive the new bootstrap seed.

    The caller commits the returned new_seed only after this function
    completes successfully and the transaction journal is updated.
    """
    if not isinstance(response, PartialRekeyResponse):
        raise TypeError("response must be PartialRekeyResponse")
    if not isinstance(request, PartialRekeyRequest):
        raise TypeError("request must be PartialRekeyRequest")

    if (
        response.device_id != request.device_id
        or response.session_id != request.session_id
        or response.device_counter != request.device_counter
        or not hmac.compare_digest(response.device_nonce, request.nonce)
    ):
        raise PartialRekeyAuthenticationError(
            "partial-rekey response context mismatch"
        )

    _require_bytes("master_rekey_key", master_rekey_key, _KEY_LEN)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _uint64("controller_counter", response.controller_counter)

    if response.controller_counter == 0:
        raise PartialRekeyAuthenticationError("zero controller counter")

    keys = derive_partial_rekey_keys(master_rekey_key)

    expected_nonce = _derive_nonce(
        keys["mac"],
        label=_LABEL_CONTROLLER_NONCE,
        device_id=response.device_id,
        session_id=response.session_id,
        counter=response.controller_counter,
        session_binding=session_binding,
    )
    if not hmac.compare_digest(expected_nonce, response.controller_nonce):
        raise PartialRekeyAuthenticationError("response nonce mismatch")

    aad = _response_aad(
        device_id=response.device_id,
        session_id=response.session_id,
        device_counter=response.device_counter,
        controller_counter=response.controller_counter,
        device_nonce=response.device_nonce,
        controller_nonce=response.controller_nonce,
        session_binding=session_binding,
    )

    try:
        plaintext = ChaCha20Poly1305(keys["aead"]).decrypt(
            response.controller_nonce,
            response.ciphertext,
            aad,
        )
    except InvalidTag as exc:
        raise PartialRekeyAuthenticationError(
            "partial-rekey response authentication failed"
        ) from exc

    expected_plaintext = (
        _field(request.nonce)
        + _uint64("controller_counter", response.controller_counter)
        + _field(response.controller_nonce)
    )
    if not hmac.compare_digest(plaintext, expected_plaintext):
        raise PartialRekeyAuthenticationError(
            "partial-rekey response content mismatch"
        )

    # Manuscript seed derivation, with T_sess as the explicit HKDF salt
    # and the remaining transcript/counter fields encoded as HKDF info.
    derivation_context = (
        _field(request.nonce)
        + _field(response.controller_nonce)
        + _uint64("device_counter", request.device_counter)
        + _uint64("controller_counter", response.controller_counter)
        + _field(session_binding)
        + b"PARTIAL-REKEY"
    )

    new_seed = hkdf_sha256(
        master_rekey_key,
        salt=session_binding,
        info=_LABEL_NEW_SEED + derivation_context,
        length=_KEY_LEN,
    )

    return PartialRekeyResult(
        new_seed=new_seed,
        device_counter=request.device_counter,
        controller_counter=response.controller_counter,
        device_nonce=request.nonce,
        controller_nonce=response.controller_nonce,
    )


