"""IV-F: Authenticated synchronization and candidate-key verification.

The stable synchronization channel authenticates the recovery context.
A separate token derived from the reconstructed candidate session key
proves that both endpoints reconstructed the same candidate key.

All integer fields use unsigned 64-bit big-endian encoding. All variable
length fields use a four-byte big-endian length prefix.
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

_LABEL_SYNC_ROOT = b"EA-IOT-v1/IV-F/SYNC-ROOT"
_LABEL_SYNC_MAC = b"EA-IOT-v1/IV-F/SYNC-MAC"
_LABEL_SYNC_AEAD = b"EA-IOT-v1/IV-F/SYNC-AEAD"
_LABEL_SYNC_NONCE = b"EA-IOT-v1/IV-F/SYNC-NONCE"
_LABEL_CANDIDATE_TOKEN = b"EA-IOT-v1/IV-F/RESYNC-CANDIDATE"


class SynchronizationError(Exception):
    """Base class for synchronization protocol failures."""


class SynchronizationAuthenticationError(SynchronizationError):
    """Raised when synchronization authentication fails."""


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
    _require_bytes("encoded field", value)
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
class SynchronizationMessage:
    """Encrypted synchronization envelope."""

    device_id: str
    session_id: str
    target_epoch: int
    synchronization_counter: int
    direction: str
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class SynchronizationPayload:
    """Authenticated synchronization data after envelope decryption."""

    target_epoch: int
    synchronization_counter: int
    candidate_token: bytes
    packet_fingerprint: bytes = b""


def derive_synchronization_keys(
    seed_i: bytes,
    session_binding: bytes,
) -> dict:
    """Derive stable synchronization-channel keys from Seed_i and T_sess."""
    _require_bytes("seed_i", seed_i)
    _require_bytes("session_binding", session_binding, _HASH_LEN)

    root = hkdf_sha256(
        seed_i,
        salt=session_binding,
        info=_LABEL_SYNC_ROOT,
        length=_KEY_LEN,
    )

    return {
        "root": root,
        "mac": hkdf_sha256(
            root,
            salt=session_binding,
            info=_LABEL_SYNC_MAC,
            length=_KEY_LEN,
        ),
        "aead": hkdf_sha256(
            root,
            salt=session_binding,
            info=_LABEL_SYNC_AEAD,
            length=_KEY_LEN,
        ),
    }


def derive_candidate_sync_token(
    candidate_session_key: bytes,
    session_binding: bytes,
    *,
    device_id: str,
    session_id: str,
    target_epoch: int,
    synchronization_counter: int,
) -> bytes:
    """Derive a token that is cryptographically bound to the candidate key."""
    _require_bytes("candidate_session_key", candidate_session_key, _KEY_LEN)
    _require_bytes("session_binding", session_binding, _HASH_LEN)

    context = (
        _identity(device_id, session_id)
        + _uint64("target_epoch", target_epoch)
        + _uint64("synchronization_counter", synchronization_counter)
    )

    return hkdf_sha256(
        candidate_session_key,
        salt=session_binding,
        info=_LABEL_CANDIDATE_TOKEN + context,
        length=_HASH_LEN,
    )


def _derive_sync_nonce(
    mac_key: bytes,
    *,
    device_id: str,
    session_id: str,
    session_binding: bytes,
    synchronization_counter: int,
    direction: str,
) -> bytes:
    if direction not in ("DEVICE_TO_CONTROLLER", "CONTROLLER_TO_DEVICE"):
        raise ValueError("invalid synchronization direction")

    message = (
        _LABEL_SYNC_NONCE
        + _identity(device_id, session_id)
        + _field(session_binding)
        + _uint64("synchronization_counter", synchronization_counter)
        + _field(direction.encode("ascii"))
    )
    return hmac.new(mac_key, message, hashlib.sha256).digest()[:_NONCE_LEN]


def _sync_aad(
    *,
    device_id: str,
    session_id: str,
    session_binding: bytes,
    target_epoch: int,
    synchronization_counter: int,
    direction: str,
) -> bytes:
    if direction not in ("DEVICE_TO_CONTROLLER", "CONTROLLER_TO_DEVICE"):
        raise ValueError("invalid synchronization direction")

    return (
        b"EA-IOT-v1/IV-F/SYNC-AAD"
        + _identity(device_id, session_id)
        + _field(session_binding)
        + _uint64("target_epoch", target_epoch)
        + _uint64("synchronization_counter", synchronization_counter)
        + _field(direction.encode("ascii"))
    )


def create_synchronization_message(
    *,
    seed_i: bytes,
    session_binding: bytes,
    device_id: str,
    session_id: str,
    candidate_session_key: bytes,
    target_epoch: int,
    synchronization_counter: int,
    direction: str = "DEVICE_TO_CONTROLLER",
    packet_fingerprint: bytes = b"",
) -> SynchronizationMessage:
    """Create an AEAD-protected synchronization message.

    The counter must be allocated persistently by the caller before this
    function is called. The function deliberately does not allocate or
    store counters itself.
    """
    _require_bytes("seed_i", seed_i)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _require_bytes("candidate_session_key", candidate_session_key, _KEY_LEN)
    _identity(device_id, session_id)
    _uint64("target_epoch", target_epoch)
    _uint64("synchronization_counter", synchronization_counter)

    if synchronization_counter == 0:
        raise ValueError("synchronization_counter must be non-zero")

    if (
        not isinstance(packet_fingerprint, bytes)
        or len(packet_fingerprint) not in (0, _HASH_LEN)
    ):
        raise ValueError("invalid protected-packet fingerprint")

    keys = derive_synchronization_keys(seed_i, session_binding)

    token = derive_candidate_sync_token(
        candidate_session_key,
        session_binding,
        device_id=device_id,
        session_id=session_id,
        target_epoch=target_epoch,
        synchronization_counter=synchronization_counter,
    )

    nonce = _derive_sync_nonce(
        keys["mac"],
        device_id=device_id,
        session_id=session_id,
        session_binding=session_binding,
        synchronization_counter=synchronization_counter,
        direction=direction,
    )

    aad = _sync_aad(
        device_id=device_id,
        session_id=session_id,
        session_binding=session_binding,
        target_epoch=target_epoch,
        synchronization_counter=synchronization_counter,
        direction=direction,
    )

    plaintext = (
        token
        + _uint64("target_epoch", target_epoch)
        + _uint64("synchronization_counter", synchronization_counter)
        + packet_fingerprint
    )

    ciphertext = ChaCha20Poly1305(keys["aead"]).encrypt(
        nonce, plaintext, aad
    )

    return SynchronizationMessage(
        device_id=device_id,
        session_id=session_id,
        target_epoch=target_epoch,
        synchronization_counter=synchronization_counter,
        direction=direction,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def authenticate_synchronization_envelope(
    *,
    message: SynchronizationMessage,
    seed_i: bytes,
    session_binding: bytes,
    expected_device_id: str,
    expected_session_id: str,
    expected_direction: str,
) -> SynchronizationPayload:
    """Authenticate synchronization metadata before epoch reconstruction.

    The returned candidate token must subsequently be verified
    against the reconstructed session key before state commitment.
    """
    if not isinstance(message, SynchronizationMessage):
        raise TypeError("message must be SynchronizationMessage")

    if message.device_id != expected_device_id:
        raise SynchronizationAuthenticationError("device identity mismatch")
    if message.session_id != expected_session_id:
        raise SynchronizationAuthenticationError("session identity mismatch")
    if message.direction != expected_direction:
        raise SynchronizationAuthenticationError("message direction mismatch")

    _require_bytes("seed_i", seed_i)
    _require_bytes("session_binding", session_binding, _HASH_LEN)
    _uint64("target_epoch", message.target_epoch)
    _uint64("synchronization_counter", message.synchronization_counter)

    if message.synchronization_counter == 0:
        raise SynchronizationAuthenticationError("zero synchronization counter")

    keys = derive_synchronization_keys(seed_i, session_binding)

    expected_nonce = _derive_sync_nonce(
        keys["mac"],
        device_id=message.device_id,
        session_id=message.session_id,
        session_binding=session_binding,
        synchronization_counter=message.synchronization_counter,
        direction=message.direction,
    )
    if not hmac.compare_digest(expected_nonce, message.nonce):
        raise SynchronizationAuthenticationError("synchronization nonce mismatch")

    aad = _sync_aad(
        device_id=message.device_id,
        session_id=message.session_id,
        session_binding=session_binding,
        target_epoch=message.target_epoch,
        synchronization_counter=message.synchronization_counter,
        direction=message.direction,
    )

    try:
        plaintext = ChaCha20Poly1305(keys["aead"]).decrypt(
            message.nonce, message.ciphertext, aad
        )
    except InvalidTag as exc:
        raise SynchronizationAuthenticationError(
            "synchronization AEAD authentication failed"
        ) from exc

    if len(plaintext) not in (_HASH_LEN + 16, 2 * _HASH_LEN + 16):
        raise SynchronizationAuthenticationError(
            "invalid synchronization plaintext length"
        )

    supplied_token = plaintext[:_HASH_LEN]
    embedded_epoch = int.from_bytes(plaintext[_HASH_LEN:_HASH_LEN + 8], "big")
    embedded_counter = int.from_bytes(
        plaintext[_HASH_LEN + 8:_HASH_LEN + 16],
        "big",
    )
    packet_fingerprint = plaintext[_HASH_LEN + 16:]

    if embedded_epoch != message.target_epoch:
        raise SynchronizationAuthenticationError("target epoch mismatch")
    if embedded_counter != message.synchronization_counter:
        raise SynchronizationAuthenticationError("counter mismatch")

    return SynchronizationPayload(
        target_epoch=embedded_epoch,
        synchronization_counter=embedded_counter,
        candidate_token=supplied_token,
        packet_fingerprint=packet_fingerprint,
    )


def verify_synchronization_candidate(
    *,
    message: SynchronizationMessage,
    authenticated_payload: SynchronizationPayload,
    candidate_session_key: bytes,
    session_binding: bytes,
) -> None:
    """Verify the token after deterministic epoch reconstruction."""
    _require_bytes(
        "candidate_session_key",
        candidate_session_key,
        _KEY_LEN,
    )

    if not isinstance(authenticated_payload, SynchronizationPayload):
        raise TypeError("invalid authenticated synchronization payload")

    if (
        authenticated_payload.target_epoch != message.target_epoch
        or authenticated_payload.synchronization_counter
        != message.synchronization_counter
    ):
        raise SynchronizationAuthenticationError(
            "authenticated synchronization metadata mismatch"
        )

    expected_token = derive_candidate_sync_token(
        candidate_session_key,
        session_binding,
        device_id=message.device_id,
        session_id=message.session_id,
        target_epoch=message.target_epoch,
        synchronization_counter=message.synchronization_counter,
    )

    if not hmac.compare_digest(
        authenticated_payload.candidate_token,
        expected_token,
    ):
        raise SynchronizationAuthenticationError(
            "candidate session key verification failed"
        )


def open_synchronization_message(
    *,
    message: SynchronizationMessage,
    seed_i: bytes,
    session_binding: bytes,
    expected_device_id: str,
    expected_session_id: str,
    candidate_session_key: bytes,
    expected_direction: str,
) -> SynchronizationPayload:
    """Authenticate both the envelope and candidate-key token."""
    payload = authenticate_synchronization_envelope(
        message=message,
        seed_i=seed_i,
        session_binding=session_binding,
        expected_device_id=expected_device_id,
        expected_session_id=expected_session_id,
        expected_direction=expected_direction,
    )

    verify_synchronization_candidate(
        message=message,
        authenticated_payload=payload,
        candidate_session_key=candidate_session_key,
        session_binding=session_binding,
    )

    return payload


def protected_packet_fingerprint(packet) -> bytes:
    """Hash every field of a protected packet using canonical framing."""
    required_fields = (
        "device_id", "session_id", "epoch", "sequence",
        "payload", "state_digest", "authenticator",
    )
    if any(not hasattr(packet, field) for field in required_fields):
        raise ValueError("invalid protected packet")

    if not isinstance(packet.device_id, str) or not isinstance(packet.session_id, str):
        raise ValueError("invalid packet identity")

    if (
        not isinstance(packet.epoch, int)
        or isinstance(packet.epoch, bool)
        or not 0 <= packet.epoch <= (1 << 64) - 1
    ):
        raise ValueError("invalid packet epoch")

    if (
        not isinstance(packet.sequence, int)
        or isinstance(packet.sequence, bool)
        or not 0 <= packet.sequence <= (1 << 64) - 1
    ):
        raise ValueError("invalid packet sequence")

    binary_fields = (
        packet.payload,
        packet.state_digest,
        packet.authenticator,
    )
    if any(not isinstance(value, bytes) for value in binary_fields):
        raise ValueError("invalid packet binary field")

    device = packet.device_id.encode("utf-8")
    session = packet.session_id.encode("utf-8")

    fields = (
        device,
        session,
        packet.epoch.to_bytes(8, "big"),
        packet.sequence.to_bytes(8, "big"),
        packet.payload,
        packet.state_digest,
        packet.authenticator,
    )

    digest = hashlib.sha256()
    digest.update(b"EA-IOT-v1/PROTECTED-PACKET-FINGERPRINT/")
    for field in fields:
        digest.update(len(field).to_bytes(8, "big"))
        digest.update(field)

    return digest.digest()
