"""IV-A: Authenticated registration and X25519 session establishment.

Simulation-only protocol model. Device and controller roles are represented
separately in the protocol flow but execute within the same simulator process.

SQLite provides transactional persistent counters, not hardware-backed
anti-rollback protection.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import Any, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


_HASH_LENGTH = 32
_NONCE_LENGTH = 12
_KEY_LENGTH = 32
_MAX_COUNTER = (1 << 64) - 1

_LABEL_MASTER_MAC = b"MASTER-MAC"
_LABEL_MASTER_AEAD = b"MASTER-AEAD"
_LABEL_MASTER_REKEY = b"MASTER-REKEY"
_LABEL_BOOTSTRAP = b"BOOTSTRAP"
_LABEL_SESSION_BIND = b"SESSION-BIND"


class BootstrapError(Exception):
    """Base exception for IV-A bootstrap failures."""


class AuthenticationError(BootstrapError):
    """Raised when authenticated protocol data is invalid."""


class ReplayError(BootstrapError):
    """Raised when a persistent counter is stale or replayed."""


def _identity_bytes(identity: str) -> bytes:
    if not isinstance(identity, str) or not identity:
        raise ValueError("identity must be a non-empty string")
    encoded = identity.encode("utf-8")
    if len(encoded) > 65535:
        raise ValueError("identity is too long")
    return struct.pack("!H", len(encoded)) + encoded


def _field(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError("protocol fields must be bytes")
    if len(value) > 0xFFFFFFFF:
        raise ValueError("protocol field is too large")
    return struct.pack("!I", len(value)) + value


def _counter_bytes(counter: int) -> bytes:
    if (
        not isinstance(counter, int)
        or isinstance(counter, bool)
        or not 1 <= counter <= _MAX_COUNTER
    ):
        raise ValueError("counter must be an unsigned non-zero 64-bit integer")
    return counter.to_bytes(8, "big")


def _read_identity(data: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 2 > len(data):
        raise AuthenticationError("truncated identity length")
    size = struct.unpack("!H", data[offset:offset + 2])[0]
    start = offset + 2
    end = start + size
    if end > len(data):
        raise AuthenticationError("truncated identity")
    return data[start:end], end


def _read_field(data: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 4 > len(data):
        raise AuthenticationError("truncated field length")
    size = struct.unpack("!I", data[offset:offset + 4])[0]
    start = offset + 4
    end = start + size
    if end > len(data):
        raise AuthenticationError("truncated protocol field")
    return data[start:end], end


def _read_counter(data: bytes, offset: int) -> Tuple[int, int]:
    end = offset + 8
    if end > len(data):
        raise AuthenticationError("truncated counter")
    value = int.from_bytes(data[offset:end], "big")
    if value == 0:
        raise AuthenticationError("zero counter is invalid")
    return value, end


def _require_end(data: bytes, offset: int) -> None:
    if offset != len(data):
        raise AuthenticationError("unexpected trailing protocol data")


def _require_equal(actual: bytes, expected: bytes, description: str) -> None:
    if not hmac.compare_digest(actual, expected):
        raise AuthenticationError("{} mismatch".format(description))


def _parse_registration(
    plaintext: bytes,
) -> Tuple[bytes, bytes, int, bytes]:
    offset = 0
    device_identity, offset = _read_identity(plaintext, offset)
    controller_identity, offset = _read_identity(plaintext, offset)
    counter, offset = _read_counter(plaintext, offset)
    nonce, offset = _read_field(plaintext, offset)
    _require_end(plaintext, offset)
    return device_identity, controller_identity, counter, nonce


def _parse_acknowledgement(
    plaintext: bytes,
) -> Tuple[bytes, int, int, bytes]:
    offset = 0
    status, offset = _read_field(plaintext, offset)
    device_counter, offset = _read_counter(plaintext, offset)
    controller_counter, offset = _read_counter(plaintext, offset)
    device_nonce, offset = _read_field(plaintext, offset)
    _require_end(plaintext, offset)
    return status, device_counter, controller_counter, device_nonce


def _parse_session_request(
    plaintext: bytes,
) -> Tuple[bytes, bytes, int, bytes, bytes]:
    offset = 0
    device_identity, offset = _read_identity(plaintext, offset)
    controller_identity, offset = _read_identity(plaintext, offset)
    device_counter, offset = _read_counter(plaintext, offset)
    device_nonce, offset = _read_field(plaintext, offset)
    device_public, offset = _read_field(plaintext, offset)
    _require_end(plaintext, offset)
    return (
        device_identity,
        controller_identity,
        device_counter,
        device_nonce,
        device_public,
    )


def _parse_session_response(
    plaintext: bytes,
) -> Tuple[bytes, bytes, int, int, bytes, bytes, bytes]:
    offset = 0
    device_identity, offset = _read_identity(plaintext, offset)
    controller_identity, offset = _read_identity(plaintext, offset)
    device_counter, offset = _read_counter(plaintext, offset)
    controller_counter, offset = _read_counter(plaintext, offset)
    device_nonce, offset = _read_field(plaintext, offset)
    controller_nonce, offset = _read_field(plaintext, offset)
    controller_public, offset = _read_field(plaintext, offset)
    _require_end(plaintext, offset)
    return (
        device_identity,
        controller_identity,
        device_counter,
        controller_counter,
        device_nonce,
        controller_nonce,
        controller_public,
    )


def _hkdf(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = _KEY_LENGTH,
) -> bytes:
    if not isinstance(ikm, bytes) or len(ikm) < 16:
        raise ValueError("input key material must contain at least 16 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


@dataclass(frozen=True)
class MasterKeyDomains:
    """Independent cryptographic domains derived from one device master key."""

    mac: bytes
    aead: bytes
    rekey: bytes


def derive_master_key_domains(
    master_key: bytes,
    device_id: str,
) -> MasterKeyDomains:
    """Derive device-specific MAC, AEAD and rekey keys."""
    if not isinstance(master_key, bytes) or len(master_key) < 32:
        raise ValueError("master_key must contain at least 32 bytes")

    identity = _identity_bytes(device_id)
    salt = hashlib.sha256(identity).digest()
    prefix = b"EA-IOT-v1/" + identity

    return MasterKeyDomains(
        mac=_hkdf(
            master_key,
            salt=salt,
            info=prefix + _LABEL_MASTER_MAC,
        ),
        aead=_hkdf(
            master_key,
            salt=salt,
            info=prefix + _LABEL_MASTER_AEAD,
        ),
        rekey=_hkdf(
            master_key,
            salt=salt,
            info=prefix + _LABEL_MASTER_REKEY,
        ),
    )


def derive_bootstrap_nonce(
    mac_key: bytes,
    *,
    role: bytes,
    identity: str,
    counter: int,
) -> bytes:
    """Derive a deterministic, role-separated 96-bit bootstrap nonce."""
    if role not in (b"DEVICE", b"CONTROLLER"):
        raise ValueError("role must be DEVICE or CONTROLLER")

    message = (
        b"EA-IOT-v1/BOOTSTRAP-NONCE/"
        + _field(role)
        + _identity_bytes(identity)
        + _counter_bytes(counter)
    )
    return hmac.new(mac_key, message, hashlib.sha256).digest()[:_NONCE_LENGTH]


def _aead_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes,
) -> bytes:
    if len(key) != _KEY_LENGTH or len(nonce) != _NONCE_LENGTH:
        raise ValueError("invalid AEAD key or nonce length")
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def _aead_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes:
    if len(key) != _KEY_LENGTH or len(nonce) != _NONCE_LENGTH:
        raise ValueError("invalid AEAD key or nonce length")
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError("AEAD authentication failed") from exc


def _registration_aad(
    device_id: str,
    controller_id: str,
    counter: int,
) -> bytes:
    return (
        b"EA-IOT-v1/REGISTRATION/"
        + _identity_bytes(device_id)
        + _identity_bytes(controller_id)
        + _counter_bytes(counter)
    )


def _session_aad(
    message_type: bytes,
    device_id: str,
    controller_id: str,
    device_counter: int,
    controller_counter: int,
) -> bytes:
    return (
        b"EA-IOT-v1/SESSION/"
        + _field(message_type)
        + _identity_bytes(device_id)
        + _identity_bytes(controller_id)
        + _counter_bytes(device_counter)
        + _counter_bytes(controller_counter)
    )


def _public_bytes(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )


def _x25519_exchange(
    private_key: X25519PrivateKey,
    peer_public_bytes: bytes,
) -> bytes:
    if not isinstance(peer_public_bytes, bytes) or len(peer_public_bytes) != 32:
        raise AuthenticationError("invalid X25519 public-key encoding")

    try:
        peer_public = X25519PublicKey.from_public_bytes(peer_public_bytes)
        shared_secret = private_key.exchange(peer_public)
    except ValueError as exc:
        raise AuthenticationError("invalid X25519 public key") from exc

    if hmac.compare_digest(shared_secret, bytes(32)):
        raise AuthenticationError("X25519 produced an all-zero shared secret")

    return shared_secret


def _accept_counter(
    counter_store: Any,
    owner: str,
    name: str,
    value: int,
    description: str,
) -> None:
    """Persist an authenticated counter and translate stale values to ReplayError."""
    try:
        counter_store.accept_monotonic_counter(owner, name, value)
    except ValueError as exc:
        raise ReplayError(
            "{} counter rejected: {}".format(description, exc)
        ) from exc


@dataclass(frozen=True)
class BootstrapSession:
    """Output of one simulated authenticated bootstrap execution."""

    device_id: str
    controller_id: str
    initialization_counter: int
    controller_initialization_counter: int
    device_session_counter: int
    controller_session_counter: int
    device_nonce: bytes
    controller_nonce: bytes
    device_public_key: bytes
    controller_public_key: bytes
    registration_message: bytes
    acknowledgement_message: bytes
    request_message: bytes
    response_message: bytes
    transcript_hash: bytes
    shared_secret_z: bytes
    seed_i: bytes
    session_binding: bytes
    master_rekey_key: bytes


def establish_bootstrap_session(
    *,
    device_id: str,
    controller_id: str,
    master_key: bytes,
    counter_store: Any,
) -> BootstrapSession:
    """Execute IV-A registration and authenticated session establishment.

    The simulator models device-side and controller-side acceptance separately.
    Controller acceptance counters use a per-device namespace. Device-side
    acceptance counters separately track controller initialization/session
    counters.

    This is a simulation protocol model, not a networked controller deployment.
    """
    if counter_store is None:
        raise ValueError("counter_store is required")

    device_identity = _identity_bytes(device_id)
    controller_identity = _identity_bytes(controller_id)
    domains = derive_master_key_domains(master_key, device_id)

    # Independent persistent namespaces for the two protocol roles.
    controller_owner = controller_id + "::" + device_id

    # ---------------------------------------------------------------
    # 1. Persistent initialization counters and bootstrap nonces
    # ---------------------------------------------------------------
    c_init_device = counter_store.allocate_initialization_counter(device_id)
    c_init_controller = counter_store.allocate_persistent_counter(
        controller_owner,
        "initialization",
    )

    n_device = derive_bootstrap_nonce(
        domains.mac,
        role=b"DEVICE",
        identity=device_id,
        counter=c_init_device,
    )
    n_controller = derive_bootstrap_nonce(
        domains.mac,
        role=b"CONTROLLER",
        identity=controller_owner,
        counter=c_init_controller,
    )

    # ---------------------------------------------------------------
    # 2. Device registration: authenticate, parse, then accept counter
    # ---------------------------------------------------------------
    registration_aad = _registration_aad(
        device_id,
        controller_id,
        c_init_device,
    )
    registration_plaintext = (
        device_identity
        + controller_identity
        + _counter_bytes(c_init_device)
        + _field(n_device)
    )
    registration_message = _aead_encrypt(
        domains.aead,
        n_device,
        registration_plaintext,
        registration_aad,
    )

    verified_registration = _aead_decrypt(
        domains.aead,
        n_device,
        registration_message,
        registration_aad,
    )
    (
        received_device_identity,
        received_controller_identity,
        received_device_init_counter,
        received_device_nonce,
    ) = _parse_registration(verified_registration)

    # _parse_registration() removes the 2-byte identity length prefix.
    # Compare its decoded identity bytes with the raw UTF-8 values, not
    # with the length-prefixed values used to construct the plaintext.
    _require_equal(
        received_device_identity,
        device_id.encode("utf-8"),
        "registration device identity",
    )
    _require_equal(
        received_controller_identity,
        controller_id.encode("utf-8"),
        "registration controller identity",
    )
    if received_device_init_counter != c_init_device:
        raise AuthenticationError("registration initialization counter mismatch")
    _require_equal(received_device_nonce, n_device, "registration device nonce")

    # Controller-side replay protection is updated only after AEAD verification.
    _accept_counter(
        counter_store,
        controller_owner,
        "accepted_initialization",
        received_device_init_counter,
        "device initialization",
    )

    # ---------------------------------------------------------------
    # 3. Controller registration acknowledgement
    # ---------------------------------------------------------------
    ack_aad = (
        b"EA-IOT-v1/REGISTRATION-ACK/"
        + device_identity
        + controller_identity
        + _counter_bytes(c_init_device)
        + _counter_bytes(c_init_controller)
    )
    ack_plaintext = (
        _field(b"REGISTRATION-ACCEPTED")
        + _counter_bytes(c_init_device)
        + _counter_bytes(c_init_controller)
        + _field(n_device)
    )
    acknowledgement_message = _aead_encrypt(
        domains.aead,
        n_controller,
        ack_plaintext,
        ack_aad,
    )

    verified_ack = _aead_decrypt(
        domains.aead,
        n_controller,
        acknowledgement_message,
        ack_aad,
    )
    (
        ack_status,
        ack_device_counter,
        ack_controller_counter,
        ack_device_nonce,
    ) = _parse_acknowledgement(verified_ack)

    _require_equal(ack_status, b"REGISTRATION-ACCEPTED", "acknowledgement status")
    if ack_device_counter != c_init_device:
        raise AuthenticationError("acknowledgement device counter mismatch")
    if ack_controller_counter != c_init_controller:
        raise AuthenticationError("acknowledgement controller counter mismatch")
    _require_equal(ack_device_nonce, n_device, "acknowledgement nonce")

    # Device-side replay protection for the controller initialization counter.
    _accept_counter(
        counter_store,
        device_id,
        "accepted_controller_initialization",
        ack_controller_counter,
        "controller initialization",
    )

    # ---------------------------------------------------------------
    # 4. Persistent session counters and fresh session nonces
    # ---------------------------------------------------------------
    c_session_device = counter_store.allocate_session_counter(device_id)
    c_session_controller = counter_store.allocate_persistent_counter(
        controller_owner,
        "session",
    )

    n_device_session = derive_bootstrap_nonce(
        domains.mac,
        role=b"DEVICE",
        identity=device_id + "::SESSION",
        counter=c_session_device,
    )
    n_controller_session = derive_bootstrap_nonce(
        domains.mac,
        role=b"CONTROLLER",
        identity=controller_owner + "::SESSION",
        counter=c_session_controller,
    )

    # ---------------------------------------------------------------
    # 5. Ephemeral X25519 key exchange
    # ---------------------------------------------------------------
    device_ephemeral_private = X25519PrivateKey.generate()
    controller_ephemeral_private = X25519PrivateKey.generate()
    device_public = _public_bytes(device_ephemeral_private)
    controller_public = _public_bytes(controller_ephemeral_private)

    # Device -> controller: authenticated session request.
    request_aad = _session_aad(
        b"REQUEST",
        device_id,
        controller_id,
        c_session_device,
        c_session_controller,
    )
    request_plaintext = (
        device_identity
        + controller_identity
        + _counter_bytes(c_session_device)
        + _field(n_device_session)
        + _field(device_public)
    )
    request_message = _aead_encrypt(
        domains.aead,
        n_device_session,
        request_plaintext,
        request_aad,
    )

    verified_request = _aead_decrypt(
        domains.aead,
        n_device_session,
        request_message,
        request_aad,
    )
    (
        request_device_identity,
        request_controller_identity,
        request_device_counter,
        request_device_nonce,
        request_device_public,
    ) = _parse_session_request(verified_request)

    # Parsed identities are raw UTF-8 bytes; _identity_bytes() is
    # length-prefixed for serialization.
    _require_equal(
        request_device_identity,
        device_id.encode("utf-8"),
        "session request device identity",
    )
    _require_equal(
        request_controller_identity,
        controller_id.encode("utf-8"),
        "session request controller identity",
    )
    if request_device_counter != c_session_device:
        raise AuthenticationError("session request counter mismatch")
    _require_equal(
        request_device_nonce, n_device_session, "session request nonce"
    )
    if len(request_device_public) != 32:
        raise AuthenticationError("invalid device X25519 public-key length")

    # Validate the peer public-key encoding before accepting its counter.
    try:
        X25519PublicKey.from_public_bytes(request_device_public)
    except ValueError as exc:
        raise AuthenticationError("invalid device X25519 public key") from exc

    # Controller-side replay protection for authenticated session requests.
    _accept_counter(
        counter_store,
        controller_owner,
        "accepted_session",
        request_device_counter,
        "device session",
    )

    # ---------------------------------------------------------------
    # 6. Controller -> device: authenticated session response
    # ---------------------------------------------------------------
    response_aad = _session_aad(
        b"RESPONSE",
        device_id,
        controller_id,
        c_session_device,
        c_session_controller,
    )
    response_plaintext = (
        device_identity
        + controller_identity
        + _counter_bytes(c_session_device)
        + _counter_bytes(c_session_controller)
        + _field(n_device_session)
        + _field(n_controller_session)
        + _field(controller_public)
    )
    response_message = _aead_encrypt(
        domains.aead,
        n_controller_session,
        response_plaintext,
        response_aad,
    )

    verified_response = _aead_decrypt(
        domains.aead,
        n_controller_session,
        response_message,
        response_aad,
    )
    (
        response_device_identity,
        response_controller_identity,
        response_device_counter,
        response_controller_counter,
        response_device_nonce,
        response_controller_nonce,
        response_controller_public,
    ) = _parse_session_response(verified_response)

    _require_equal(
        response_device_identity,
        device_id.encode("utf-8"),
        "session response device identity",
    )
    _require_equal(
        response_controller_identity,
        controller_id.encode("utf-8"),
        "session response controller identity",
    )
    if response_device_counter != c_session_device:
        raise AuthenticationError("session response device counter mismatch")
    if response_controller_counter != c_session_controller:
        raise AuthenticationError("session response controller counter mismatch")
    _require_equal(
        response_device_nonce,
        n_device_session,
        "session response echoed device nonce",
    )
    _require_equal(
        response_controller_nonce,
        n_controller_session,
        "session response controller nonce",
    )
    if len(response_controller_public) != 32:
        raise AuthenticationError("invalid controller X25519 public-key length")

    # Validate controller public key and compute the device-side shared secret.
    z_device = _x25519_exchange(
        device_ephemeral_private,
        response_controller_public,
    )

    # Device-side replay protection for the authenticated controller response.
    _accept_counter(
        counter_store,
        device_id,
        "accepted_controller_session",
        response_controller_counter,
        "controller session",
    )

    # ---------------------------------------------------------------
    # 7. Compute and compare the controller-side X25519 shared secret
    # ---------------------------------------------------------------
    z_controller = _x25519_exchange(
        controller_ephemeral_private,
        request_device_public,
    )
    if not hmac.compare_digest(z_device, z_controller):
        raise AuthenticationError("X25519 shared-secret mismatch")

    # ---------------------------------------------------------------
    # 8. Construct the complete authenticated handshake transcript
    # ---------------------------------------------------------------
    transcript = (
        b"EA-IOT-v1/HANDSHAKE-TRANSCRIPT/"
        + device_identity
        + controller_identity
        + _counter_bytes(c_session_device)
        + _counter_bytes(c_session_controller)
        + _field(n_device_session)
        + _field(n_controller_session)
        + _field(request_device_public)
        + _field(response_controller_public)
        + _field(request_message)
        + _field(response_message)
    )
    transcript_hash = hashlib.sha256(transcript).digest()

    # ---------------------------------------------------------------
    # 9. Derive Seed_i and T_sess independently
    # ---------------------------------------------------------------
    seed_i = _hkdf(
        z_device,
        salt=transcript_hash,
        info=(
            b"EA-IOT-v1/"
            + device_identity
            + controller_identity
            + _LABEL_BOOTSTRAP
        ),
    )
    session_binding = hashlib.sha256(
        transcript_hash + _LABEL_SESSION_BIND
    ).digest()

    # Best-effort reference release. Python and the crypto backend do not
    # guarantee secure zeroization of immutable objects or private-key memory.
    del device_ephemeral_private
    del controller_ephemeral_private
    del z_controller

    return BootstrapSession(
        device_id=device_id,
        controller_id=controller_id,
        initialization_counter=c_init_device,
        controller_initialization_counter=c_init_controller,
        device_session_counter=c_session_device,
        controller_session_counter=c_session_controller,
        device_nonce=n_device,
        controller_nonce=n_controller,
        device_public_key=device_public,
        controller_public_key=controller_public,
        registration_message=registration_message,
        acknowledgement_message=acknowledgement_message,
        request_message=request_message,
        response_message=response_message,
        transcript_hash=transcript_hash,
        shared_secret_z=z_device,
        seed_i=seed_i,
        session_binding=session_binding,
        master_rekey_key=domains.rekey,
    )
