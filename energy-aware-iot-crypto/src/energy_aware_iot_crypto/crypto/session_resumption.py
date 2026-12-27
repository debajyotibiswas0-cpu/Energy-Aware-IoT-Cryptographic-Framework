"""Authenticated persistence and resumption of simulation bootstrap sessions."""

import base64
import json
import os
from dataclasses import fields

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from energy_aware_iot_crypto.crypto.bootstrap import (
    BootstrapSession,
    establish_bootstrap_session,
)


_LABEL = b"EA-IOT-SIMULATION-BOOTSTRAP-RESUMPTION-v1"


def _aad(device_id, session_id):
    device = device_id.encode("utf-8")
    session = session_id.encode("utf-8")
    return (
        _LABEL
        + len(device).to_bytes(4, "big") + device
        + len(session).to_bytes(4, "big") + session
    )


def _encryption_key(master_key, device_id, session_id):
    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise ValueError("simulation provisioning key must be 32 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_aad(device_id, session_id),
    ).derive(master_key)


def _serialize(session):
    if not isinstance(session, BootstrapSession):
        raise TypeError("session must be a BootstrapSession")

    payload = {}
    for item in fields(BootstrapSession):
        value = getattr(session, item.name)
        if isinstance(value, bytes):
            payload[item.name] = {
                "type": "bytes",
                "value": base64.b64encode(value).decode("ascii"),
            }
        elif isinstance(value, int) and not isinstance(value, bool):
            payload[item.name] = {"type": "int", "value": value}
        elif isinstance(value, str):
            payload[item.name] = {"type": "str", "value": value}
        else:
            raise ValueError(
                "unsupported bootstrap-session field: " + item.name
            )

    return json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _deserialize(plaintext, device_id, controller_id):
    payload = json.loads(plaintext.decode("utf-8"))
    expected = {item.name for item in fields(BootstrapSession)}
    if not isinstance(payload, dict) or set(payload) != expected:
        raise ValueError("invalid persisted bootstrap-session fields")

    values = {}
    for item in fields(BootstrapSession):
        entry = payload[item.name]
        if not isinstance(entry, dict) or set(entry) != {"type", "value"}:
            raise ValueError("invalid bootstrap-session field encoding")

        kind = entry["type"]
        value = entry["value"]

        if kind == "bytes":
            if not isinstance(value, str):
                raise ValueError("invalid byte field")
            values[item.name] = base64.b64decode(
                value.encode("ascii"), validate=True
            )
        elif kind == "int":
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
            ):
                raise ValueError("invalid integer field")
            values[item.name] = value
        elif kind == "str":
            if not isinstance(value, str):
                raise ValueError("invalid string field")
            values[item.name] = value
        else:
            raise ValueError("unknown bootstrap-session field type")

    session = BootstrapSession(**values)
    if session.device_id != device_id:
        raise ValueError("persisted bootstrap device identity mismatch")
    if session.controller_id != controller_id:
        raise ValueError("persisted bootstrap controller identity mismatch")

    for name in (
        "device_nonce",
        "controller_nonce",
        "device_public_key",
        "controller_public_key",
        "registration_message",
        "acknowledgement_message",
        "request_message",
        "response_message",
        "transcript_hash",
        "shared_secret_z",
        "seed_i",
        "session_binding",
        "master_rekey_key",
    ):
        if not isinstance(getattr(session, name), bytes):
            raise ValueError("invalid persisted bootstrap byte field: " + name)

    for name in ("device_nonce", "controller_nonce"):
        if len(getattr(session, name)) != 12:
            raise ValueError("invalid persisted bootstrap nonce length: " + name)

    for name in ("device_public_key", "controller_public_key"):
        if len(getattr(session, name)) != 32:
            raise ValueError("invalid persisted bootstrap public-key length: " + name)

    for name in (
        "registration_message",
        "acknowledgement_message",
        "request_message",
        "response_message",
    ):
        if not getattr(session, name):
            raise ValueError("empty persisted bootstrap protocol message: " + name)

    for name in (
        "initialization_counter",
        "controller_initialization_counter",
        "device_session_counter",
        "controller_session_counter",
    ):
        value = getattr(session, name)
        if not 1 <= value <= (1 << 64) - 1:
            raise ValueError("invalid persisted bootstrap counter: " + name)

    for name in ("transcript_hash", "session_binding",
                 "shared_secret_z", "seed_i", "master_rekey_key"):
        if len(getattr(session, name)) != 32:
            raise ValueError("invalid persisted bootstrap key length: " + name)

    return session


def _seal(session, master_key, session_id):
    key = _encryption_key(master_key, session.device_id, session_id)
    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(
        nonce,
        _serialize(session),
        _aad(session.device_id, session_id),
    )
    return nonce + ciphertext


def _open(envelope, master_key, device_id, controller_id, session_id):
    if not isinstance(envelope, bytes) or len(envelope) < 12 + 16:
        raise ValueError("persisted bootstrap-session envelope is malformed")

    key = _encryption_key(master_key, device_id, session_id)
    nonce, ciphertext = envelope[:12], envelope[12:]

    # Invalid tags, corrupted ciphertext, or wrong identity fail closed.
    plaintext = ChaCha20Poly1305(key).decrypt(
        nonce, ciphertext, _aad(device_id, session_id)
    )
    return _deserialize(plaintext, device_id, controller_id)


def resume_or_establish_bootstrap_session(
    *,
    store,
    device_id,
    controller_id,
    session_id,
    master_key,
    counter_store,
):
    """Resume the existing session or establish and persist the first one."""
    if store.is_session_invalidated(device_id, session_id):
        raise RuntimeError(
            "session was durably invalidated; refusing bootstrap resumption"
        )

    existing = store.get_bootstrap_session(device_id, session_id)
    if existing is not None:
        return _open(
            existing, master_key, device_id, controller_id, session_id
        )

    # A checkpoint or rekey journal without its original bootstrap
    # context cannot be safely resumed. Never replace that context.
    device_checkpoint = store.get_checkpoint(device_id, session_id)
    receiver_checkpoint = store.get_checkpoint(
        "receiver::" + device_id, session_id
    )
    if device_checkpoint is not None or receiver_checkpoint is not None:
        raise RuntimeError(
            "endpoint checkpoint exists without a persisted bootstrap "
            "session; refusing unsafe session reinitialization"
        )

    for namespace in (
        device_id,
        "receiver::" + device_id,
        "controller::" + device_id,
    ):
        journal = store.get_rekey_transaction(namespace, session_id)
        if journal["active"] is not None or journal["last_counter"] != 0:
            raise RuntimeError(
                "partial-rekey journal history exists without a persisted "
                "bootstrap session; refusing unsafe session reinitialization"
            )

    candidate = establish_bootstrap_session(
        device_id=device_id,
        controller_id=controller_id,
        master_key=master_key,
        counter_store=counter_store,
    )
    candidate_envelope = _seal(candidate, master_key, session_id)

    # If another initializer wins, use its record, never overwrite it.
    winning_envelope = store.save_bootstrap_session_if_absent(
        device_id, session_id, candidate_envelope
    )
    return _open(
        winning_envelope, master_key, device_id, controller_id, session_id
    )
