"""Validation of the active IV-A bootstrap protocol."""

import hashlib
import struct

import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from energy_aware_iot_crypto.crypto import bootstrap as bs
from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)


DEVICE_ID = "DEVICE_01"
CONTROLLER_ID = "CONTROL_CENTER_01"
CONTROLLER_OWNER = CONTROLLER_ID + "::" + DEVICE_ID
MASTER_KEY = b"M" * 32


@pytest.fixture
def store(tmp_path):
    return CheckpointVersionStore(
        str(tmp_path / "bootstrap.sqlite3")
    )


def establish(store, master_key=MASTER_KEY):
    return bs.establish_bootstrap_session(
        device_id=DEVICE_ID,
        controller_id=CONTROLLER_ID,
        master_key=master_key,
        counter_store=store,
    )


def identity(value):
    encoded = value.encode("utf-8")
    return struct.pack("!H", len(encoded)) + encoded


def field(value):
    return struct.pack("!I", len(value)) + value


def counter(value):
    return value.to_bytes(8, "big")


def accepted_counters(store):
    return (
        store.get_persistent_counter(
            CONTROLLER_OWNER,
            "accepted_initialization",
        ),
        store.get_persistent_counter(
            DEVICE_ID,
            "accepted_controller_initialization",
        ),
        store.get_persistent_counter(
            CONTROLLER_OWNER,
            "accepted_session",
        ),
        store.get_persistent_counter(
            DEVICE_ID,
            "accepted_controller_session",
        ),
    )


def test_master_key_domain_separation():
    domains = bs.derive_master_key_domains(
        MASTER_KEY, DEVICE_ID
    )

    keys = (domains.mac, domains.aead, domains.rekey)

    assert all(len(key) == 32 for key in keys)
    assert len(set(keys)) == 3

    assert domains == bs.derive_master_key_domains(
        MASTER_KEY, DEVICE_ID
    )

    other_device = bs.derive_master_key_domains(
        MASTER_KEY, "DEVICE_02"
    )

    other_master = bs.derive_master_key_domains(
        b"N" * 32, DEVICE_ID
    )

    for name in ("mac", "aead", "rekey"):
        assert getattr(domains, name) != getattr(
            other_device, name
        )
        assert getattr(domains, name) != getattr(
            other_master, name
        )


@pytest.mark.parametrize(
    "master_key",
    [b"", b"M" * 16, b"M" * 31],
)
def test_invalid_master_key_rejected(master_key):
    with pytest.raises(ValueError):
        bs.derive_master_key_domains(
            master_key, DEVICE_ID
        )


def test_bootstrap_nonce_domain_separation():
    domains = bs.derive_master_key_domains(
        MASTER_KEY, DEVICE_ID
    )

    def nonce(role, name, value):
        return bs.derive_bootstrap_nonce(
            domains.mac,
            role=role,
            identity=name,
            counter=value,
        )

    reference = nonce(b"DEVICE", DEVICE_ID, 1)

    assert len(reference) == 12
    assert reference == nonce(b"DEVICE", DEVICE_ID, 1)

    alternatives = [
        reference,
        nonce(b"CONTROLLER", DEVICE_ID, 1),
        nonce(b"DEVICE", DEVICE_ID, 2),
        nonce(b"DEVICE", "DEVICE_02", 1),
        nonce(b"DEVICE", DEVICE_ID + "::SESSION", 1),
    ]

    assert len(set(alternatives)) == len(alternatives)


@pytest.mark.parametrize(
    "value",
    [0, -1, True, 1 << 64],
)
def test_invalid_bootstrap_nonce_counter(value):
    with pytest.raises(ValueError):
        bs.derive_bootstrap_nonce(
            b"K" * 32,
            role=b"DEVICE",
            identity=DEVICE_ID,
            counter=value,
        )


def test_invalid_nonce_role():
    with pytest.raises(ValueError):
        bs.derive_bootstrap_nonce(
            b"K" * 32,
            role=b"UNKNOWN",
            identity=DEVICE_ID,
            counter=1,
        )


def test_maximum_nonce_counter():
    nonce = bs.derive_bootstrap_nonce(
        b"K" * 32,
        role=b"DEVICE",
        identity=DEVICE_ID,
        counter=(1 << 64) - 1,
    )

    assert len(nonce) == 12


def test_complete_authenticated_bootstrap(store):
    session = establish(store)

    assert session.device_id == DEVICE_ID
    assert session.controller_id == CONTROLLER_ID

    assert session.initialization_counter == 1
    assert session.controller_initialization_counter == 1
    assert session.device_session_counter == 1
    assert session.controller_session_counter == 1

    assert accepted_counters(store) == (1, 1, 1, 1)

    assert len(session.device_nonce) == 12
    assert len(session.controller_nonce) == 12
    assert session.device_nonce != session.controller_nonce

    assert len(session.device_public_key) == 32
    assert len(session.controller_public_key) == 32

    for name in (
        "registration_message",
        "acknowledgement_message",
        "request_message",
        "response_message",
    ):
        assert len(getattr(session, name)) > 16

    outputs = (
        session.shared_secret_z,
        session.seed_i,
        session.transcript_hash,
        session.session_binding,
        session.master_rekey_key,
    )

    assert all(len(value) == 32 for value in outputs)
    assert len(set(outputs)) == len(outputs)
    assert session.shared_secret_z != bytes(32)


def test_transcript_and_seed_derivation(store):
    session = establish(store)

    domains = bs.derive_master_key_domains(
        MASTER_KEY, DEVICE_ID
    )

    nd = bs.derive_bootstrap_nonce(
        domains.mac,
        role=b"DEVICE",
        identity=DEVICE_ID + "::SESSION",
        counter=session.device_session_counter,
    )

    ns = bs.derive_bootstrap_nonce(
        domains.mac,
        role=b"CONTROLLER",
        identity=CONTROLLER_OWNER + "::SESSION",
        counter=session.controller_session_counter,
    )

    transcript = (
        b"EA-IOT-v1/HANDSHAKE-TRANSCRIPT/"
        + identity(DEVICE_ID)
        + identity(CONTROLLER_ID)
        + counter(session.device_session_counter)
        + counter(session.controller_session_counter)
        + field(nd)
        + field(ns)
        + field(session.device_public_key)
        + field(session.controller_public_key)
        + field(session.request_message)
        + field(session.response_message)
    )

    expected_hash = hashlib.sha256(transcript).digest()

    expected_seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=expected_hash,
        info=(
            b"EA-IOT-v1/"
            + identity(DEVICE_ID)
            + identity(CONTROLLER_ID)
            + b"BOOTSTRAP"
        ),
    ).derive(session.shared_secret_z)

    expected_binding = hashlib.sha256(
        expected_hash + b"SESSION-BIND"
    ).digest()

    assert session.transcript_hash == expected_hash
    assert session.seed_i == expected_seed
    assert session.session_binding == expected_binding
    assert session.master_rekey_key == domains.rekey


def test_independent_x25519_endpoint_agreement():
    device_private = X25519PrivateKey.generate()
    controller_private = X25519PrivateKey.generate()

    device_public = bs._public_bytes(device_private)
    controller_public = bs._public_bytes(controller_private)

    z_device = bs._x25519_exchange(
        device_private, controller_public
    )

    z_controller = bs._x25519_exchange(
        controller_private, device_public
    )

    assert len(z_device) == 32
    assert z_device != bytes(32)
    assert z_device == z_controller


@pytest.mark.parametrize(
    "peer_public",
    [
        b"",
        bytes(31),
        bytes(33),
        bytes(32),
        bytes([1]) + bytes(31),
    ],
)
def test_invalid_x25519_peer_key(peer_public):
    private_key = X25519PrivateKey.generate()

    with pytest.raises(bs.AuthenticationError):
        bs._x25519_exchange(private_key, peer_public)


@pytest.mark.parametrize("message_index", [1, 2, 3, 4])
@pytest.mark.parametrize("modified_field", ["ciphertext", "aad", "nonce"])
def test_modified_bootstrap_message_rejected(
    store,
    monkeypatch,
    message_index,
    modified_field,
):
    original_decrypt = bs._aead_decrypt
    calls = []

    def modified_decrypt(key, nonce, ciphertext, aad):
        calls.append(len(calls) + 1)

        if len(calls) == message_index:
            if modified_field == "ciphertext":
                ciphertext = (
                    bytes([ciphertext[0] ^ 1])
                    + ciphertext[1:]
                )
            elif modified_field == "aad":
                aad = aad + b"modified"
            else:
                nonce = bytes([nonce[0] ^ 1]) + nonce[1:]

        return original_decrypt(
            key, nonce, ciphertext, aad
        )

    monkeypatch.setattr(
        bs, "_aead_decrypt", modified_decrypt
    )

    with pytest.raises(bs.AuthenticationError):
        establish(store)

    assert len(calls) == message_index

    expected = tuple(
        1 if index < message_index else 0
        for index in range(1, 5)
    )

    assert accepted_counters(store) == expected


@pytest.mark.parametrize("message_index", [1, 2, 3, 4])
def test_authenticated_counter_replay_rejected(
    store,
    monkeypatch,
    message_index,
):
    establish(store)

    original_accept = store.accept_monotonic_counter
    calls = []

    def replay_counter(owner, name, value):
        calls.append((owner, name, value))

        if len(calls) == message_index:
            value = value - 1

        return original_accept(owner, name, value)

    monkeypatch.setattr(
        store,
        "accept_monotonic_counter",
        replay_counter,
    )

    with pytest.raises(bs.ReplayError):
        establish(store)

    assert len(calls) == message_index

    expected = tuple(
        2 if index < message_index else 1
        for index in range(1, 5)
    )

    assert accepted_counters(store) == expected


def test_fresh_bootstrap_after_database_restart(tmp_path):
    database = tmp_path / "persistent_bootstrap.sqlite3"

    first_store = CheckpointVersionStore(str(database))
    first = establish(first_store)

    second_store = CheckpointVersionStore(str(database))
    second = establish(second_store)

    assert second.initialization_counter == 2
    assert second.controller_initialization_counter == 2
    assert second.device_session_counter == 2
    assert second.controller_session_counter == 2

    assert accepted_counters(second_store) == (2, 2, 2, 2)

    for name in (
        "device_nonce",
        "controller_nonce",
        "device_public_key",
        "controller_public_key",
        "registration_message",
        "acknowledgement_message",
        "request_message",
        "response_message",
        "shared_secret_z",
        "transcript_hash",
        "seed_i",
        "session_binding",
    ):
        assert getattr(first, name) != getattr(second, name)

    assert first.master_rekey_key == second.master_rekey_key


def test_missing_counter_store_rejected():
    with pytest.raises(ValueError, match="counter_store"):
        establish(None)
