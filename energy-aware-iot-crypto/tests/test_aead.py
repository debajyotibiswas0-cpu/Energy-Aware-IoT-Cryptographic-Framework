import pytest

from cryptography.exceptions import InvalidTag

from energy_aware_iot_crypto.crypto.aead import (
    decrypt_packet,
    derive_packet_nonce,
    encrypt_packet,
)

from energy_aware_iot_crypto.crypto.key_derivation import (
    derive_operational_keys,
)


@pytest.fixture
def packet_args():
    return {
        "device_id": "device-01",
        "session_id": "session-01",
        "transcript_hash": b"T" * 32,
        "epoch": 1,
        "sequence": 1,
        "state_digest": b"D" * 32,
    }


@pytest.fixture
def packet_keys():
    return {
        "aead_key": b"K" * 32,
        "nonce_key": b"N" * 32,
    }


@pytest.fixture
def plaintext():
    return b"sensor temperature=27.5"


def test_aead_round_trip(
    packet_args, packet_keys, plaintext
):
    ciphertext, tag = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    recovered = decrypt_packet(
        ciphertext, tag, **packet_keys, **packet_args
    )

    assert recovered == plaintext
    assert isinstance(ciphertext, bytes)
    assert len(ciphertext) == len(plaintext)
    assert len(tag) == 16

    nonce = derive_packet_nonce(
        packet_keys["nonce_key"],
        transcript_hash=packet_args["transcript_hash"],
        device_id=packet_args["device_id"],
        sequence=packet_args["sequence"],
    )

    assert len(nonce) == 12


def test_nonce_changes_with_sequence(
    packet_args, packet_keys
):
    context = {
        "transcript_hash": packet_args["transcript_hash"],
        "device_id": packet_args["device_id"],
    }

    nonce1 = derive_packet_nonce(
        packet_keys["nonce_key"],
        sequence=1,
        **context
    )

    nonce2 = derive_packet_nonce(
        packet_keys["nonce_key"],
        sequence=2,
        **context
    )

    assert nonce1 != nonce2


def test_nonce_is_deterministic_for_same_packet(
    packet_args, packet_keys, plaintext
):
    context = {
        "transcript_hash": packet_args["transcript_hash"],
        "device_id": packet_args["device_id"],
        "sequence": packet_args["sequence"],
    }

    nonce1 = derive_packet_nonce(
        packet_keys["nonce_key"], **context
    )

    nonce2 = derive_packet_nonce(
        packet_keys["nonce_key"], **context
    )

    assert nonce1 == nonce2
    assert len(nonce1) == 12

    first = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    second = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    assert first == second


def test_ciphertext_tampering_is_rejected(
    packet_args, packet_keys, plaintext
):
    ciphertext, tag = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_packet(
            bytes(tampered),
            tag,
            **packet_keys,
            **packet_args
        )


def test_tag_tampering_is_rejected(
    packet_args, packet_keys, plaintext
):
    ciphertext, tag = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    tampered = bytearray(tag)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_packet(
            ciphertext,
            bytes(tampered),
            **packet_keys,
            **packet_args
        )


@pytest.mark.parametrize(
    "key_name",
    ["aead_key", "nonce_key"],
)
def test_wrong_cryptographic_key_is_rejected(
    packet_args, packet_keys, plaintext, key_name
):
    ciphertext, tag = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    wrong_keys = dict(packet_keys)
    wrong_keys[key_name] = b"X" * 32

    with pytest.raises(InvalidTag):
        decrypt_packet(
            ciphertext,
            tag,
            **wrong_keys,
            **packet_args
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_id", "device-02"),
        ("session_id", "session-02"),
        ("transcript_hash", b"X" * 32),
        ("epoch", 2),
        ("sequence", 2),
        ("state_digest", b"X" * 32),
    ],
)
def test_wrong_associated_data_is_rejected(
    packet_args, packet_keys, plaintext, field, value
):
    ciphertext, tag = encrypt_packet(
        plaintext, **packet_keys, **packet_args
    )

    modified_args = dict(packet_args)
    modified_args[field] = value

    with pytest.raises(InvalidTag):
        decrypt_packet(
            ciphertext,
            tag,
            **packet_keys,
            **modified_args
        )


@pytest.mark.parametrize(
    "key_name",
    ["aead_key", "nonce_key"],
)
def test_invalid_key_length_is_rejected(
    packet_args, packet_keys, plaintext, key_name
):
    invalid_keys = dict(packet_keys)
    invalid_keys[key_name] = b"X" * 31

    with pytest.raises(ValueError, match=key_name):
        encrypt_packet(
            plaintext,
            **invalid_keys,
            **packet_args
        )

    ciphertext, tag = encrypt_packet(
        plaintext,
        **packet_keys,
        **packet_args
    )

    with pytest.raises(ValueError, match=key_name):
        decrypt_packet(
            ciphertext,
            tag,
            **invalid_keys,
            **packet_args
        )


def test_aead_with_derived_operational_keys(
    packet_args, plaintext
):
    context = {
        "device_id": packet_args["device_id"],
        "session_id": packet_args["session_id"],
        "epoch": packet_args["epoch"],
        "transcript_hash": packet_args["transcript_hash"],
    }

    epoch_key = b"S" * 32

    sender_keys = derive_operational_keys(
        epoch_key, **context
    )

    receiver_keys = derive_operational_keys(
        epoch_key, **context
    )

    assert sender_keys == receiver_keys

    assert set(sender_keys) == {
        "aead_key",
        "enc_nonce_key",
        "ack_aead_key",
        "ack_nonce_key",
    }

    assert all(
        len(key) == 32
        for key in sender_keys.values()
    )

    assert len(set(sender_keys.values())) == 4

    ciphertext, tag = encrypt_packet(
        plaintext,
        sender_keys["aead_key"],
        sender_keys["enc_nonce_key"],
        **packet_args
    )

    recovered = decrypt_packet(
        ciphertext,
        tag,
        receiver_keys["aead_key"],
        receiver_keys["enc_nonce_key"],
        **packet_args
    )

    assert recovered == plaintext

    # ACK operational keys must not authenticate
    # application-data ciphertext.
    with pytest.raises(InvalidTag):
        decrypt_packet(
            ciphertext,
            tag,
            receiver_keys["ack_aead_key"],
            receiver_keys["ack_nonce_key"],
            **packet_args
        )

    # Epoch changes must derive different operational keys.
    next_context = dict(context)
    next_context["epoch"] += 1

    next_keys = derive_operational_keys(
        epoch_key, **next_context
    )

    assert all(
        sender_keys[name] != next_keys[name]
        for name in sender_keys
    )
