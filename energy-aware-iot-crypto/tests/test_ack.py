import pytest

from cryptography.exceptions import InvalidTag

from energy_aware_iot_crypto.crypto.ack import (
    decrypt_ack,
    encrypt_ack,
)
from energy_aware_iot_crypto.protocol.messages import AckMessage


@pytest.fixture
def ack_args():
    return {
        "device_id": "iot-device-01",
        "session_id": "iot-session-01",
        "transcript_hash": b"T" * 32,
        "epoch": 5,
        "sequence": 5,
        "state_digest": b"D" * 32,
    }


@pytest.fixture
def ack_keys():
    return {
        "ack_aead_key": b"A" * 32,
        "nonce_key": b"N" * 32,
    }


def test_ack_round_trip(ack_args, ack_keys):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    status = decrypt_ack(
        ciphertext, tag, **ack_keys, **ack_args
    )

    assert status == "accepted"
    assert isinstance(ciphertext, bytes)
    assert len(tag) == 16


def test_rejected_ack_round_trip(ack_args, ack_keys):
    ciphertext, tag = encrypt_ack(
        "rejected", **ack_keys, **ack_args
    )

    assert decrypt_ack(
        ciphertext, tag, **ack_keys, **ack_args
    ) == "rejected"


def test_ack_nonce_is_deterministic_for_same_packet(
    ack_args, ack_keys
):
    first = encrypt_ack("accepted", **ack_keys, **ack_args)
    second = encrypt_ack("accepted", **ack_keys, **ack_args)

    # The nonce is reconstructed internally and is not transmitted.
    # Deterministic nonce and identical authenticated context therefore
    # produce identical ciphertext and tag.
    assert first == second


def test_ack_nonce_changes_for_different_sequence(
    ack_args, ack_keys
):
    original = encrypt_ack("accepted", **ack_keys, **ack_args)

    changed = dict(ack_args)
    changed["sequence"] = 6

    modified = encrypt_ack("accepted", **ack_keys, **changed)

    assert original != modified


def test_ack_ciphertext_tampering_is_rejected(
    ack_args, ack_keys
):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_ack(
            bytes(tampered), tag, **ack_keys, **ack_args
        )


def test_ack_tag_tampering_is_rejected(ack_args, ack_keys):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    tampered_tag = bytearray(tag)
    tampered_tag[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_ack(
            ciphertext, bytes(tampered_tag),
            **ack_keys, **ack_args
        )


def test_ack_wrong_aead_key_is_rejected(ack_args, ack_keys):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    wrong_keys = dict(ack_keys)
    wrong_keys["ack_aead_key"] = b"X" * 32

    with pytest.raises(InvalidTag):
        decrypt_ack(
            ciphertext, tag, **wrong_keys, **ack_args
        )


def test_ack_wrong_nonce_key_is_rejected(ack_args, ack_keys):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    wrong_keys = dict(ack_keys)
    wrong_keys["nonce_key"] = b"X" * 32

    with pytest.raises(InvalidTag):
        decrypt_ack(
            ciphertext, tag, **wrong_keys, **ack_args
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_id", "iot-device-02"),
        ("session_id", "iot-session-02"),
        ("transcript_hash", b"X" * 32),
        ("epoch", 6),
        ("sequence", 6),
        ("state_digest", b"X" * 32),
    ],
)
def test_ack_wrong_packet_context_is_rejected(
    ack_args, ack_keys, field, value
):
    ciphertext, tag = encrypt_ack(
        "accepted", **ack_keys, **ack_args
    )

    changed = dict(ack_args)
    changed[field] = value

    with pytest.raises(InvalidTag):
        decrypt_ack(
            ciphertext, tag, **ack_keys, **changed
        )


def test_ack_status_is_validated(ack_args, ack_keys):
    with pytest.raises(
        ValueError, match="unsupported ACK status"
    ):
        encrypt_ack("unknown", **ack_keys, **ack_args)


def test_ack_message_structure(ack_args):
    message = AckMessage(
        device_id=ack_args["device_id"],
        session_id=ack_args["session_id"],
        epoch=ack_args["epoch"],
        sequence=ack_args["sequence"],
        state_digest=ack_args["state_digest"],
        payload=b"ciphertext",
        authenticator=b"T" * 16,
    )

    assert message.device_id == ack_args["device_id"]
    assert message.session_id == ack_args["session_id"]
    assert message.sequence == 5
    assert message.payload == b"ciphertext"
    assert message.authenticator == b"T" * 16
    assert not hasattr(message, "nonce")
