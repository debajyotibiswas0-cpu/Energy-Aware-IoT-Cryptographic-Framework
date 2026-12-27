import hashlib
import hmac

import pytest

from energy_aware_iot_crypto.device.whitening import (
    Whitening,
    encode_counter,
)


DEVICE_ID = "iot-device-01"
EPOCH = 7
WHITENING_KEY = b"W" * 32


def make_whitening():
    return Whitening(
        whitening_key=WHITENING_KEY,
        device_id=DEVICE_ID.encode("utf-8"),
    )


def expected_decision(epoch):
    message = (
        b"WHITEN"
        + DEVICE_ID.encode("utf-8")
        + epoch.to_bytes(8, "big")
    )
    digest = hmac.new(
        WHITENING_KEY, message, hashlib.sha256
    ).digest()
    value = int.from_bytes(digest[:4], "big")
    return value < (1 << 31)


def test_whitening_decision_uses_32_bit_threshold():
    whitening = make_whitening()

    assert whitening._should_apply(EPOCH, 0.5) == expected_decision(EPOCH)


def test_whitening_decision_is_deterministic():
    whitening = make_whitening()

    first = whitening._should_apply(EPOCH, 0.5)
    second = whitening._should_apply(EPOCH, 0.5)

    assert first == second


def test_probability_one_always_applies():
    result = make_whitening().apply(
        b"conditioned state",
        epoch=EPOCH,
        probability=1.0,
    )

    assert result.applied
    assert result.data != b"conditioned state"


def test_probability_zero_never_applies():
    original = b"conditioned state"
    result = make_whitening().apply(
        original,
        epoch=EPOCH,
        probability=0.0,
    )

    assert not result.applied
    assert result.data == original


def test_probability_half_matches_deterministic_decision():
    original = b"conditioned state"
    result = make_whitening().apply(
        original,
        epoch=EPOCH,
        probability=0.5,
    )

    assert result.applied == expected_decision(EPOCH)
    if not result.applied:
        assert result.data == original


def test_counter_encoding_is_uint64_epoch_and_block_index():
    assert encode_counter(7, 3) == (
        (7).to_bytes(8, "big") + (3).to_bytes(8, "big")
    )


@pytest.mark.parametrize("probability", [-1, 0.25, 0.75, 2])
def test_invalid_whitening_probability_is_rejected(probability):
    with pytest.raises(ValueError):
        make_whitening().apply(
            b"conditioned state",
            epoch=EPOCH,
            probability=probability,
        )
