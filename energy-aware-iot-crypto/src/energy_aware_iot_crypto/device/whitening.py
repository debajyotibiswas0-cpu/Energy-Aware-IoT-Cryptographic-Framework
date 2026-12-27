"""AES-CTR whitening with deterministic, replayable epoch decisions.

The 128-bit counter is encoded as uint64_be(epoch) ||
uint64_be(block_index). Both fields use network byte order (big-endian).
The whitening probability is supplied by authenticated controller policy;
this module does not select that policy.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


_VALID_PROBABILITIES = (0.0, 0.5, 1.0)
_UINT64_MAX = (1 << 64) - 1


def _require_bytes(name: str, value: bytes, *, allow_empty: bool = False) -> None:
    if not isinstance(value, bytes):
        raise TypeError("{} must be bytes".format(name))
    if not allow_empty and not value:
        raise ValueError("{} must not be empty".format(name))


def _encode_uint64(value: int, name: str) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("{} must be an integer".format(name))
    if not 0 <= value <= _UINT64_MAX:
        raise ValueError("{} must fit in an unsigned 64-bit integer".format(name))
    return value.to_bytes(8, "big")


def encode_counter(epoch: int, block_index: int) -> bytes:
    """128-bit AES-CTR counter: uint64_be(epoch) || uint64_be(block_index).

    Both fields use network byte order (big-endian). The block index
    starts at zero and increments for each AES block within an epoch.
    """
    return _encode_uint64(epoch, "epoch") + _encode_uint64(
        block_index, "block_index"
    )


@dataclass(frozen=True)
class WhiteningResult:
    epoch: int
    probability: float
    applied: bool
    data: bytes


class Whitening:
    """Apply optional deterministic AES-CTR whitening to epoch material."""

    def __init__(
        self,
        *,
        whitening_key: bytes,
        device_id: bytes,
        decision_truncation_bits: int = 32,
        half_probability_threshold: int = 1 << 31,
    ) -> None:
        _require_bytes("whitening_key", whitening_key)
        _require_bytes("device_id", device_id)

        if len(whitening_key) not in (16, 24, 32):
            raise ValueError("whitening_key must be 16, 24, or 32 bytes")

        self._whitening_key = bytes(whitening_key)
        self._device_id = bytes(device_id)
        if (
            not isinstance(decision_truncation_bits, int)
            or isinstance(decision_truncation_bits, bool)
            or not 1 <= decision_truncation_bits <= 256
        ):
            raise ValueError('decision_truncation_bits must be in [1, 256]')
        if (
            not isinstance(half_probability_threshold, int)
            or isinstance(half_probability_threshold, bool)
            or half_probability_threshold != (
                1 << (decision_truncation_bits - 1)
            )
        ):
            raise ValueError(
                "half_probability_threshold must equal "
                "2**(decision_truncation_bits - 1)"
            )
        self._decision_truncation_bits = decision_truncation_bits
        self._half_probability_threshold = half_probability_threshold

    def _should_apply(self, epoch: int, probability: float) -> bool:
        epoch_bytes = _encode_uint64(epoch, "epoch")
        if probability == 1.0:
            return True
        if probability == 0.0:
            return False

        message = (
            b"WHITEN"
            + self._device_id
            + epoch_bytes
        )
        digest = hmac.new(
            self._whitening_key, message, hashlib.sha256
        ).digest()

        byte_count = (self._decision_truncation_bits + 7) // 8
        decision_value = int.from_bytes(digest[:byte_count], "big")
        excess_bits = byte_count * 8 - self._decision_truncation_bits
        decision_value >>= excess_bits
        return decision_value < self._half_probability_threshold

    def apply(
        self,
        data: bytes,
        *,
        epoch: int,
        probability: float,
    ) -> WhiteningResult:
        _require_bytes("data", data, allow_empty=True)
        _encode_uint64(epoch, "epoch")

        if (
            not isinstance(probability, (int, float))
            or isinstance(probability, bool)
            or float(probability) not in _VALID_PROBABILITIES
        ):
            raise ValueError("probability must be exactly 0, 0.5, or 1")

        probability = float(probability)
        should_apply = self._should_apply(epoch, probability)

        if not should_apply or not data:
            return WhiteningResult(
                epoch=epoch,
                probability=probability,
                applied=False,
                data=data,
            )

        output = bytearray()
        for block_index, offset in enumerate(range(0, len(data), 16)):
            counter = encode_counter(epoch, block_index)
            encryptor = Cipher(
                algorithms.AES(self._whitening_key),
                modes.CTR(counter),
            ).encryptor()
            chunk = data[offset:offset + 16]
            output.extend(encryptor.update(chunk) + encryptor.finalize())

        return WhiteningResult(
            epoch=epoch,
            probability=probability,
            applied=True,
            data=bytes(output),
        )
