"""IV-B(a): HMAC-DRBG using SHA-256.

Implements the HMAC_DRBG state-update and generation procedures
with SHA-256, following the HMAC-based construction in NIST SP 800-90A.

Manuscript mapping
------------------
R_0 = HMAC-DRBG.Instantiate(Seed_i, N_drbg, Pers_i)

(U_t, R_{t+1}) = HMAC-DRBG.Generate(R_t, ell_t)

The DRBG is the security-critical pseudorandomness source.
Auxiliary diversification and optional whitening are implemented
in separate methodology components.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional, Tuple


_HASH = hashlib.sha256
_HASH_LEN = _HASH().digest_size
_BLOCK_LEN = _HASH_LEN

# NIST SP 800-90A HMAC_DRBG limits for SHA-256.
_MAX_REQUEST_BYTES = 1 << 16
_MAX_RESEED_INTERVAL = 1 << 48
_MIN_ENTROPY_BYTES = 32
_MIN_NONCE_BYTES = 16


def _require_bytes(name: str, value: bytes) -> None:
    if not isinstance(value, bytes):
        raise TypeError("{} must be bytes".format(name))


def _require_nonempty_bytes(name: str, value: bytes) -> None:
    _require_bytes(name, value)
    if not value:
        raise ValueError("{} must not be empty".format(name))


def _require_length(name: str, value: bytes, length: int) -> None:
    _require_bytes(name, value)
    if len(value) != length:
        raise ValueError(
            "{} must contain exactly {} bytes".format(name, length)
        )


def _require_counter(value: int, name: str) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 1
        or value > _MAX_RESEED_INTERVAL + 1
    ):
        raise ValueError("{} is outside the permitted range".format(name))


@dataclass(frozen=True)
class HMACDRBGState:
    """Serializable internal HMAC-DRBG state."""

    key: bytes
    value: bytes
    reseed_counter: int


class HMACDRBG:
    """HMAC-DRBG with SHA-256.

    The internal state is (K, V, reseed_counter).

    Instantiate:
        K = 0x00 repeated 32 bytes
        V = 0x01 repeated 32 bytes
        Update(entropy_input || nonce || personalization_string)
        reseed_counter = 1

    Generate:
        Optionally Update(additional_input)
        Repeatedly compute V = HMAC(K, V) to produce output
        Update(additional_input)
        Increment reseed_counter

    This implementation does not obtain entropy from the operating
    system. The caller supplies the manuscript-defined Seed_i and
    N_drbg during instantiation.
    """

    def __init__(
        self,
        *,
        entropy_input: bytes,
        nonce: bytes,
        personalization_string: bytes = b"",
    ) -> None:
        _require_nonempty_bytes("entropy_input", entropy_input)
        _require_nonempty_bytes("nonce", nonce)
        _require_bytes("personalization_string", personalization_string)

        if len(nonce) < _MIN_NONCE_BYTES:
            raise ValueError(
                "nonce must contain at least {} bytes".format(
                    _MIN_NONCE_BYTES
                )
            )

        if len(entropy_input) < _MIN_ENTROPY_BYTES:
            raise ValueError(
                "entropy_input must contain at least {} bytes".format(
                    _MIN_ENTROPY_BYTES
                )
            )

        self._key = bytes(_HASH_LEN)
        self._value = bytes([0x01]) * _HASH_LEN
        self._reseed_counter = 1

        seed_material = (
            entropy_input
            + nonce
            + personalization_string
        )

        self._update(seed_material)

    @classmethod
    def instantiate(
        cls,
        seed_i: bytes,
        n_drbg: bytes,
        pers_i: bytes,
    ) -> "HMACDRBG":
        """Instantiate R_0 using the manuscript's three inputs."""
        return cls(
            entropy_input=seed_i,
            nonce=n_drbg,
            personalization_string=pers_i,
        )

    @staticmethod
    def _hmac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, _HASH).digest()

    def _update(self, provided_data: bytes = b"") -> None:
        """Perform the HMAC_DRBG Update operation."""
        _require_bytes("provided_data", provided_data)

        self._key = self._hmac(
            self._key,
            self._value + b"\x00" + provided_data,
        )
        self._value = self._hmac(self._key, self._value)

        if provided_data:
            self._key = self._hmac(
                self._key,
                self._value + b"\x01" + provided_data,
            )
            self._value = self._hmac(self._key, self._value)

    def generate(
        self,
        requested_bytes: int,
        additional_input: bytes = b"",
    ) -> bytes:
        """Generate U_t and advance the internal state to R_{t+1}.

        Args:
            requested_bytes: Number of output bytes, ell_t.
            additional_input: Optional additional input supplied to
                the Generate operation.

        Returns:
            The generated pseudorandom output U_t.
        """
        if (
            not isinstance(requested_bytes, int)
            or isinstance(requested_bytes, bool)
            or requested_bytes < 1
            or requested_bytes > _MAX_REQUEST_BYTES
        ):
            raise ValueError(
                "requested_bytes must be between 1 and {}".format(
                    _MAX_REQUEST_BYTES
                )
            )

        _require_bytes("additional_input", additional_input)

        if self._reseed_counter > _MAX_RESEED_INTERVAL:
            raise RuntimeError(
                "HMAC-DRBG reseed interval exceeded; reseed is required"
            )

        if additional_input:
            self._update(additional_input)

        output = bytearray()

        while len(output) < requested_bytes:
            self._value = self._hmac(self._key, self._value)
            output.extend(self._value)

        self._update(additional_input)
        self._reseed_counter += 1

        return bytes(output[:requested_bytes])

    def reseed(
        self,
        entropy_input: bytes,
        additional_input: bytes = b"",
    ) -> None:
        """Reseed the generator with newly supplied entropy input."""
        _require_nonempty_bytes("entropy_input", entropy_input)
        _require_bytes("additional_input", additional_input)

        if len(entropy_input) < _MIN_ENTROPY_BYTES:
            raise ValueError(
                "entropy_input must contain at least {} bytes".format(
                    _MIN_ENTROPY_BYTES
                )
            )

        self._update(entropy_input + additional_input)
        self._reseed_counter = 1

    def export_state(self) -> HMACDRBGState:
        """Return the complete state needed for deterministic restoration."""
        return HMACDRBGState(
            key=bytes(self._key),
            value=bytes(self._value),
            reseed_counter=self._reseed_counter,
        )

    def restore_state(self, state: HMACDRBGState) -> None:
        """Restore a previously exported DRBG state."""
        if not isinstance(state, HMACDRBGState):
            raise TypeError("state must be an HMACDRBGState")

        _require_length("state.key", state.key, _HASH_LEN)
        _require_length("state.value", state.value, _HASH_LEN)
        _require_counter(state.reseed_counter, "state.reseed_counter")

        self._key = bytes(state.key)
        self._value = bytes(state.value)
        self._reseed_counter = state.reseed_counter

    @property
    def reseed_counter(self) -> int:
        return self._reseed_counter

    @property
    def state(self) -> HMACDRBGState:
        """Read-only snapshot of the current DRBG state."""
        return self.export_state()
