"""IV-C: Auxiliary diversification, HMAC conditioning and whitening.

Manuscript operations:

    S_aux = HKDF(Seed_i, T_sess || ID_i || AUX-INIT)
    K_cond = HKDF(Seed_i, CONDITION)

    X_t = HMAC_Kcond(
        U_t || A_t || T_sess || ID_i || t
    )

    K_white = HKDF(Seed_i, WHITE)

    W_t = X_t XOR AES-CTR(K_white, C_t)  if whitening is enabled
          X_t                              otherwise

    K_temp(t) = HKDF(
        W_t,
        T_sess || ID_i || t || TEMP
    )

TinyMT-XorShift is auxiliary diversification only. It is not a
cryptographic random-number generator.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from .auxiliary_generator import TinyMTXorShift


_HASH_LEN = hashlib.sha256().digest_size
_UINT64_MAX = (1 << 64) - 1
_VALID_PROBABILITIES = (0.0, 0.5, 1.0)


def _require_bytes(name: str, value: bytes, allow_empty: bool = False) -> None:
    if not isinstance(value, bytes):
        raise TypeError("{} must be bytes".format(name))
    if not allow_empty and not value:
        raise ValueError("{} must not be empty".format(name))


def _encode_uint64(value: int, name: str) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("{} must be an integer".format(name))
    if not 0 <= value <= _UINT64_MAX:
        raise ValueError("{} must fit in uint64".format(name))
    return value.to_bytes(8, "big")


def _hkdf_sha256(
    ikm: bytes,
    info: bytes,
    length: int = _HASH_LEN,
) -> bytes:
    """RFC 5869 HKDF-SHA-256 with an empty salt and explicit info."""
    _require_bytes("ikm", ikm)
    _require_bytes("info", info, allow_empty=True)

    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be an integer")
    if not 1 <= length <= 255 * _HASH_LEN:
        raise ValueError("invalid HKDF output length")

    salt = bytes(_HASH_LEN)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()

    output = bytearray()
    previous = b""
    counter = 1

    while len(output) < length:
        previous = hmac.new(
            prk,
            previous + info + bytes([counter]),
            hashlib.sha256,
        ).digest()
        output.extend(previous)
        counter += 1

    return bytes(output[:length])


@dataclass(frozen=True)
class ConditionedState:
    """Outputs of the complete IV-C processing stage."""

    epoch: int
    auxiliary_output: bytes
    conditioned_output: bytes
    whitening_applied: bool
    whitened_output: bytes
    temporary_material: bytes


class IVCAuxiliaryConditioning:
    """Implements the manuscript's IV-C processing stage."""

    def __init__(
        self,
        *,
        seed_i: bytes,
        t_sess: bytes,
        device_id: str,
        session_id: str,
        control_center_id: str,
    ) -> None:
        _require_bytes("seed_i", seed_i)
        _require_bytes("t_sess", t_sess)

        if len(seed_i) < 32:
            raise ValueError("seed_i must contain at least 32 bytes")
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be a non-empty string")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(control_center_id, str) or not control_center_id:
            raise ValueError("control_center_id must be a non-empty string")

        self._seed_i = bytes(seed_i)
        self._t_sess = bytes(t_sess)
        self._device_id = device_id.encode("utf-8")
        self._session_id = session_id.encode("utf-8")
        self._control_center_id = control_center_id.encode("utf-8")

        # Manuscript: S_aux = HKDF(Seed_i,
        # T_sess || ID_i || AUX-INIT).
        auxiliary_seed = _hkdf_sha256(
            self._seed_i,
            self._t_sess + self._device_id + b"AUX-INIT",
        )
        self._auxiliary = TinyMTXorShift(auxiliary_seed)

        # Manuscript: K_cond = HKDF(Seed_i, CONDITION).
        self._condition_key = _hkdf_sha256(
            self._seed_i,
            b"CONDITION",
        )

        # Manuscript: K_white = HKDF(Seed_i, WHITE).
        # The same key is used for AES-CTR whitening and its
        # deterministic HMAC-based application decision.
        self._white_key = _hkdf_sha256(
            self._seed_i,
            b"WHITE",
        )

    @property
    def condition_key(self) -> bytes:
        return bytes(self._condition_key)

    @property
    def white_key(self) -> bytes:
        """Return K_white for AES-CTR whitening and HMAC decisions."""
        return bytes(self._white_key)

    def export_auxiliary_state(self):
        """Return the auxiliary generator state for checkpoint integration."""
        return self._auxiliary.export_state()

    def import_auxiliary_state(self, state) -> None:
        """Restore the auxiliary generator from an authenticated checkpoint."""
        self._auxiliary.import_state(state)

    def generate(
        self,
        *,
        drbg_output: bytes,
        epoch: int,
        whitening_probability: float,
        whitening,
    ) -> ConditionedState:
        """Execute auxiliary generation, conditioning and temporary derivation."""
        _require_bytes("drbg_output", drbg_output)

        if not isinstance(epoch, int) or isinstance(epoch, bool):
            raise TypeError("epoch must be an integer")
        _encode_uint64(epoch, "epoch")

        if (
            not isinstance(whitening_probability, (int, float))
            or isinstance(whitening_probability, bool)
            or float(whitening_probability) not in _VALID_PROBABILITIES
        ):
            raise ValueError(
                "whitening_probability must be exactly 0, 0.5, or 1"
            )

        probability = float(whitening_probability)
        epoch_bytes = _encode_uint64(epoch, "epoch")

        # A_t: deterministic auxiliary output.
        auxiliary_output = self._auxiliary.generate(len(drbg_output))

        # X_t = HMAC_Kcond(U_t || A_t || T_sess || ID_i || t).
        conditioned_output = hmac.new(
            self._condition_key,
            (
                drbg_output
                + auxiliary_output
                + self._t_sess
                + self._device_id
                + epoch_bytes
            ),
            hashlib.sha256,
        ).digest()

        # Optional whitening is delegated to the dedicated component.
        # Its HMAC decision and AES-CTR transformation use the same K_white.
        whitening_result = whitening.apply(
            conditioned_output,
            epoch=epoch,
            probability=probability,
        )
        whitening_applied = whitening_result.applied
        whitened_output = whitening_result.data

        # K_temp(t) = HKDF(W_t, T_sess || ID_i || t || TEMP).
        temporary_material = _hkdf_sha256(
            whitened_output,
            (
                self._t_sess
                + self._device_id
                + epoch_bytes
                + b"TEMP"
            ),
        )

        return ConditionedState(
            epoch=epoch,
            auxiliary_output=auxiliary_output,
            conditioned_output=conditioned_output,
            whitening_applied=whitening_applied,
            whitened_output=whitened_output,
            temporary_material=temporary_material,
        )
