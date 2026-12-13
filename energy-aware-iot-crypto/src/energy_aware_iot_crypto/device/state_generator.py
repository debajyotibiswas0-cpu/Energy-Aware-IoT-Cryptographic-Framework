"""IV-B and IV-C: deterministic session-bound state generation.

IV-B:
    R_0 = HMAC-DRBG.Instantiate(Seed_i, N_drbg, Pers_i)
    (U_t, R_{t+1}) = HMAC-DRBG.Generate(R_t, l_t)

IV-C:
    S_aux = HKDF(Seed_i, T_sess || ID_i || AUX-INIT)
    K_cond = HKDF(Seed_i, CONDITION)
    X_t = HMAC_Kcond(U_t || A_t || T_sess || ID_i || t)
    K_white = HKDF(Seed_i, WHITE)
    W_t = X_t XOR AES-CTR(K_white, C_t), when whitening is selected
    K_temp(t) = HKDF(W_t, T_sess || ID_i || t || TEMP)

The auxiliary TinyMT-XorShift generator is deterministic diversification,
not a cryptographic random-number generator.

The constructor and checkpoint interfaces are retained for compatibility
with the device, receiver, and checkpoint codecs.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import Optional

from ..crypto.auxiliary_generator import AuxiliaryState, _STATE_VERSION
from ..crypto.hmac_drbg import HMACDRBG, HMACDRBGState
from ..crypto.state_conditioning import IVCAuxiliaryConditioning
from .whitening import Whitening


_HASH_LEN = 32
_MAX_GENERATION_INDEX = (1 << 64) - 1
_CHECKPOINT_LABEL = b"EA-IOT-v1/CHECKPOINT-AUTH/"


def _require_bytes(
    name: str,
    value: bytes,
    *,
    allow_empty: bool = False,
) -> None:
    if not isinstance(value, bytes):
        raise TypeError("{} must be bytes".format(name))
    if not allow_empty and not value:
        raise ValueError("{} must not be empty".format(name))


def _encode_field(value: bytes) -> bytes:
    _require_bytes("encoded field", value, allow_empty=True)
    if len(value) >= (1 << 32):
        raise ValueError("field is too large")
    return len(value).to_bytes(4, "big") + value


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf_sha256(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = _HASH_LEN,
) -> bytes:
    """RFC 5869 HKDF-SHA-256."""
    _require_bytes("ikm", ikm)
    _require_bytes("salt", salt, allow_empty=True)
    _require_bytes("info", info, allow_empty=True)

    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be an integer")
    if not 1 <= length <= 255 * _HASH_LEN:
        raise ValueError("invalid HKDF output length")

    effective_salt = salt if salt else bytes(_HASH_LEN)
    prk = _hmac_sha256(effective_salt, ikm)

    output = bytearray()
    previous = b""
    counter = 1

    while len(output) < length:
        previous = _hmac_sha256(
            prk,
            previous + info + bytes([counter]),
        )
        output.extend(previous)
        counter += 1

    return bytes(output[:length])


@dataclass(frozen=True)
class GenerationContext:
    """Identifiers binding generated state to one established session.

    Compatibility note:
    The existing project stores T_sess in the field named transcript_hash.
    The field name is retained for compatibility with existing constructors
    and checkpoint serialization.
    """

    device_id: str
    session_id: str
    transcript_hash: bytes
    control_center_id: str = "CONTROL_CENTER_01"

    def __post_init__(self) -> None:
        if not isinstance(self.device_id, str) or not self.device_id:
            raise ValueError("device_id must be a non-empty string")
        if not isinstance(self.session_id, str) or not self.session_id:
            raise ValueError("session_id must be a non-empty string")
        _require_bytes("transcript_hash", self.transcript_hash)

        if len(self.transcript_hash) != _HASH_LEN:
            raise ValueError("transcript_hash must be 32 bytes")

        if (
            not isinstance(self.control_center_id, str)
            or not self.control_center_id
        ):
            raise ValueError(
                "control_center_id must be a non-empty string"
            )

    @property
    def session_token(self) -> bytes:
        """Return the established session binding T_sess."""
        return self.transcript_hash

    @property
    def encoded_control_center_id(self) -> bytes:
        return self.control_center_id.encode("utf-8")

    @property
    def encoded_device_id(self) -> bytes:
        return self.device_id.encode("utf-8")

    @property
    def encoded_session_id(self) -> bytes:
        return self.session_id.encode("utf-8")

    def encode(self) -> bytes:
        """Canonical context representation for checkpoint authentication."""
        return (
            b"EA-IOT-v1/GENERATION-CONTEXT/"
            + _encode_field(self.encoded_device_id)
            + _encode_field(self.encoded_session_id)
            + _encode_field(self.encoded_control_center_id)
            + self.session_token
        )


@dataclass(frozen=True)
class GeneratedState:
    """Generated intermediate material for one epoch."""

    epoch: int
    drbg_output: bytes
    auxiliary_output: bytes
    conditioned_output: bytes
    whitening_applied: bool
    whitened_output: bytes
    temporary_material: bytes


class StateGenerator:
    """Generate IV-B/IV-C state for consecutive protocol epochs."""

    def __init__(
        self,
        *,
        shared_secret: bytes,
        context: GenerationContext,
        initial_epoch: int = 0,
        decision_truncation_bits: Optional[int] = None,
        half_probability_threshold: Optional[int] = None,
        checkpoint_key: Optional[bytes] = None,
    ) -> None:
        _require_bytes("shared_secret", shared_secret)

        if len(shared_secret) < _HASH_LEN:
            raise ValueError(
                "shared_secret (Seed_i) must contain at least 32 bytes"
            )

        if not isinstance(context, GenerationContext):
            raise TypeError("context must be a GenerationContext")

        if (
            not isinstance(initial_epoch, int)
            or isinstance(initial_epoch, bool)
            or not 0 <= initial_epoch <= _MAX_GENERATION_INDEX
        ):
            raise ValueError(
                "initial_epoch must be a valid unsigned 64-bit integer"
            )

        if decision_truncation_bits is None:
            decision_truncation_bits = 32
        if half_probability_threshold is None:
            half_probability_threshold = 1 << (decision_truncation_bits - 1)
        self._decision_truncation_bits = decision_truncation_bits
        self._half_probability_threshold = half_probability_threshold

        self.context = context
        self._last_epoch = initial_epoch - 1

        # The engine currently supplies bootstrap.seed_i as shared_secret.
        # Therefore this value is Seed_i, not a new key to be re-derived.
        self._seed = bytes(shared_secret)
        self._t_sess = context.session_token
        self._device_id = context.encoded_device_id

        # Checkpoint authentication is independent of the operational
        # conditioning and whitening keys.
        if checkpoint_key is None:
            # Compatibility path for callers that have not yet supplied
            # the stable K_m,i-derived persistence key.
            self._checkpoint_key = _hkdf_sha256(
                self._seed,
                salt=self._t_sess,
                info=(
                    _CHECKPOINT_LABEL
                    + _encode_field(self._device_id)
                    + _encode_field(context.encoded_session_id)
                ),
            )
        else:
            _require_bytes("checkpoint_key", checkpoint_key)
            if len(checkpoint_key) != _HASH_LEN:
                raise ValueError("checkpoint_key must be exactly 32 bytes")
            self._checkpoint_key = bytes(checkpoint_key)

        # IV-B: session-bound HMAC-DRBG parameter derivation.
        # This matches the ESP32 and desktop implementations.
        n_drbg = _hkdf_sha256(
            self._seed,
            salt=self._t_sess,
            info=b"IV-A/" + self._device_id + b"/DRBG-NONCE",
            length=16,
        )
        pers_i = _hkdf_sha256(
            self._seed,
            salt=self._t_sess,
            info=b"IV-A/" + self._device_id + b"/DRBG-PERSONAL",
            length=32,
        )

        self._drbg = HMACDRBG.instantiate(
            self._seed,
            n_drbg,
            pers_i,
        )

        # IV-C: auxiliary generation, keyed conditioning, whitening,
        # and temporary-material derivation.
        self._conditioning = IVCAuxiliaryConditioning(
            seed_i=self._seed,
            t_sess=self._t_sess,
            device_id=context.device_id,
            session_id=context.session_id,
            control_center_id=context.control_center_id,
        )

        self._condition_key = self._conditioning.condition_key

        # Manuscript: K_white is used for both AES-CTR and
        # the HMAC decision over WHITEN || ID_i || epoch.
        self._whitening = Whitening(
            whitening_key=self.whitening_key,
            device_id=self.context.encoded_device_id,
            decision_truncation_bits=self._decision_truncation_bits,
            half_probability_threshold=self._half_probability_threshold,
        )

    @property
    def last_epoch(self) -> int:
        return self._last_epoch

    @property
    def whitening_key(self) -> bytes:
        """Return K_white for compatibility with existing callers."""
        return self._conditioning.white_key

    def generate(
        self,
        epoch: int,
        whitening_probability: float = 0.0,
    ) -> GeneratedState:
        """Generate exactly the next epoch's DRBG and IV-C state."""
        if (
            not isinstance(epoch, int)
            or isinstance(epoch, bool)
            or not 0 <= epoch <= _MAX_GENERATION_INDEX
        ):
            raise ValueError(
                "epoch must be a valid unsigned 64-bit integer"
            )

        if epoch != self._last_epoch + 1:
            raise ValueError(
                "epochs must be generated consecutively; expected {}, got {}"
                .format(self._last_epoch + 1, epoch)
            )

        # Generate the 32-byte U_t using the same no-additional-input
        # Generate procedure as the ESP32 and desktop implementations.

        # Snapshot both state machines before generation. IV-B and IV-C
        # must advance atomically as one cryptographic generation epoch.
        previous_drbg_state = self._drbg.export_state()
        previous_auxiliary_state = (
            self._conditioning.export_auxiliary_state()
        )

        try:
            drbg_output = self._drbg.generate(_HASH_LEN)

            # IV-C performs auxiliary generation, HMAC conditioning,
            # optional whitening, and K_temp derivation.
            conditioned = self._conditioning.generate(
                drbg_output=drbg_output,
                epoch=epoch,
                whitening_probability=whitening_probability,
                whitening=self._whitening,
            )

        except Exception:
            # Restore both generators so retrying this epoch cannot use
            # a partially advanced DRBG or auxiliary-generator state.
            self._drbg.restore_state(previous_drbg_state)
            self._conditioning.import_auxiliary_state(
                previous_auxiliary_state
            )
            raise

        # Commit the epoch only after IV-B and IV-C both succeed.
        self._last_epoch = epoch

        return GeneratedState(
            epoch=epoch,
            drbg_output=drbg_output,
            auxiliary_output=conditioned.auxiliary_output,
            conditioned_output=conditioned.conditioned_output,
            whitening_applied=conditioned.whitening_applied,
            whitened_output=conditioned.whitened_output,
            temporary_material=conditioned.temporary_material,
        )

    @staticmethod
    def _drbg_state_tuple(state) -> tuple:
        """Convert the IV-B state object to the checkpoint codec format."""
        if isinstance(state, tuple) and len(state) == 3:
            return state

        if isinstance(state, HMACDRBGState):
            return (
                state.key,
                state.value,
                state.reseed_counter,
            )

        raise ValueError("unsupported HMAC-DRBG state representation")

    def _checkpoint_tag(self, checkpoint: dict) -> bytes:
        """Authenticate the generator checkpoint using canonical fields."""
        required = {
            "context",
            "seed",
            "condition_key",
            "last_epoch",
            "drbg_state",
            "auxiliary_state",
        }

        if not isinstance(checkpoint, dict) or set(checkpoint) != required:
            raise ValueError("invalid checkpoint contents")

        context = checkpoint["context"]
        seed = checkpoint["seed"]
        condition_key = checkpoint["condition_key"]
        last_epoch = checkpoint["last_epoch"]
        drbg_state = checkpoint["drbg_state"]
        auxiliary_state = checkpoint["auxiliary_state"]

        if context != self.context:
            raise ValueError("checkpoint context mismatch")
        if seed != self._seed:
            raise ValueError("checkpoint seed mismatch")
        if condition_key != self._condition_key:
            raise ValueError("checkpoint conditioning-key mismatch")

        if (
            not isinstance(last_epoch, int)
            or isinstance(last_epoch, bool)
            or not -1 <= last_epoch <= _MAX_GENERATION_INDEX
        ):
            raise ValueError("invalid checkpoint epoch")

        drbg_state = self._drbg_state_tuple(drbg_state)
        drbg_key, drbg_value, reseed_counter = drbg_state

        _require_bytes("checkpoint DRBG key", drbg_key)
        _require_bytes("checkpoint DRBG value", drbg_value)

        if len(drbg_key) != _HASH_LEN or len(drbg_value) != _HASH_LEN:
            raise ValueError("invalid DRBG checkpoint key/value length")

        if (
            not isinstance(reseed_counter, int)
            or isinstance(reseed_counter, bool)
            or not 1 <= reseed_counter <= (1 << 48) + 1
        ):
            raise ValueError("invalid DRBG checkpoint counter")

        if not isinstance(auxiliary_state, AuxiliaryState):
            raise ValueError("invalid auxiliary checkpoint state")
        if auxiliary_state.version != _STATE_VERSION:
            raise ValueError("invalid auxiliary checkpoint version")

        tiny_words = auxiliary_state.tinymt_state
        if (
            not isinstance(tiny_words, tuple)
            or len(tiny_words) != 4
            or any(
                not isinstance(word, int)
                or isinstance(word, bool)
                or not 0 <= word <= 0xFFFFFFFF
                for word in tiny_words
            )
        ):
            raise ValueError("invalid TinyMT32 checkpoint words")

        if (
            (tiny_words[0] & 0x7FFFFFFF) == 0
            and tiny_words[1] == 0
            and tiny_words[2] == 0
            and tiny_words[3] == 0
        ):
            raise ValueError("all-zero TinyMT32 state is invalid")

        xorshift_word = auxiliary_state.xorshift_state
        if (
            not isinstance(xorshift_word, int)
            or isinstance(xorshift_word, bool)
            or not 1 <= xorshift_word <= 0xFFFFFFFF
        ):
            raise ValueError("invalid XorShift32 checkpoint word")

        generated_bytes = auxiliary_state.generated_bytes
        if (
            not isinstance(generated_bytes, int)
            or isinstance(generated_bytes, bool)
            or not 0 <= generated_bytes <= _MAX_GENERATION_INDEX
        ):
            raise ValueError("invalid auxiliary checkpoint byte counter")

        fields = (
            context.encode(),
            seed,
            condition_key,
            (last_epoch + 1).to_bytes(9, "big"),
            drbg_key,
            drbg_value,
            reseed_counter.to_bytes(8, "big"),
            struct.pack(">I", auxiliary_state.version),
            b"".join(
                struct.pack(">I", word) for word in tiny_words
            ),
            struct.pack(">I", xorshift_word),
            generated_bytes.to_bytes(8, "big"),
        )

        message = bytearray(_CHECKPOINT_LABEL)
        for field in fields:
            message.extend(_encode_field(field))

        return _hmac_sha256(self._checkpoint_key, bytes(message))

    def export_checkpoint(self) -> dict:
        """Export authenticated DRBG and auxiliary-generator state.

        The HMAC detects checkpoint modification. It does not prevent
        rollback to an older valid checkpoint; external monotonic storage
        is still required for rollback protection.
        """
        drbg_state = self._drbg_state_tuple(
            self._drbg.export_state()
        )

        checkpoint = {
            "context": self.context,
            "seed": self._seed,
            "condition_key": self._condition_key,
            "last_epoch": self._last_epoch,
            "drbg_state": drbg_state,
            "auxiliary_state": (
                self._conditioning.export_auxiliary_state()
            ),
        }

        checkpoint["authenticator"] = self._checkpoint_tag(checkpoint)
        return checkpoint

    def restore_checkpoint(self, checkpoint: dict) -> None:
        """Authenticate and atomically restore generator state."""
        if not isinstance(checkpoint, dict):
            raise TypeError("checkpoint must be a dictionary")

        required = {
            "context",
            "seed",
            "condition_key",
            "last_epoch",
            "drbg_state",
            "auxiliary_state",
            "authenticator",
        }

        if set(checkpoint) != required:
            raise ValueError("invalid checkpoint fields")

        authenticator = checkpoint["authenticator"]
        if not isinstance(authenticator, bytes):
            raise ValueError("invalid checkpoint authenticator")

        contents = {
            key: value
            for key, value in checkpoint.items()
            if key != "authenticator"
        }

        expected = self._checkpoint_tag(contents)
        if not hmac.compare_digest(expected, authenticator):
            raise ValueError("checkpoint authentication failed")

        drbg_state = self._drbg_state_tuple(checkpoint["drbg_state"])
        auxiliary_state = checkpoint["auxiliary_state"]
        last_epoch = checkpoint["last_epoch"]

        # Preserve the current state so a failed restore is atomic.
        previous_drbg = self._drbg_state_tuple(
            self._drbg.export_state()
        )
        previous_auxiliary = (
            self._conditioning.export_auxiliary_state()
        )
        previous_epoch = self._last_epoch

        try:
            restored_drbg = HMACDRBGState(
                key=drbg_state[0],
                value=drbg_state[1],
                reseed_counter=drbg_state[2],
            )

            self._drbg.restore_state(restored_drbg)
            self._conditioning.import_auxiliary_state(auxiliary_state)
            self._last_epoch = last_epoch

        except Exception:
            previous_state = HMACDRBGState(
                key=previous_drbg[0],
                value=previous_drbg[1],
                reseed_counter=previous_drbg[2],
            )
            self._drbg.restore_state(previous_state)
            self._conditioning.import_auxiliary_state(
                previous_auxiliary
            )
            self._last_epoch = previous_epoch
            raise
