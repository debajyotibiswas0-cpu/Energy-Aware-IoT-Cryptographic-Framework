"""Paper IV-B(a): desktop HMAC-DRBG state generation.

R_0 = HMAC-DRBG.Instantiate(Seed_i, N_drbg, Pers_i)
(U_t, R_{t+1}) = HMAC-DRBG.Generate(R_t, ell_t)

Parameter derivation matches ESP32 state_derivation.c:
    N_drbg = HKDF-SHA256(Seed_i, salt=T_sess,
                         info="IV-A/" || ID_i || "/DRBG-NONCE",
                         length=16)
    Pers_i = HKDF-SHA256(Seed_i, salt=T_sess,
                         info="IV-A/" || ID_i || "/DRBG-PERSONAL",
                         length=32)

The 32-byte generation length matches the existing ESP32
operational_state.c implementation.
"""

import hmac
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


SEED_SIZE = 32
SESSION_TOKEN_SIZE = 32
NONCE_SIZE = 16
PERSONALIZATION_SIZE = 32
OUTPUT_SIZE = 32
MAX_REQUEST_SIZE = 1024
MAX_RESEED_INTERVAL = 1 << 48


def _require_bytes(name, value, length):
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(
            "{} must contain exactly {} bytes".format(name, length)
        )


def _derive_parameter(seed_i, t_sess, device_id, label, length):
    identity = device_id.encode("utf-8")
    info = b"IV-A/" + identity + b"/" + label

    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=t_sess,
        info=info,
    ).derive(seed_i)


class HMACDRBG:
    """HMAC-DRBG using SHA-256 and the K/V state representation."""

    def __init__(self, seed_i, nonce, personalization):
        _require_bytes("Seed_i", seed_i, SEED_SIZE)
        _require_bytes("N_drbg", nonce, NONCE_SIZE)
        _require_bytes(
            "Pers_i", personalization, PERSONALIZATION_SIZE
        )

        self.K = bytes(32)
        self.V = b"\x01" * 32
        self.reseed_counter = 1

        self._update(seed_i + nonce + personalization)

    def _update(self, provided_data=b""):
        self.K = hmac.new(
            self.K,
            self.V + b"\x00" + provided_data,
            hashlib.sha256,
        ).digest()

        self.V = hmac.new(
            self.K, self.V, hashlib.sha256
        ).digest()

        if provided_data:
            self.K = hmac.new(
                self.K,
                self.V + b"\x01" + provided_data,
                hashlib.sha256,
            ).digest()

            self.V = hmac.new(
                self.K, self.V, hashlib.sha256
            ).digest()

    def generate(self, requested_bytes):
        if (
            not isinstance(requested_bytes, int)
            or isinstance(requested_bytes, bool)
            or not 1 <= requested_bytes <= MAX_REQUEST_SIZE
        ):
            raise ValueError("Invalid DRBG output length")

        if self.reseed_counter == 0 or (
            self.reseed_counter > MAX_RESEED_INTERVAL
        ):
            raise RuntimeError("HMAC-DRBG reseed required")

        output = bytearray()

        while len(output) < requested_bytes:
            self.V = hmac.new(
                self.K, self.V, hashlib.sha256
            ).digest()

            remaining = requested_bytes - len(output)
            output.extend(self.V[:remaining])

        # ESP32 calls Generate with additional_input = NULL, length = 0.
        self._update(b"")
        self.reseed_counter += 1

        return bytes(output)

    def export_state(self):
        return {
            "K": self.K,
            "V": self.V,
            "reseed_counter": self.reseed_counter,
        }


def initialize_iv_b(seed_i, t_sess, device_id):
    """Instantiate the IV-B DRBG and generate U_0."""

    _require_bytes("Seed_i", seed_i, SEED_SIZE)
    _require_bytes("T_sess", t_sess, SESSION_TOKEN_SIZE)

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
        or len(device_id.encode("utf-8")) > 64
    ):
        raise ValueError("Invalid device identity")

    n_drbg = _derive_parameter(
        seed_i,
        t_sess,
        device_id,
        b"DRBG-NONCE",
        NONCE_SIZE,
    )

    pers_i = _derive_parameter(
        seed_i,
        t_sess,
        device_id,
        b"DRBG-PERSONAL",
        PERSONALIZATION_SIZE,
    )

    drbg = HMACDRBG(
        seed_i=seed_i,
        nonce=n_drbg,
        personalization=pers_i,
    )

    u_0 = drbg.generate(OUTPUT_SIZE)

    return {
        "drbg": drbg,
        "U_0": u_0,
        "epoch": 0,
        "output_length": OUTPUT_SIZE,
    }
