import hashlib
import hmac
import unittest

from session_manager import (
    derive_bootstrap_seed,
    derive_session_binding_token,
    generate_ephemeral_keypair,
    compute_shared_secret,
)


class TestSessionKeyDerivation(unittest.TestCase):

    def setUp(self):
        self.shared_secret = bytes(range(32))
        self.transcript_hash = bytes(range(32, 64))
        self.device_id = "DEVICE_01"
        self.center_id = "CENTER_01"

    def derive(self, **changes):
        arguments = {
            "shared_secret": self.shared_secret,
            "transcript_hash": self.transcript_hash,
            "device_id": self.device_id,
            "center_id": self.center_id,
        }
        arguments.update(changes)
        return derive_bootstrap_seed(**arguments)

    def test_bootstrap_seed_matches_independent_hkdf(self):
        # RFC 5869 extract and single-block expand.
        prk = hmac.new(
            self.transcript_hash,
            self.shared_secret,
            hashlib.sha256,
        ).digest()

        device = self.device_id.encode("utf-8")
        center = self.center_id.encode("utf-8")

        # Canonical bootstrap context with domain
        # separation and length-prefixed identities.
        info = (
            b"EA-IOT-v1/"
            + len(device).to_bytes(2, "big")
            + device
            + len(center).to_bytes(2, "big")
            + center
            + b"BOOTSTRAP"
        )

        expected = hmac.new(
            prk,
            info + bytes([1]),
            hashlib.sha256,
        ).digest()

        self.assertEqual(self.derive(), expected)
        self.assertEqual(len(expected), 32)

    def test_deterministic_derivation(self):
        self.assertEqual(self.derive(), self.derive())

    def test_context_changes_bootstrap_seed(self):
        for changes in (
            {"device_id": "DEVICE_02"},
            {"center_id": "CENTER_02"},
            {"transcript_hash": bytes(32)},
            {"shared_secret": bytes(32)},
        ):
            with self.subTest(changes=changes):
                self.assertNotEqual(
                    self.derive(),
                    self.derive(**changes),
                )

    def test_invalid_shared_secret_rejected(self):
        for value in (bytes(31), bytes(33), None, "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.derive(shared_secret=value)

    def test_invalid_transcript_hash_rejected(self):
        for value in (bytes(31), bytes(33), None, "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.derive(transcript_hash=value)

    def test_invalid_identities_rejected(self):
        for field in ("device_id", "center_id"):
            for value in ("", None, 123, "A" * 65, "A" + chr(0) + "B"):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        self.derive(**{field: value})

    def test_session_binding_matches_reference(self):
        expected = hashlib.sha256(
            self.transcript_hash + b"SESSION-BIND"
        ).digest()

        self.assertEqual(
            derive_session_binding_token(self.transcript_hash),
            expected,
        )

    def test_invalid_binding_input_rejected(self):
        for value in (bytes(31), bytes(33), None, "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    derive_session_binding_token(value)

    def test_x25519_shared_secret_agreement(self):
        device_private, device_public = generate_ephemeral_keypair()
        center_private, center_public = generate_ephemeral_keypair()

        device_secret = compute_shared_secret(
            device_private, center_public
        )
        center_secret = compute_shared_secret(
            center_private, device_public
        )

        self.assertEqual(device_secret, center_secret)
        self.assertEqual(len(device_secret), 32)
        self.assertTrue(any(device_secret))

    def test_invalid_x25519_public_key_rejected(self):
        private, _ = generate_ephemeral_keypair()

        for value in (bytes(31), bytes(33), bytes(32)):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    compute_shared_secret(private, value)


if __name__ == "__main__":
    unittest.main()
