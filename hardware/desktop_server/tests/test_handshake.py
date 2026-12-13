import copy
import hashlib
import struct
import unittest

from contextlib import ExitStack
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

import iv_a_registration_server as registration
import iv_a_session_server as session

from iv_a_registration import (
    derive_registration_nonce,
    build_registration_aad,
    registration_encrypt,
    registration_decrypt,
)

from iv_a_session_transcript import session_transcript_hash

from session_manager import (
    generate_ephemeral_keypair,
    compute_shared_secret,
    derive_bootstrap_seed,
    derive_session_binding_token,
)


class TestIVAAHandshake(unittest.TestCase):

    def setUp(self):
        self.master_key = bytes(range(32))
        self.device_id = "DEVICE_01"
        self.center_id = registration.CENTER_ID

        self.keys = registration.derive_master_subkeys(
            self.master_key,
            self.device_id,
        )

        self.state = {}
        self.pending = {}

        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        # Isolate test state from operational persistent records.
        self.stack.enter_context(
            patch.object(
                registration,
                "_state_file_lock",
                side_effect=ExitStack,
            )
        )

        self.stack.enter_context(
            patch.object(
                registration,
                "_load_state",
                side_effect=lambda: copy.deepcopy(self.state),
            )
        )

        self.stack.enter_context(
            patch.object(
                registration,
                "_persist_state",
                side_effect=self.persist_state,
            )
        )

        self.stack.enter_context(
            patch.object(
                session,
                "get_center_session_counter",
                side_effect=self.center_counter,
            )
        )

        self.stack.enter_context(
            patch.object(
                session,
                "get_session_cache_state",
                return_value=None,
            )
        )

        self.stack.enter_context(
            patch.object(
                session,
                "get_pending_session_state",
                side_effect=self.get_pending,
            )
        )

        self.stack.enter_context(
            patch.object(
                session,
                "store_pending_session_state",
                side_effect=self.store_pending,
            )
        )

        self.stack.enter_context(
            patch.object(
                session,
                "clear_pending_session_state",
            )
        )

    def persist_state(self, state):
        self.state = copy.deepcopy(state)

    def center_counter(self, device_id):
        return self.state[device_id]["center_session_counter"]

    def get_pending(self, device_id, counter):
        return copy.deepcopy(
            self.pending.get((device_id, counter))
        )

    def store_pending(
        self, device_id, counter,
        fingerprint, nonce, ciphertext
    ):
        self.pending[(device_id, counter)] = {
            "fingerprint": fingerprint,
            "nonce": nonce,
            "ciphertext": ciphertext,
        }

    def make_registration(self, counter=1):
        nonce = derive_registration_nonce(
            self.keys["K_MAC"], b"INIT", counter
        )

        identity = self.device_id.encode("utf-8")

        plaintext = (
            bytes([len(identity)])
            + identity
            + struct.pack(">Q", counter)
            + nonce
        )

        aad = build_registration_aad(
            self.device_id,
            self.center_id,
            "M_reg",
            counter,
            0,
        )

        ciphertext = registration_encrypt(
            self.keys["K_AEAD"],
            nonce,
            aad,
            plaintext,
        )

        return {
            "type": "M_reg",
            "device_id": self.device_id,
            "counter": counter,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

    def register(self, message):
        return registration.process_registration_request(
            message,
            self.device_id,
            self.master_key,
        )

    def make_session(self, counter=1):
        private, public = generate_ephemeral_keypair()

        nonce = derive_registration_nonce(
            self.keys["K_MAC"],
            b"SESSION",
            counter,
        )

        identity = self.device_id.encode("utf-8")

        plaintext = (
            bytes([len(identity)])
            + identity
            + struct.pack(">Q", counter)
            + nonce
            + public
        )

        aad = build_registration_aad(
            self.device_id,
            self.center_id,
            "M_req",
            counter,
            0,
        )

        ciphertext = registration_encrypt(
            self.keys["K_AEAD"],
            nonce,
            aad,
            plaintext,
        )

        message = {
            "type": "M_req",
            "device_id": self.device_id,
            "device_counter": counter,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

        return message, private, public

    def establish(self, message):
        return session.process_session_request(
            message,
            self.device_id,
            self.master_key,
        )

    @staticmethod
    def tamper(hex_value):
        value = bytearray.fromhex(hex_value)
        value[-1] ^= 1
        return value.hex()

    def test_valid_registration_and_authenticated_ack(self):
        request = self.make_registration()
        ack = self.register(request)

        self.assertEqual(ack["type"], "M_ack")
        self.assertEqual(ack["device_id"], self.device_id)
        self.assertEqual(ack["device_counter"], 1)
        self.assertEqual(ack["center_counter"], 1)

        nonce = bytes.fromhex(ack["nonce"])

        self.assertEqual(
            nonce,
            derive_registration_nonce(
                self.keys["K_MAC"], b"INIT-ACK", 1
            ),
        )

        aad = build_registration_aad(
            self.device_id,
            self.center_id,
            "M_ack",
            1,
            1,
        )

        plaintext = registration_decrypt(
            self.keys["K_AEAD"],
            nonce,
            aad,
            bytes.fromhex(ack["ciphertext"]),
        )

        expected = (
            struct.pack(">Q", 1)
            + bytes.fromhex(request["nonce"])
            + struct.pack(">Q", 1)
            + nonce
        )

        self.assertEqual(plaintext, expected)

        record = self.state[self.device_id]

        self.assertEqual(record["device_counter"], 1)
        self.assertEqual(record["center_counter"], 1)
        self.assertEqual(record["center_session_counter"], 1)

    def test_tampered_registration_rejected(self):
        request = self.make_registration()

        request["ciphertext"] = self.tamper(
            request["ciphertext"]
        )

        with self.assertRaises(InvalidTag):
            self.register(request)

        self.assertEqual(self.state, {})

    def test_modified_registration_counter_rejected(self):
        request = self.make_registration()
        request["counter"] += 1

        with self.assertRaises(ValueError):
            self.register(request)

        self.assertEqual(self.state, {})

    def test_registration_retransmission_is_idempotent(self):
        request = self.make_registration()

        first = self.register(request)
        previous = copy.deepcopy(self.state)

        second = self.register(request)

        self.assertEqual(first, second)
        self.assertEqual(self.state, previous)

    def test_stale_registration_rejected(self):
        self.register(self.make_registration(2))
        previous = copy.deepcopy(self.state)

        with self.assertRaises(ValueError):
            self.register(self.make_registration(1))

        self.assertEqual(self.state, previous)

    def test_valid_authenticated_session_establishment(self):
        self.register(self.make_registration())

        request, private, public = self.make_session()

        result = self.establish(request)
        response = result["message"]

        self.assertEqual(response["type"], "M_res")
        self.assertEqual(response["device_id"], self.device_id)
        self.assertEqual(response["device_counter"], 1)
        self.assertEqual(response["center_counter"], 1)

        device_nonce = bytes.fromhex(request["nonce"])
        center_nonce = bytes.fromhex(response["nonce"])

        self.assertEqual(
            center_nonce,
            derive_registration_nonce(
                self.keys["K_MAC"], b"SESSION-RESP", 1
            ),
        )

        aad = build_registration_aad(
            self.device_id,
            self.center_id,
            "M_res",
            1,
            1,
        )

        response_ciphertext = bytes.fromhex(
            response["ciphertext"]
        )

        plaintext = registration_decrypt(
            self.keys["K_AEAD"],
            center_nonce,
            aad,
            response_ciphertext,
        )

        self.assertEqual(len(plaintext), 64)
        self.assertEqual(plaintext[:12], device_nonce)
        self.assertEqual(
            struct.unpack(">Q", plaintext[12:20])[0],
            1,
        )
        self.assertEqual(plaintext[20:32], center_nonce)

        center_public = plaintext[32:64]

        shared = compute_shared_secret(
            private,
            center_public,
        )

        transcript = session_transcript_hash(
            self.device_id,
            self.center_id,
            1,
            1,
            device_nonce,
            center_nonce,
            public,
            center_public,
            bytes.fromhex(request["ciphertext"])[:-16],
            response_ciphertext[:-16],
        )

        bootstrap = derive_bootstrap_seed(
            shared,
            transcript,
            self.device_id,
            self.center_id,
        )

        binding = derive_session_binding_token(transcript)

        self.assertEqual(result["shared_secret_z"], shared)
        self.assertEqual(result["transcript_hash"], transcript)
        self.assertEqual(result["bootstrap_seed"], bootstrap)
        self.assertEqual(
            result["session_binding_token"],
            binding,
        )

        self.assertFalse(result["session_cache_restored"])

    def test_tampered_session_request_rejected(self):
        self.register(self.make_registration())

        request, _, _ = self.make_session()

        request["ciphertext"] = self.tamper(
            request["ciphertext"]
        )

        with self.assertRaises(InvalidTag):
            self.establish(request)

        self.assertEqual(self.pending, {})

    def test_wrong_session_identity_rejected(self):
        self.register(self.make_registration())

        request, _, _ = self.make_session()
        request["device_id"] = "DEVICE_02"

        with self.assertRaises(ValueError):
            self.establish(request)

        self.assertEqual(self.pending, {})

    def test_unsynchronized_session_counter_rejected(self):
        self.register(self.make_registration())

        request, _, _ = self.make_session(counter=2)

        with self.assertRaises(ValueError):
            self.establish(request)

        self.assertEqual(self.pending, {})

    def test_pending_session_retransmission_is_idempotent(self):
        self.register(self.make_registration())

        request, _, _ = self.make_session()

        first = self.establish(request)
        previous = copy.deepcopy(self.pending)

        second = self.establish(request)

        for field in (
            "message",
            "transcript_hash",
            "bootstrap_seed",
            "session_binding_token",
            "shared_secret_z",
            "session_request_fingerprint",
        ):
            with self.subTest(field=field):
                self.assertEqual(first[field], second[field])

        self.assertEqual(self.pending, previous)

    def test_different_request_at_same_counter_rejected(self):
        self.register(self.make_registration())

        first, _, _ = self.make_session()
        self.establish(first)

        previous = copy.deepcopy(self.pending)

        second, _, _ = self.make_session()

        with self.assertRaises(ValueError):
            self.establish(second)

        self.assertEqual(self.pending, previous)

    def test_tampered_session_response_rejected(self):
        self.register(self.make_registration())

        request, _, _ = self.make_session()
        response = self.establish(request)["message"]

        aad = build_registration_aad(
            self.device_id,
            self.center_id,
            "M_res",
            response["center_counter"],
            1,
        )

        ciphertext = bytes.fromhex(
            self.tamper(response["ciphertext"])
        )

        with self.assertRaises(InvalidTag):
            registration_decrypt(
                self.keys["K_AEAD"],
                bytes.fromhex(response["nonce"]),
                aad,
                ciphertext,
            )


if __name__ == "__main__":
    unittest.main()
