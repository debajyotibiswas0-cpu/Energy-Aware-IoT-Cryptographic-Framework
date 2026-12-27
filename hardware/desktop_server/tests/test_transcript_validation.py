import hashlib
import struct
import unittest

from iv_a_session_transcript import (
    build_session_transcript,
    session_transcript_hash,
)


MAX_UINT64 = (1 << 64) - 1


class TestSessionTranscriptValidation(unittest.TestCase):

    def setUp(self):
        self.args = (
            "DEVICE_01",
            "CENTER_01",
            7,
            7,
            bytes(range(12)),
            bytes(range(12, 24)),
            bytes(range(32)),
            bytes(range(32, 64)),
            bytes(range(48)),
            bytes(range(64)),
        )

    def test_canonical_transcript_encoding(self):
        device = b"DEVICE_01"
        center = b"CENTER_01"

        expected = (
            b"EA-IOT-v1/HANDSHAKE-TRANSCRIPT/"
            + len(self.args[0].encode("utf-8")).to_bytes(2, "big")
            + self.args[0].encode("utf-8")
            + len(self.args[1].encode("utf-8")).to_bytes(2, "big")
            + self.args[1].encode("utf-8")
            + self.args[2].to_bytes(8, "big")
            + self.args[3].to_bytes(8, "big")
            + b"".join(
                len(value).to_bytes(4, "big") + value
                for value in self.args[4:]
            )
        )

        self.assertEqual(
            build_session_transcript(*self.args),
            expected,
        )

        self.assertEqual(
            session_transcript_hash(*self.args),
            hashlib.sha256(expected).digest(),
        )

    def test_maximum_binary_counters_accepted(self):
        args = list(self.args)
        args[2] = MAX_UINT64
        args[3] = MAX_UINT64

        self.assertIsInstance(
            build_session_transcript(*args),
            bytes,
        )

    def test_invalid_counters_rejected(self):
        for value in (
            0, -1, True, False, 1.5,
            "7", None, MAX_UINT64 + 1
        ):
            for index in (2, 3):
                args = list(self.args)
                args[index] = value

                with self.subTest(value=value, field=index):
                    with self.assertRaises(ValueError):
                        build_session_transcript(*args)

    def test_invalid_nonce_lengths_rejected(self):
        for index in (4, 5):
            for length in (0, 11, 13):
                args = list(self.args)
                args[index] = bytes(length)

                with self.subTest(field=index, length=length):
                    with self.assertRaises(ValueError):
                        build_session_transcript(*args)

    def test_invalid_public_key_lengths_rejected(self):
        for index in (6, 7):
            for length in (0, 31, 33):
                args = list(self.args)
                args[index] = bytes(length)

                with self.subTest(field=index, length=length):
                    with self.assertRaises(ValueError):
                        build_session_transcript(*args)

    def test_invalid_ciphertext_lengths_rejected(self):
        for index in (8, 9):
            for length in (0, 257):
                args = list(self.args)
                args[index] = bytes(length)

                with self.subTest(field=index, length=length):
                    with self.assertRaises(ValueError):
                        build_session_transcript(*args)

    def test_invalid_identity_lengths_rejected(self):
        for index in (0, 1):
            for value in ("", "A" * 65, None, 123):
                args = list(self.args)
                args[index] = value

                with self.subTest(field=index, value=value):
                    with self.assertRaises(ValueError):
                        build_session_transcript(*args)

    def test_all_transcript_fields_are_bound(self):
        original = session_transcript_hash(*self.args)

        replacements = (
            "DEVICE_02",
            "CENTER_02",
            8,
            8,
            bytes(12),
            bytes(12),
            bytes(32),
            bytes(32),
            bytes(48),
            bytes(64),
        )

        for index, replacement in enumerate(replacements):
            args = list(self.args)
            args[index] = replacement

            with self.subTest(field=index):
                self.assertNotEqual(
                    session_transcript_hash(*args),
                    original,
                )


if __name__ == "__main__":
    unittest.main()
