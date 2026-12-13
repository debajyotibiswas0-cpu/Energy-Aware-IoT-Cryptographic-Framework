import json
import tempfile
import unittest
from pathlib import Path

from iv_a_session_server import _validate_counter
from iv_a_replay import (
    MAX_SAFE_JSON_INTEGER,
    check_and_persist_boot_counter,
    load_boot_state,
)


class TestSessionCounterValidation(unittest.TestCase):

    def test_maximum_safe_integer_accepted(self):
        self.assertEqual(
            _validate_counter(MAX_SAFE_JSON_INTEGER, "counter"),
            MAX_SAFE_JSON_INTEGER,
        )

    def test_integer_above_safe_limit_rejected(self):
        with self.assertRaises(ValueError):
            _validate_counter(MAX_SAFE_JSON_INTEGER + 1, "counter")

    def test_invalid_counter_types_and_values_rejected(self):
        for value in (0, -1, True, False, 1.5, "10", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _validate_counter(value, "counter")


class TestReplayCounterValidation(unittest.TestCase):

    def test_maximum_safe_boot_counter_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boot_state.json"

            check_and_persist_boot_counter(
                "DEVICE_01", MAX_SAFE_JSON_INTEGER, path
            )

            self.assertEqual(
                load_boot_state(path)["DEVICE_01"],
                MAX_SAFE_JSON_INTEGER,
            )

    def test_boot_counter_above_safe_limit_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boot_state.json"

            with self.assertRaises(ValueError):
                check_and_persist_boot_counter(
                    "DEVICE_01", MAX_SAFE_JSON_INTEGER + 1, path
                )

            self.assertFalse(path.exists())

    def test_invalid_persisted_counter_rejected(self):
        invalid_values = [
            MAX_SAFE_JSON_INTEGER + 1,
            -1,
            True,
            1.5,
        ]

        for value in invalid_values:
            with self.subTest(value=value):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "boot_state.json"
                    path.write_text(
                        json.dumps({"DEVICE_01": value}),
                        encoding="utf-8",
                    )

                    with self.assertRaises(RuntimeError):
                        load_boot_state(path)

    def test_same_boot_reconnection_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boot_state.json"

            check_and_persist_boot_counter("DEVICE_01", 10, path)
            check_and_persist_boot_counter("DEVICE_01", 10, path)

            self.assertEqual(load_boot_state(path)["DEVICE_01"], 10)

    def test_stale_boot_counter_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boot_state.json"

            check_and_persist_boot_counter("DEVICE_01", 10, path)

            with self.assertRaises(ValueError):
                check_and_persist_boot_counter("DEVICE_01", 9, path)


if __name__ == "__main__":
    unittest.main()
