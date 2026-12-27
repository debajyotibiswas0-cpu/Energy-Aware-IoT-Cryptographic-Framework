import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import iv_a_registration_server as persistence


class TestReplaySequencePersistence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.replay_path = (
            Path(self.temp_dir.name) / "state.json"
        )

        self.path_patch = patch.object(
            persistence, "STATE_FILE", self.replay_path
        )
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)

        state = {
            device_id: {
                "device_counter": 1,
                "center_counter": 1,
                "center_session_counter": 1,
                "iv_e_device_counter": 0,
                "iv_e_controller_counter": 0,
            }
            for device_id in (
                "DEVICE_01", "DEVICE_02",
                "DEVICE_03", "DEVICE_04"
            )
        }

        with persistence._state_lock, persistence._state_file_lock():
            persistence._persist_state(state)

        for device_id in state:
            persistence.store_iv_d_checkpoint_state(
                device_id=device_id,
                session_counter=1,
                epoch=0,
                nonce=bytes(12).hex(),
                ciphertext=bytes(64).hex(),
            )

    def commit(self, device_id, sequence, digest=None, ack=None):
        if digest is None:
            digest = hashlib.sha256(
                (device_id + ":" + str(sequence)).encode()
            ).digest()

        if ack is None:
            ack = b"synthetic-test-ack"

        return persistence.commit_iv_d_recovery_probe(
            device_id=device_id,
            session_counter=1,
            epoch=0,
            sequence=sequence,
            request_digest=digest,
            ack_frame=ack,
        )

    def read_state(self):
        with persistence._state_lock, persistence._state_file_lock():
            return persistence._load_state()

    def sequence(self, device_id):
        return self.read_state()[device_id]["iv_d_ivrp_sequence"]

    def test_first_device_sequence_is_persisted(self):
        result = self.commit("DEVICE_01", 100)

        self.assertFalse(result["duplicate"])
        self.assertEqual(self.sequence("DEVICE_01"), 100)

    def test_second_device_does_not_overwrite_first(self):
        self.commit("DEVICE_01", 100)
        self.commit("DEVICE_02", 200)

        self.assertEqual(self.sequence("DEVICE_01"), 100)
        self.assertEqual(self.sequence("DEVICE_02"), 200)

    def test_updating_one_device_preserves_other_devices(self):
        self.commit("DEVICE_01", 100)
        self.commit("DEVICE_02", 200)
        self.commit("DEVICE_01", 150)

        self.assertEqual(self.sequence("DEVICE_01"), 150)
        self.assertEqual(self.sequence("DEVICE_02"), 200)

    def test_persisted_state_survives_reload(self):
        self.commit("DEVICE_01", 100)
        self.commit("DEVICE_02", 200)

        reloaded = self.read_state()

        self.assertEqual(
            reloaded["DEVICE_01"]["iv_d_ivrp_sequence"], 100
        )
        self.assertEqual(
            reloaded["DEVICE_02"]["iv_d_ivrp_sequence"], 200
        )

    def test_atomic_replacement_leaves_no_temporary_file(self):
        self.commit("DEVICE_01", 100)

        self.assertTrue(self.replay_path.exists())
        self.assertEqual(
            list(self.replay_path.parent.glob(
                self.replay_path.name + ".*.tmp"
            )),
            [],
        )

    def test_stale_sequence_rejected(self):
        self.commit("DEVICE_01", 100)
        previous = self.read_state()

        with self.assertRaises(ValueError):
            self.commit("DEVICE_01", 99)

        self.assertEqual(self.read_state(), previous)

    def test_exact_duplicate_returns_original_ack(self):
        first = self.commit("DEVICE_01", 100)
        previous = self.read_state()

        second = self.commit(
            "DEVICE_01", 100, ack=b"different-test-ack"
        )

        self.assertTrue(second["duplicate"])
        self.assertEqual(second["ack_frame"], first["ack_frame"])
        self.assertEqual(self.read_state(), previous)

    def test_conflicting_sequence_reuse_rejected(self):
        self.commit("DEVICE_01", 100)
        previous = self.read_state()

        with self.assertRaises(ValueError):
            self.commit(
                "DEVICE_01", 100, digest=bytes(32)
            )

        self.assertEqual(self.read_state(), previous)


if __name__ == "__main__":
    unittest.main()
