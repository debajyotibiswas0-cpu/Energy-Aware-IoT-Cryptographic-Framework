import unittest

from server import choose_config, serialize_config


class TestRuntimeConfiguration(unittest.TestCase):

    def test_high_profile(self):
        config = choose_config(0.85, 1.0, "SYNCED")

        self.assertEqual(config.mode, "HIGH")
        self.assertEqual(config.whitening_probability, 1.0)
        self.assertEqual(config.key_update_interval_s, 20)
        self.assertEqual(config.tx_limit_pps, 5)
        self.assertEqual(config.recovery_depth, 10)

    def test_medium_profile(self):
        config = choose_config(0.50, 1.0, "SYNCED")

        self.assertEqual(config.mode, "MEDIUM")
        self.assertEqual(config.whitening_probability, 0.5)
        self.assertEqual(config.key_update_interval_s, 20)
        self.assertEqual(config.tx_limit_pps, 2)
        self.assertEqual(config.recovery_depth, 6)

    def test_low_profile(self):
        config = choose_config(0.20, 1.0, "SYNCED")

        self.assertEqual(config.mode, "LOW")
        self.assertEqual(config.whitening_probability, 0.0)
        self.assertEqual(config.key_update_interval_s, 40)
        self.assertEqual(config.tx_limit_pps, 1)
        self.assertEqual(config.recovery_depth, 3)

    def test_energy_threshold_boundaries(self):
        cases = [
            (0.30, "LOW"),
            (0.300001, "MEDIUM"),
            (0.70, "MEDIUM"),
            (0.700001, "HIGH"),
        ]

        for energy, expected_mode in cases:
            with self.subTest(energy=energy):
                config = choose_config(energy, 1.0, "SYNCED")
                self.assertEqual(config.mode, expected_mode)

    def test_high_mode_traffic_threshold(self):
        at_threshold = choose_config(0.85, 2.0, "SYNCED")
        above_threshold = choose_config(0.85, 2.001, "SYNCED")

        self.assertEqual(at_threshold.key_update_interval_s, 20)
        self.assertEqual(above_threshold.key_update_interval_s, 10)
        self.assertNotEqual(at_threshold, above_threshold)

    def test_sync_states_adjust_key_update_interval(self):
        states = ["SYNCED", "DEGRADED", "UNSYNC"]

        configs = [
            choose_config(0.85, 1.0, state)
            for state in states
        ]

        self.assertEqual(configs[0], configs[1])
        self.assertEqual(
            [config.key_update_interval_s for config in configs],
            [20, 20, 10],
        )

        for config in configs:
            self.assertEqual(config.mode, "HIGH")
            self.assertEqual(config.whitening_probability, 1.0)
            self.assertEqual(config.tx_limit_pps, 5)
            self.assertEqual(config.recovery_depth, 10)

    def test_low_mode_synchronization_intervals(self):
        for sync, expected in (
            ("SYNCED", 40),
            ("DEGRADED", 20),
            ("UNSYNC", 10),
        ):
            config = choose_config(0.20, 1.0, sync)
            self.assertEqual(config.mode, "LOW")
            self.assertEqual(config.key_update_interval_s, expected)

    def test_canonical_serialization(self):
        cases = [
            (0.85, "mode=HIGH;p=1.0;key_interval=20;tx_limit=5;recovery_depth=10"),
            (0.50, "mode=MEDIUM;p=0.5;key_interval=20;tx_limit=2;recovery_depth=6"),
            (0.20, "mode=LOW;p=0.0;key_interval=40;tx_limit=1;recovery_depth=3"),
        ]

        for energy, expected in cases:
            with self.subTest(energy=energy):
                config = choose_config(energy, 1.0, "SYNCED")
                actual = serialize_config(
                    config,
                    control_interval_id=1,
                    control_interval_ms=10000,
                    valid_for_ms=9000,
                    key_remaining_ms=8000,
                )

                expected += (
                    ";control_interval_id=1"
                    ";control_interval_ms=10000"
                    ";valid_for_ms=9000"
                    ";key_remaining_ms=8000"
                )

                self.assertEqual(actual, expected)

    def test_all_profiles_have_positive_limits(self):
        for energy in [0.20, 0.50, 0.85]:
            with self.subTest(energy=energy):
                config = choose_config(energy, 1.0, "SYNCED")

                self.assertGreater(config.key_update_interval_s, 0)
                self.assertGreater(config.tx_limit_pps, 0)
                self.assertGreater(config.recovery_depth, 0)
                self.assertGreaterEqual(
                    config.whitening_probability, 0.0
                )
                self.assertLessEqual(
                    config.whitening_probability, 1.0
                )


if __name__ == "__main__":
    unittest.main()
