"""Centralized, validated configuration for the IoT simulation."""

from pathlib import Path

import yaml


class SimulationConfiguration:
    """Load and validate the common experiment configuration."""

    def __init__(self, config_path=None):
        if config_path is None:
            config_path = (
                Path(__file__).resolve().parents[3]
                / "config"
                / "controller_parameters.yaml"
            )

        self.path = Path(config_path)

        with self.path.open("r") as config_file:
            self.data = yaml.safe_load(config_file)

        if not isinstance(self.data, dict):
            raise ValueError("configuration must be a YAML mapping")

        required_sections = (
            "simulation",
            "identities",
            "traffic",
            "energy",
            "operating_modes",
            "recovery",
            "cryptography",
        )

        for section in required_sections:
            if not isinstance(self.data.get(section), dict):
                raise ValueError(
                    "missing or invalid configuration section: {}".format(section)
                )

        self.simulation = self.data["simulation"]
        significance_level = self.simulation.get("significance_level")
        if (
            not isinstance(significance_level, (int, float))
            or isinstance(significance_level, bool)
            or not 0.0 < float(significance_level) < 1.0
        ):
            raise ValueError("significance_level must be strictly between 0 and 1")
        self.significance_level = float(significance_level)
        self.identities = self.data["identities"]
        self.traffic = self.data["traffic"]
        self.energy = self.data["energy"]
        self.operating_modes = self.data["operating_modes"]
        self.recovery = self.data["recovery"]
        self.cryptography = self.data["cryptography"]
        whitening = self.cryptography.get("whitening")
        if not isinstance(whitening, dict):
            raise ValueError("cryptography.whitening must be a mapping")
        decision_bits = whitening.get("decision_truncation_bits")
        threshold = whitening.get("half_probability_threshold")
        if (
            not isinstance(decision_bits, int)
            or isinstance(decision_bits, bool)
            or not 1 <= decision_bits <= 256
        ):
            raise ValueError(
                "whitening decision_truncation_bits must be in [1, 256]"
            )
        if (
            not isinstance(threshold, int)
            or isinstance(threshold, bool)
            or threshold != (1 << (decision_bits - 1))
        ):
            raise ValueError(
                "whitening half_probability_threshold must equal "
                "2**(decision_truncation_bits - 1)"
            )
        self.whitening_decision_truncation_bits = decision_bits
        self.whitening_half_probability_threshold = threshold

        self._validate()

    def _positive_integer(self, section, name):
        value = section.get(name)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
        ):
            raise ValueError("{} must be a positive integer".format(name))
        return value

    @staticmethod
    def _probabilities(name, values):
        if not isinstance(values, list) or not values:
            raise ValueError("{} must be a non-empty list".format(name))

        for value in values:
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0.0 <= value <= 1.0
            ):
                raise ValueError(
                    "{} values must be probabilities in [0, 1]".format(name)
                )

    def _validate(self):
        self.number_of_devices = self._positive_integer(
            self.simulation, "number_of_devices"
        )
        self.monte_carlo_trials = self._positive_integer(
            self.simulation, "monte_carlo_trials"
        )
        self.time_steps = self._positive_integer(
            self.simulation, "time_steps"
        )
        self.controller_interval_steps = self._positive_integer(
            self.simulation, "controller_interval_steps"
        )
        time_step = self.simulation.get("time_step_seconds")
        if (
            not isinstance(time_step, (int, float))
            or isinstance(time_step, bool)
            or float(time_step) != 1.0
        ):
            raise ValueError(
                "time_step_seconds must be 1.0 because scheduler steps "
                "and traffic rates are defined on a one-second clock"
            )
        self.time_step_seconds = 1.0

        seed_start = self._positive_integer(
            self.simulation, "random_seed_start"
        )
        seed_end = self._positive_integer(
            self.simulation, "random_seed_end"
        )

        if seed_end < seed_start:
            raise ValueError("random seed end must not precede seed start")

        if seed_end - seed_start + 1 != self.monte_carlo_trials:
            raise ValueError(
                "Monte Carlo trial count must match the inclusive seed range"
            )

        initial_energy = self.simulation.get("initial_normalized_energy")
        if (
            not isinstance(initial_energy, (int, float))
            or isinstance(initial_energy, bool)
            or not 0.0 <= initial_energy <= 1.0
        ):
            raise ValueError("initial normalized energy must be in [0, 1]")

        self.initial_energy = float(initial_energy)
        self.seed_start = seed_start
        self.seed_end = seed_end

        traffic_min = float(
            self.traffic["offered_load_packets_per_second"]["minimum"]
        )
        traffic_max = float(
            self.traffic["offered_load_packets_per_second"]["maximum"]
        )

        if traffic_min <= 0 or traffic_max < traffic_min:
            raise ValueError("invalid offered-load range")

        self.packet_loss_probabilities = self.traffic[
            "packet_loss_probabilities"
        ]
        self.ack_loss_probabilities = self.traffic[
            "ack_loss_probabilities"
        ]
        self.payload_sizes_bytes = self.traffic["payload_sizes_bytes"]
        self.offered_load_scenarios = self.traffic[
            "offered_load_scenarios_packets_per_second"
        ]

        self._probabilities(
            "packet_loss_probabilities", self.packet_loss_probabilities
        )
        self._probabilities(
            "ack_loss_probabilities", self.ack_loss_probabilities
        )

        if not self.payload_sizes_bytes or any(
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
            for value in self.payload_sizes_bytes
        ):
            raise ValueError("payload sizes must be positive integers")

        if set(self.operating_modes) != {"high", "medium", "low"}:
            raise ValueError("high, medium, and low modes are required")

        for name, mode in self.operating_modes.items():
            self._positive_integer(
                mode, "key_update_interval_steps"
            )
            self._positive_integer(
                mode, "transmission_frequency_packets_per_second"
            )
            self._positive_integer(
                mode, "maximum_recovery_depth"
            )

            probability = mode["whitening_probability"]
            if probability not in (0.0, 0.5, 1.0):
                raise ValueError(
                    "invalid whitening probability for mode {}".format(name)
                )

        self.maximum_retransmissions = self._positive_integer(
            self.recovery, "maximum_retransmissions_per_packet"
        )
        self.maximum_ack_recovery_attempts = self._positive_integer(
            self.recovery, "maximum_ack_recovery_attempts"
        )
        self.maximum_recovery_attempts = self._positive_integer(
            self.recovery, "maximum_attempts_per_control_interval"
        )
        self.maximum_partial_rekeys_per_control_interval = (
            self._positive_integer(
                self.recovery,
                "maximum_partial_rekeys_per_control_interval",
            )
        )

    def seed_for_trial(self, trial_index):
        """Return the configured deterministic seed for a zero-based trial."""
        if (
            not isinstance(trial_index, int)
            or isinstance(trial_index, bool)
            or not 0 <= trial_index < self.monte_carlo_trials
        ):
            raise ValueError("trial index is outside the configured range")
        return self.seed_start + trial_index
