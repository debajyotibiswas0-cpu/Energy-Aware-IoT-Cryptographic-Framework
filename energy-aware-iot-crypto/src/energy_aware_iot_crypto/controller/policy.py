"""Simulation-time energy-aware operating-mode and policy selection."""

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class PolicyDecision:
    mode: str
    whitening_probability: float
    key_update_interval_steps: int
    transmission_frequency_packets_per_second: int
    max_recovery_depth: int


class EnergyAwareControllerPolicy:
    """Select an operating policy from a validated runtime report."""

    def __init__(self, config_path=None, configuration=None):
        if configuration is not None and config_path is not None:
            raise ValueError(
                "provide configuration or config_path, not both"
            )

        if configuration is not None:
            config = configuration.data
        else:
            if config_path is None:
                config_path = (
                    Path(__file__).resolve().parents[3]
                    / "config"
                    / "controller_parameters.yaml"
                )

            with open(config_path, "r") as config_file:
                config = yaml.safe_load(config_file)

        if not isinstance(config, dict):
            raise ValueError(
                "controller configuration must be a YAML mapping"
            )

        self._simulation = config["simulation"]
        self._traffic = config["traffic"]
        self._energy = config["energy"]
        self._modes = config["operating_modes"]

        self._energy_low = float(
            self._energy["lower_threshold"]
        )
        self._energy_high = float(
            self._energy["upper_threshold"]
        )
        self._traffic_threshold = float(
            self._traffic[
                "traffic_threshold_packets_per_second"
            ]
        )

        if not 0.0 <= self._energy_low < self._energy_high <= 1.0:
            raise ValueError("invalid energy thresholds")

        if self._traffic_threshold <= 0:
            raise ValueError("traffic threshold must be positive")

        expected_modes = {"high", "medium", "low"}
        if set(self._modes) != expected_modes:
            raise ValueError(
                "operating_modes must define high, medium, and low"
            )

        for name in ("high", "medium", "low"):
            self._validate_mode(name)

        # IV-G timing parameters from Table VII.
        self._t_min = int(
            self._modes["high"]["key_update_interval_steps"]
        )
        self._t_mid = int(
            self._modes["medium"]["key_update_interval_steps"]
        )
        self._t_max = int(
            self._modes["low"]["key_update_interval_steps"]
        )

        if not self._t_min <= self._t_mid <= self._t_max:
            raise ValueError(
                "IV-G requires Tmin <= Tmid <= Tmax"
            )

    def _validate_mode(self, name):
        mode = self._modes[name]
        probability = mode["whitening_probability"]
        interval = mode["key_update_interval_steps"]
        frequency = mode[
            "transmission_frequency_packets_per_second"
        ]
        recovery = mode["maximum_recovery_depth"]

        if probability not in (0.0, 0.5, 1.0):
            raise ValueError(
                "invalid whitening probability for {}".format(name)
            )

        for field, value in (
            ("key-update interval", interval),
            ("transmission frequency", frequency),
            ("recovery depth", recovery),
        ):
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value <= 0
            ):
                raise ValueError(
                    "{} must be a positive integer".format(field)
                )

    def select(self, report):
        """Return a policy decision using the IV-G deterministic rules."""
        energy = float(report.energy)
        offered_load = float(report.lambda_off)
        synchronization = report.sigma

        if not 0.0 <= energy <= 1.0:
            raise ValueError("energy must be in [0, 1]")

        if not 0.5 <= offered_load <= 5.0:
            raise ValueError(
                "lambda_off must be in [0.5, 5.0] packets/s"
            )

        if synchronization not in (
            "Synchronized",
            "Degraded",
            "Unsynchronized",
        ):
            raise ValueError("invalid synchronization state")

        # IV-G: energy determines the operating mode.
        if energy > self._energy_high:
            mode_name = "high"
        elif energy > self._energy_low:
            mode_name = "medium"
        else:
            mode_name = "low"

        selected = self._modes[mode_name]

        # IV-G: determine the base key-update interval.
        if mode_name == "high":
            if offered_load <= self._traffic_threshold:
                key_interval = self._t_mid
            else:
                key_interval = self._t_min
        elif mode_name == "medium":
            key_interval = self._t_mid
        else:
            key_interval = self._t_max

        # IV-G: synchronization-dependent interval adjustment.
        if synchronization == "Synchronized":
            pass
        elif synchronization == "Degraded":
            key_interval = min(key_interval, self._t_mid)
        else:
            key_interval = self._t_min

        return PolicyDecision(
            mode=mode_name.capitalize(),
            whitening_probability=float(
                selected["whitening_probability"]
            ),
            key_update_interval_steps=key_interval,
            transmission_frequency_packets_per_second=int(
                selected[
                    "transmission_frequency_packets_per_second"
                ]
            ),
            max_recovery_depth=int(
                selected["maximum_recovery_depth"]
            ),
        )
