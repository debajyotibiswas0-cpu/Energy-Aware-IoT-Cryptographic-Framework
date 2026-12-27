"""Normalized energy accounting for simulation.

All coefficients are explicit simulation assumptions, not physical measurements.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import yaml


@dataclass(frozen=True)
class StepEnergyCost:
    key_update: float
    aead: float
    transmission: float
    reception: float
    control: float
    partial_rekey: float = 0.0
    recovery_authentication: float = 0.0
    recovery_replay: float = 0.0

    @property
    def total(self) -> float:
        return (
            self.key_update
            + self.aead
            + self.transmission
            + self.reception
            + self.control
            + self.partial_rekey
            + self.recovery_authentication
            + self.recovery_replay
        )


class NormalizedEnergyCostModel:
    """Calculate normalized per-device energy expenditure."""

    def __init__(
        self, config_path=None, sensitivity="nominal_cost", configuration=None
    ):
        if configuration is not None and config_path is not None:
            raise ValueError('provide configuration or config_path, not both')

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

        energy_config = config["energy"]
        model = energy_config["model"]

        if model.get("type") != "normalized_simulation_cost":
            raise ValueError("unsupported energy model type")
        if model.get("unit") != "fraction_of_reference_energy":
            raise ValueError("unsupported energy unit")

        self.reference_energy = float(model["reference_energy"])
        if self.reference_energy <= 0:
            raise ValueError("reference energy must be positive")

        self.computation = model["computation"]
        self.communication = model["communication"]
        self.control = model["control"]
        self.data_authentication_tag_bytes = self.communication[
            "data_authentication_tag_bytes"
        ]
        self.ack_plaintext_bytes = self.communication[
            "ack_plaintext_bytes"
        ]
        self.ack_wire_bytes = self.communication["ack_wire_bytes"]

        self._nonnegative_integer(
            "data_authentication_tag_bytes",
            self.data_authentication_tag_bytes,
        )
        self._nonnegative_integer(
            "ack_plaintext_bytes", self.ack_plaintext_bytes
        )
        self._nonnegative_integer(
            "ack_wire_bytes", self.ack_wire_bytes
        )

        if self.data_authentication_tag_bytes != 16:
            raise ValueError(
                "ChaCha20-Poly1305 authentication tag must be 16 bytes"
            )

        if self.ack_plaintext_bytes != 8:
            raise ValueError(
                "active ASCII ACK status must contain eight bytes"
            )

        if self.ack_wire_bytes != (
            self.ack_plaintext_bytes
            + self.data_authentication_tag_bytes
        ):
            raise ValueError(
                "ACK protected-body size is inconsistent"
            )

        multipliers = model["sensitivity_multipliers"]
        if sensitivity not in multipliers:
            raise ValueError("unknown energy sensitivity setting")
        self.sensitivity = float(multipliers[sensitivity])

        for section in (self.computation, self.communication, self.control):
            for name, value in section.items():
                if (
                    not isinstance(value, (int, float))
                    or isinstance(value, bool)
                    or value < 0
                ):
                    raise ValueError(
                        "energy coefficient {} must be non-negative".format(name)
                    )

    @staticmethod
    def _nonnegative_integer(name, value):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            raise ValueError("{} must be a non-negative integer".format(name))

    @staticmethod
    def _probability(name, value):
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ValueError("{} must be numeric".format(name))
        if not 0.0 <= value <= 1.0:
            raise ValueError("{} must be in [0, 1]".format(name))

    def calculate_step_cost(
        self,
        *,
        payload_bytes,
        encrypted_packets,
        transmission_attempts,
        successful_packets,
        key_update_due,
        whitening_probability,
        whitening_applied=False,
        controller_update_due=False,
        ack_transmissions=0,
        acknowledged_acks=0,
        data_receipts=None,
        data_decryption_attempts=None,
        ack_receipts=None,
        ack_decryption_attempts=None,
        partial_rekey_count=0,
        recovery_attempts=0,
        recovery_work=0,
    ) -> StepEnergyCost:
        """Calculate cost for one device during one simulation second."""
        self._nonnegative_integer("payload_bytes", payload_bytes)
        self._nonnegative_integer("encrypted_packets", encrypted_packets)
        self._nonnegative_integer("transmission_attempts", transmission_attempts)
        self._nonnegative_integer("successful_packets", successful_packets)
        self._nonnegative_integer("ack_transmissions", ack_transmissions)
        self._nonnegative_integer("acknowledged_acks", acknowledged_acks)
        if data_receipts is None:
            data_receipts = successful_packets
        self._nonnegative_integer("data_receipts", data_receipts)

        # Compatibility for standalone analytical callers.
        # The active fleet engine supplies observed counts explicitly.
        if data_decryption_attempts is None:
            data_decryption_attempts = successful_packets
        if ack_receipts is None:
            ack_receipts = acknowledged_acks
        if ack_decryption_attempts is None:
            ack_decryption_attempts = acknowledged_acks

        self._nonnegative_integer(
            "data_decryption_attempts", data_decryption_attempts
        )
        self._nonnegative_integer("ack_receipts", ack_receipts)
        self._nonnegative_integer(
            "ack_decryption_attempts", ack_decryption_attempts
        )
        self._nonnegative_integer(
            "partial_rekey_count", partial_rekey_count
        )
        self._nonnegative_integer("recovery_attempts", recovery_attempts)
        self._nonnegative_integer("recovery_work", recovery_work)
        self._probability("whitening_probability", whitening_probability)
        if not isinstance(whitening_applied, bool):
            raise ValueError("whitening_applied must be Boolean")
        if whitening_applied and not key_update_due:
            raise ValueError(
                "whitening cannot be charged without an executed key update"
            )

        # These counters are step-local, not packet-paired across steps.
        # A packet encrypted earlier may be retransmitted or acknowledged now;
        # therefore encryption count is independent of current-step attempts
        # and successful application deliveries.
        if data_receipts < successful_packets:
            raise ValueError("data receipts cannot be below successful packets")
        if data_receipts > transmission_attempts:
            raise ValueError("data receipts cannot exceed transmission attempts")

        if not (
            successful_packets <= data_decryption_attempts <= data_receipts
        ):
            raise ValueError("inconsistent data decryption counters")

        if not (
            acknowledged_acks <= ack_decryption_attempts
            <= ack_receipts <= ack_transmissions
        ):
            raise ValueError("inconsistent ACK execution counters")

        c = self.computation
        n = self.communication

        key_cost = 0.0
        if key_update_due:
            key_cost = (
                c["drbg_per_key_update"]
                + c["auxiliary_generator_per_key_update"]
                + int(whitening_applied)
                * c["aes_whitening_per_key_update_when_enabled"]
                + c["hkdf_per_key_update"]
            )

        # AEAD computation uses plaintext length.
        # Both supported ASCII ACK statuses contain eight bytes.
        aead_cost = (
            (encrypted_packets + data_decryption_attempts)
            * payload_bytes
            + (
                ack_transmissions + ack_decryption_attempts
            ) * self.ack_plaintext_bytes
        ) * c["aead_per_byte"]

        # Count ciphertext and authentication tag consistently.
        # Protocol metadata and lower-layer framing are excluded.
        # Data and ACK nonces are reconstructed locally.
        data_wire_bytes = (
            payload_bytes + self.data_authentication_tag_bytes
        )
        transmission_cost = (
            transmission_attempts * (
                n["transmission_fixed_per_attempt"]
                + data_wire_bytes * n["transmission_per_byte"]
            )
            + ack_transmissions * (
                n["transmission_fixed_per_attempt"]
                + self.ack_wire_bytes * n["transmission_per_byte"]
            )
        )

        # Every data packet that survives channel loss reaches the receiver,
        # including duplicates rejected by replay protection.
        reception_cost = (
            data_receipts * (
                n["reception_fixed_per_successful_packet"]
                + data_wire_bytes * n["reception_per_byte"]
            )
            + ack_receipts * (
                n["reception_fixed_per_successful_packet"]
                + self.ack_wire_bytes * n["reception_per_byte"]
            )
        )

        control_cost = (
            self.control["per_device_controller_update"]
            if controller_update_due
            else 0.0
        )

        partial_rekey_cost = (
            partial_rekey_count
            * c["partial_rekey_per_transaction"]
        )
        recovery_authentication_cost = (
            recovery_attempts * c["recovery_authentication_per_attempt"]
        )
        recovery_replay_cost = (
            recovery_work * c["recovery_step_per_epoch"]
        )

        multiplier = self.sensitivity
        return StepEnergyCost(
            key_update=key_cost * multiplier,
            aead=aead_cost * multiplier,
            transmission=transmission_cost * multiplier,
            reception=reception_cost * multiplier,
            control=control_cost * multiplier,
            partial_rekey=partial_rekey_cost * multiplier,
            recovery_authentication=(
                recovery_authentication_cost * multiplier
            ),
            recovery_replay=recovery_replay_cost * multiplier,
        )

    def update_residual_energy(self, current_energy, step_cost):
        """Deduct normalized expenditure without allowing negative energy."""
        if (
            not isinstance(current_energy, (int, float))
            or isinstance(current_energy, bool)
            or not 0.0 <= current_energy <= 1.0
        ):
            raise ValueError("current energy must be in [0, 1]")

        if not isinstance(step_cost, StepEnergyCost):
            raise TypeError("step_cost must be a StepEnergyCost")

        updated = current_energy - step_cost.total / self.reference_energy
        return max(0.0, min(1.0, updated))
