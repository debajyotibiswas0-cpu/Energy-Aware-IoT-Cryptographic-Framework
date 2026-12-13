"""Per-device normalized energy accounting for fleet simulations."""

from dataclasses import dataclass
from typing import Dict, Mapping

from energy_aware_iot_crypto.energy.cost_model import (
    NormalizedEnergyCostModel,
    StepEnergyCost,
)


@dataclass(frozen=True)
class DeviceEnergyStepResult:
    device_id: str
    step: int
    energy_before: float
    energy_cost: StepEnergyCost
    energy_after: float


class FleetEnergyAccountant:
    """Maintain independent residual-energy states for simulated devices."""

    def __init__(
        self,
        *,
        device_ids,
        policies: Mapping[str, object],
        payload_bytes: int,
        energy_model=None,
        initial_energy: float = 1.0,
        configuration=None,
    ):
        if not device_ids:
            raise ValueError("at least one device is required")

        device_ids = tuple(device_ids)

        if len(set(device_ids)) != len(device_ids):
            raise ValueError("device IDs must be unique")

        if set(device_ids) != set(policies):
            raise ValueError("every device must have exactly one policy")

        if (
            not isinstance(payload_bytes, int)
            or isinstance(payload_bytes, bool)
            or payload_bytes <= 0
        ):
            raise ValueError("payload_bytes must be a positive integer")

        if (
            not isinstance(initial_energy, (int, float))
            or isinstance(initial_energy, bool)
            or not 0.0 <= initial_energy <= 1.0
        ):
            raise ValueError("initial_energy must be in [0, 1]")

        self.device_ids = tuple(sorted(device_ids))
        self.payload_bytes = payload_bytes
        if energy_model is not None and configuration is not None:
            raise ValueError(
                'provide energy_model or configuration, not both'
            )
        self.energy_model = (
            energy_model
            if energy_model is not None
            else NormalizedEnergyCostModel(configuration=configuration)
        )

        self.residual_energy: Dict[str, float] = {
            device_id: float(initial_energy)
            for device_id in self.device_ids
        }
        self.policies = dict(policies)
        self._last_step = 0

    def update_policy(self, device_id: str, policy) -> None:
        """Store the policy effective for subsequent energy calculations."""
        if device_id not in self.residual_energy:
            raise ValueError("unknown device: {}".format(device_id))
        self.policies[device_id] = policy

    def account_step(
        self,
        *,
        step: int,
        scheduler_results: Mapping[str, object],
        controller_update_due: bool = False,
        transport_metrics: Mapping[str, object] = None,
        key_update_events: Mapping[str, bool] = None,
        whitening_events: Mapping[str, bool] = None,
        partial_rekey_events: Mapping[str, int] = None,
    ) -> Dict[str, DeviceEnergyStepResult]:
        """Calculate and deduct each device's energy expenditure for one step."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step != self._last_step + 1
        ):
            raise ValueError("energy-accounting steps must increase consecutively")

        if set(scheduler_results) != set(self.device_ids):
            raise ValueError("scheduler results must cover exactly the fleet")
        if transport_metrics is None:
            transport_metrics = {}
        elif set(transport_metrics) != set(self.device_ids):
            raise ValueError("transport metrics must cover exactly the fleet")

        if key_update_events is None:
            key_update_events = {
                device_id: scheduler_results[device_id].key_update_due
                for device_id in self.device_ids
            }
        elif set(key_update_events) != set(self.device_ids):
            raise ValueError("key-update events must cover exactly the fleet")

        if whitening_events is None:
            whitening_events = {
                device_id: False for device_id in self.device_ids
            }
        elif set(whitening_events) != set(self.device_ids):
            raise ValueError("whitening events must cover exactly the fleet")

        if partial_rekey_events is None:
            partial_rekey_events = {}
        elif not set(partial_rekey_events).issubset(set(self.device_ids)):
            raise ValueError("partial-rekey events contain an unknown device")

        for device_id, count in partial_rekey_events.items():
            self.energy_model._nonnegative_integer(
                "partial_rekey_events[{}]".format(device_id), count
            )

        results = {}

        for device_id in self.device_ids:
            traffic = scheduler_results[device_id]
            transport = transport_metrics.get(device_id)
            ack_transmissions = (
                transport.ack_transmissions if transport is not None else 0
            )
            acknowledged_acks = (
                transport.acknowledged_packets if transport is not None else 0
            )
            data_receipts = (
                transport.data_receipts if transport is not None
                else traffic.delivered
            )
            policy = self.policies[device_id]
            energy_before = self.residual_energy[device_id]

            cost = self.energy_model.calculate_step_cost(
                payload_bytes=self.payload_bytes,
                encrypted_packets=traffic.transmitted,
                transmission_attempts=traffic.transmission_attempts,
                successful_packets=traffic.delivered,
                key_update_due=key_update_events[device_id],
                whitening_probability=policy.whitening_probability,
                whitening_applied=whitening_events[device_id],
                partial_rekey_count=partial_rekey_events.get(device_id, 0),
                recovery_attempts=(
                    transport.recovery_attempts if transport is not None else 0
                ),
                recovery_work=(
                    transport.recovery_work if transport is not None else 0
                ),
                controller_update_due=controller_update_due,
                ack_transmissions=ack_transmissions,
                acknowledged_acks=acknowledged_acks,
                data_receipts=data_receipts,
                data_decryption_attempts=(
                    transport.data_decryption_attempts
                    if transport is not None else traffic.delivered
                ),
                ack_receipts=(
                    transport.ack_receipts
                    if transport is not None else 0
                ),
                ack_decryption_attempts=(
                    transport.ack_decryption_attempts
                    if transport is not None else 0
                ),
            )

            energy_after = self.energy_model.update_residual_energy(
                energy_before,
                cost,
            )
            self.residual_energy[device_id] = energy_after

            results[device_id] = DeviceEnergyStepResult(
                device_id=device_id,
                step=step,
                energy_before=energy_before,
                energy_cost=cost,
                energy_after=energy_after,
            )

        self._last_step = step
        return results
