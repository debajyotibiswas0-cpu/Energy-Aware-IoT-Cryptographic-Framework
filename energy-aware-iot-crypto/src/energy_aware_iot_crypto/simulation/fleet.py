"""Synchronized simulation scheduling for a fleet of IoT devices."""

from typing import Dict, Mapping

import numpy as np

from energy_aware_iot_crypto.simulation.scheduler import (
    DeviceTrafficScheduler,
    SimulationStepResult,
)


class DeviceFleetScheduler:
    """Advance multiple independent device schedulers on one simulation clock."""

    def __init__(
        self,
        *,
        offered_loads: Mapping[str, float],
        policies: Mapping[str, object],
        seed: int,
        packet_loss_probability: float,
        maximum_retransmissions_per_packet: int = 3,
        simulate_channel_loss: bool = True,
    ):
        if not offered_loads:
            raise ValueError("at least one device is required")
        if set(offered_loads) != set(policies):
            raise ValueError("every device must have exactly one policy")

        self._device_ids = tuple(sorted(offered_loads))
        self._offered_loads = dict(offered_loads)
        seed_sequence = np.random.SeedSequence(seed)
        child_sequences = seed_sequence.spawn(len(self._device_ids))

        self._devices: Dict[str, DeviceTrafficScheduler] = {}

        for device_id, child_seed in zip(self._device_ids, child_sequences):
            device_seed = int(child_seed.generate_state(1)[0])
            self._devices[device_id] = DeviceTrafficScheduler(
                device_id=device_id,
                offered_load_packets_per_second=offered_loads[device_id],
                seed=device_seed,
                policy=policies[device_id],
                packet_loss_probability=packet_loss_probability,
                maximum_retransmissions_per_packet=(
                    maximum_retransmissions_per_packet
                ),
                simulate_channel_loss=simulate_channel_loss,
            )

        self._last_step = 0

    @property
    def device_ids(self):
        return self._device_ids

    @property
    def number_of_devices(self) -> int:
        return len(self._devices)

    @property
    def offered_loads(self) -> Dict[str, float]:
        """Return a copy of the configured offered load for each device."""
        return dict(self._offered_loads)

    def update_policy(self, device_id: str, policy, *, effective_step: int):
        if device_id not in self._devices:
            raise ValueError("unknown device: {}".format(device_id))
        self._devices[device_id].update_policy(
            policy,
            effective_step=effective_step,
        )

    def reconcile_queue_length(self, device_id: str, queue_length: int):
        if device_id not in self._devices:
            raise ValueError("unknown device: {}".format(device_id))
        self._devices[device_id].reconcile_queue_length(queue_length)

    def complete_key_update(self, device_id: str, step: int):
        if device_id not in self._devices:
            raise ValueError("unknown device: {}".format(device_id))
        self._devices[device_id].complete_key_update(step)

    def advance(self, step: int) -> Dict[str, SimulationStepResult]:
        """Advance every device exactly one common simulation second."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step != self._last_step + 1
        ):
            raise ValueError("fleet steps must increase consecutively")

        results = {
            device_id: scheduler.advance(step)
            for device_id, scheduler in self._devices.items()
        }
        self._last_step = step
        return results
