"""Deterministic per-device traffic and key-update scheduling."""

from dataclasses import dataclass
from typing import Optional

import numpy as np


@dataclass(frozen=True)
class SimulationStepResult:
    step: int
    arrivals: int
    transmitted: int
    transmission_attempts: int
    delivered: int
    dropped: int
    queue_length: int
    key_update_due: bool


class DeviceTrafficScheduler:
    """Schedule one device's traffic using an independent NumPy RNG."""

    def __init__(
        self,
        *,
        device_id: str,
        offered_load_packets_per_second: float,
        seed: int,
        policy,
        packet_loss_probability: float,
        maximum_retransmissions_per_packet: int = 3,
        simulate_channel_loss: bool = True,
    ):
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        if not 0.5 <= offered_load_packets_per_second <= 5.0:
            raise ValueError("offered load must be in [0.5, 5.0]")
        if not 0.0 <= packet_loss_probability <= 1.0:
            raise ValueError("packet-loss probability must be in [0, 1]")
        if (
            not isinstance(maximum_retransmissions_per_packet, int)
            or isinstance(maximum_retransmissions_per_packet, bool)
            or maximum_retransmissions_per_packet < 0
        ):
            raise ValueError("maximum retransmissions must be non-negative")

        self.device_id = device_id
        self.offered_load = float(offered_load_packets_per_second)
        self.packet_loss_probability = float(packet_loss_probability)
        if not isinstance(simulate_channel_loss, bool):
            raise ValueError("simulate_channel_loss must be a boolean")

        self.maximum_retransmissions = maximum_retransmissions_per_packet
        self.simulate_channel_loss = simulate_channel_loss
        self._rng = np.random.default_rng(seed)
        self._policy = policy
        self._queue_length = 0
        self._last_step = 0
        self._last_key_update_step = 0
        self._next_key_update_step = policy.key_update_interval_steps

    @property
    def queue_length(self) -> int:
        return self._queue_length

    @property
    def next_key_update_step(self) -> int:
        return self._next_key_update_step

    def update_policy(self, policy, *, effective_step: int) -> None:
        """Apply a newly authenticated policy from the specified step."""
        if (
            not isinstance(effective_step, int)
            or isinstance(effective_step, bool)
            or effective_step != self._last_step
        ):
            raise ValueError("policy effective_step must equal the latest step")

        self._policy = policy
        # A transport-managed overdue update remains due until the engine
        # completes it; a policy refresh must not silently postpone it.
        if not (
            not self.simulate_channel_loss
            and effective_step >= self._next_key_update_step
        ):
            self._next_key_update_step = (
                self._last_key_update_step + policy.key_update_interval_steps
            )
            if self._next_key_update_step <= effective_step:
                self._next_key_update_step = (
                    effective_step + policy.key_update_interval_steps
                )

    def reconcile_queue_length(self, queue_length: int) -> None:
        """Synchronize the scheduler mirror with the durable application FIFO."""
        if (
            not isinstance(queue_length, int)
            or isinstance(queue_length, bool)
            or queue_length < 0
        ):
            raise ValueError("queue_length must be a non-negative integer")
        if self.simulate_channel_loss:
            raise RuntimeError(
                "durable queue reconciliation requires transport-managed mode"
            )
        self._queue_length = queue_length

    def complete_key_update(self, step: int) -> None:
        """Advance the key-update schedule after an actual key-state reset."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step < 1
        ):
            raise ValueError("step must be a positive integer")
        if self.simulate_channel_loss:
            raise RuntimeError(
                "explicit key-update completion requires transport-managed mode"
            )
        if step <= self._last_key_update_step:
            raise ValueError("key-update completion must increase monotonically")
        self._last_key_update_step = step
        self._next_key_update_step = (
            step + self._policy.key_update_interval_steps
        )

    def advance(self, step: int) -> SimulationStepResult:
        """Advance exactly one second and process arrivals and transmissions."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step != self._last_step + 1
        ):
            raise ValueError("simulation steps must increase consecutively")

        arrivals = int(self._rng.poisson(self.offered_load))
        self._queue_length += arrivals

        transmission_limit = (
            self._policy.transmission_frequency_packets_per_second
        )
        transmitted = min(self._queue_length, transmission_limit)
        if self.simulate_channel_loss:
            self._queue_length -= transmitted

        delivered = 0
        dropped = 0
        transmission_attempts = 0

        if self.simulate_channel_loss:
            for _ in range(transmitted):
                success = False
                for _attempt in range(self.maximum_retransmissions + 1):
                    transmission_attempts += 1
                    if self._rng.random() >= self.packet_loss_probability:
                        success = True
                        break
                if success:
                    delivered += 1
                else:
                    dropped += 1
        else:
            # The durable device FIFO and transport own delivery and retries.
            # The scheduler reports a quota, not completed transmissions.
            transmission_attempts = 0

        key_update_due = step >= self._next_key_update_step
        if key_update_due and self.simulate_channel_loss:
            self._last_key_update_step = step
            self._next_key_update_step = (
                step + self._policy.key_update_interval_steps
            )

        self._last_step = step

        return SimulationStepResult(
            step=step,
            arrivals=arrivals,
            transmitted=transmitted,
            transmission_attempts=transmission_attempts,
            delivered=delivered,
            dropped=dropped,
            queue_length=self._queue_length,
            key_update_due=key_update_due,
        )
