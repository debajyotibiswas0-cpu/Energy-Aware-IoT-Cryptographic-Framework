"""Integrated validation of IV-F recovery and IV-G budgets."""

import pytest

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)
from energy_aware_iot_crypto.simulation.engine import (
    FleetSimulationEngine,
)


DEVICE_ID = "DEVICE_01"
PAYLOAD = b"R" * 128


@pytest.fixture
def engine(tmp_path):
    return FleetSimulationEngine(
        offered_loads={DEVICE_ID: 3.0},
        seed=1001,
        packet_loss_probability=0.0,
        ack_loss_probability=0.0,
        payload_bytes=128,
        controller_interval_steps=10,
        counter_store=CheckpointVersionStore(
            str(tmp_path / "recovery_integration.sqlite3")
        ),
    )


def endpoints(engine):
    return (
        engine.devices[DEVICE_ID],
        engine.receivers[DEVICE_ID],
    )


def prepare_gap(engine, gap):
    device, receiver = endpoints(engine)

    assert device.current_epoch == 0
    assert receiver.current_epoch == 0
    assert device.pending_packet is None

    for step in range(1, gap + 1):
        device.advance_key_epoch(step=step)

    assert device.current_epoch == gap
    assert receiver.current_epoch == 0
    assert receiver.recovery_depth_for_epoch(gap) == 10

    device.enqueue_application_payloads([PAYLOAD])

    assert device.peek_application_payload() == PAYLOAD


def initialize_interval_budget(engine):
    device, receiver = endpoints(engine)

    depth = receiver.maximum_recovery_depth_for_interval(
        device.current_epoch
    )

    engine._budget_interval_index[DEVICE_ID] = 0
    engine._maximum_recovery_work_in_interval[DEVICE_ID] = (
        engine.maximum_recovery_attempts * depth
    )


def assert_rekey_energy_consumed(engine):
    device, _ = endpoints(engine)

    assert not (
        engine.counter_store
        .get_pending_partial_rekey_energy_events(
            DEVICE_ID,
            device.session_id,
        )
    )


@pytest.mark.parametrize("gap", [2, 10])
def test_successful_bounded_recovery(engine, gap):
    prepare_gap(engine, gap)
    device, receiver = endpoints(engine)

    assert engine._synchronization_state(DEVICE_ID) == "Degraded"

    result = engine.advance(1)

    metrics = result.transport_metrics[DEVICE_ID]
    cost = result.energy[DEVICE_ID].energy_cost

    assert metrics.recovery_attempts == 1
    assert metrics.recovery_work == gap
    assert metrics.acknowledged_packets >= 1

    assert device.current_epoch == gap
    assert receiver.current_epoch == gap

    assert (
        device._key_manager.committed_state
        == receiver._key_manager.committed_state
    )

    assert device.pending_packet is None
    assert device.pending_rekey_reason is None

    assert result.partial_rekey_events.get(DEVICE_ID, 0) == 0

    assert cost.recovery_authentication == pytest.approx(1e-5)
    assert cost.recovery_replay == pytest.approx(gap * 2e-5)
    assert cost.partial_rekey == 0.0

    assert engine._recovery_attempts_in_interval[DEVICE_ID] == 1
    assert engine._recovery_work_in_interval[DEVICE_ID] == gap


def test_automatic_partial_rekey_after_excessive_gap(engine):
    prepare_gap(engine, 11)
    device, receiver = endpoints(engine)

    assert (
        engine._synchronization_state(DEVICE_ID)
        == "Unsynchronized"
    )

    old_policy_epoch = device.policy_epoch
    old_sequence = device.packet_sequence

    result = engine.advance(1)

    metrics = result.transport_metrics[DEVICE_ID]
    cost = result.energy[DEVICE_ID].energy_cost

    assert metrics.failure_reason == "recovery_depth_exceeded"
    assert metrics.recovery_attempts == 1
    assert metrics.recovery_work == 0
    assert metrics.data_transmissions == 1
    assert metrics.data_decryption_attempts == 0
    assert metrics.acknowledged_packets == 0

    assert result.partial_rekey_events[DEVICE_ID] == 1
    assert engine._partial_rekeys_in_interval[DEVICE_ID] == 1

    assert device.current_epoch == receiver.current_epoch == 0

    assert (
        device._key_manager.committed_state
        == receiver._key_manager.committed_state
    )

    assert device.policy_epoch >= old_policy_epoch
    assert receiver.policy_epoch == device.policy_epoch

    assert device.packet_sequence == old_sequence + 1
    assert device.pending_packet is None
    assert device.pending_rekey_reason is None
    assert device.peek_application_payload() == PAYLOAD

    assert result.traffic[DEVICE_ID].delivered == 0
    assert result.traffic[DEVICE_ID].dropped == 0

    assert cost.recovery_authentication == pytest.approx(1e-5)
    assert cost.recovery_replay == 0.0
    assert cost.partial_rekey == pytest.approx(1e-4)

    assert_rekey_energy_consumed(engine)

    # Subsequent communication must use the new cryptographic state.
    following = engine.advance(2)

    assert following.transport_metrics[DEVICE_ID].acknowledged_packets >= 1
    assert following.partial_rekey_events.get(DEVICE_ID, 0) == 0
    assert following.energy[DEVICE_ID].energy_cost.partial_rekey == 0.0

    assert device.packet_sequence > old_sequence + 1
    assert device.pending_packet is None

    assert_rekey_energy_consumed(engine)


@pytest.mark.parametrize("exhausted_budget", ["attempts", "work"])
def test_recovery_budget_prevents_unnecessary_encryption(
    engine,
    exhausted_budget,
):
    prepare_gap(engine, 2)
    initialize_interval_budget(engine)

    device, receiver = endpoints(engine)

    if exhausted_budget == "attempts":
        engine._recovery_attempts_in_interval[DEVICE_ID] = (
            engine.maximum_recovery_attempts
        )
    else:
        engine._recovery_work_in_interval[DEVICE_ID] = (
            engine._maximum_recovery_work_in_interval[DEVICE_ID]
        )

    old_sequence = device.packet_sequence

    result = engine.advance(1)

    metrics = result.transport_metrics[DEVICE_ID]
    cost = result.energy[DEVICE_ID].energy_cost

    assert metrics.failure_reason == "recovery_budget_exhausted"
    assert metrics.recovery_attempts == 0
    assert metrics.recovery_work == 0
    assert metrics.data_transmissions == 0
    assert metrics.data_decryption_attempts == 0

    assert result.traffic[DEVICE_ID].transmitted == 0
    assert result.traffic[DEVICE_ID].dropped == 0

    assert device.packet_sequence == old_sequence
    assert device.pending_packet is None
    assert device.peek_application_payload() == PAYLOAD

    assert device.current_epoch == 2
    assert receiver.current_epoch == 0

    assert result.partial_rekey_events.get(DEVICE_ID, 0) == 0

    assert cost.recovery_authentication == 0.0
    assert cost.recovery_replay == 0.0
    assert cost.partial_rekey == 0.0


def test_deferred_rekey_and_interval_replenishment(engine):
    prepare_gap(engine, 11)

    device, receiver = endpoints(engine)

    # Controlled fixture: align simulation clocks with the
    # eleven preparatory cryptographic key evolutions.
    prepared_step = device._last_key_update_step
    assert prepared_step == 11

    engine._last_step = prepared_step
    engine.energy._last_step = prepared_step
    engine.fleet._last_step = prepared_step

    # Locate the actual device scheduler without assuming
    # the fleet's internal dictionary attribute name.
    candidates = [
        value[DEVICE_ID]
        for value in vars(engine.fleet).values()
        if isinstance(value, dict)
        and DEVICE_ID in value
        and callable(
            getattr(value[DEVICE_ID], "complete_key_update", None)
        )
        and hasattr(value[DEVICE_ID], "_last_step")
    ]

    if len(candidates) != 1:
        raise RuntimeError(
            "Cannot uniquely identify the device scheduler."
        )

    scheduler = candidates[0]
    scheduler._last_step = prepared_step
    scheduler.complete_key_update(prepared_step)

    initialize_interval_budget(engine)

    engine._budget_interval_index[DEVICE_ID] = (
        prepared_step // engine.controller_interval_steps
    )

    assert engine._last_step == 11
    assert engine.energy._last_step == 11
    assert engine.fleet._last_step == 11
    assert scheduler._last_step == 11
    assert scheduler.next_key_update_step == 21

    engine._partial_rekeys_in_interval[DEVICE_ID] = (
        engine.maximum_partial_rekeys_per_interval
    )

    first = engine.advance(12)

    metrics = first.transport_metrics[DEVICE_ID]

    assert metrics.failure_reason == "partial_rekey_budget_exhausted"
    assert metrics.recovery_attempts == 1
    assert metrics.recovery_work == 0

    assert first.partial_rekey_events.get(DEVICE_ID, 0) == 0
    assert first.energy[DEVICE_ID].energy_cost.partial_rekey == 0.0

    assert device.pending_rekey_reason == "recovery_depth_exceeded"
    assert device.pending_packet is not None
    assert device.peek_application_payload() == PAYLOAD

    pending = device.pending_packet
    old_sequence = device.packet_sequence
    old_policy_epoch = device.policy_epoch

    # The exhausted quota must prevent further recovery or data
    # transmission throughout the remainder of the interval.
    for step in range(13, 21):
        result = engine.advance(step)

        metrics = result.transport_metrics[DEVICE_ID]

        assert metrics.failure_reason == "partial_rekey_budget_exhausted"
        assert metrics.data_transmissions == 0
        assert metrics.recovery_attempts == 0
        assert metrics.recovery_work == 0

        assert result.partial_rekey_events.get(DEVICE_ID, 0) == 0
        assert result.energy[DEVICE_ID].energy_cost.partial_rekey == 0.0

        assert device.pending_packet == pending
        assert device.packet_sequence == old_sequence
        assert device.peek_application_payload() == PAYLOAD

        assert device.current_epoch == 11
        assert receiver.current_epoch == 0

    # Step 21 starts the next controller interval.
    result = engine.advance(21)

    metrics = result.transport_metrics[DEVICE_ID]
    cost = result.energy[DEVICE_ID].energy_cost

    assert engine._budget_interval_index[DEVICE_ID] == 2
    assert engine._partial_rekeys_in_interval[DEVICE_ID] == 1
    assert engine._recovery_attempts_in_interval[DEVICE_ID] == 0
    assert engine._recovery_work_in_interval[DEVICE_ID] == 0

    assert result.partial_rekey_events[DEVICE_ID] == 1
    assert metrics.data_transmissions == 0
    assert metrics.recovery_attempts == 0

    assert cost.partial_rekey == pytest.approx(1e-4)
    assert cost.recovery_authentication == 0.0
    assert cost.recovery_replay == 0.0

    assert device.current_epoch == receiver.current_epoch == 0
    assert device.policy_epoch >= old_policy_epoch
    assert receiver.policy_epoch == device.policy_epoch

    assert device.pending_rekey_reason is None
    assert device.pending_packet is None
    assert device.packet_sequence == old_sequence
    assert device.peek_application_payload() == PAYLOAD

    assert_rekey_energy_consumed(engine)

    following = engine.advance(22)

    assert following.transport_metrics[DEVICE_ID].acknowledged_packets >= 1
    assert following.partial_rekey_events.get(DEVICE_ID, 0) == 0
    assert following.energy[DEVICE_ID].energy_cost.partial_rekey == 0.0

    assert device.packet_sequence > old_sequence
    assert device.pending_packet is None

    assert_rekey_energy_consumed(engine)
