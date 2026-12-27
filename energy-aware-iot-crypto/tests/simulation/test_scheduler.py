from dataclasses import replace

import pytest

from energy_aware_iot_crypto.controller.policy import PolicyDecision
from energy_aware_iot_crypto.simulation.scheduler import DeviceTrafficScheduler


def make_policy(
    mode="High",
    interval=10,
    frequency=5,
    recovery_depth=10,
):
    return PolicyDecision(
        mode=mode,
        whitening_probability=1.0 if mode == "High" else (
            0.5 if mode == "Medium" else 0.0
        ),
        key_update_interval_steps=interval,
        transmission_frequency_packets_per_second=frequency,
        max_recovery_depth=recovery_depth,
    )


def make_scheduler(seed=1001, policy=None, loss=0.0, load=5.0):
    return DeviceTrafficScheduler(
        device_id="device-001",
        offered_load_packets_per_second=load,
        seed=seed,
        policy=policy or make_policy(),
        packet_loss_probability=loss,
    )


def test_identical_seeds_produce_identical_results():
    first = make_scheduler(seed=1001)
    second = make_scheduler(seed=1001)

    first_results = [first.advance(step) for step in range(1, 21)]
    second_results = [second.advance(step) for step in range(1, 21)]

    assert first_results == second_results


def test_different_seeds_produce_independent_random_streams():
    first = make_scheduler(seed=1001)
    second = make_scheduler(seed=1002)

    first_results = [first.advance(step) for step in range(1, 21)]
    second_results = [second.advance(step) for step in range(1, 21)]

    assert first_results != second_results


@pytest.mark.parametrize(
    "mode,frequency",
    [("High", 5), ("Medium", 2), ("Low", 1)],
)
def test_transmission_never_exceeds_mode_limit(mode, frequency):
    scheduler = make_scheduler(
        policy=make_policy(mode=mode, frequency=frequency),
        load=5.0,
    )

    for step in range(1, 51):
        result = scheduler.advance(step)
        assert result.transmitted <= frequency


def test_zero_packet_loss_delivers_every_transmitted_packet():
    scheduler = make_scheduler(loss=0.0)

    for step in range(1, 21):
        result = scheduler.advance(step)
        assert result.delivered == result.transmitted
        assert result.dropped == 0


def test_total_packet_loss_drops_every_transmitted_packet():
    scheduler = make_scheduler(loss=1.0)

    for step in range(1, 21):
        result = scheduler.advance(step)
        assert result.delivered == 0
        assert result.dropped == result.transmitted


def test_queue_accounts_for_arrivals_and_transmissions():
    scheduler = make_scheduler(load=5.0)
    total_arrivals = 0
    total_transmitted = 0

    for step in range(1, 21):
        result = scheduler.advance(step)
        total_arrivals += result.arrivals
        total_transmitted += result.transmitted
        assert result.queue_length == total_arrivals - total_transmitted

    assert scheduler.queue_length == total_arrivals - total_transmitted


def test_key_update_occurs_at_configured_interval():
    scheduler = make_scheduler(policy=make_policy(interval=10))

    due_steps = [
        step
        for step in range(1, 31)
        if scheduler.advance(step).key_update_due
    ]

    assert due_steps == [10, 20, 30]


def test_policy_change_updates_transmission_and_key_schedule():
    scheduler = make_scheduler(policy=make_policy(interval=10, frequency=5))

    for step in range(1, 6):
        scheduler.advance(step)

    medium_policy = make_policy(
        mode="Medium",
        interval=20,
        frequency=2,
        recovery_depth=6,
    )
    scheduler.update_policy(medium_policy, effective_step=5)

    assert scheduler.next_key_update_step == 20

    for step in range(6, 20):
        result = scheduler.advance(step)
        assert result.transmitted <= 2
        assert not result.key_update_due

    result = scheduler.advance(20)
    assert result.key_update_due
    assert scheduler.next_key_update_step == 40


def test_policy_change_after_overdue_update_starts_new_interval():
    scheduler = make_scheduler(policy=make_policy(interval=10))

    for step in range(1, 11):
        scheduler.advance(step)

    new_policy = make_policy(mode="Low", interval=40, frequency=1, recovery_depth=3)
    scheduler.update_policy(new_policy, effective_step=10)

    assert scheduler.next_key_update_step == 50


def test_steps_must_be_consecutive():
    scheduler = make_scheduler()

    with pytest.raises(ValueError, match="consecutively"):
        scheduler.advance(2)


def test_policy_update_requires_current_simulation_step():
    scheduler = make_scheduler()

    with pytest.raises(ValueError, match="latest step"):
        scheduler.update_policy(make_policy(interval=20), effective_step=1)


@pytest.mark.parametrize("loss", [-0.1, 1.1])
def test_invalid_packet_loss_probability_is_rejected(loss):
    with pytest.raises(ValueError, match="packet-loss"):
        make_scheduler(loss=loss)


def test_invalid_retransmission_limit_is_rejected():
    with pytest.raises(ValueError, match="retransmissions"):
        DeviceTrafficScheduler(
            device_id="device-001",
            offered_load_packets_per_second=1.0,
            seed=1001,
            policy=make_policy(),
            packet_loss_probability=0.1,
            maximum_retransmissions_per_packet=-1,
        )
